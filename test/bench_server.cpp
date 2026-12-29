#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <psapi.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef XALINE_USE_MIMALLOC
#include <mimalloc.h>
#ifndef _WIN32
#include <mimalloc-new-delete.h>
#endif
#endif

#include "config/Config.h"
#include "http/HttpServer.h"
#include "runtime/IoContext.h"
#include "runtime/TcpSocket.h"
#include "runtime/ThreadPool.h"
#include "util/Crypto.h"
#include "util/Log.h"
#include "waline/WalineService.h"

namespace {

void printMemoryUsage(const char* tag) {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
        double wssMb = static_cast<double>(pmc.WorkingSetSize) / (1024.0 * 1024.0);
        double privMb = static_cast<double>(pmc.PrivateUsage) / (1024.0 * 1024.0);
        std::printf("[MEM %-18s] RSS (WorkingSet): %.2f MiB | Private: %.2f MiB\n", tag, wssMb, privMb);
    }
#else
    std::ifstream ifs("/proc/self/status");
    std::string line;
    long vmRssKb = 0;
    long rssAnonKb = 0;
    while (std::getline(ifs, line)) {
        if (line.starts_with("VmRSS:")) std::sscanf(line.c_str(), "VmRSS: %ld", &vmRssKb);
        else if (line.starts_with("RssAnon:")) std::sscanf(line.c_str(), "RssAnon: %ld", &rssAnonKb);
    }
    std::printf("[MEM %-18s] VmRSS: %.2f MiB | RssAnon: %.2f MiB\n",
                tag, static_cast<double>(vmRssKb) / 1024.0, static_cast<double>(rssAnonKb) / 1024.0);
#endif
}

struct BenchStats {
    double rps = 0;
    double avgUs = 0;
    double p50Us = 0;
    double p95Us = 0;
    double p99Us = 0;
    int64_t totalReqs = 0;
    int64_t errors = 0;
};

BenchStats runKeepAliveBench(uint16_t port, const std::string& rawReq, int concurrency, int reqsPerClient) {
    xaline::runtime::WinsockGuard::ensureInit();

    std::vector<std::vector<double>> latencies(static_cast<std::size_t>(concurrency));
    std::atomic<int64_t> errors{0};

    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::thread> threads;
    threads.reserve(static_cast<std::size_t>(concurrency));

    for (int c = 0; c < concurrency; ++c) {
        threads.emplace_back([&, c]() {
#ifdef _WIN32
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s == INVALID_SOCKET) { errors.fetch_add(reqsPerClient); return; }
            BOOL nodelay = TRUE;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
            auto closeSock = [](SOCKET fd) { closesocket(fd); };
#else
            int s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s < 0) { errors.fetch_add(reqsPerClient); return; }
            int nodelay = 1;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            auto closeSock = [](int fd) { ::close(fd); };
#endif
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(port);
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            int connRc = 0;
#ifdef _WIN32
            connRc = ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
#else
            do {
                connRc = ::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            } while (connRc != 0 && errno == EINTR);
#endif
            if (connRc != 0) {
                closeSock(s);
                errors.fetch_add(reqsPerClient);
                return;
            }

            auto& lats = latencies[static_cast<std::size_t>(c)];
            lats.reserve(static_cast<std::size_t>(reqsPerClient));
            std::string recvBuf;
            recvBuf.reserve(8192);
            char tmp[4096];

            for (int i = 0; i < reqsPerClient; ++i) {
                auto reqStart = std::chrono::steady_clock::now();
#ifdef _WIN32
                if (::send(s, rawReq.data(), static_cast<int>(rawReq.size()), 0) != static_cast<int>(rawReq.size())) {
#else
                ssize_t sent = 0;
                do {
                    sent = ::send(s, rawReq.data(), rawReq.size(), MSG_NOSIGNAL);
                } while (sent < 0 && errno == EINTR);
                if (sent != static_cast<ssize_t>(rawReq.size())) {
#endif
                    errors.fetch_add(1);
                    break;
                }

                // Read full HTTP/1.1 response using Content-Length
                std::size_t headerEnd = std::string::npos;
                std::size_t expectedTotal = 0;
                while (true) {
                    if (headerEnd == std::string::npos) {
                        headerEnd = recvBuf.find("\r\n\r\n");
                        if (headerEnd != std::string::npos) {
                            std::size_t clPos = recvBuf.find("Content-Length: ");
                            std::size_t cl = 0;
                            if (clPos != std::string::npos && clPos < headerEnd) {
                                cl = std::strtoull(recvBuf.c_str() + clPos + 16, nullptr, 10);
                            }
                            expectedTotal = headerEnd + 4 + cl;
                        }
                    }
                    if (headerEnd != std::string::npos && recvBuf.size() >= expectedTotal) {
                        break;
                    }
                    int n = 0;
#ifdef _WIN32
                    n = ::recv(s, tmp, sizeof(tmp), 0);
#else
                    do {
                        n = static_cast<int>(::recv(s, tmp, sizeof(tmp), 0));
                    } while (n < 0 && errno == EINTR);
#endif
                    if (n <= 0) {
                        errors.fetch_add(1);
                        goto done_client;
                    }
                    recvBuf.append(tmp, static_cast<std::size_t>(n));
                }

                auto reqEnd = std::chrono::steady_clock::now();
                lats.push_back(std::chrono::duration<double, std::micro>(reqEnd - reqStart).count());
                recvBuf.erase(0, expectedTotal);
            }
        done_client:
            closeSock(s);
        });
    }

    for (auto& t : threads) t.join();
    auto t1 = std::chrono::steady_clock::now();
    double elapsedSec = std::chrono::duration<double>(t1 - t0).count();

    std::vector<double> all;
    for (const auto& v : latencies) all.insert(all.end(), v.begin(), v.end());
    std::sort(all.begin(), all.end());

    BenchStats st;
    st.totalReqs = static_cast<int64_t>(all.size());
    st.errors = errors.load();
    st.rps = elapsedSec > 0 ? (static_cast<double>(st.totalReqs) / elapsedSec) : 0;
    if (!all.empty()) {
        double sum = 0;
        for (double v : all) sum += v;
        st.avgUs = sum / static_cast<double>(all.size());
        st.p50Us = all[static_cast<std::size_t>(all.size() * 0.50)];
        st.p95Us = all[static_cast<std::size_t>(all.size() * 0.95)];
        st.p99Us = all[static_cast<std::size_t>(all.size() * 0.99)];
    }
    return st;
}

} // namespace

int main() {
#ifdef XALINE_USE_MIMALLOC
    mi_version();
    mi_option_set(mi_option_purge_delay, 100);
#endif
    using namespace xaline;
    log::setLevel(log::Level::Error);

    std::string dbPath = (std::filesystem::temp_directory_path() /
        ("xaline_bench_" + crypto::randomHex(6) + ".sqlite")).string();

    Config cfg;
    cfg.host = "127.0.0.1";
    cfg.port = 0;
    cfg.sqlitePath = dbPath;
    cfg.jwtSecret = "bench-secret";
    cfg.workerThreads = 4;
    cfg.dbReaders = 4;
    cfg.sqliteCacheKb = 4096;
    cfg.disableOAuthDiscovery = true;

    runtime::IoContext io;
    runtime::ThreadPool pool(cfg.workerThreads);
    waline::WalineService service(cfg, pool, io);

    // Seed 50 root comments + 50 replies
    for (int i = 0; i < 50; ++i) {
        db::CommentRow c;
        c.url = "/bench";
        c.nick = "User" + std::to_string(i);
        c.mail = "user" + std::to_string(i) + "@example.com";
        c.comment = "Hello **Waline** benchmark comment #" + std::to_string(i) + " :rocket:";
        c.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36";
        auto saved = service.store().addComment(c);

        db::CommentRow r;
        r.url = "/bench";
        r.nick = "Replier" + std::to_string(i);
        r.mail = "rep" + std::to_string(i) + "@example.com";
        r.comment = "Reply to #" + std::to_string(i);
        r.pid = saved.objectId;
        r.rid = saved.objectId;
        service.store().addComment(r);
    }
    service.store().changeCounter("/bench", "time", true, "");

    http::ServerOptions srvOpts;
    srvOpts.bindHost = "127.0.0.1";
    srvOpts.port = 0;
    http::HttpServer server(io, srvOpts, [&](const http::Request& req) {
        return service.handleRequest(req);
    });
    server.setFastSyncHandler([&](const http::Request& req) {
        return service.tryFastPublicCacheHit(req);
    });
    server.start();
    uint16_t port = server.boundPort();
    std::thread ioThread([&] { io.run(); });

    printMemoryUsage("Idle (seeded)");

    auto runCase = [&](const char* name, const std::string& req, int conc, int n) {
        // Explicit warm-up pass before timed measurement (caches, TCP, thread pools, SQLite stmt cache)
        (void)runKeepAliveBench(port, req, std::min(conc, 4), std::min(n / 10 + 10, 100));
        // Run 3 measured samples and report median RPS for reproducible statistics
        std::vector<BenchStats> samples;
        samples.reserve(3);
        for (int s = 0; s < 3; ++s) {
            samples.push_back(runKeepAliveBench(port, req, conc, n));
        }
        std::sort(samples.begin(), samples.end(), [](const BenchStats& a, const BenchStats& b) {
            return a.rps < b.rps;
        });
        const BenchStats& med = samples[1];
        std::printf(
            "[BENCH %-24s] %6lld reqs | med %9.1f req/s (min %.0f max %.0f) | p50 %6.1f | p95 %6.1f | p99 %6.1f us | err %lld\n",
            name,
            static_cast<long long>(med.totalReqs),
            med.rps, samples[0].rps, samples[2].rps,
            med.p50Us, med.p95Us, med.p99Us,
            static_cast<long long>(med.errors)
        );
    };

    runCase(
        "GET /api/article",
        "GET /api/article?path=%2Fbench&type=time,reaction0 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        16, 1500
    );

    runCase(
        "GET /api/comment (raw)",
        "GET /api/comment?path=%2Fbench&page=1&pageSize=10 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        16, 1000
    );

    runCase(
        "GET /api/comment (gzip)",
        "GET /api/comment?path=%2Fbench&page=1&pageSize=10 HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: keep-alive\r\n\r\n",
        16, 1000
    );

    // Fetch current ETag once to benchmark I/O-thread 0-alloc 304 Not Modified path
    {
        auto probe = service.tryFastPublicCacheHit([&]() {
            http::Request r;
            r.method = "GET";
            r.path = "/api/comment";
            r.rawTarget = "/api/comment?path=%2Fbench&page=1&pageSize=10";
            return r;
        }());
        if (probe && !probe->etagView().empty()) {
            std::string req304 =
                "GET /api/comment?path=%2Fbench&page=1&pageSize=10 HTTP/1.1\r\nHost: localhost\r\n"
                "Accept-Encoding: gzip\r\nIf-None-Match: " + std::string(probe->etagView()) +
                "\r\nConnection: keep-alive\r\n\r\n";
            runCase("GET /api/comment (304)", req304, 16, 1500);
        }
    }

    std::string postBody = R"({"path":"/bench","type":"time","action":"inc"})";
    runCase(
        "POST /api/article (WAL)",
        "POST /api/article HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: " +
            std::to_string(postBody.size()) + "\r\nConnection: keep-alive\r\n\r\n" + postBody,
        8, 300
    );

    printMemoryUsage("After Load");

    server.stop();
    io.stop();
    ioThread.join();
    pool.waitIdle();
    pool.shutdown();

    std::error_code ec;
    std::filesystem::remove(dbPath, ec);
    std::filesystem::remove(dbPath + "-wal", ec);
    std::filesystem::remove(dbPath + "-shm", ec);
    return 0;
}
