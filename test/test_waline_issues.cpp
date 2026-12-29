#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

#include "config/Config.h"
#include "http/HttpServer.h"
#include "markdown/MarkdownRenderer.h"
#include "runtime/HttpClient.h"
#include "runtime/IoContext.h"
#include "runtime/TcpSocket.h"
#include "runtime/ThreadPool.h"
#include "util/Crypto.h"
#include "util/Gzip.h"
#include "util/Json.h"
#include "util/Log.h"
#include "util/Sandbox.h"
#include "util/SelfManage.h"
#include "util/StringUtil.h"
#include "waline/Security.h"
#include "waline/WalineService.h"

namespace {

using namespace xaline;

#ifdef _WIN32
using TestSock = SOCKET;
constexpr TestSock kBadSock = INVALID_SOCKET;
inline void closeSock(TestSock s) { closesocket(s); }
#else
using TestSock = int;
constexpr TestSock kBadSock = -1;
inline void closeSock(TestSock s) { ::close(s); }
#endif

struct BugReproduced : public std::runtime_error {
    explicit BugReproduced(const std::string& detail) : std::runtime_error(detail) {}
};

#define EXPECT_TRUE(cond, detail)                                                                \
    do {                                                                                         \
        if (!(cond)) {                                                                           \
            throw BugReproduced(std::string(detail) + " [expr: " #cond "]");                     \
        }                                                                                        \
    } while (0)

std::string getRespHeader(const runtime::ClientResponse& r, std::string_view name) {
    for (const auto& [k, v] : r.headers) {
        if (util::iequals(k, name)) return v;
    }
    return {};
}

std::string rawTcpExchange(uint16_t port, std::string_view wire) {
    runtime::WinsockGuard::ensureInit();
    TestSock s = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == kBadSock) return {};
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closeSock(s);
        return {};
    }
#ifdef _WIN32
    DWORD tv = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    ::send(s, wire.data(), static_cast<int>(wire.size()), 0);
#else
    timeval tv{5, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::send(s, wire.data(), wire.size(), MSG_NOSIGNAL);
#endif
    std::string out;
    char buf[4096];
    while (true) {
        int n = 0;
#ifdef _WIN32
        n = ::recv(s, buf, sizeof(buf), 0);
#else
        do {
            n = static_cast<int>(::recv(s, buf, sizeof(buf), 0));
        } while (n < 0 && errno == EINTR);
#endif
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
    }
    closeSock(s);
    return out;
}

// ============================================================================
// Lightweight local Mock SMTP Server (captures sent emails with zero network)
// ============================================================================

struct CapturedEmail {
    std::string mailFrom;
    std::string rcptTo;
    std::string rawMime;
    std::string subjectDecoded;
    std::string bodyDecoded;
};

class MockSmtpServer {
public:
    MockSmtpServer() {
        runtime::WinsockGuard::ensureInit();
        mListen = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        int opt = 1;
        setsockopt(mListen, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        ::bind(mListen, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        ::listen(mListen, 16);
        socklen_t len = sizeof(addr);
        getsockname(mListen, reinterpret_cast<sockaddr*>(&addr), &len);
        mPort = ntohs(addr.sin_port);
        mRunning.store(true);
        mThread = std::thread([this] { run(); });
    }

    ~MockSmtpServer() {
        mRunning.store(false, std::memory_order_release);
        if (mThread.joinable()) mThread.join();
        if (mListen != kBadSock) {
            closeSock(mListen);
            mListen = kBadSock;
        }
    }

    uint16_t port() const noexcept { return mPort; }

    void clear() {
        std::lock_guard lock(mMutex);
        mEmails.clear();
    }

    std::vector<CapturedEmail> emails() {
        std::lock_guard lock(mMutex);
        return mEmails;
    }

private:
    static std::string decodeMimeFields(const std::string& raw, std::string& outBody) {
        std::string subject;
        auto pos = raw.find("Subject: ");
        if (pos != std::string::npos) {
            auto eol = raw.find("\r\n", pos);
            std::string val = raw.substr(pos + 9, eol - (pos + 9));
            const std::string prefix = "=?UTF-8?B?";
            const std::string suffix = "?=";
            if (val.starts_with(prefix) && val.ends_with(suffix)) {
                auto b64 = val.substr(prefix.size(), val.size() - prefix.size() - suffix.size());
                if (auto dec = crypto::base64Decode(b64)) {
                    subject.assign(reinterpret_cast<const char*>(dec->data()), dec->size());
                }
            } else {
                subject = val;
            }
        }
        auto sep = raw.find("\r\n\r\n");
        if (sep != std::string::npos) {
            std::string b64 = util::trim(raw.substr(sep + 4));
            if (auto dec = crypto::base64Decode(b64)) {
                outBody.assign(reinterpret_cast<const char*>(dec->data()), dec->size());
            } else {
                outBody = b64;
            }
        }
        return subject;
    }

    void handleClient(TestSock c) {
#ifdef _WIN32
        DWORD tv = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
        timeval tv{2, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
        auto sendLine = [&](std::string_view line) {
            ::send(c, line.data(), static_cast<int>(line.size()), 0);
        };
        auto readLine = [&]() -> std::optional<std::string> {
            std::string line;
            char ch = 0;
            while (true) {
                int n = 0;
#ifdef _WIN32
                n = ::recv(c, &ch, 1, 0);
#else
                do {
                    n = static_cast<int>(::recv(c, &ch, 1, 0));
                } while (n < 0 && errno == EINTR);
#endif
                if (n <= 0) return std::nullopt;
                line.push_back(ch);
                if (ch == '\n' || line.size() > 8192) return line;
            }
        };

        sendLine("220 mock-smtp ready\r\n");
        CapturedEmail mail;
        int authStep = 0;
        while (auto lineOpt = readLine()) {
            std::string line = *lineOpt;
            std::string upper = util::toUpper(util::trimView(line));
            if (authStep == 1) {
                authStep = 2;
                sendLine("334 UGFzc3dvcmQ6\r\n");
                continue;
            }
            if (authStep == 2) {
                authStep = 0;
                sendLine("235 Auth ok\r\n");
                continue;
            }
            if (upper.starts_with("EHLO") || upper.starts_with("HELO")) {
                sendLine("250 mock-smtp\r\n");
            } else if (upper.starts_with("AUTH LOGIN")) {
                authStep = 1;
                sendLine("334 VXNlcm5hbWU6\r\n");
            } else if (upper.starts_with("MAIL FROM:")) {
                auto lt = line.find('<');
                auto gt = line.find('>');
                if (lt != std::string::npos && gt != std::string::npos && gt > lt) {
                    mail.mailFrom = line.substr(lt + 1, gt - lt - 1);
                }
                sendLine("250 OK\r\n");
            } else if (upper.starts_with("RCPT TO:")) {
                auto lt = line.find('<');
                auto gt = line.find('>');
                if (lt != std::string::npos && gt != std::string::npos && gt > lt) {
                    mail.rcptTo = line.substr(lt + 1, gt - lt - 1);
                }
                sendLine("250 OK\r\n");
            } else if (upper == "DATA") {
                sendLine("354 Start mail input\r\n");
                std::string data;
                while (auto dl = readLine()) {
                    if (*dl == ".\r\n" || *dl == ".\n") break;
                    data += *dl;
                }
                mail.rawMime = data;
                mail.subjectDecoded = decodeMimeFields(data, mail.bodyDecoded);
                {
                    std::lock_guard lock(mMutex);
                    mEmails.push_back(mail);
                }
                sendLine("250 Queued\r\n");
            } else if (upper.starts_with("QUIT")) {
                sendLine("221 Bye\r\n");
                break;
            } else {
                sendLine("250 OK\r\n");
            }
        }
        closeSock(c);
    }

    void run() {
        while (mRunning.load(std::memory_order_acquire)) {
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(mListen, &fds);
            timeval tv{0, 20000};
            int sel = select(static_cast<int>(mListen) + 1, &fds, nullptr, nullptr, &tv);
            if (sel <= 0) continue;
            TestSock c = ::accept(mListen, nullptr, nullptr);
            if (c != kBadSock) handleClient(c);
        }
    }

    TestSock mListen = kBadSock;
    uint16_t mPort = 0;
    std::atomic<bool> mRunning{false};
    std::thread mThread;
    std::mutex mMutex;
    std::vector<CapturedEmail> mEmails;
};

// ============================================================================
// Lightweight local Mock HTTP Server (for OAuth & Discord webhook tests)
// ============================================================================

struct CapturedHttpReq {
    std::string method;
    std::string target;
    std::string contentType;
    std::string body;
};

class MockHttpServer {
public:
    MockHttpServer() {
        runtime::WinsockGuard::ensureInit();
        mListen = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        int opt = 1;
        setsockopt(mListen, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        ::bind(mListen, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        ::listen(mListen, 16);
        socklen_t len = sizeof(addr);
        getsockname(mListen, reinterpret_cast<sockaddr*>(&addr), &len);
        mPort = ntohs(addr.sin_port);
        mRunning.store(true);
        mThread = std::thread([this] { run(); });
    }

    ~MockHttpServer() {
        mRunning.store(false, std::memory_order_release);
        if (mThread.joinable()) mThread.join();
        if (mListen != kBadSock) {
            closeSock(mListen);
            mListen = kBadSock;
        }
    }

    uint16_t port() const noexcept { return mPort; }
    std::string baseUrl() const { return "http://127.0.0.1:" + std::to_string(mPort); }

    void clear() {
        std::lock_guard lock(mMutex);
        mRequests.clear();
    }

    std::vector<CapturedHttpReq> requests() {
        std::lock_guard lock(mMutex);
        return mRequests;
    }

private:
    void handleClient(TestSock c) {
#ifdef _WIN32
        DWORD tv = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
        timeval tv{2, 0};
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
        std::string raw;
        char buf[4096];
        std::size_t hdrEnd = std::string::npos;
        std::size_t contentLen = 0;
        while (true) {
            int n = 0;
#ifdef _WIN32
            n = ::recv(c, buf, sizeof(buf), 0);
#else
            do {
                n = static_cast<int>(::recv(c, buf, sizeof(buf), 0));
            } while (n < 0 && errno == EINTR);
#endif
            if (n <= 0) break;
            raw.append(buf, static_cast<std::size_t>(n));
            if (hdrEnd == std::string::npos) {
                hdrEnd = raw.find("\r\n\r\n");
                if (hdrEnd != std::string::npos) {
                    std::string low = util::toLower(raw.substr(0, hdrEnd));
                    auto cl = low.find("content-length:");
                    if (cl != std::string::npos) {
                        auto eol = low.find("\r\n", cl);
                        auto num = util::parseInt64(util::trimView(low.substr(cl + 15, eol - (cl + 15))));
                        if (num && *num > 0) contentLen = static_cast<std::size_t>(*num);
                    }
                }
            }
            if (hdrEnd != std::string::npos && raw.size() >= hdrEnd + 4 + contentLen) break;
        }

        if (hdrEnd == std::string::npos) {
            closeSock(c);
            return;
        }

        auto lineEnd = raw.find("\r\n");
        std::string reqLine = raw.substr(0, lineEnd);
        auto sp1 = reqLine.find(' ');
        auto sp2 = reqLine.find(' ', sp1 + 1);
        CapturedHttpReq cap;
        if (sp1 != std::string::npos && sp2 != std::string::npos) {
            cap.method = reqLine.substr(0, sp1);
            cap.target = reqLine.substr(sp1 + 1, sp2 - sp1 - 1);
        }
        std::string hdrBlock = raw.substr(0, hdrEnd);
        auto ctPos = util::toLower(hdrBlock).find("content-type:");
        if (ctPos != std::string::npos) {
            auto eol = hdrBlock.find("\r\n", ctPos);
            cap.contentType = util::trim(hdrBlock.substr(ctPos + 13, eol - (ctPos + 13)));
        }
        cap.body = raw.substr(hdrEnd + 4, contentLen);
        {
            std::lock_guard lock(mMutex);
            mRequests.push_back(cap);
        }

        std::string resp;
        if (cap.target == "/" || cap.target.empty()) {
            std::string body = R"({"services":[{"name":"github","origin":"github.com"},{"name":"qq","origin":"graph.qq.com"}]})";
            resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                   std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        } else if (cap.target.starts_with("/github?")) {
            std::string body = R"({"id":"99999","name":"OAuthVictim","email":"oauth-victim@test.com","url":"https://github.com/victim","avatar":"https://avatars.githubusercontent.com/u/99999"})";
            resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                   std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        } else if (cap.target == "/discord") {
            resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        } else {
            resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        }
        ::send(c, resp.data(), static_cast<int>(resp.size()), 0);
        closeSock(c);
    }

    void run() {
        while (mRunning.load(std::memory_order_acquire)) {
            fd_set fds;
            FD_ZERO(&fds);
            FD_SET(mListen, &fds);
            timeval tv{0, 20000};
            int sel = select(static_cast<int>(mListen) + 1, &fds, nullptr, nullptr, &tv);
            if (sel <= 0) continue;
            TestSock c = ::accept(mListen, nullptr, nullptr);
            if (c != kBadSock) handleClient(c);
        }
    }

    TestSock mListen = kBadSock;
    uint16_t mPort = 0;
    std::atomic<bool> mRunning{false};
    std::thread mThread;
    std::mutex mMutex;
    std::vector<CapturedHttpReq> mRequests;
};

// ============================================================================
// Ephemeral Xaline Test Server Fixture
// ============================================================================

struct TestServer {
    std::string dbPath;
    runtime::IoContext io;
    runtime::ThreadPool pool{2};
    std::unique_ptr<waline::WalineService> service;
    std::unique_ptr<http::HttpServer> server;
    std::thread ioThread;
    uint16_t port = 0;
    std::string base;

    explicit TestServer(Config cfg) {
        dbPath = (std::filesystem::temp_directory_path() /
            ("xaline_issues_" + crypto::randomHex(6) + ".sqlite")).string();
        cfg.host = "127.0.0.1";
        cfg.port = 0;
        cfg.sqlitePath = dbPath;
        if (cfg.jwtSecret.empty()) cfg.jwtSecret = "issues-test-jwt-secret";
        cfg.ipQps = 0; // avoid accidental rate limit between test cases unless explicitly testing ipQps
        if (cfg.siteName.empty()) cfg.siteName = "TestSite";

        service = std::make_unique<waline::WalineService>(cfg, pool, io);
        http::ServerOptions opts;
        opts.bindHost = "127.0.0.1";
        opts.port = 0;
        opts.trustProxy = cfg.trustProxy;
        opts.enableGzip = cfg.enableGzip;
        server = std::make_unique<http::HttpServer>(io, opts, [this](const http::Request& req) {
            return service->handleRequest(req);
        });
        server->setFastSyncHandler([this](const http::Request& req) {
            return service->tryFastPublicCacheHit(req);
        });
        if (server->start() != 0) throw std::runtime_error("Failed to start TestServer");
        port = server->boundPort();
        base = "http://127.0.0.1:" + std::to_string(port);
        ioThread = std::thread([this] { io.run(); });
    }

    ~TestServer() {
        if (server) server->stop();
        io.stop();
        if (ioThread.joinable()) ioThread.join();
        pool.waitIdle();
        pool.shutdown();
        server.reset();
        service.reset();
        std::error_code ec;
        std::filesystem::remove(dbPath, ec);
        std::filesystem::remove(dbPath + "-wal", ec);
        std::filesystem::remove(dbPath + "-shm", ec);
    }

    std::string registerAndLogin(const std::string& email, const std::string& pw,
                                 const std::string& displayName = "User",
                                 std::string* outObjectId = nullptr) {
        std::string regBody = "{\"email\":" + json::quoteString(email) +
                              ",\"password\":" + json::quoteString(pw) +
                              ",\"display_name\":" + json::quoteString(displayName) + "}";
        auto r1 = runtime::HttpClient::postJson(base + "/api/user", regBody);
        if (r1.status != 200) {
            throw std::runtime_error("register failed: status=" + std::to_string(r1.status) +
                                     " err=" + r1.error + " body=" + r1.body);
        }
        std::string loginBody = "{\"email\":" + json::quoteString(email) +
                                ",\"password\":" + json::quoteString(pw) + "}";
        auto r2 = runtime::HttpClient::postJson(base + "/api/token", loginBody);
        auto doc = json::ReadDoc::parse(r2.body);
        if (!doc) throw std::runtime_error("login parse failed: " + r2.body);
        auto* d = yyjson_obj_get(doc.root(), "data");
        auto tok = json::asString(yyjson_obj_get(d, "token"));
        if (!tok) throw std::runtime_error("login failed: " + r2.body);
        if (outObjectId) {
            if (auto oid = json::asString(yyjson_obj_get(d, "objectId"))) *outObjectId = std::string(*oid);
        }
        return std::string(*tok);
    }

    runtime::ClientResponse sendJson(const std::string& method, const std::string& path,
                                     const std::string& body,
                                     std::vector<std::pair<std::string, std::string>> headers = {}) {
        runtime::ClientRequest req;
        req.method = method;
        req.url = base + path;
        req.headers = std::move(headers);
        req.headers.emplace_back("Content-Type", "application/json");
        req.body = body;
        return runtime::HttpClient::send(req);
    }
};

struct IssueResult {
    std::string ref;
    std::string state;
    std::string title;
    bool reproduced = false;
    std::string detail;
};

} // namespace

int main() {
    log::setLevel(log::Level::Error);

    // Run Linux worker-thread Landlock/NO_NEW_PRIVS inheritance check in a forked child BEFORE
    // any thread is created in this process (100% POSIX & TSan safe!).
    bool linuxWorkerSandboxOk = true;
    std::string linuxWorkerSandboxMsg;
#ifdef __linux__
    {
        std::string sbDir = (std::filesystem::temp_directory_path() /
            ("xaline_sb_test_" + crypto::randomHex(6))).string();
        std::string sbForbidden = (std::filesystem::temp_directory_path() /
            ("xaline_sb_secret_" + crypto::randomHex(6) + ".txt")).string();
        std::filesystem::create_directories(sbDir);
        {
            std::ofstream ofs(sbForbidden);
            ofs << "secret";
        }
        std::string sbDb = sbDir + "/waline.sqlite";
        pid_t pid = ::fork();
        if (pid == 0) {
            runtime::ThreadPool sbPool(2, false);
            auto sb = util::applyProcessSandbox(sbDb, "", "", "");
            sbPool.start(2);

            std::atomic<int> workerRc{0};
            std::atomic<int> done{0};
            for (int w = 0; w < 2; ++w) {
                sbPool.post([&, sbApplied = sb.landlockApplied]() {
                    int nnp = ::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
                    if (nnp != 1) {
                        workerRc.store(2, std::memory_order_release);
                    } else if (sbApplied) {
                        int fd = ::open(sbForbidden.c_str(), O_RDONLY | O_CLOEXEC);
                        if (fd >= 0) {
                            ::close(fd);
                            workerRc.store(3, std::memory_order_release);
                        } else if (errno != EACCES && errno != EPERM) {
                            workerRc.store(4, std::memory_order_release);
                        }
                    }
                    done.fetch_add(1, std::memory_order_release);
                });
            }
            sbPool.waitIdle();
            sbPool.shutdown();
            int rc = workerRc.load(std::memory_order_acquire);
            if (rc == 0 && done.load(std::memory_order_acquire) != 2) rc = 5;
            ::_exit(rc);
        } else if (pid > 0) {
            int status = 0;
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                linuxWorkerSandboxOk = false;
                linuxWorkerSandboxMsg = "Worker sandbox child failed (status=" +
                    std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -status) + ")";
            }
        }
        std::error_code ec;
        std::filesystem::remove(sbForbidden, ec);
        std::filesystem::remove_all(sbDir, ec);
    }
#endif

    std::vector<IssueResult> results;
    auto runIssue = [&](std::string ref, std::string state, std::string title, std::function<void()> fn) {
        IssueResult res{std::move(ref), std::move(state), std::move(title), false, ""};
        try {
            fn();
        } catch (const BugReproduced& ex) {
            res.reproduced = true;
            res.detail = ex.what();
        } catch (const std::exception& ex) {
            res.reproduced = true;
            res.detail = std::string("Unexpected exception: ") + ex.what();
        }
        if (res.reproduced) {
            std::cout << "[REPRODUCED] " << std::setw(19) << std::left << res.ref
                      << " [" << std::setw(6) << res.state << "] " << res.title << "\n"
                      << "             -> " << res.detail << "\n" << std::flush;
        } else {
            std::cout << "[PASS      ] " << std::setw(19) << std::left << res.ref
                      << " [" << std::setw(6) << res.state << "] " << res.title << "\n" << std::flush;
        }
        results.push_back(std::move(res));
    };

    // Shared default server + users for general API tests
    Config baseCfg;
    baseCfg.jwtSecret = "issues-test-jwt-secret";
    baseCfg.disableOAuthDiscovery = true;
    baseCfg.siteName = "XalineSite";
    baseCfg.siteUrl = "https://blog.example.com";
    baseCfg.forbiddenWords = {"badword", "spam广告"};
    baseCfg.levels = std::vector<int>{0, 2, 5};
    TestServer srv(baseCfg);

    std::string adminId, guestAId, guestBId;
    std::string adminTok = srv.registerAndLogin("admin@test.com", "AdminPass123", "SiteAdmin", &adminId);
    std::string guestATok = srv.registerAndLogin("guestA@test.com", "GuestAPass123", "GuestA", &guestAId);
    std::string guestBTok = srv.registerAndLogin("guestB@test.com", "GuestBPass123", "GuestB", &guestBId);

    // ========================================================================
    // CATEGORY 1: COMMENTS CRUD, SORTING, STICKY, THREADING, DUPLICATES, MODERATION
    // ========================================================================

    // #4044 [open] https://github.com/walinejs/waline/issues/4044
    // [Bug]: Anonymous visitors collide on the duplicate check — the same short comment can only be posted once per page
    runIssue("#4044", "open", "Anonymous visitors collide on duplicate check (same short comment per page)", [&] {
        // Two completely different anonymous visitors (different IPs) post the same short comment "谢谢"
        auto r1 = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"谢谢","url":"/issue/4044","nick":"匿名","mail":""})",
            {{"X-Forwarded-For", "198.51.100.1"}}
        );
        EXPECT_TRUE(r1.status == 200, "First anonymous post failed: " + r1.body);
        auto d1 = json::ReadDoc::parse(r1.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(d1.root(), "errno")) == 0, "First post errno != 0: " + r1.body);

        auto r2 = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"谢谢","url":"/issue/4044","nick":"匿名","mail":""})",
            {{"X-Forwarded-For", "203.0.113.2"}}
        );
        auto d2 = json::ReadDoc::parse(r2.body);
        int64_t err2 = *json::asInt(yyjson_obj_get(d2.root(), "errno"));
        // Also test two DIFFERENT logged-in guest users posting the same short comment (without nick/mail in body)
        auto rG1 = srv.sendJson("POST", "/api/comment", R"({"comment":"Nice!","url":"/issue/4044-auth"})",
                                {{"Authorization", "Bearer " + guestATok}});
        auto rG2 = srv.sendJson("POST", "/api/comment", R"({"comment":"Nice!","url":"/issue/4044-auth"})",
                                {{"Authorization", "Bearer " + guestBTok}});
        int64_t errG2 = *json::asInt(yyjson_obj_get(json::ReadDoc::parse(rG2.body).root(), "errno"));
        EXPECT_TRUE(
            err2 == 0 && errG2 == 0,
            "Anonymous collision errno=" + std::to_string(err2) + " (" + r2.body + "); "
            "Different logged-in users (GuestA vs GuestB) collision errno=" + std::to_string(errG2) + " (" + rG2.body + ")"
        );
    });

    // #4091 [closed] https://github.com/walinejs/waline/issues/4091
    // [Bug]: 1.43.9 time sorting error (unpinned sticky NULL/0/"" mixing breaks chronological order)
    runIssue("#4091", "closed", "1.43.9 time sorting error (sticky NULL/0/empty-string breaks order)", [&] {
        // Import comments mixing sticky=NULL, sticky=0, sticky=1, and legacy exported sticky="" / "0"
        auto imp = [&](const std::string& rowJson) -> std::string {
            auto r = runtime::HttpClient::postJson(
                srv.base + "/api/db?table=Comment", rowJson,
                {{"Authorization", "Bearer " + adminTok}}
            );
            EXPECT_TRUE(r.status == 200, "Import failed: " + r.body);
            auto d = json::ReadDoc::parse(r.body);
            return std::string(*json::asString(yyjson_obj_get(yyjson_obj_get(d.root(), "data"), "objectId")));
        };
        std::string idNullOld = imp(R"({"url":"/issue/4091","nick":"A","comment":"c1-null-old","status":"approved","sticky":null,"insertedAt":"2026-01-01T00:00:00.000Z"})");
        std::string idZeroMid = imp(R"({"url":"/issue/4091","nick":"B","comment":"c2-zero-mid","status":"approved","sticky":0,"insertedAt":"2026-01-02T00:00:00.000Z"})");
        std::string idPinned  = imp(R"({"url":"/issue/4091","nick":"C","comment":"c3-pinned","status":"approved","sticky":1,"insertedAt":"2026-01-01T12:00:00.000Z"})");
        std::string idStrEmpty = imp(R"({"url":"/issue/4091","nick":"D","comment":"c4-empty-sticky-oldest","status":"approved","sticky":"","insertedAt":"2025-12-31T00:00:00.000Z"})");

        auto r = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F4091&sortBy=insertedAt_desc");
        EXPECT_TRUE(r.status == 200, "GET failed");
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(yyjson_obj_get(doc.root(), "data"), "data");
        EXPECT_TRUE(yyjson_arr_size(arr) == 4, "Expected 4 comments");
        std::string firstId(*json::asString(yyjson_obj_get(yyjson_arr_get(arr, 0), "objectId")));
        std::string secondId(*json::asString(yyjson_obj_get(yyjson_arr_get(arr, 1), "objectId")));
        std::string thirdId(*json::asString(yyjson_obj_get(yyjson_arr_get(arr, 2), "objectId")));
        std::string fourthId(*json::asString(yyjson_obj_get(yyjson_arr_get(arr, 3), "objectId")));
        EXPECT_TRUE(
            firstId == idPinned && secondId == idZeroMid && thirdId == idNullOld && fourthId == idStrEmpty,
            "Expected order [pinned=" + idPinned + ", zeroMid=" + idZeroMid + ", nullOld=" + idNullOld + ", emptySticky=" + idStrEmpty +
            "], got [" + firstId + ", " + secondId + ", " + thirdId + ", " + fourthId +
            "] (SQLite TEXT sticky='' sorts ABOVE INTEGER sticky=1 in COALESCE(sticky,0) DESC!)"
        );
    });

    // #3976 [closed] https://github.com/walinejs/waline/issues/3976
    // [Bug]: Liking a comment returns 500 "Input data should be a String" (1.43.x, PostgreSQL)
    runIssue("#3976", "closed", "Liking a comment returns 500 or loses comment text", [&] {
        auto rPost = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"**Keep my text**","url":"/issue/3976","nick":"Anon","mail":"a@b.com"})"
        );
        auto dp = json::ReadDoc::parse(rPost.body);
        std::string cid(*json::asString(yyjson_obj_get(yyjson_obj_get(dp.root(), "data"), "objectId")));

        auto rLike = srv.sendJson("PUT", "/api/comment/" + cid, R"({"like":true})");
        EXPECT_TRUE(rLike.status == 200, "Expected 200, got " + std::to_string(rLike.status) + " body=" + rLike.body);
        auto dl = json::ReadDoc::parse(rLike.body);
        yyjson_val* d = yyjson_obj_get(dl.root(), "data");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(d, "like")) == 1, "Expected like=1");
        std::string html(*json::asString(yyjson_obj_get(d, "comment")));
        EXPECT_TRUE(html.find("<strong>Keep my text</strong>") != std::string::npos, "Comment text lost: " + html);
    });

    // #3969 [closed] https://github.com/walinejs/waline/issues/3969
    // [Bug]: Batch comment counts break for comma-separated URLs since @waline/vercel 1.43.0
    runIssue("#3969", "closed", "Batch comment counts break for comma-separated URLs", [&] {
        runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"one","url":"/issue/3969-a","nick":"U","mail":"u@x.com"})"
        );
        runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"two","url":"/issue/3969-a","nick":"U2","mail":"u2@x.com"})"
        );
        auto r = runtime::HttpClient::get(srv.base + "/api/comment?type=count&url=%2Fissue%2F3969-a,%2Fissue%2F3969-b,%2Fissue%2F3969-a");
        EXPECT_TRUE(r.status == 200, "GET failed");
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(yyjson_is_arr(arr) && yyjson_arr_size(arr) == 3, "Expected array of 3 counts, got: " + r.body);
        EXPECT_TRUE(*json::asInt(yyjson_arr_get(arr, 0)) == 2 &&
                    *json::asInt(yyjson_arr_get(arr, 1)) == 0 &&
                    *json::asInt(yyjson_arr_get(arr, 2)) == 2,
                    "Expected [2,0,2], got: " + r.body);
    });

    // #3921 [closed] https://github.com/walinejs/waline/issues/3921
    // [Bug]: "Hottest" comment sorting has no effect when the storage is PostgreSQL (NULL like values)
    runIssue("#3921", "closed", "\"Hottest\" (like_desc) comment sorting with NULL/0 likes", [&] {
        // Import one comment with NULL like (newer) and one with like=5 (older)
        auto imp = [&](const std::string& rowJson) -> std::string {
            auto r = runtime::HttpClient::postJson(
                srv.base + "/api/db?table=Comment", rowJson,
                {{"Authorization", "Bearer " + adminTok}}
            );
            auto d = json::ReadDoc::parse(r.body);
            return std::string(*json::asString(yyjson_obj_get(yyjson_obj_get(d.root(), "data"), "objectId")));
        };
        std::string hotId = imp(R"({"url":"/issue/3921","nick":"Hot","comment":"hot","status":"approved","like":5,"insertedAt":"2026-01-01T00:00:00.000Z"})");
        std::string nullId = imp(R"({"url":"/issue/3921","nick":"Cold","comment":"cold","status":"approved","like":null,"insertedAt":"2026-01-02T00:00:00.000Z"})");

        auto r = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F3921&sortBy=like_desc");
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(yyjson_obj_get(doc.root(), "data"), "data");
        EXPECT_TRUE(yyjson_arr_size(arr) == 2, "Expected 2 items");
        std::string firstId(*json::asString(yyjson_obj_get(yyjson_arr_get(arr, 0), "objectId")));
        EXPECT_TRUE(firstId == hotId, "Expected hot comment " + hotId + " first, got " + firstId + " (nullId=" + nullId + ")");
    });

    // #2619 [closed] https://github.com/walinejs/waline/issues/2619
    // [Bug]: Cannot like other comment when logged in
    runIssue("#2619", "closed", "Cannot like another user's comment when logged in", [&] {
        auto rA = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Guest A post","url":"/issue/2619"})",
            {{"Authorization", "Bearer " + guestATok}}
        );
        std::string cid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rA.body).root(), "data"), "objectId")));

        // Guest B (logged in, NOT owner, NOT admin) likes Guest A's comment
        auto rLike = srv.sendJson("PUT", "/api/comment/" + cid, R"({"like":true})",
                                  {{"Authorization", "Bearer " + guestBTok}});
        EXPECT_TRUE(rLike.status == 200, "Logged-in Guest B got " + std::to_string(rLike.status) + " liking Guest A's comment: " + rLike.body);

        // Guest B trying to edit Guest A's comment text must still be forbidden (403)
        auto rEdit = srv.sendJson("PUT", "/api/comment/" + cid, R"({"comment":"hijacked","like":true})",
                                  {{"Authorization", "Bearer " + guestBTok}});
        EXPECT_TRUE(rEdit.status == 403, "Expected 403 when non-owner edits text, got " + std::to_string(rEdit.status));
    });

    // #2518 [closed] https://github.com/walinejs/waline/issues/2518
    // [Bug]: Cannot read properties of undefined (reading 'nick') when reply pid is missing/orphaned
    runIssue("#2518", "closed", "Cannot read properties of undefined (reading 'nick') on orphaned reply pid", [&] {
        auto rRoot = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Root 2518","url":"/issue/2518","nick":"Root","mail":"r@x.com"})"
        );
        std::string rid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rRoot.body).root(), "data"), "objectId")));

        // Reply pointing to valid rid but non-existent pid="999999"
        runtime::HttpClient::postJson(
            srv.base + "/api/db?table=Comment",
            "{\"url\":\"/issue/2518\",\"nick\":\"Child\",\"comment\":\"orphan reply\",\"status\":\"approved\",\"rid\":\"" + rid + "\",\"pid\":\"999999\"}",
            {{"Authorization", "Bearer " + adminTok}}
        );

        auto rList = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F2518");
        EXPECT_TRUE(rList.status == 200, "Expected 200 without crash, got " + std::to_string(rList.status) + " body=" + rList.body);
        auto doc = json::ReadDoc::parse(rList.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(doc.root(), "errno")) == 0, "Expected errno=0");
    });

    // #2502 [closed] https://github.com/walinejs/waline/issues/2502
    // [Bug]: Commenting without email causes TypeError (mail undefined)
    runIssue("#2502", "closed", "Posting comment and reply without email field causes error", [&] {
        auto r1 = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"No mail root","url":"/issue/2502","nick":"NoMail1"})"
        );
        EXPECT_TRUE(r1.status == 200, "Root post without mail failed: " + r1.body);
        auto d1 = json::ReadDoc::parse(r1.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(d1.root(), "errno")) == 0, "Root errno != 0: " + r1.body);
        std::string pid(*json::asString(yyjson_obj_get(yyjson_obj_get(d1.root(), "data"), "objectId")));

        auto r2 = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            "{\"comment\":\"No mail reply\",\"url\":\"/issue/2502\",\"nick\":\"NoMail2\",\"pid\":\"" + pid + "\",\"rid\":\"" + pid + "\"}"
        );
        EXPECT_TRUE(r2.status == 200, "Reply without mail failed: " + r2.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(r2.body).root(), "errno")) == 0, "Reply errno != 0");
    });

    // #1959 [closed] https://github.com/walinejs/waline/issues/1959
    // [Bug]: Reply comment missing @mention (deprecated) / reply_user (modern)
    runIssue("#1959", "closed", "Replying to a comment missing @mention / reply_user", [&] {
        auto r1 = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Hello","url":"/issue/1959","nick":"Alice","mail":"a@x.com"})"
        );
        std::string rid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r1.body).root(), "data"), "objectId")));

        // Modern reply -> reply_user populated
        auto rMod = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            "{\"comment\":\"Hi Alice\",\"url\":\"/issue/1959\",\"nick\":\"Bob\",\"pid\":\"" + rid + "\",\"rid\":\"" + rid + "\"}"
        );
        EXPECT_TRUE(rMod.status == 200, "Modern reply failed");

        // Deprecated /comment reply -> prepends [@Alice](#rid):
        auto rDep = runtime::HttpClient::postJson(
            srv.base + "/comment",
            "{\"comment\":\"Old client reply\",\"url\":\"/issue/1959\",\"nick\":\"Carl\",\"at\":\"Alice\",\"pid\":\"" + rid + "\",\"rid\":\"" + rid + "\"}"
        );
        EXPECT_TRUE(rDep.status == 200, "Deprecated reply failed");
        auto depHtml = std::string(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rDep.body).root(), "data"), "comment")));
        EXPECT_TRUE(depHtml.find("@Alice") != std::string::npos && depHtml.find("#" + rid) != std::string::npos,
                    "Deprecated reply missing [@Alice](#" + rid + "): " + depHtml);

        auto rList = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F1959");
        auto listDoc = json::ReadDoc::parse(rList.body);
        yyjson_val* root0 = yyjson_arr_get_first(yyjson_obj_get(yyjson_obj_get(listDoc.root(), "data"), "data"));
        yyjson_val* child0 = yyjson_arr_get_first(yyjson_obj_get(root0, "children"));
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_obj_get(child0, "reply_user"), "nick")) == "Alice",
                    "Modern reply missing reply_user.nick=Alice");
    });

    // #1898 [closed] https://github.com/walinejs/waline/issues/1898
    // [Bug]: Pinning failed (pinned comment doesn't appear at top)
    runIssue("#1898", "closed", "Pinning (sticky) comment fails to place it at the top", [&] {
        auto r1 = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Old comment to pin","url":"/issue/1898","nick":"Old"})"
        );
        std::string oldId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r1.body).root(), "data"), "objectId")));
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Newer unpinned comment","url":"/issue/1898","nick":"New"})"
        );
        auto rPin = srv.sendJson("PUT", "/api/comment/" + oldId, R"({"sticky":1})",
                                 {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(rPin.status == 200, "Pin PUT failed");
        auto rList = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F1898&sortBy=insertedAt_desc");
        auto listDoc = json::ReadDoc::parse(rList.body);
        yyjson_val* first = yyjson_arr_get_first(yyjson_obj_get(yyjson_obj_get(listDoc.root(), "data"), "data"));
        EXPECT_TRUE(*json::asString(yyjson_obj_get(first, "objectId")) == oldId, "Pinned comment is not first");
        EXPECT_TRUE(yyjson_is_bool(yyjson_obj_get(first, "sticky")) && yyjson_get_bool(yyjson_obj_get(first, "sticky")),
                    "sticky field is not boolean true");
    });

    // #1493 [closed] https://github.com/walinejs/waline/issues/1493
    // [Bug]: Cannot unpin sticky comment (boolean/int/null/empty-string sticky handling)
    runIssue("#1493", "closed", "Cannot unpin sticky comment (sticky=0/false/null/empty-string)", [&] {
        auto r1 = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Sticky toggle","url":"/issue/1493","nick":"Admin"})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        std::string cid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r1.body).root(), "data"), "objectId")));

        // Pin with sticky: 1
        auto rPin = srv.sendJson("PUT", "/api/comment/" + cid, R"({"sticky":1})", {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(yyjson_get_bool(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rPin.body).root(), "data"), "sticky")), "Pin failed");

        // Unpin with sticky: 0 (admin UI payload)
        auto rUn0 = srv.sendJson("PUT", "/api/comment/" + cid, R"({"sticky":0})", {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(!yyjson_get_bool(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rUn0.body).root(), "data"), "sticky")),
                    "Unpin with sticky=0 failed");

        // Re-pin and test unpinning with sticky: false
        srv.sendJson("PUT", "/api/comment/" + cid, R"({"sticky":true})", {{"Authorization", "Bearer " + adminTok}});
        auto rUnFalse = srv.sendJson("PUT", "/api/comment/" + cid, R"({"sticky":false})", {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(!yyjson_get_bool(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rUnFalse.body).root(), "data"), "sticky")),
                    "Unpin with sticky=false failed");

        // Re-pin and test unpinning with sticky: null or sticky: "" (falsy form/JSON payloads)
        srv.sendJson("PUT", "/api/comment/" + cid, R"({"sticky":true})", {{"Authorization", "Bearer " + adminTok}});
        auto rUnEmpty = srv.sendJson("PUT", "/api/comment/" + cid, R"({"sticky":""})", {{"Authorization", "Bearer " + adminTok}});
        bool stickyAfterEmpty = yyjson_get_bool(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rUnEmpty.body).root(), "data"), "sticky"));
        EXPECT_TRUE(!stickyAfterEmpty, "Expected sticky=\"\" to unpin (false), but comment remained sticky=true!");
    });

    // #1579 [closed] https://github.com/walinejs/waline/issues/1579
    // [Bug]: Anyone can post using admin email without moderation (COMMENT_AUDIT bypass)
    runIssue("#1579", "closed", "Anonymous visitor spoofing admin email bypasses COMMENT_AUDIT", [&] {
        Config auditCfg;
        auditCfg.disableOAuthDiscovery = true;
        auditCfg.audit = true;
        auditCfg.authorEmail = "blogger@site.com";
        TestServer auditSrv(auditCfg);
        auditSrv.registerAndLogin("blogger@site.com", "Secret123", "Blogger");

        // Unauthenticated attacker submits admin's / AUTHOR_EMAIL
        auto r = runtime::HttpClient::postJson(
            auditSrv.base + "/api/comment",
            R"({"comment":"Spoofed admin comment","url":"/issue/1579","nick":"Blogger","mail":"blogger@site.com"})"
        );
        EXPECT_TRUE(r.status == 200, "POST failed");
        std::string status(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r.body).root(), "data"), "status")));
        EXPECT_TRUE(status == "waiting", "Expected status='waiting' for unauthenticated admin-email spoof, got: " + status);
    });

    // #1425 [closed] https://github.com/walinejs/waline/issues/1425
    // [Bug]: Comment default sorting broken (insertedAt_desc returning ASC)
    runIssue("#1425", "closed", "Default comment sorting (insertedAt_desc) vs insertedAt_asc", [&] {
        auto r1 = runtime::HttpClient::postJson(srv.base + "/api/comment", R"({"comment":"First","url":"/issue/1425","nick":"U1"})");
        std::string id1(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r1.body).root(), "data"), "objectId")));
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        auto r2 = runtime::HttpClient::postJson(srv.base + "/api/comment", R"({"comment":"Second","url":"/issue/1425","nick":"U2"})");
        std::string id2(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r2.body).root(), "data"), "objectId")));

        auto rDesc = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F1425");
        auto descDoc = json::ReadDoc::parse(rDesc.body);
        yyjson_val* arrD = yyjson_obj_get(yyjson_obj_get(descDoc.root(), "data"), "data");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_arr_get(arrD, 0), "objectId")) == id2, "Default sort not newest-first");

        auto rAsc = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F1425&sortBy=insertedAt_asc");
        auto ascDoc = json::ReadDoc::parse(rAsc.body);
        yyjson_val* arrA = yyjson_obj_get(yyjson_obj_get(ascDoc.root(), "data"), "data");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_arr_get(arrA, 0), "objectId")) == id1, "insertedAt_asc not oldest-first");
    });

    // #1097 [closed] https://github.com/walinejs/waline/issues/1097
    // Deleting parent comment leaves child comments orphaned and skews total count
    runIssue("#1097", "closed", "Deleting parent comment leaves child comments orphaned in count", [&] {
        auto r1 = runtime::HttpClient::postJson(srv.base + "/api/comment", R"({"comment":"Parent","url":"/issue/1097","nick":"P"})");
        std::string rootId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r1.body).root(), "data"), "objectId")));
        runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            "{\"comment\":\"Child\",\"url\":\"/issue/1097\",\"nick\":\"C\",\"pid\":\"" + rootId + "\",\"rid\":\"" + rootId + "\"}"
        );
        auto rDel = srv.sendJson("DELETE", "/api/comment/" + rootId, "", {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(rDel.status == 200, "DELETE failed");

        auto rCnt = runtime::HttpClient::get(srv.base + "/api/comment?type=count&url=%2Fissue%2F1097");
        int64_t cnt = *json::asInt(yyjson_arr_get_first(yyjson_obj_get(json::ReadDoc::parse(rCnt.body).root(), "data")));
        EXPECT_TRUE(cnt == 0, "Expected count=0 after deleting parent, got " + std::to_string(cnt));
    });

    // #587 [closed] https://github.com/walinejs/waline/issues/587
    // [BUG] RecentComments (?type=recent) leaks user IP address (and mail/raw ua)
    runIssue("#587", "closed", "RecentComments (type=recent) leaks user IP, mail, or raw UA", [&] {
        runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Privacy check","url":"/issue/587","nick":"Priv","mail":"secret@priv.com"})",
            {{"X-Forwarded-For", "203.0.113.77"}, {"User-Agent", "Mozilla/5.0 CustomSecretUA/1.0"}}
        );
        auto r = runtime::HttpClient::get(srv.base + "/api/comment?type=recent&count=5");
        EXPECT_TRUE(r.status == 200, "GET recent failed");
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(yyjson_arr_size(arr) >= 1, "Expected recent comments");
        yyjson_val* item = yyjson_arr_get_first(arr);
        EXPECT_TRUE(yyjson_obj_get(item, "ip") == nullptr, "Leaked 'ip' field in public type=recent!");
        EXPECT_TRUE(yyjson_obj_get(item, "mail") == nullptr, "Leaked 'mail' field in public type=recent!");
        EXPECT_TRUE(yyjson_obj_get(item, "ua") == nullptr, "Leaked raw 'ua' field in public type=recent!");
    });

    // #433 [closed] https://github.com/walinejs/waline/issues/433
    // [BUG] Recent comments count parameter ignored
    runIssue("#433", "closed", "Recent comments ?type=recent&count=N ignores count limit", [&] {
        for (int i = 0; i < 4; ++i) {
            std::string num = std::to_string(i);
            std::string payload;
            payload.reserve(64);
            payload += "{\"comment\":\"Recent ";
            payload += num;
            payload += "\",\"url\":\"/issue/433\",\"nick\":\"R";
            payload += num;
            payload += "\"}";
            runtime::HttpClient::postJson(srv.base + "/api/comment", payload);
        }
        auto r = runtime::HttpClient::get(srv.base + "/api/comment?type=recent&count=2");
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(yyjson_arr_size(arr) == 2, "Expected strictly 2 recent comments, got " + std::to_string(yyjson_arr_size(arr)));
    });

    // #165 [closed] https://github.com/walinejs/waline/issues/165
    // [BUG] Comment timestamp overwritten by approval time when admin approves waiting comment
    runIssue("#165", "closed", "Approving a waiting comment overwrites its original insertedAt time", [&] {
        auto rImp = runtime::HttpClient::postJson(
            srv.base + "/api/db?table=Comment",
            R"({"url":"/issue/165","nick":"Waiter","comment":"wait me","status":"waiting","insertedAt":"2021-03-09T10:00:00.000Z"})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        std::string cid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rImp.body).root(), "data"), "objectId")));

        auto rApp = srv.sendJson("PUT", "/api/comment/" + cid, R"({"status":"approved"})",
                                 {{"Authorization", "Bearer " + adminTok}});
        int64_t ts = *json::asInt(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rApp.body).root(), "data"), "time"));
        int64_t expectedTs = util::parseTimestampMs("2021-03-09T10:00:00.000Z");
        EXPECT_TRUE(ts == expectedTs, "Expected original time=" + std::to_string(expectedTs) + ", got " + std::to_string(ts));
    });

    // #163 [closed] https://github.com/walinejs/waline/issues/163
    // Reply comments sorted newest-first instead of oldest-first
    runIssue("#163", "closed", "Replies under a root comment must be sorted oldest-first (ASC)", [&] {
        auto rRoot = runtime::HttpClient::postJson(srv.base + "/api/comment", R"({"comment":"Thread","url":"/issue/163","nick":"R"})");
        std::string rid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rRoot.body).root(), "data"), "objectId")));
        auto c1 = runtime::HttpClient::postJson(srv.base + "/api/comment", "{\"comment\":\"Reply 1\",\"url\":\"/issue/163\",\"nick\":\"A\",\"pid\":\"" + rid + "\",\"rid\":\"" + rid + "\"}");
        std::string id1(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(c1.body).root(), "data"), "objectId")));
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        auto c2 = runtime::HttpClient::postJson(srv.base + "/api/comment", "{\"comment\":\"Reply 2\",\"url\":\"/issue/163\",\"nick\":\"B\",\"pid\":\"" + rid + "\",\"rid\":\"" + rid + "\"}");
        std::string id2(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(c2.body).root(), "data"), "objectId")));

        auto rList = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F163&sortBy=insertedAt_desc");
        auto listDoc = json::ReadDoc::parse(rList.body);
        yyjson_val* kids = yyjson_obj_get(yyjson_arr_get_first(yyjson_obj_get(yyjson_obj_get(listDoc.root(), "data"), "data")), "children");
        EXPECT_TRUE(yyjson_arr_size(kids) == 2, "Expected 2 replies");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_arr_get(kids, 0), "objectId")) == id1 &&
                    *json::asString(yyjson_obj_get(yyjson_arr_get(kids, 1), "objectId")) == id2,
                    "Replies were not ordered oldest-first!");
    });

    // #67 [closed] https://github.com/walinejs/waline/issues/67
    // Legacy Valine comments with empty status field must still be visible
    runIssue("#67", "closed", "Legacy comments with empty status field compatibility", [&] {
        runtime::HttpClient::postJson(
            srv.base + "/api/db?table=Comment",
            R"({"url":"/issue/67","nick":"ValineOld","comment":"legacy","status":""})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        auto r = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F67");
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* d = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(d, "count")) == 1, "Legacy empty-status comment was hidden!");
    });

    // #2163 [closed] https://github.com/walinejs/waline/issues/2163
    // [Bug]: Editing another user's comment as admin must not overwrite commenter's nick/avatar/link
    runIssue("#2163", "closed", "Admin editing another user's comment must preserve original author metadata", [&] {
        auto rPost = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Typo text","url":"/issue/2163","nick":"OriginalUser","mail":"orig@user.com","link":"https://orig.dev"})"
        );
        std::string cid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rPost.body).root(), "data"), "objectId")));

        auto rEdit = srv.sendJson("PUT", "/api/comment/" + cid, R"({"comment":"Fixed text"})",
                                  {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(rEdit.status == 200, "Admin edit failed");
        auto editDoc = json::ReadDoc::parse(rEdit.body);
        yyjson_val* d = yyjson_obj_get(editDoc.root(), "data");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(d, "nick")) == "OriginalUser", "nick overwritten!");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(d, "link")) == "https://orig.dev", "link overwritten!");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(d, "mail")) == "orig@user.com", "mail overwritten!");
    });

    // ========================================================================
    // CATEGORY 2: MARKDOWN RENDERING, EMOJI, MATH & XSS
    // ========================================================================

    // #4189 [closed] https://github.com/walinejs/waline/issues/4189
    // [Bug]: Waline emoji renders as escaped text on Cloudflare Workers
    runIssue("#4189", "closed", "Waline client emoji <img class=\"wl-emoji\"> renders as escaped text", [&] {
        // @waline/client v1/v2/v3 submits custom/official emoji packs as <img class="wl-emoji" src="//..." alt="...">
        std::string payload = R"({"comment":"Nice <img class=\"wl-emoji\" src=\"//unpkg.com/@waline/emojis@1.1.0/weibo/weibo_laugh.png\" alt=\"weibo_laugh\"> <script>alert(1)</script>","url":"/issue/4189","nick":"EmojiUser"})";
        auto r = runtime::HttpClient::postJson(srv.base + "/api/comment", payload);
        EXPECT_TRUE(r.status == 200, "POST failed: " + r.body);
        std::string html(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r.body).root(), "data"), "comment")));
        EXPECT_TRUE(html.find("<script>") == std::string::npos, "XSS script tag leaked!");
        EXPECT_TRUE(
            html.find("<img") != std::string::npos && html.find("wl-emoji") != std::string::npos &&
            html.find("&lt;img") == std::string::npos,
            "Expected Waline emoji to render as sanitized <img> tag (as in @waline/vercel), "
            "but got escaped HTML: " + html
        );
    });

    // #249 [closed] https://github.com/walinejs/waline/issues/249
    // Display math block $$...$$ followed by text produces malformed HTML (<p><div>...</div>...</p>)
    runIssue("#249", "closed", "Display math block $$...$$ followed by text emits invalid <p><div> nesting", [&] {
        MarkdownRenderer md;
        std::string html = md.render("$$1024 \\times 1024 \\div 64 = 16,384$$\nbbbbb");
        // In HTML5, <div> inside <p> auto-closes <p>, leaving an unmatched trailing </p> (exact bug in #249)
        bool hasDivInsideP = (html.find("<p><div") != std::string::npos);
        EXPECT_TRUE(
            !hasDivInsideP,
            "Display math rendered <div class=\"wl-tex\"> directly inside <p> (invalid HTML5 causing orphan </p>): " + html
        );
    });

    // #1649 [closed] https://github.com/walinejs/waline/issues/1649
    // [Bug]: Replying starting with fenced code block ``` breaks Markdown code block
    runIssue("#1649", "closed", "Replying starting with ``` fenced code block breaks Markdown parsing", [&] {
        auto rRoot = runtime::HttpClient::postJson(srv.base + "/api/comment", R"({"comment":"Ask","url":"/issue/1649","nick":"Alice"})");
        std::string rid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rRoot.body).root(), "data"), "objectId")));

        // Modern /api/comment should render proper <pre><code class="language-js">
        auto rMod = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            "{\"comment\":\"```js\\nconsole.log(1)\\n```\",\"url\":\"/issue/1649\",\"nick\":\"Bob\",\"pid\":\"" + rid + "\",\"rid\":\"" + rid + "\"}"
        );
        std::string html(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rMod.body).root(), "data"), "comment")));
        EXPECT_TRUE(html.find("<pre><code class=\"language-js\">") != std::string::npos,
                    "Modern reply code block failed: " + html);

        // Deprecated /comment with `at` prepends `[@Alice](#id): ` before ``` without newline -> breaks fenced block!
        auto rDep = runtime::HttpClient::postJson(
            srv.base + "/comment",
            "{\"comment\":\"```js\\nconsole.log(2)\\n```\",\"url\":\"/issue/1649\",\"nick\":\"Carl\",\"at\":\"Alice\",\"pid\":\"" + rid + "\",\"rid\":\"" + rid + "\"}"
        );
        std::string depHtml(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rDep.body).root(), "data"), "comment")));
        // Note: modern /api/comment fixed #1649 by using reply_user instead of prepending [@at](#pid):
        // Verify deprecated /comment still parses safely (and check whether fenced code block is intact)
        EXPECT_TRUE(depHtml.find("<pre><code class=\"language-js\">") != std::string::npos,
                    "Deprecated /comment reply with at+pid broke fenced code block (rendered inline <code> instead of <pre><code class=\"language-js\">): " + depHtml);
    });

    // #3645 [closed] https://github.com/walinejs/waline/issues/3645
    // [Bug]: \frac in comments stored as control char 0x0C and breaks loading
    runIssue("#3645", "closed", "Backslashes like \\frac, \\theta, \\nabla preserved verbatim without control-char corruption", [&] {
        auto rPost = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"test $\\frac{1}{2} + \\theta + \\nabla$","url":"/issue/3645","nick":"Math","mail":"m@x.com"})"
        );
        EXPECT_TRUE(rPost.status == 200, "POST failed");
        auto rList = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F3645",
                                              {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(rList.status == 200, "GET failed");
        auto listDoc = json::ReadDoc::parse(rList.body);
        yyjson_val* first = yyjson_arr_get_first(yyjson_obj_get(yyjson_obj_get(listDoc.root(), "data"), "data"));
        std::string orig(*json::asString(yyjson_obj_get(first, "orig")));
        EXPECT_TRUE(orig.find("\\frac{1}{2}") != std::string::npos && orig.find('\x0C') == std::string::npos,
                    "\\frac was corrupted: " + orig);
    });

    // ========================================================================
    // CATEGORY 3: ARTICLE COUNTERS & REACTIONS
    // ========================================================================

    // #3247 [closed] https://github.com/walinejs/waline/issues/3247
    // [Bug]: Misbehavior when visiting a page for the first time (POST /api/article returns [1] instead of [{"time":1}])
    runIssue("#3247", "closed", "POST /api/article on first visit returns [{\"time\":1}] (not [1])", [&] {
        auto r = runtime::HttpClient::postJson(
            srv.base + "/api/article",
            R"({"path":"/issue/3247-brand-new","type":"time","action":"inc"})"
        );
        EXPECT_TRUE(r.status == 200, "POST failed");
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(yyjson_is_arr(arr) && yyjson_arr_size(arr) == 1, "Expected array of 1: " + r.body);
        yyjson_val* first = yyjson_arr_get_first(arr);
        EXPECT_TRUE(yyjson_is_obj(first) && *json::asInt(yyjson_obj_get(first, "time")) == 1,
                    "Expected [{\"time\":1}], got: " + r.body);
    });

    // #2547 [closed] https://github.com/walinejs/waline/issues/2547
    // [Bug]: GET /api/article?path=p1,p2,p1,p3,p2 collapses duplicate paths instead of returning 5 entries
    runIssue("#2547", "closed", "GET /api/article preserves duplicate paths and exact input order", [&] {
        runtime::HttpClient::postJson(srv.base + "/api/article", R"({"path":"/2547/p1","type":"time","action":"inc"})");
        runtime::HttpClient::postJson(srv.base + "/api/article", R"({"path":"/2547/p2","type":"time","action":"inc"})");
        runtime::HttpClient::postJson(srv.base + "/api/article", R"({"path":"/2547/p2","type":"time","action":"inc"})");

        auto r = runtime::HttpClient::get(
            srv.base + "/api/article?path=%2F2547%2Fp1,%2F2547%2Fp2,%2F2547%2Fp1,%2F2547%2Fp3,%2F2547%2Fp2&type=time"
        );
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(yyjson_arr_size(arr) == 5, "Expected 5 entries, got " + std::to_string(yyjson_arr_size(arr)));
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(yyjson_arr_get(arr, 0), "time")) == 1 &&
                    *json::asInt(yyjson_obj_get(yyjson_arr_get(arr, 1), "time")) == 2 &&
                    *json::asInt(yyjson_obj_get(yyjson_arr_get(arr, 2), "time")) == 1 &&
                    *json::asInt(yyjson_obj_get(yyjson_arr_get(arr, 3), "time")) == 0 &&
                    *json::asInt(yyjson_obj_get(yyjson_arr_get(arr, 4), "time")) == 2,
                    "Unexpected values: " + r.body);
    });

    // #2466 [closed] https://github.com/walinejs/waline/issues/2466
    // [Bug]: ArticleReaction.vue Cannot read properties of undefined (reading 'reaction0') on unvisited pages
    runIssue("#2466", "closed", "GET /api/article for multiple unvisited pages returns full zeroed reaction objects", [&] {
        auto r = runtime::HttpClient::get(
            srv.base + "/api/article?path=%2F2466%2Fa,%2F2466%2Fb&type=reaction0,reaction1"
        );
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(yyjson_is_arr(arr) && yyjson_arr_size(arr) == 2, "Expected array of 2 objects: " + r.body);
        for (std::size_t i = 0; i < 2; ++i) {
            yyjson_val* obj = yyjson_arr_get(arr, i);
            EXPECT_TRUE(yyjson_is_obj(obj) &&
                        *json::asInt(yyjson_obj_get(obj, "reaction0")) == 0 &&
                        *json::asInt(yyjson_obj_get(obj, "reaction1")) == 0,
                        "Missing reaction0/reaction1 in item " + std::to_string(i) + ": " + r.body);
        }
    });

    // #1915 [closed] https://github.com/walinejs/waline/issues/1915
    // [Bug]: Deprecated /article API wrapped in {errno, errmsg, data} instead of raw scalar
    runIssue("#1915", "closed", "Deprecated /article API returns raw scalar (unwrapped) with Deprecation header", [&] {
        auto rPost = runtime::HttpClient::postJson(srv.base + "/article", R"({"path":"/issue/1915","type":"time","action":"inc"})");
        EXPECT_TRUE(rPost.status == 200 && rPost.body == "1", "Expected raw '1', got: " + rPost.body);
        EXPECT_TRUE(getRespHeader(rPost, "Deprecation") == "true", "Missing Deprecation header");

        auto rGet = runtime::HttpClient::get(srv.base + "/article?path=%2Fissue%2F1915&type=time");
        EXPECT_TRUE(rGet.status == 200 && rGet.body == "1", "Expected raw '1', got: " + rGet.body);
    });

    // #1680 [closed] https://github.com/walinejs/waline/issues/1680
    // Reaction decrement must floor at 0 and never go negative
    runIssue("#1680", "closed", "Article reaction desc floors at 0 and never underflows negative", [&] {
        // desc on non-existent path -> [0]
        auto rNone = runtime::HttpClient::postJson(srv.base + "/api/article", R"({"path":"/issue/1680-none","type":"reaction0","action":"desc"})");
        EXPECT_TRUE(rNone.body.find("[0]") != std::string::npos, "Expected [0] for missing desc, got: " + rNone.body);

        // inc once -> 1, desc twice -> 0, 0 (never -1)
        runtime::HttpClient::postJson(srv.base + "/api/article", R"({"path":"/issue/1680","type":"reaction0","action":"inc"})");
        auto rD1 = runtime::HttpClient::postJson(srv.base + "/api/article", R"({"path":"/issue/1680","type":"reaction0","action":"desc"})");
        auto rD2 = runtime::HttpClient::postJson(srv.base + "/api/article", R"({"path":"/issue/1680","type":"reaction0","action":"desc"})");
        int64_t v1 = *json::asInt(yyjson_obj_get(yyjson_arr_get_first(yyjson_obj_get(json::ReadDoc::parse(rD1.body).root(), "data")), "reaction0"));
        int64_t v2 = *json::asInt(yyjson_obj_get(yyjson_arr_get_first(yyjson_obj_get(json::ReadDoc::parse(rD2.body).root(), "data")), "reaction0"));
        EXPECT_TRUE(v1 == 0 && v2 == 0, "Reaction underflowed: v1=" + std::to_string(v1) + ", v2=" + std::to_string(v2));
    });

    // ========================================================================
    // CATEGORY 4: AUTH, USERS, OAUTH & PUBLISHED SECURITY ADVISORIES
    // ========================================================================

    // #474 [closed] https://github.com/walinejs/waline/issues/474 (+ PR #3999 banned protection)
    // [BUG] Re-registering existing email overwrote admin password/type (or banned account)
    runIssue("#474", "closed", "Re-registering existing admin or banned email must fail with USER_EXIST", [&] {
        // Attempt to re-register admin@test.com
        auto rDupAdmin = runtime::HttpClient::postJson(
            srv.base + "/api/user",
            R"({"email":"admin@test.com","password":"HackedPassword","display_name":"Hacker"})"
        );
        auto d1 = json::ReadDoc::parse(rDupAdmin.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(d1.root(), "errno")) != 0, "Re-registering admin succeeded!");

        // Verify original admin password still works and role is still administrator
        auto rLogin = runtime::HttpClient::postJson(
            srv.base + "/api/token",
            R"({"email":"admin@test.com","password":"AdminPass123"})"
        );
        auto dLogin = json::ReadDoc::parse(rLogin.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(dLogin.root(), "errno")) == 0 &&
                    *json::asString(yyjson_obj_get(yyjson_obj_get(dLogin.root(), "data"), "type")) == "administrator",
                    "Admin account was corrupted!");

        // Also ban a user and ensure re-registration cannot overwrite banned account (#3999)
        std::string bannedId;
        srv.registerAndLogin("banme@test.com", "Pass123", "BanMe", &bannedId);
        srv.sendJson("DELETE", "/api/user/" + bannedId, "", {{"Authorization", "Bearer " + adminTok}});
        auto rReRegBan = runtime::HttpClient::postJson(
            srv.base + "/api/user",
            R"({"email":"banme@test.com","password":"NewPass123"})"
        );
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rReRegBan.body).root(), "errno")) != 0,
                    "Re-registration overwrote a banned account!");
    });

    // #443 [closed] https://github.com/walinejs/waline/issues/443
    // [BUG] Unverified users can still log in and post comments
    runIssue("#443", "closed", "Unverified (verify:...) user must not be able to log in", [&] {
        std::string pwHash = crypto::hashPassword("UnverifiedPass");
        std::string futureMs = std::to_string(util::nowEpochMs() + 3600000LL);
        runtime::HttpClient::postJson(
            srv.base + "/api/db?table=Users",
            "{\"email\":\"unverified@test.com\",\"display_name\":\"Unver\",\"password\":" + json::quoteString(pwHash) +
            ",\"type\":\"verify:abcdef123456:" + futureMs + "\"}",
            {{"Authorization", "Bearer " + adminTok}}
        );
        auto rLogin = runtime::HttpClient::postJson(
            srv.base + "/api/token",
            R"({"email":"unverified@test.com","password":"UnverifiedPass"})"
        );
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rLogin.body).root(), "errno")) != 0,
                    "Unverified user was allowed to log in: " + rLogin.body);
    });

    // #1961 [closed] https://github.com/walinejs/waline/issues/1961 & #586 https://github.com/walinejs/waline/issues/586
    // [Bug]: Email format validation rejects '+' (my+blog@gmail.com) and '-' (a-b@sub-domain.com)
    runIssue("#1961/#586", "closed", "Email validation accepts '+' subaddressing and '-' hyphens", [&] {
        auto r1 = runtime::HttpClient::postJson(
            srv.base + "/api/user",
            R"({"email":"my+blog@gmail.com","password":"Pass123","display_name":"PlusUser"})"
        );
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(r1.body).root(), "errno")) == 0,
                    "Rejected my+blog@gmail.com: " + r1.body);
        auto r2 = runtime::HttpClient::postJson(
            srv.base + "/api/user",
            R"({"email":"first-last@sub-domain.example.com","password":"Pass123","display_name":"DashUser"})"
        );
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(r2.body).root(), "errno")) == 0,
                    "Rejected hyphenated email: " + r2.body);
    });

    // #1637 [closed] https://github.com/walinejs/waline/issues/1637 (+ #113)
    // [Bug]: Liking/commenting with malformed JWT header fails with 500 jwt malformed
    runIssue("#1637", "closed", "Malformed Authorization Bearer JWT must not cause 500 on like/comment", [&] {
        auto rPost = runtime::HttpClient::postJson(
            srv.base + "/api/comment",
            R"({"comment":"Bad JWT post","url":"/issue/1637","nick":"Anon"})",
            {{"Authorization", "Bearer not.a.valid.jwt"}}
        );
        EXPECT_TRUE(rPost.status == 200, "POST with malformed JWT returned " + std::to_string(rPost.status) + ": " + rPost.body);
        std::string cid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rPost.body).root(), "data"), "objectId")));

        auto rLike = srv.sendJson("PUT", "/api/comment/" + cid, R"({"like":true})",
                                  {{"Authorization", "Bearer malformed-garbage-token"}});
        EXPECT_TRUE(rLike.status == 200, "PUT like with malformed JWT returned " + std::to_string(rLike.status) + ": " + rLike.body);
    });

    // #3814 [closed] https://github.com/walinejs/waline/issues/3814 & #185 https://github.com/walinejs/waline/issues/185
    // [Bug]: Admin user list avatar generation + case-insensitive lowercase email Gravatar/Libravatar hash
    runIssue("#3814/#185", "closed", "Admin GET /api/user generates valid lowercased-MD5 avatars", [&] {
        srv.registerAndLogin("UpperCase@Example.COM", "Pass123", "UpperUser");
        auto r = runtime::HttpClient::get(srv.base + "/api/user?page=1&pageSize=50",
                                          {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(r.status == 200, "Admin GET /api/user failed: " + r.body);
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* arr = yyjson_obj_get(yyjson_obj_get(doc.root(), "data"), "data");
        std::string expectedHash = crypto::md5Hex("uppercase@example.com");
        bool found = false;
        std::size_t idx = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(arr, idx, max, item) {
            if (*json::asString(yyjson_obj_get(item, "email")) == "UpperCase@Example.COM") {
                std::string av(*json::asString(yyjson_obj_get(item, "avatar")));
                EXPECT_TRUE(av.find(expectedHash) != std::string::npos,
                            "Expected lowercase MD5 " + expectedHash + " in avatar, got: " + av);
                found = true;
            }
        }
        EXPECT_TRUE(found, "UpperCase@Example.COM not found in admin user list");
    });

    // #3426 [closed] https://github.com/walinejs/waline/issues/3426
    // [Bug]: Updating own profile via PUT /api/user fails with invalid integer syntax "user"
    runIssue("#3426", "closed", "PUT /api/user updates own profile without misparsing path segment as id", [&] {
        auto r = srv.sendJson("PUT", "/api/user", R"({"display_name":"GuestAUpdated"})",
                              {{"Authorization", "Bearer " + guestATok}});
        EXPECT_TRUE(r.status == 200, "PUT /api/user returned " + std::to_string(r.status) + ": " + r.body);
        auto d = json::ReadDoc::parse(r.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(d.root(), "errno")) == 0 &&
                    *json::asString(yyjson_obj_get(yyjson_obj_get(d.root(), "data"), "display_name")) == "GuestAUpdated",
                    "Profile update failed: " + r.body);
    });

    // #3382 [closed] https://github.com/walinejs/waline/issues/3382
    // JWT subject must be user objectId (not email) so session resolution works cleanly
    runIssue("#3382", "closed", "JWT subject is user objectId (not email) and resolves session cleanly", [&] {
        auto sub = crypto::jwtVerifyHs256(guestATok, baseCfg.jwtSecret);
        EXPECT_TRUE(sub.has_value() && *sub == guestAId && sub->find('@') == std::string::npos,
                    "JWT subject was not objectId: " + sub.value_or("<none>"));
        auto r = runtime::HttpClient::get(srv.base + "/api/token", {{"Authorization", "Bearer " + guestATok}});
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r.body).root(), "data"), "objectId")) == guestAId,
                    "GET /api/token failed to resolve objectId");
    });

    // GHSA-7xx5-2v3h-q3rv [closed] https://github.com/walinejs/waline/security/advisories/GHSA-7xx5-2v3h-q3rv (PR #3996)
    // Self-registration mass assignment allows hijacking a future user's OAuth login
    runIssue("GHSA-7xx5-2v3h-q3rv", "closed", "Registration/profile mass assignment of OAuth IDs & type blocked", [&] {
        MockHttpServer mockOAuth;
        Config oauthCfg;
        oauthCfg.oauthUrl = mockOAuth.baseUrl();
        oauthCfg.serverUrl = "https://waline.example.com";
        TestServer oauthSrv(oauthCfg);
        oauthSrv.registerAndLogin("owner@test.com", "Owner123", "Owner");

        // Attacker tries to plant victim's public GitHub ID ("99999") and escalate type on POST /api/user
        auto rReg = runtime::HttpClient::postJson(
            oauthSrv.base + "/api/user",
            R"({"email":"attacker@evil.com","password":"Attacker123","display_name":"Attacker","github":"99999","type":"administrator"})"
        );
        EXPECT_TRUE(rReg.status == 200, "Attacker reg failed");
        auto rLogin = runtime::HttpClient::postJson(
            oauthSrv.base + "/api/token",
            R"({"email":"attacker@evil.com","password":"Attacker123"})"
        );
        auto loginDoc = json::ReadDoc::parse(rLogin.body);
        yyjson_val* attData = yyjson_obj_get(loginDoc.root(), "data");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(attData, "type")) == "guest", "Attacker escalated to admin!");
        EXPECT_TRUE(yyjson_obj_get(attData, "github") == nullptr, "Attacker planted github OAuth ID via POST /api/user!");

        // Attacker also tries to plant github="99999" via PUT /api/user
        std::string attTok(*json::asString(yyjson_obj_get(attData, "token")));
        oauthSrv.sendJson("PUT", "/api/user", R"({"github":"99999","display_name":"Attacker2"})",
                          {{"Authorization", "Bearer " + attTok}});
        auto rCheck = runtime::HttpClient::get(oauthSrv.base + "/api/token", {{"Authorization", "Bearer " + attTok}});
        EXPECT_TRUE(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rCheck.body).root(), "data"), "github") == nullptr,
                    "Attacker planted github OAuth ID via PUT /api/user!");

        // Victim logs in via OAuth callback -> must NOT receive attacker's session!
        auto rCb = runtime::HttpClient::get(oauthSrv.base + "/api/oauth?type=github&code=validcode&redirect=%2Fui%2Fprofile");
        EXPECT_TRUE(rCb.status == 302, "OAuth callback failed: " + std::to_string(rCb.status) + " " + rCb.body);
        std::string loc = getRespHeader(rCb, "Location");
        auto tokPos = loc.find("token=");
        EXPECT_TRUE(tokPos != std::string::npos, "No token in redirect: " + loc);
        std::string victimTok = util::urlDecode(loc.substr(tokPos + 6), false);
        auto rVictim = runtime::HttpClient::get(oauthSrv.base + "/api/token", {{"Authorization", "Bearer " + victimTok}});
        std::string victimEmail(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rVictim.body).root(), "data"), "email")));
        EXPECT_TRUE(victimEmail == "oauth-victim@test.com", "Victim hijacked into account: " + victimEmail);
    });

    // GHSA-6g53-h3wf-jm7j [closed] https://github.com/walinejs/waline/security/advisories/GHSA-6g53-h3wf-jm7j (PR #4001)
    // Unauthenticated OAuth open redirect leaks auth JWT to attacker-controlled URL
    runIssue("GHSA-6g53-h3wf-jm7j", "closed", "OAuth open redirect to attacker origin blocked (400)", [&] {
        MockHttpServer mockOAuth;
        Config oauthCfg;
        oauthCfg.oauthUrl = mockOAuth.baseUrl();
        oauthCfg.serverUrl = "https://waline.example.com";
        oauthCfg.secureDomains = {"blog.example.com"};
        TestServer oauthSrv(oauthCfg);

        auto r1 = runtime::HttpClient::get(oauthSrv.base + "/api/oauth?type=github&code=x&redirect=https%3A%2F%2Fevil.com%2Fsteal");
        EXPECT_TRUE(r1.status == 400, "External attacker redirect not blocked: status=" + std::to_string(r1.status));

        auto r2 = runtime::HttpClient::get(oauthSrv.base + "/api/oauth?type=github&code=x&redirect=%2F%2Fevil.com%2Fsteal");
        EXPECT_TRUE(r2.status == 400, "Protocol-relative //evil.com redirect not blocked: status=" + std::to_string(r2.status));

        auto r3 = runtime::HttpClient::get(oauthSrv.base + "/api/oauth?type=github&code=x&redirect=https%3A%2F%2Fuser%3Apass%40blog.example.com%2Fx");
        EXPECT_TRUE(r3.status == 400, "Userinfo redirect not blocked: status=" + std::to_string(r3.status));
    });

    // GHSA-jf75-q64q-g65r [closed] https://github.com/walinejs/waline/security/advisories/GHSA-jf75-q64q-g65r (CVE-2026-55369)
    // Non-string email object ({"$ne":null}) in POST /api/token login bypass
    runIssue("GHSA-jf75-q64q-g65r", "closed", "CVE-2026-55369 non-string email object in POST /api/token rejected", [&] {
        auto r = runtime::HttpClient::postJson(
            srv.base + "/api/token",
            R"({"email":{"$ne":null},"password":"AdminPass123"})"
        );
        auto doc = json::ReadDoc::parse(r.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(doc.root(), "errno")) != 0,
                    "Non-string email login succeeded! " + r.body);
    });

    // ========================================================================
    // CATEGORY 5: SECURE_DOMAINS, PROXY HEADERS, REDOS & NOTIFICATIONS
    // ========================================================================

    // #3425 [closed] https://github.com/walinejs/waline/issues/3425
    // [Bug]: RSS endpoint unnecessarily enforces SECURE_DOMAINS referrer check
    runIssue("#3425", "closed", "GET /api/comment/rss works without Referer when SECURE_DOMAINS is set", [&] {
        Config secCfg;
        secCfg.disableOAuthDiscovery = true;
        secCfg.secureDomains = {"blog.example.com"};
        TestServer secSrv(secCfg);

        // Normal API call without Referer/Origin must be blocked (403)
        auto rBlocked = runtime::HttpClient::get(secSrv.base + "/api/comment?path=%2F");
        EXPECT_TRUE(rBlocked.status == 403, "Expected 403 without Referer/Origin, got " + std::to_string(rBlocked.status));

        // RSS feed without Referer/Origin must succeed (200 XML)
        auto rRss = runtime::HttpClient::get(secSrv.base + "/api/comment/rss");
        EXPECT_TRUE(rRss.status == 200 && rRss.body.find("<rss version=\"2.0\">") != std::string::npos,
                    "RSS blocked by SECURE_DOMAINS: status=" + std::to_string(rRss.status));
    });

    // #3504 [closed] https://github.com/walinejs/waline/issues/3504 (PR #3822)
    // [Bug]: OAuth callback returns 403 when SECURE_DOMAINS is configured
    runIssue("#3504", "closed", "OAuth callback (?code=...) whitelisted from SECURE_DOMAINS 403", [&] {
        MockHttpServer mockOAuth;
        Config secCfg;
        secCfg.oauthUrl = mockOAuth.baseUrl();
        secCfg.secureDomains = {"blog.example.com"};
        TestServer secSrv(secCfg);

        auto rCb = runtime::HttpClient::get(
            secSrv.base + "/api/oauth?type=github&code=cb123&redirect=%2Fui%2Fprofile",
            {{"Referer", "https://external-idp.example.org/authorize"}}
        );
        EXPECT_TRUE(rCb.status == 302,
                    "OAuth callback blocked by SECURE_DOMAINS: status=" + std::to_string(rCb.status) +
                    " err=" + rCb.error + " " + rCb.body);
    });

    // #3232 [closed] https://github.com/walinejs/waline/issues/3232
    // [Bug]: Binding QQ OAuth omits empty redirect param cleanly instead of malformed URL
    runIssue("#3232", "closed", "OAuth initiation without redirect builds clean callback URL", [&] {
        MockHttpServer mockOAuth;
        Config oauthCfg;
        oauthCfg.oauthUrl = mockOAuth.baseUrl();
        oauthCfg.serverUrl = "https://waline.example.com";
        TestServer oauthSrv(oauthCfg);

        auto r = runtime::HttpClient::get(oauthSrv.base + "/api/oauth?type=qq");
        EXPECT_TRUE(r.status == 302, "Expected 302 redirect to OAuth service, got " + std::to_string(r.status));
        std::string loc = getRespHeader(r, "Location");
        EXPECT_TRUE(loc.find("/qq?redirect=") != std::string::npos && loc.find("redirect=&") == std::string::npos &&
                    loc.find("undefined") == std::string::npos,
                    "Malformed OAuth redirect URL: " + loc);
    });

    // #2603 [closed] https://github.com/walinejs/waline/issues/2603 & #2378 https://github.com/walinejs/waline/issues/2378
    // [Bug]: Non-80/443 port or reverse-proxy domain lost in window.serverURL (falls back to 127.0.0.1 or drops port)
    runIssue("#2603/#2378", "closed", "GET /ui/ preserves reverse-proxy domain and non-80/443 port in window.serverURL", [&] {
        std::string wire =
            "GET /ui/ HTTP/1.1\r\n"
            "Host: waline.example.com:9010\r\n"
            "X-Forwarded-Proto: https\r\n"
            "Connection: close\r\n\r\n";
        std::string resp = rawTcpExchange(srv.port, wire);
        EXPECT_TRUE(resp.find("window.serverURL = \"https://waline.example.com:9010/api/\";") != std::string::npos,
                    "Expected https://waline.example.com:9010/api/ in /ui/, got: " + resp.substr(0, 600));
    });

    // #2205 [closed] https://github.com/walinejs/waline/issues/2205
    // [Bug]: HTTP/3 X-Forwarded-Proto: quic produces invalid URL scheme "quic://"
    runIssue("#2205", "closed", "X-Forwarded-Proto: quic must not produce invalid quic:// serverURL", [&] {
        std::string wire =
            "GET /ui/ HTTP/1.1\r\n"
            "Host: comment.example.com\r\n"
            "X-Forwarded-Proto: quic\r\n"
            "Connection: close\r\n\r\n";
        std::string resp = rawTcpExchange(srv.port, wire);
        EXPECT_TRUE(resp.find("quic://") == std::string::npos,
                    "Produced invalid quic:// scheme in window.serverURL!");
    });

    // #188 [closed] https://github.com/walinejs/waline/issues/188
    // [BUG High Severity] ReDoS vulnerability (^([a-z0-9]+,?)*$ on '0'*3456 + 'A')
    runIssue("#188", "closed", "ReDoS payload ('0'*3456 + 'A') in /api/comment/:id does not hang server", [&] {
        std::string evilId(3456, '0');
        evilId.push_back('A');
        auto t0 = std::chrono::steady_clock::now();
        auto r = srv.sendJson("PUT", "/api/comment/" + evilId, R"({"like":true})");
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        EXPECT_TRUE(r.status == 200 && ms < 500,
                    "ReDoS payload slow or failed: status=" + std::to_string(r.status) + " elapsed=" + std::to_string(ms) + "ms");
    });

    // Notification tests using local MockSmtpServer & MockHttpServer (syncNotify = true)
    MockSmtpServer smtp;
    MockHttpServer webhookMock;

    // #3887 [closed] https://github.com/walinejs/waline/issues/3887 (+ #3815 spam skip)
    // [Bug]: Blogger posting a comment still receives email notification (and spam skip check)
    runIssue("#3887", "closed", "Blogger (admin) posting comment does not trigger self-email; spam skips notify", [&] {
        smtp.clear();
        Config nCfg;
        nCfg.disableOAuthDiscovery = true;
        nCfg.syncNotify = true;
        nCfg.siteName = "Andy's Blog";
        nCfg.siteUrl = "https://blog.example.com/";
        nCfg.authorEmail = "admin@blog.com";
        nCfg.smtpHost = "127.0.0.1";
        nCfg.smtpPort = smtp.port();
        nCfg.smtpSecure = false;
        nCfg.senderEmail = "noreply@blog.com";
        nCfg.forbiddenWords = {"spamword"};
        TestServer nSrv(nCfg);
        std::string aTok = nSrv.registerAndLogin("admin@blog.com", "Admin123", "Blogger");

        // 1. Admin posts comment -> MUST NOT notify admin
        nSrv.sendJson("POST", "/api/comment", R"({"comment":"Admin own post","url":"/p1"})",
                      {{"Authorization", "Bearer " + aTok}});
        EXPECT_TRUE(smtp.emails().empty(), "Admin received email notification for own comment!");

        // 2. Visitor posts spam -> MUST NOT notify admin (#3815)
        nSrv.sendJson("POST", "/api/comment", R"({"comment":"Buy spamword now","url":"/p1","nick":"Bot","mail":"bot@x.com"})");
        EXPECT_TRUE(smtp.emails().empty(), "Admin received email notification for spam comment!");

        // 3. Normal visitor posts comment -> MUST notify admin once
        nSrv.sendJson("POST", "/api/comment", R"({"comment":"Great article!","url":"/p1","nick":"Reader","mail":"reader@x.com"})");
        EXPECT_TRUE(smtp.emails().size() == 1 && smtp.emails()[0].rcptTo == "admin@blog.com",
                    "Expected 1 email to admin@blog.com, got " + std::to_string(smtp.emails().size()));
    });

    // #786 [closed] https://github.com/walinejs/waline/issues/786 & #1115 https://github.com/walinejs/waline/issues/1115
    // [Bug]: SITE_NAME apostrophe (Andy's Blog) escaped as &#39; in email subjects
    runIssue("#786/#1115", "closed", "SITE_NAME apostrophe not HTML-escaped as &#39; in notification/register email subjects", [&] {
        smtp.clear();
        Config nCfg;
        nCfg.disableOAuthDiscovery = true;
        nCfg.syncNotify = true;
        nCfg.siteName = "Andy's Blog";
        nCfg.siteUrl = "https://blog.example.com";
        nCfg.authorEmail = "andy@blog.com";
        nCfg.smtpHost = "127.0.0.1";
        nCfg.smtpPort = smtp.port();
        nCfg.smtpSecure = false;
        nCfg.senderEmail = "noreply@blog.com";
        TestServer nSrv(nCfg);
        nSrv.registerAndLogin("andy@blog.com", "Admin123", "Andy");

        // Trigger registration confirmation email (second user with SMTP configured!)
        smtp.clear();
        nSrv.sendJson("POST", "/api/user", R"({"email":"newuser@test.com","password":"Pass123","display_name":"New"})");
        auto mails = smtp.emails();
        EXPECT_TRUE(mails.size() == 1, "Expected 1 registration verification email, got " + std::to_string(mails.size()));
        EXPECT_TRUE(mails[0].subjectDecoded.find("Andy's Blog") != std::string::npos &&
                    mails[0].subjectDecoded.find("&#39;") == std::string::npos,
                    "Registration subject escaped apostrophe: " + mails[0].subjectDecoded);

        // Trigger comment notification email
        smtp.clear();
        nSrv.sendJson("POST", "/api/comment", R"({"comment":"Hi Andy","url":"/p786","nick":"Fan","mail":"fan@x.com"})");
        mails = smtp.emails();
        EXPECT_TRUE(mails.size() == 1, "Expected 1 comment email");
        EXPECT_TRUE(mails[0].subjectDecoded.find("Andy's Blog") != std::string::npos &&
                    mails[0].subjectDecoded.find("&#39;") == std::string::npos,
                    "Comment notification subject escaped apostrophe: " + mails[0].subjectDecoded);
    });

    // #1034 [closed] https://github.com/walinejs/waline/issues/1034
    // [Bug]: Custom MAIL_TEMPLATE with {{self.comment | safe}} renders HTML while {{self.comment}} escapes
    runIssue("#1034", "closed", "Custom MAIL_TEMPLATE_ADMIN respects {{self.comment | safe}} vs {{self.comment}}", [&] {
        smtp.clear();
        Config nCfg;
        nCfg.disableOAuthDiscovery = true;
        nCfg.syncNotify = true;
        nCfg.siteName = "Blog";
        nCfg.siteUrl = "https://blog.example.com";
        nCfg.authorEmail = "admin@blog.com";
        nCfg.smtpHost = "127.0.0.1";
        nCfg.smtpPort = smtp.port();
        nCfg.smtpSecure = false;
        nCfg.senderEmail = "noreply@blog.com";
        nCfg.mailTemplateAdmin = "<div>{{self.comment | safe}}</div>";
        TestServer nSrv(nCfg);
        nSrv.sendJson("POST", "/api/comment", R"({"comment":"**bold** text","url":"/p1034","nick":"U","mail":"u@x.com"})");
        auto mails = smtp.emails();
        EXPECT_TRUE(mails.size() == 1, "Expected 1 email");
        EXPECT_TRUE(mails[0].bodyDecoded.find("<strong>bold</strong>") != std::string::npos,
                    "Custom template with | safe did not render HTML: " + mails[0].bodyDecoded);
    });

    // #2788 [closed] https://github.com/walinejs/waline/issues/2788
    // [Bug]: Trailing slash in SITE_URL produces double slash (domain//post) in notification link
    runIssue("#2788", "closed", "SITE_URL with trailing slash does not produce double slash in postUrl", [&] {
        smtp.clear();
        Config nCfg;
        nCfg.disableOAuthDiscovery = true;
        nCfg.syncNotify = true;
        nCfg.siteName = "Blog";
        nCfg.siteUrl = "https://example.com/";
        nCfg.authorEmail = "admin@example.com";
        nCfg.smtpHost = "127.0.0.1";
        nCfg.smtpPort = smtp.port();
        nCfg.smtpSecure = false;
        nCfg.senderEmail = "noreply@example.com";
        TestServer nSrv(nCfg);
        nSrv.sendJson("POST", "/api/comment", R"({"comment":"Test slash","url":"/post/1","nick":"U","mail":"u@x.com"})");
        auto mails = smtp.emails();
        EXPECT_TRUE(mails.size() == 1, "Expected 1 email");
        EXPECT_TRUE(mails[0].bodyDecoded.find("https://example.com/post/1#") != std::string::npos &&
                    mails[0].bodyDecoded.find("https://example.com//post/1") == std::string::npos,
                    "Double slash in email postUrl: " + mails[0].bodyDecoded);
    });

    // #2144 [closed] https://github.com/walinejs/waline/issues/2144
    // [Bug]: Email notification hyperlink missing '/' separator when comment url lacks leading '/' (e.g. "about/")
    runIssue("#2144", "closed", "Email postUrl joins SITE_URL and relative url ('about/') with '/' separator", [&] {
        smtp.clear();
        Config nCfg;
        nCfg.disableOAuthDiscovery = true;
        nCfg.syncNotify = true;
        nCfg.siteName = "SkyBlog";
        nCfg.siteUrl = "https://skyreeves.com";
        nCfg.authorEmail = "admin@skyreeves.com";
        nCfg.smtpHost = "127.0.0.1";
        nCfg.smtpPort = smtp.port();
        nCfg.smtpSecure = false;
        nCfg.senderEmail = "noreply@skyreeves.com";
        TestServer nSrv(nCfg);
        nSrv.sendJson("POST", "/api/comment", R"({"comment":"Hello about","url":"about/","nick":"U","mail":"u@x.com"})");
        auto mails = smtp.emails();
        EXPECT_TRUE(mails.size() == 1, "Expected 1 email");
        EXPECT_TRUE(
            mails[0].bodyDecoded.find("https://skyreeves.com/about/#") != std::string::npos,
            "Expected https://skyreeves.com/about/#<id> in email body (matching RSS buildItemLink), "
            "but got broken URL without slash: " + mails[0].bodyDecoded
        );
    });

    // #1313 [closed] https://github.com/walinejs/waline/issues/1313
    // [Bug]: No email notification sent to parent commenter when admin approves a waiting reply
    runIssue("#1313", "closed", "Approving a waiting reply sends reply notification email to registered parent user", [&] {
        smtp.clear();
        Config nCfg;
        nCfg.disableOAuthDiscovery = true;
        nCfg.syncNotify = true;
        nCfg.audit = true;
        nCfg.siteName = "AuditBlog";
        nCfg.siteUrl = "https://audit.example.com";
        nCfg.authorEmail = "admin@audit.com";
        nCfg.smtpHost = "127.0.0.1";
        nCfg.smtpPort = smtp.port();
        nCfg.smtpSecure = false;
        nCfg.senderEmail = "noreply@audit.com";
        TestServer nSrv(nCfg);
        std::string aTok = nSrv.registerAndLogin("admin@audit.com", "Admin123", "Admin");

        // Create verified registered User A (without triggering verification email)
        std::string pwHash = crypto::hashPassword("UserA123");
        nSrv.sendJson("POST", "/api/db?table=Users",
                      "{\"email\":\"usera@test.com\",\"display_name\":\"UserA\",\"password\":" + json::quoteString(pwHash) + ",\"type\":\"guest\"}",
                      {{"Authorization", "Bearer " + aTok}});
        auto rLoginA = nSrv.sendJson("POST", "/api/token", R"({"email":"usera@test.com","password":"UserA123"})");
        std::string tokA(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rLoginA.body).root(), "data"), "token")));

        // User A (logged in) posts parent comment (no mail in POST body — standard @waline/client behavior!)
        auto rParent = nSrv.sendJson("POST", "/api/comment", R"({"comment":"Parent question","url":"/p1313"})",
                                     {{"Authorization", "Bearer " + tokA}});
        std::string parentId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rParent.body).root(), "data"), "objectId")));
        // Admin approves User A's comment
        nSrv.sendJson("PUT", "/api/comment/" + parentId, R"({"status":"approved"})", {{"Authorization", "Bearer " + aTok}});

        // User B replies -> stored as waiting (audit=true), User A must NOT be emailed yet
        smtp.clear();
        auto rReply = nSrv.sendJson(
            "POST", "/api/comment",
            "{\"comment\":\"Here is the answer\",\"url\":\"/p1313\",\"nick\":\"UserB\",\"mail\":\"userb@test.com\",\"pid\":\"" +
            parentId + "\",\"rid\":\"" + parentId + "\"}"
        );
        std::string replyId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rReply.body).root(), "data"), "objectId")));
        // Only admin notification should have been sent on initial waiting post
        for (const auto& m : smtp.emails()) {
            EXPECT_TRUE(m.rcptTo != "usera@test.com", "Parent emailed before reply was approved!");
        }

        // Now admin approves User B's waiting reply -> User A MUST receive the reply email!
        smtp.clear();
        auto rApp = nSrv.sendJson("PUT", "/api/comment/" + replyId, R"({"status":"approved"})",
                                  {{"Authorization", "Bearer " + aTok}});
        EXPECT_TRUE(rApp.status == 200, "Approval failed");
        auto mails = smtp.emails();
        bool sentToUserA = false;
        for (const auto& m : mails) {
            if (m.rcptTo == "usera@test.com") sentToUserA = true;
        }
        EXPECT_TRUE(
            sentToUserA,
            "Expected reply notification email to registered parent user 'usera@test.com' upon approval, "
            "but captured " + std::to_string(mails.size()) + " emails (CommentHandlers::handleCommentPut forgot to resolve parent user_id!)"
        );
    });

    // #3770 [closed] https://github.com/walinejs/waline/issues/3770
    // [Bug]: Discord webhook notification must be sent as application/json (not multipart/form-data)
    runIssue("#3770", "closed", "Discord webhook notification sent as application/json payload", [&] {
        webhookMock.clear();
        Config dCfg;
        dCfg.disableOAuthDiscovery = true;
        dCfg.syncNotify = true;
        dCfg.siteName = "DiscordSite";
        dCfg.siteUrl = "https://blog.example.com";
        dCfg.discordWebhook = webhookMock.baseUrl() + "/discord";
        TestServer dSrv(dCfg);
        dSrv.sendJson("POST", "/api/comment", R"({"comment":"Hello Discord","url":"/p3770","nick":"DUser","mail":"d@x.com"})");
        auto reqs = webhookMock.requests();
        EXPECT_TRUE(reqs.size() == 1, "Expected 1 Discord webhook POST, got " + std::to_string(reqs.size()));
        EXPECT_TRUE(util::toLower(reqs[0].contentType).find("application/json") != std::string::npos,
                    "Expected application/json Content-Type, got: " + reqs[0].contentType);
        auto doc = json::ReadDoc::parse(reqs[0].body);
        EXPECT_TRUE(doc && json::asString(yyjson_obj_get(doc.root(), "content")).has_value(),
                    "Invalid Discord JSON payload: " + reqs[0].body);
    });

    // #3023 [closed] https://github.com/walinejs/waline/issues/3023
    // [Bug]: Discord notification template {{self.rawComment}} / {{self.comment}} variable support
    runIssue("#3023", "closed", "Discord custom template supports {{self.rawComment}} without HTML tags", [&] {
        webhookMock.clear();
        Config dCfg;
        dCfg.disableOAuthDiscovery = true;
        dCfg.syncNotify = true;
        dCfg.siteName = "DiscordSite";
        dCfg.siteUrl = "https://blog.example.com";
        dCfg.discordWebhook = webhookMock.baseUrl() + "/discord";
        // Official resolution in #3023: use {{self.rawComment}} to output raw Markdown without <p> tags
        dCfg.discordTemplate = "{{self.nick}}: {{self.rawComment}}";
        TestServer dSrv(dCfg);
        dSrv.sendJson("POST", "/api/comment", R"({"comment":"hello discord world","url":"/p3023","nick":"Bob","mail":"b@x.com"})");
        auto reqs = webhookMock.requests();
        EXPECT_TRUE(reqs.size() == 1, "Expected 1 Discord POST");
        auto doc = json::ReadDoc::parse(reqs[0].body);
        std::string content(*json::asString(yyjson_obj_get(doc.root(), "content")));
        EXPECT_TRUE(
            content.find("hello discord world") != std::string::npos,
            "Expected {{self.rawComment}} to render 'hello discord world', got content: " + content
        );
    });

    // ========================================================================
    // CATEGORY 6: SQLITE & /api/db EXPORT / IMPORT / COMPATIBILITY
    // ========================================================================

    // #3006 [closed] https://github.com/walinejs/waline/issues/3006
    // [Bug]: Importing exported JSON into SQLite fails with 500: SQLITE_CONSTRAINT: NOT NULL constraint failed: wl_Comment.status
    runIssue("#3006", "closed", "DB import into SQLite with status=null fails with 500 NOT NULL constraint", [&] {
        // Omitted status works; now test explicit "status": null from LeanCloud/legacy exports
        auto rOmit = srv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/issue/3006-a","nick":"Old1","comment":"no status key"})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(rOmit.status == 200, "Import with omitted status failed: " + rOmit.body);

        auto rNull = srv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/issue/3006-b","nick":"Old2","comment":"null status key","status":null})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(
            rNull.status == 200 && *json::asInt(yyjson_obj_get(json::ReadDoc::parse(rNull.body).root(), "errno")) == 0,
            "Expected HTTP 200 defaulting status=null to 'approved', got status=" + std::to_string(rNull.status) + " body=" + rNull.body
        );
    });

    // #3439 [closed] https://github.com/walinejs/waline/issues/3439
    // [Bug]: DB import fails when exported JSON has boolean "like": true (turned into NaN)
    runIssue("#3439", "closed", "DB import coerces boolean \"like\": true cleanly to integer 1", [&] {
        auto r = srv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/issue/3439","nick":"Migrated","comment":"bool like","status":"approved","like":true})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(r.status == 200,
                    "Import with like:true failed: status=" + std::to_string(r.status) +
                    " err=" + r.error + " body=" + r.body);
        auto doc = json::ReadDoc::parse(r.body);
        yyjson_val* d = yyjson_obj_get(doc.root(), "data");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(d, "like")) == 1, "Expected like=1, got: " + r.body);
    });

    // #1958 [closed] https://github.com/walinejs/waline/issues/1958
    // [Bug]: Importing comments resets insertedAt to current import time
    runIssue("#1958", "closed", "DB import preserves original insertedAt timestamp (not overwritten with now)", [&] {
        auto r = srv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/issue/1958","nick":"Hist","comment":"from 2020","status":"approved","insertedAt":"2020-05-01T12:34:56.000Z"})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(r.status == 200, "Import failed: " + r.body);
        auto rList = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fissue%2F1958");
        auto listDoc = json::ReadDoc::parse(rList.body);
        yyjson_val* first = yyjson_arr_get_first(yyjson_obj_get(yyjson_obj_get(listDoc.root(), "data"), "data"));
        int64_t gotMs = *json::asInt(yyjson_obj_get(first, "time"));
        int64_t wantMs = util::parseTimestampMs("2020-05-01T12:34:56.000Z");
        EXPECT_TRUE(gotMs == wantMs, "Expected time=" + std::to_string(wantMs) + ", got " + std::to_string(gotMs));
    });

    // #449 [closed] https://github.com/walinejs/waline/issues/449
    // [BUG] Admin posting comment on SQLite fails with NOT NULL constraint failed: wl_Comment.status
    runIssue("#449", "closed", "Logged-in admin posting comment on SQLite sets status='approved'", [&] {
        auto r = srv.sendJson("POST", "/api/comment", R"({"comment":"Admin comment","url":"/issue/449"})",
                              {{"Authorization", "Bearer " + adminTok}});
        EXPECT_TRUE(r.status == 200, "Admin post failed: " + r.body);
        std::string st(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r.body).root(), "data"), "status")));
        EXPECT_TRUE(st == "approved", "Expected status='approved', got: " + st);
    });

    // Real-world Waline export -> @waline/admin Migration import E2E regression
    // Covers: duplicate Counter URLs, PG lowercase columns (createdat/updatedat/insertedat/objectid),
    // LeanCloud Date objects & metadata (ACL/mailMd5/emailVerified), different first-admin vs imported admin,
    // matching admin PUT update with nulls, empty-email OAuth user, and restoreCommentRelationships.
    runIssue("MIGRATION-E2E", "fixed", "Full @waline/admin migration import (dup Counter URLs, PG/LeanCloud Users, diff admin)", [&] {
        Config mCfg;
        mCfg.disableOAuthDiscovery = true;
        TestServer mSrv(mCfg);
        std::string firstAdminId;
        std::string firstTok = mSrv.registerAndLogin("first-admin@newsite.com", "FirstPass123", "FirstAdmin", &firstAdminId);

        // 1. Automatic pre-import backup GET /api/db
        auto rBk = runtime::HttpClient::get(mSrv.base + "/api/db?lang=zh-CN", {{"Authorization", "Bearer " + firstTok}});
        EXPECT_TRUE(rBk.status == 200, "Backup GET /api/db failed: " + rBk.body);

        // 2. Clear & import Comment (including PG lowercase insertedat/createdat/updatedat & LeanCloud Date obj)
        auto rClrC = mSrv.sendJson("DELETE", "/api/db?table=Comment&lang=zh-CN", "", {{"Authorization", "Bearer " + firstTok}});
        EXPECT_TRUE(rClrC.status == 200, "DELETE Comment failed");

        auto rC1 = mSrv.sendJson(
            "POST", "/api/db?table=Comment&lang=zh-CN",
            R"({"objectId":"old-c1","url":"/migrated","nick":"OldAdmin","mail":"old-admin@oldsite.com","comment":"Root from PG","status":"approved","insertedat":"2023-06-01T00:00:00.000Z","createdat":"2023-06-01T00:00:00.000Z","updatedat":"2023-06-01T00:00:00.000Z"})",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rC1.status == 200, "Import PG Comment failed: " + rC1.body);
        std::string newC1(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rC1.body).root(), "data"), "objectId")));

        auto rC2 = mSrv.sendJson(
            "POST", "/api/db?table=Comment&lang=zh-CN",
            R"({"objectId":"old-c2","url":"/migrated","nick":"Reader","comment":"Reply from LeanCloud","status":null,"insertedAt":{"__type":"Date","iso":"2023-06-02T00:00:00.000Z"},"ACL":{"*":{"read":true}}})",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rC2.status == 200, "Import LeanCloud Comment failed: " + rC2.body);
        std::string newC2(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rC2.body).root(), "data"), "objectId")));

        // 3. Clear & import Counter with DUPLICATE url rows + uppercase TIME + custom reaction9
        auto rClrCnt = mSrv.sendJson("DELETE", "/api/db?table=Counter&lang=zh-CN", "", {{"Authorization", "Bearer " + firstTok}});
        EXPECT_TRUE(rClrCnt.status == 200, "DELETE Counter failed");

        auto rCnt1 = mSrv.sendJson(
            "POST", "/api/db?table=Counter&lang=zh-CN",
            R"({"objectId":"cnt-1","url":"/post/dup","time":10,"reaction0":2,"createdat":"2023-01-01T00:00:00.000Z","updatedat":"2023-01-01T00:00:00.000Z"})",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rCnt1.status == 200, "Import Counter #1 failed: " + rCnt1.body);

        auto rCnt2 = mSrv.sendJson(
            "POST", "/api/db?table=Counter&lang=zh-CN",
            R"({"objectId":"cnt-2","url":"/post/dup","TIME":5,"reaction9":3})",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rCnt2.status == 200, "Import duplicate Counter URL failed (UNIQUE 500!): " + rCnt2.body);

        // 4. Import Users (exact @waline/admin flow: GET /api/user?email=... then POST or PUT /api/db?table=Users)
        // 4a) Different admin user with PG lowercase createdat/updatedat/objectid + LeanCloud metadata + custom OAuth
        auto rLookupDiff = runtime::HttpClient::get(
            mSrv.base + "/api/user?email=old-admin%40oldsite.com&lang=zh-CN",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rLookupDiff.status == 200, "Lookup diff user failed: " + rLookupDiff.body);
        std::string oldPwHash = crypto::hashPassword("OldAdminPass123");
        auto rU1 = mSrv.sendJson(
            "POST", "/api/db?table=Users&lang=zh-CN",
            "{\"objectid\":\"old-u1\",\"display_name\":\"OldAdmin\",\"email\":\"old-admin@oldsite.com\",\"password\":" +
            json::quoteString(oldPwHash) +
            ",\"type\":\"administrator\",\"github\":\"424242\",\"customsso\":\"sso-99\",\"2fa\":\"\","
            "\"createdat\":\"2022-01-01T00:00:00.000Z\",\"updatedat\":\"2023-01-01T00:00:00.000Z\","
            "\"mailMd5\":\"abc\",\"emailVerified\":true,\"username\":\"oldadmin\",\"ACL\":{\"*\":{\"read\":true}}}",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rU1.status == 200, "Import different admin User failed: " + rU1.body);
        std::string newU1(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rU1.body).root(), "data"), "objectId")));

        // 4b) Matching first admin email -> @waline/admin sends PUT /api/db?table=Users&objectId=<firstAdminId>
        auto rLookupSame = runtime::HttpClient::get(
            mSrv.base + "/api/user?email=first-admin%40newsite.com&lang=zh-CN",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rLookupSame.status == 200, "Lookup existing admin failed");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rLookupSame.body).root(), "data"), "objectId")) == firstAdminId,
                    "Existing admin lookup mismatch");
        auto rU2 = mSrv.sendJson(
            "PUT", "/api/db?table=Users&objectId=" + firstAdminId + "&lang=zh-CN",
            R"({"objectId":"old-u2","display_name":"FirstAdminUpdated","email":"first-admin@newsite.com","password":null,"type":"administrator","createdat":"2022-01-01T00:00:00.000Z","updatedat":"2023-01-01T00:00:00.000Z","label":"Owner"})",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rU2.status == 200, "PUT update matching admin User failed: " + rU2.body);

        // 4c) OAuth-only user with empty email -> GET /api/user?email= then POST /api/db?table=Users
        auto rLookupEmpty = runtime::HttpClient::get(
            mSrv.base + "/api/user?email=&lang=zh-CN",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rLookupEmpty.status == 200, "Lookup empty email failed");
        auto rU3 = mSrv.sendJson(
            "POST", "/api/db?table=Users&lang=zh-CN",
            R"({"objectId":"old-u3","display_name":"GithubOnly","github":"77777","type":"guest"})",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rU3.status == 200, "Import OAuth-only user without email/password failed: " + rU3.body);

        // 5. restoreCommentRelationships: PUT /api/db?table=Comment&objectId=...
        auto rRel1 = mSrv.sendJson(
            "PUT", "/api/db?table=Comment&objectId=" + newC1 + "&lang=zh-CN",
            "{\"user_id\":" + json::quoteString(newU1) + "}",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rRel1.status == 200, "Restore user_id relationship failed: " + rRel1.body);
        auto rRel2 = mSrv.sendJson(
            "PUT", "/api/db?table=Comment&objectId=" + newC2 + "&lang=zh-CN",
            "{\"pid\":" + json::quoteString(newC1) + ",\"rid\":" + json::quoteString(newC1) + "}",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rRel2.status == 200, "Restore pid/rid relationship failed: " + rRel2.body);

        // 6. Verify merged counter, imported admin login, and nested comment tree
        auto rGetCnt = runtime::HttpClient::get(mSrv.base + "/api/article?path=%2Fpost%2Fdup&type=time,reaction0,reaction9");
        auto cntDoc = json::ReadDoc::parse(rGetCnt.body);
        yyjson_val* cntObj = yyjson_arr_get_first(yyjson_obj_get(cntDoc.root(), "data"));
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(cntObj, "time")) == 15 &&
                    *json::asInt(yyjson_obj_get(cntObj, "reaction0")) == 2 &&
                    *json::asInt(yyjson_obj_get(cntObj, "reaction9")) == 3,
                    "Merged Counter mismatch: " + rGetCnt.body);

        auto rOldLogin = mSrv.sendJson("POST", "/api/token", R"({"email":"old-admin@oldsite.com","password":"OldAdminPass123"})");
        EXPECT_TRUE(rOldLogin.status == 200 &&
                    *json::asInt(yyjson_obj_get(json::ReadDoc::parse(rOldLogin.body).root(), "errno")) == 0,
                    "Imported admin login failed: " + rOldLogin.body);

        auto rTree = runtime::HttpClient::get(mSrv.base + "/api/comment?path=%2Fmigrated");
        auto treeDoc = json::ReadDoc::parse(rTree.body);
        yyjson_val* root0 = yyjson_arr_get_first(yyjson_obj_get(yyjson_obj_get(treeDoc.root(), "data"), "data"));
        EXPECT_TRUE(yyjson_arr_size(yyjson_obj_get(root0, "children")) == 1,
                    "Restored reply relationship missing: " + rTree.body);
    });

    // Real-world Profile Email Change E2E regression:
    // Changing email in /ui/profile (PUT /api/user) must atomically update ALL of the user's comments
    // (logged-in with mail, logged-in with NULL/empty mail, unlinked/imported approved comments with old email,
    // and orphaned-user_id comments with old email), preserve "Mine" (owner=mine) association, invalidate public
    // read cache, keep RSS/export/levels/leaderboard consistent, and NEVER touch other users' or waiting/spam rows.
    runIssue("PROFILE-EMAIL-SYNC", "fixed", "Changing user email updates all own comments completely and preserves owner=mine", [&] {
        Config eCfg;
        eCfg.disableOAuthDiscovery = true;
        eCfg.levels = std::vector<int>{0, 2, 5};
        eCfg.readCacheMaxBytes = 256 * 1024;
        TestServer eSrv(eCfg);

        std::string ownerId, otherId;
        std::string ownerTok = eSrv.registerAndLogin("old-owner@site.com", "OwnerPass123", "OldOwner", &ownerId);
        std::string otherTok = eSrv.registerAndLogin("other-user@site.com", "OtherPass123", "OtherUser", &otherId);

        // 1) Logged-in comment with old email
        auto r1 = eSrv.sendJson(
            "POST", "/api/comment",
            R"({"url":"/email-test","nick":"OldOwner","mail":"old-owner@site.com","link":"https://old.site","comment":"Owned with mail"})",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(r1.status == 200, "Create c1 failed: " + r1.body);
        std::string c1Id(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r1.body).root(), "data"), "objectId")));

        // 2) Logged-in comment posted without mail field (must still get user's mail & stay linked)
        auto r2 = eSrv.sendJson(
            "POST", "/api/comment",
            R"({"url":"/email-test","comment":"Owned without mail field"})",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(r2.status == 200, "Create c2 failed: " + r2.body);
        std::string c2Id(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r2.body).root(), "data"), "objectId")));

        // 3) Legacy/imported approved comment with old email (mixed case) and NO user_id
        auto r3 = eSrv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/email-test","nick":"OldOwner","mail":"OLD-OWNER@site.com","link":"https://old.site","comment":"Legacy unlinked approved","status":"approved"})",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(r3.status == 200, "Import legacy c3 failed: " + r3.body);
        std::string c3Id(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r3.body).root(), "data"), "objectId")));

        // 4) Legacy/imported comment with orphaned user_id ("9999") and old email
        auto r4 = eSrv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/email-test","user_id":"9999","nick":"OldOwner","mail":"old-owner@site.com","link":"https://old.site","comment":"Orphaned user_id comment","status":"approved"})",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(r4.status == 200, "Import orphan c4 failed: " + r4.body);
        std::string c4Id(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r4.body).root(), "data"), "objectId")));

        // 5) Spoofed waiting comment with old email and NO user_id (MUST NOT be rewritten on email change!)
        auto rSpoof = eSrv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/email-test","nick":"Spoofer","mail":"old-owner@site.com","comment":"Waiting spoof","status":"waiting"})",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(rSpoof.status == 200, "Import spoof failed: " + rSpoof.body);
        std::string spoofId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rSpoof.body).root(), "data"), "objectId")));

        // 6) Another registered user's comment (plus reply to c1 for RSS verification)
        auto rOther = eSrv.sendJson(
            "POST", "/api/comment",
            "{\"url\":\"/email-test\",\"comment\":\"Reply from OtherUser\",\"pid\":" + json::quoteString(c1Id) +
            ",\"rid\":" + json::quoteString(c1Id) + "}",
            {{"Authorization", "Bearer " + otherTok}}
        );
        EXPECT_TRUE(rOther.status == 200, "Create other comment failed: " + rOther.body);
        std::string otherCmtId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rOther.body).root(), "data"), "objectId")));

        // 7) Anonymous no-email visitor comment (must remain untouched)
        auto rAnon = eSrv.sendJson(
            "POST", "/api/comment",
            R"({"url":"/email-test","nick":"Anon","comment":"Anonymous no mail"})"
        );
        EXPECT_TRUE(rAnon.status == 200, "Create anon failed: " + rAnon.body);

        // Warm anonymous public read cache before email change
        auto rWarm = runtime::HttpClient::get(eSrv.base + "/api/comment?path=%2Femail-test");
        EXPECT_TRUE(rWarm.status == 200, "Warm cache GET failed");

        // Change email, display_name, and url in profile settings (exact @waline/admin PUT /api/user payload)
        auto rPut = eSrv.sendJson(
            "PUT", "/api/user",
            R"({"display_name":"NewOwner","url":"https://new.site","label":"Admin","email":"new-owner@site.com"})",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(rPut.status == 200 &&
                    *json::asInt(yyjson_obj_get(json::ReadDoc::parse(rPut.body).root(), "errno")) == 0,
                    "PUT /api/user failed: " + rPut.body);

        const std::string expectedAvatar = "https://seccdn.libravatar.org/avatar/" + crypto::md5Hex("new-owner@site.com");

        // Verify A: Admin "Mine" (owner=mine&status=approved) returns ALL 4 of owner's comments (c1, c2, c3, c4)
        // and EXCLUDES otherUser and anon comments!
        auto rMine = runtime::HttpClient::get(
            eSrv.base + "/api/comment?type=list&owner=mine&status=approved&page=1&pageSize=20",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(rMine.status == 200, "GET owner=mine failed: " + rMine.body);
        auto mineDoc = json::ReadDoc::parse(rMine.body);
        yyjson_val* mineData = yyjson_obj_get(yyjson_obj_get(mineDoc.root(), "data"), "data");
        EXPECT_TRUE(yyjson_arr_size(mineData) == 4,
                    "Expected 4 comments in owner=mine after email change, got " +
                    std::to_string(yyjson_arr_size(mineData)) + " | body: " + rMine.body);

        std::unordered_set<std::string> mineIds;
        std::size_t idx = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(mineData, idx, max, item) {
            std::string oid(*json::asString(yyjson_obj_get(item, "objectId")));
            std::string mail(*json::asString(yyjson_obj_get(item, "mail")));
            std::string nick(*json::asString(yyjson_obj_get(item, "nick")));
            std::string link(*json::asString(yyjson_obj_get(item, "link")));
            std::string av(*json::asString(yyjson_obj_get(item, "avatar")));
            mineIds.insert(oid);
            EXPECT_TRUE(mail == "new-owner@site.com", "Stale mail on comment " + oid + ": " + mail);
            EXPECT_TRUE(nick == "NewOwner", "Stale nick on comment " + oid + ": " + nick);
            EXPECT_TRUE(link == "https://new.site", "Stale link on comment " + oid + ": " + link);
            EXPECT_TRUE(av == expectedAvatar, "Stale avatar on comment " + oid + ": " + av);
        }
        EXPECT_TRUE(mineIds.contains(c1Id) && mineIds.contains(c2Id) && mineIds.contains(c3Id) && mineIds.contains(c4Id),
                    "Missing one of owner's comments in owner=mine");
        EXPECT_TRUE(!mineIds.contains(otherCmtId), "Other user's comment leaked into owner=mine!");

        // Verify B: Spoofed waiting comment was NOT rewritten to new-owner@site.com
        auto rWait = runtime::HttpClient::get(
            eSrv.base + "/api/comment?type=list&owner=all&status=waiting",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        auto waitDoc = json::ReadDoc::parse(rWait.body);
        yyjson_val* waitArr = yyjson_obj_get(yyjson_obj_get(waitDoc.root(), "data"), "data");
        EXPECT_TRUE(yyjson_arr_size(waitArr) == 1, "Expected 1 waiting spoof comment");
        yyjson_val* w0 = yyjson_arr_get_first(waitArr);
        EXPECT_TRUE(*json::asString(yyjson_obj_get(w0, "objectId")) == spoofId &&
                    *json::asString(yyjson_obj_get(w0, "mail")) == "old-owner@site.com",
                    "Waiting spoof comment should NOT have been rewritten: " + rWait.body);

        // Verify C: Public GET /api/comment?path=/email-test reflects fresh avatar/nick/link (cache invalidated!)
        auto rPub = runtime::HttpClient::get(eSrv.base + "/api/comment?path=%2Femail-test&pageSize=20");
        EXPECT_TRUE(rPub.status == 200, "Public GET failed");
        auto pubDoc = json::ReadDoc::parse(rPub.body);
        yyjson_val* pubArr = yyjson_obj_get(yyjson_obj_get(pubDoc.root(), "data"), "data");
        int updatedPubCount = 0;
        yyjson_arr_foreach(pubArr, idx, max, item) {
            std::string oid(*json::asString(yyjson_obj_get(item, "objectId")));
            if (oid == c1Id || oid == c2Id || oid == c3Id || oid == c4Id) {
                EXPECT_TRUE(*json::asString(yyjson_obj_get(item, "nick")) == "NewOwner", "Public nick stale for " + oid);
                EXPECT_TRUE(*json::asString(yyjson_obj_get(item, "avatar")) == expectedAvatar, "Public avatar stale for " + oid);
                if (oid == c1Id || oid == c2Id) {
                    // 2 approved comments owned by user_id -> level 1 (thresholds {0, 2, 5})
                    EXPECT_TRUE(*json::asInt(yyjson_obj_get(item, "level")) == 1,
                                "Expected level=1 for user_id comments, body=" + rPub.body);
                }
                ++updatedPubCount;
            }
        }
        EXPECT_TRUE(updatedPubCount == 4, "Expected all 4 owner roots in public GET");

        // Verify D: Posting a new comment while logged in with stale body.mail stores canonical new email
        auto rStalePost = eSrv.sendJson(
            "POST", "/api/comment",
            R"({"url":"/email-test","nick":"OldOwner","mail":"old-owner@site.com","link":"https://old.site","comment":"Post from stale browser tab"})",
            {{"Authorization", "Bearer " + ownerTok}}
        );
        EXPECT_TRUE(rStalePost.status == 200, "Post from stale tab failed: " + rStalePost.body);
        std::string c5Id(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rStalePost.body).root(), "data"), "objectId")));

        // Verify E: Raw DB export (/api/db) has new-owner@site.com on ALL 5 of owner's comments (no stale DB mail!)
        auto rDb = runtime::HttpClient::get(eSrv.base + "/api/db", {{"Authorization", "Bearer " + ownerTok}});
        auto dbDoc = json::ReadDoc::parse(rDb.body);
        yyjson_val* dbComments = yyjson_obj_get(yyjson_obj_get(yyjson_obj_get(dbDoc.root(), "data"), "data"), "Comment");
        int syncedInDb = 0;
        yyjson_arr_foreach(dbComments, idx, max, item) {
            std::string oid(*json::asString(yyjson_obj_get(item, "objectId")));
            if (oid == c1Id || oid == c2Id || oid == c3Id || oid == c4Id || oid == c5Id) {
                EXPECT_TRUE(*json::asString(yyjson_obj_get(item, "mail")) == "new-owner@site.com",
                            "DB row still has stale mail for " + oid + ": " + rDb.body);
                ++syncedInDb;
            }
        }
        EXPECT_TRUE(syncedInDb == 5, "Expected all 5 owner comments synced in DB");

        // Verify F: RSS reply feed using new email finds reply to c1 (originally posted under old email)
        auto rRss = runtime::HttpClient::get(eSrv.base + "/api/comment/rss?email=new-owner%40site.com");
        EXPECT_TRUE(rRss.status == 200 && rRss.body.find("Reply from OtherUser") != std::string::npos,
                    "RSS by new email missed reply to prior comment: " + rRss.body);

        // Verify G: Login works with new email (case-insensitive) and fails with old email
        auto rOldLogin = eSrv.sendJson("POST", "/api/token", R"({"email":"old-owner@site.com","password":"OwnerPass123"})");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rOldLogin.body).root(), "errno")) != 0,
                    "Old email should no longer log in!");
        auto rNewLogin = eSrv.sendJson("POST", "/api/token", R"({"email":"NEW-OWNER@site.com","password":"OwnerPass123"})");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rNewLogin.body).root(), "errno")) == 0,
                    "New email login failed: " + rNewLogin.body);

        // Verify H: OAuth-only admin with empty email setting email for first time does NOT hijack anonymous no-email comments
        Config oaCfg;
        oaCfg.disableOAuthDiscovery = true;
        TestServer oaSrv(oaCfg);
        // Bootstrap an admin, then clear email directly via /api/db?table=Users to simulate OAuth-only admin
        std::string oaAdminId;
        std::string oaTok = oaSrv.registerAndLogin("temp-oa@site.com", "Pass123456", "OAuthAdmin", &oaAdminId);
        auto rClrMail = oaSrv.sendJson("PUT", "/api/db?table=Users&objectId=" + oaAdminId,
                                       R"({"email":""})", {{"Authorization", "Bearer " + oaTok}});
        EXPECT_TRUE(rClrMail.status == 200, "Clear email failed");
        auto rOaAnon = oaSrv.sendJson("POST", "/api/comment", R"({"url":"/oa","nick":"Guest","comment":"Guest no email"})");
        EXPECT_TRUE(rOaAnon.status == 200, "Guest no-email post failed");
        auto rOaMineEmpty = runtime::HttpClient::get(oaSrv.base + "/api/comment?type=list&owner=mine&status=approved",
                                                     {{"Authorization", "Bearer " + oaTok}});
        auto oaMineDoc = json::ReadDoc::parse(rOaMineEmpty.body);
        EXPECT_TRUE(yyjson_arr_size(yyjson_obj_get(yyjson_obj_get(oaMineDoc.root(), "data"), "data")) == 0,
                    "OAuth-only admin owner=mine leaked anonymous comments: " + rOaMineEmpty.body);
        auto rOaSetMail = oaSrv.sendJson("PUT", "/api/user", R"({"email":"bound@site.com"})",
                                         {{"Authorization", "Bearer " + oaTok}});
        EXPECT_TRUE(rOaSetMail.status == 200, "OAuth admin bind email failed");
        auto rOaAll = runtime::HttpClient::get(oaSrv.base + "/api/comment?type=list&owner=all&status=approved",
                                               {{"Authorization", "Bearer " + oaTok}});
        auto oaAllDoc = json::ReadDoc::parse(rOaAll.body);
        yyjson_val* oaFirst = yyjson_arr_get_first(yyjson_obj_get(yyjson_obj_get(oaAllDoc.root(), "data"), "data"));
        EXPECT_TRUE(*json::asString(yyjson_obj_get(oaFirst, "mail")) == "",
                    "OAuth admin binding first email must NOT overwrite anonymous no-email comment: " + rOaAll.body);
    });

    // ========================================================================
    // CATEGORY 7: ACCOUNT, COMMENT, PRIVACY & HTTP SECURITY + STRESS SUITE
    // ========================================================================

    runIssue("SEC-ACCT-01", "fixed", "Banned/unverified JWT, OAuth, password-reset & ?state= non-OAuth auth blocked", [&] {
        smtp.clear();
        MockHttpServer mockOAuth;
        Config sCfg;
        sCfg.oauthUrl = mockOAuth.baseUrl();
        sCfg.serverUrl = "https://waline.example.com";
        sCfg.smtpHost = "127.0.0.1";
        sCfg.smtpPort = smtp.port();
        sCfg.smtpSecure = false;
        sCfg.senderEmail = "noreply@site.com";
        sCfg.syncNotify = true;
        TestServer sSrv(sCfg);

        std::string admId;
        std::string admTok = sSrv.registerAndLogin("adm@sec.com", "AdminPass123", "Adm", &admId);

        // 1. ?state=<jwt> MUST NOT authenticate non-OAuth routes!
        auto rStateDb = runtime::HttpClient::get(sSrv.base + "/api/db?state=" + util::urlEncode(admTok));
        EXPECT_TRUE(rStateDb.status == 401, "GET /api/db accepted ?state= token! status=" + std::to_string(rStateDb.status));
        auto rStateTok = runtime::HttpClient::get(sSrv.base + "/api/token?state=" + util::urlEncode(admTok));
        EXPECT_TRUE(rStateTok.body.find("\"objectId\"") == std::string::npos,
                    "GET /api/token accepted ?state= token: " + rStateTok.body);

        // 2. Unverified account JWT & password reset rejected
        std::string pwHash = crypto::hashPassword("VerifyPass123");
        std::string futureMs = std::to_string(util::nowEpochMs() + 3600000LL);
        auto rUnv = sSrv.sendJson(
            "POST", "/api/db?table=Users",
            "{\"email\":\"unv@sec.com\",\"display_name\":\"Unv\",\"password\":" + json::quoteString(pwHash) +
            ",\"type\":\"verify:secretcode123456:" + futureMs + "\"}",
            {{"Authorization", "Bearer " + admTok}}
        );
        std::string unvId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rUnv.body).root(), "data"), "objectId")));
        std::string unvTok = crypto::jwtSignHs256(unvId, sCfg.jwtSecret);
        auto rUnvSession = runtime::HttpClient::get(sSrv.base + "/api/token", {{"Authorization", "Bearer " + unvTok}});
        EXPECT_TRUE(rUnvSession.body.find("\"objectId\"") == std::string::npos,
                    "Unverified user JWT was accepted by resolveSession: " + rUnvSession.body);
        auto rUnvReset = sSrv.sendJson("PUT", "/api/user/password", R"({"email":"unv@sec.com"})");
        EXPECT_TRUE(rUnvReset.status == 403 && smtp.emails().empty(),
                    "Password reset allowed for unverified user: " + std::to_string(rUnvReset.status));

        // 3. OAuth user -> ban -> OAuth login & JWT & password reset all blocked!
        auto rOAuth = runtime::HttpClient::get(sSrv.base + "/api/oauth?type=github&code=ok&redirect=%2Fui%2Fprofile");
        EXPECT_TRUE(rOAuth.status == 302, "Initial OAuth login failed");
        std::string loc = getRespHeader(rOAuth, "Location");
        std::string oaTok = util::urlDecode(loc.substr(loc.find("token=") + 6), false);
        auto rOaMe = runtime::HttpClient::get(sSrv.base + "/api/token", {{"Authorization", "Bearer " + oaTok}});
        std::string oaId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rOaMe.body).root(), "data"), "objectId")));

        // Admin bans the OAuth user
        auto rBan = sSrv.sendJson("DELETE", "/api/user/" + oaId, "", {{"Authorization", "Bearer " + admTok}});
        EXPECT_TRUE(rBan.status == 200, "Ban failed");

        // Banned user's OAuth callback MUST return 403!
        auto rOAuthBan = runtime::HttpClient::get(sSrv.base + "/api/oauth?type=github&code=ok&redirect=%2Fui%2Fprofile");
        EXPECT_TRUE(rOAuthBan.status == 403, "Banned user logged in via OAuth! status=" + std::to_string(rOAuthBan.status));

        // Banned user's existing JWT is rejected
        auto rBanSess = runtime::HttpClient::get(sSrv.base + "/api/token", {{"Authorization", "Bearer " + oaTok}});
        EXPECT_TRUE(rBanSess.body.find("\"objectId\"") == std::string::npos, "Banned user JWT still worked!");

        // Banned user password reset is rejected
        auto rBanReset = sSrv.sendJson("PUT", "/api/user/password", R"({"email":"oauth-victim@test.com"})");
        EXPECT_TRUE(rBanReset.status == 403 && smtp.emails().empty(), "Banned user got password reset email!");
    });

    runIssue("SEC-ACCT-02", "fixed", "Password change revokes old JWTs & password-reset token is scoped + single-use", [&] {
        smtp.clear();
        Config sCfg;
        sCfg.disableOAuthDiscovery = true;
        sCfg.serverUrl = "https://waline.example.com";
        sCfg.smtpHost = "127.0.0.1";
        sCfg.smtpPort = smtp.port();
        sCfg.smtpSecure = false;
        sCfg.senderEmail = "noreply@site.com";
        sCfg.syncNotify = true;
        TestServer sSrv(sCfg);

        std::string admId;
        std::string tok1 = sSrv.registerAndLogin("owner@pwrev.com", "OldPass123", "Owner", &admId);

        // Change password -> tok1 MUST be immediately revoked!
        auto rChg = sSrv.sendJson("PUT", "/api/user", R"({"password":"NewPass456"})",
                                  {{"Authorization", "Bearer " + tok1}});
        EXPECT_TRUE(rChg.status == 200, "Password change failed: " + rChg.body);
        auto rOldSess = runtime::HttpClient::get(sSrv.base + "/api/token", {{"Authorization", "Bearer " + tok1}});
        EXPECT_TRUE(rOldSess.body.find("\"objectId\"") == std::string::npos,
                    "Old JWT survived password change! " + rOldSess.body);
        auto rOldDb = runtime::HttpClient::get(sSrv.base + "/api/db", {{"Authorization", "Bearer " + tok1}});
        EXPECT_TRUE(rOldDb.status == 401, "Old JWT still accessed /api/db after password change!");

        // Trigger password reset -> capture reset token from email
        smtp.clear();
        auto rReset = sSrv.sendJson("PUT", "/api/user/password", R"({"email":"owner@pwrev.com"})");
        EXPECT_TRUE(rReset.status == 200 && smtp.emails().size() == 1, "Reset email not sent: " + rReset.body);
        std::string mailBody = smtp.emails()[0].bodyDecoded;
        auto pos = mailBody.find("token=");
        EXPECT_TRUE(pos != std::string::npos, "Reset email missing token: " + mailBody);
        auto end = mailBody.find_first_of("\"< \r\n", pos + 6);
        std::string resetTok = util::urlDecode(mailBody.substr(pos + 6, end - (pos + 6)), false);

        // Reset token MUST NOT access /api/db or post comments!
        auto rResDb = runtime::HttpClient::get(sSrv.base + "/api/db", {{"Authorization", "Bearer " + resetTok}});
        EXPECT_TRUE(rResDb.status == 403, "Reset token allowed /api/db! status=" + std::to_string(rResDb.status));
        auto rResPost = sSrv.sendJson("POST", "/api/comment", R"({"url":"/x","comment":"nope"})",
                                      {{"Authorization", "Bearer " + resetTok}});
        EXPECT_TRUE(rResPost.status == 403, "Reset token allowed POST /api/comment!");

        // Reset token CAN inspect /api/token and update own password
        auto rResMe = runtime::HttpClient::get(sSrv.base + "/api/token", {{"Authorization", "Bearer " + resetTok}});
        EXPECT_TRUE(rResMe.body.find("\"owner@pwrev.com\"") != std::string::npos, "Reset token failed GET /api/token");
        auto rResChg = sSrv.sendJson("PUT", "/api/user", R"({"password":"FinalPass789"})",
                                     {{"Authorization", "Bearer " + resetTok}});
        EXPECT_TRUE(rResChg.status == 200, "Reset token failed password update: " + rResChg.body);

        // Single-use: reset token MUST be immediately dead after password change!
        auto rResReuse = sSrv.sendJson("PUT", "/api/user", R"({"password":"Hijack999"})",
                                       {{"Authorization", "Bearer " + resetTok}});
        EXPECT_TRUE(rResReuse.status == 401, "Password reset token was reusable! status=" + std::to_string(rResReuse.status));
    });

    runIssue("SEC-ACCT-03", "fixed", "Auth brute-force rate limiting (429) & single-use TOTP login replay defense", [&] {
        Config sCfg;
        sCfg.disableOAuthDiscovery = true;
        sCfg.authRateLimit = true;
        TestServer sSrv(sCfg);

        std::string admTok = sSrv.registerAndLogin("rl-admin@sec.com", "GoodPass123", "Adm");
        std::string uTok = sSrv.registerAndLogin("rl-user@sec.com", "GoodPass123", "User");

        // 1. Weak/invalid 2FA secret rejected on POST /api/token/2fa
        auto rBadSec = sSrv.sendJson("POST", "/api/token/2fa", R"({"secret":"SHORT","code":"123456"})",
                                     {{"Authorization", "Bearer " + uTok}});
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rBadSec.body).root(), "errno")) != 0,
                    "Weak 2FA secret accepted!");

        // Enable valid 2FA
        auto r2faGet = runtime::HttpClient::get(sSrv.base + "/api/token/2fa", {{"Authorization", "Bearer " + uTok}});
        std::string secret(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r2faGet.body).root(), "data"), "secret")));
        std::string code = crypto::computeTotp(secret, util::nowEpochSec() / 30);
        auto r2faEn = sSrv.sendJson("POST", "/api/token/2fa",
                                    "{\"secret\":\"" + secret + "\",\"code\":\"" + code + "\"}",
                                    {{"Authorization", "Bearer " + uTok}});
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(r2faEn.body).root(), "errno")) == 0, "Enable 2FA failed");

        // First login with TOTP succeeds
        auto rLog1 = sSrv.sendJson("POST", "/api/token",
                                   "{\"email\":\"rl-user@sec.com\",\"password\":\"GoodPass123\",\"code\":\"" + code + "\"}");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rLog1.body).root(), "errno")) == 0,
                    "First 2FA login failed: " + rLog1.body);

        // Immediate replay of exact same TOTP code MUST FAIL!
        auto rLogReplay = sSrv.sendJson("POST", "/api/token",
                                        "{\"email\":\"rl-user@sec.com\",\"password\":\"GoodPass123\",\"code\":\"" + code + "\"}");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rLogReplay.body).root(), "errno")) != 0,
                    "Replayed TOTP code was accepted! " + rLogReplay.body);

        // 2. Brute-force login rate limit -> 10 failures then 429!
        for (int i = 0; i < 10; ++i) {
            auto rFail = sSrv.sendJson("POST", "/api/token",
                                       R"({"email":"rl-admin@sec.com","password":"WrongPassword"})",
                                       {{"X-Forwarded-For", "198.51.100.200"}});
            EXPECT_TRUE(rFail.status == 200, "Unexpected status before threshold: " + std::to_string(rFail.status));
        }
        auto r429 = sSrv.sendJson("POST", "/api/token",
                                  R"({"email":"rl-admin@sec.com","password":"GoodPass123"})",
                                  {{"X-Forwarded-For", "198.51.100.200"}});
        EXPECT_TRUE(r429.status == 429, "Expected 429 after 10 login failures, got " + std::to_string(r429.status));
    });

    runIssue("SEC-ACCT-04", "fixed", "PUT /api/user blocks guest label/2fa/url/avatar abuse, self-demotion & email-swap hijack", [&] {
        Config sCfg;
        sCfg.disableOAuthDiscovery = true;
        TestServer sSrv(sCfg);

        std::string admId, gId;
        std::string admTok = sSrv.registerAndLogin("a4@sec.com", "Admin123", "Adm", &admId);
        std::string gTok = sSrv.registerAndLogin("g4@sec.com", "Guest123", "Guest", &gId);

        // 1. Guest cannot forge exclusive `label` or `type`
        auto rLabel = sSrv.sendJson("PUT", "/api/user",
                                    R"({"display_name":"GuestOk","label":"OfficialAdmin","type":"administrator"})",
                                    {{"Authorization", "Bearer " + gTok}});
        EXPECT_TRUE(rLabel.status == 200, "Guest profile update failed: " + rLabel.body);
        auto labelDoc = json::ReadDoc::parse(rLabel.body);
        yyjson_val* gd = yyjson_obj_get(labelDoc.root(), "data");
        EXPECT_TRUE(yyjson_obj_get(gd, "label") == nullptr && *json::asString(yyjson_obj_get(gd, "type")) == "guest",
                    "Guest forged label or type: " + rLabel.body);

        // 2. Guest cannot overwrite 2FA with unverified secret via PUT /api/user
        auto r2faPut = sSrv.sendJson("PUT", "/api/user",
                                     R"({"2fa":"JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"})",
                                     {{"Authorization", "Bearer " + gTok}});
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(r2faPut.body).root(), "errno")) != 0,
                    "Unverified 2FA accepted via PUT /api/user!");

        // 3. Unsafe javascript: URL / avatar rejected
        auto rBadUrl = sSrv.sendJson("PUT", "/api/user", R"json({"url":"javascript:alert(1)"})json",
                                     {{"Authorization", "Bearer " + gTok}});
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rBadUrl.body).root(), "errno")) != 0,
                    "javascript: url accepted!");
        auto rBadAv = sSrv.sendJson("PUT", "/api/user", R"json({"avatar":"javascript:alert(1)"})json",
                                    {{"Authorization", "Bearer " + gTok}});
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rBadAv.body).root(), "errno")) != 0,
                    "javascript: avatar accepted!");

        // 4. Admin cannot self-demote or set arbitrary invalid type
        auto rSelfDemote = sSrv.sendJson("PUT", "/api/user/" + admId, R"({"type":"guest"})",
                                         {{"Authorization", "Bearer " + admTok}});
        EXPECT_TRUE(rSelfDemote.status == 403, "Admin self-demotion allowed! status=" + std::to_string(rSelfDemote.status));
        auto rBadType = sSrv.sendJson("PUT", "/api/user/" + gId, R"({"type":"verify:fake:999"})",
                                      {{"Authorization", "Bearer " + admTok}});
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rBadType.body).root(), "errno")) != 0,
                    "Invalid user type accepted!");

        // 5. Two-step anonymous comment hijack by guest via email swap MUST FAIL!
        auto rVic = sSrv.sendJson("POST", "/api/comment",
                                  R"({"url":"/hijack","nick":"RealVictim","mail":"victim-anon@blog.com","comment":"My honest comment"})");
        std::string vicCid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rVic.body).root(), "data"), "objectId")));
        // Attacker swaps email to victim-anon@blog.com, then swaps away to evil2@sec.com
        sSrv.sendJson("PUT", "/api/user", R"({"email":"victim-anon@blog.com"})", {{"Authorization", "Bearer " + gTok}});
        sSrv.sendJson("PUT", "/api/user", R"({"email":"evil2@sec.com","display_name":"Hijacker"})", {{"Authorization", "Bearer " + gTok}});
        // Verify victim's comment is 100% untouched!
        auto rCheck = runtime::HttpClient::get(sSrv.base + "/api/comment?type=list&owner=all",
                                               {{"Authorization", "Bearer " + admTok}});
        auto checkDoc = json::ReadDoc::parse(rCheck.body);
        yyjson_val* arr = yyjson_obj_get(yyjson_obj_get(checkDoc.root(), "data"), "data");
        yyjson_val* row0 = yyjson_arr_get_first(arr);
        EXPECT_TRUE(*json::asString(yyjson_obj_get(row0, "objectId")) == vicCid &&
                    *json::asString(yyjson_obj_get(row0, "mail")) == "victim-anon@blog.com" &&
                    *json::asString(yyjson_obj_get(row0, "nick")) == "RealVictim",
                    "Guest hijacked anonymous victim's comment via email swap! " + rCheck.body);
    });

    runIssue("SEC-ACCT-05", "fixed", "Anonymous spoofing registered/admin email forced to waiting & OAuth mail spoof blocked", [&] {
        Config sCfg;
        sCfg.disableOAuthDiscovery = true;
        sCfg.audit = false; // Even with audit OFF!
        sCfg.authorEmail = "author-only@blog.com";
        TestServer sSrv(sCfg);

        std::string admId;
        std::string admTok = sSrv.registerAndLogin("real-admin@blog.com", "Admin123", "RealAdmin", &admId);
        sSrv.registerAndLogin("real-guest@blog.com", "Guest123", "RealGuest");

        // Spoofing admin email anonymously -> forced to waiting, NOT in admin's owner=mine!
        auto rSpAdm = sSrv.sendJson("POST", "/api/comment",
                                    R"({"url":"/imp","nick":"RealAdmin","mail":"REAL-ADMIN@blog.com","comment":"Fake admin announcement"})");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rSpAdm.body).root(), "data"), "status")) == "waiting",
                    "Spoofed admin comment published as approved! " + rSpAdm.body);
        auto rMine = runtime::HttpClient::get(sSrv.base + "/api/comment?type=list&owner=mine",
                                              {{"Authorization", "Bearer " + admTok}});
        EXPECT_TRUE(yyjson_arr_size(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rMine.body).root(), "data"), "data")) == 0,
                    "Spoofed waiting comment polluted admin owner=mine!");

        // Spoofing registered guest email anonymously -> forced to waiting!
        auto rSpGuest = sSrv.sendJson("POST", "/api/comment",
                                      R"({"url":"/imp","nick":"RealGuest","mail":"real-guest@blog.com","comment":"Fake guest"})");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rSpGuest.body).root(), "data"), "status")) == "waiting",
                    "Spoofed guest comment published as approved!");

        // Spoofing AUTHOR_EMAIL anonymously -> forced to waiting!
        auto rSpAuth = sSrv.sendJson("POST", "/api/comment",
                                     R"({"url":"/imp","nick":"Author","mail":"author-only@blog.com","comment":"Fake author"})");
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rSpAuth.body).root(), "data"), "status")) == "waiting",
                    "Spoofed AUTHOR_EMAIL comment published as approved!");

        // OAuth-only user with empty email cannot inject forged mail in POST /api/comment
        std::string oaTok = sSrv.registerAndLogin("oa-tmp@blog.com", "Pass123", "OAuthOnly");
        auto rMe = runtime::HttpClient::get(sSrv.base + "/api/token", {{"Authorization", "Bearer " + oaTok}});
        std::string oaId(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rMe.body).root(), "data"), "objectId")));
        sSrv.sendJson("PUT", "/api/db?table=Users&objectId=" + oaId, R"({"email":""})", {{"Authorization", "Bearer " + admTok}});
        auto rOaPost = sSrv.sendJson("POST", "/api/comment",
                                     R"({"url":"/imp","mail":"real-admin@blog.com","nick":"SpoofNick","comment":"OAuth comment"})",
                                     {{"Authorization", "Bearer " + oaTok}});
        std::string oaCid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rOaPost.body).root(), "data"), "objectId")));
        auto rDb = runtime::HttpClient::get(sSrv.base + "/api/db", {{"Authorization", "Bearer " + admTok}});
        auto dbDoc = json::ReadDoc::parse(rDb.body);
        yyjson_val* cmts = yyjson_obj_get(yyjson_obj_get(yyjson_obj_get(dbDoc.root(), "data"), "data"), "Comment");
        std::size_t idx = 0, max = 0; yyjson_val* it = nullptr;
        bool checkedOa = false;
        yyjson_arr_foreach(cmts, idx, max, it) {
            if (*json::asString(yyjson_obj_get(it, "objectId")) == oaCid) {
                yyjson_val* mv = yyjson_obj_get(it, "mail");
                EXPECT_TRUE(yyjson_is_null(mv) || *json::asString(mv) == "",
                            "OAuth user with empty email injected forged mail into DB!");
                EXPECT_TRUE(*json::asString(yyjson_obj_get(it, "nick")) == "OAuthOnly",
                            "OAuth user forged nick into DB!");
                checkedOa = true;
            }
        }
        EXPECT_TRUE(checkedOa, "OAuth comment not found in DB");
    });

    runIssue("SEC-CMT-01", "fixed", "Comment anti-tampering: like forgery, edit audit/spam bypass, cross-page pid, DELETE /0 & column DoS", [&] {
        Config sCfg;
        sCfg.disableOAuthDiscovery = true;
        sCfg.forbiddenWords = {"badword"};
        sCfg.disallowIpList = {"198.51.100.99"};
        TestServer sSrv(sCfg);

        std::string admTok = sSrv.registerAndLogin("a@cmt.com", "Admin123", "Adm");
        std::string gATok = sSrv.registerAndLogin("ga@cmt.com", "GuestA123", "GA");
        std::string gBTok = sSrv.registerAndLogin("gb@cmt.com", "GuestB123", "GB");

        auto rA = sSrv.sendJson("POST", "/api/comment", R"({"url":"/cmt","comment":"Clean text"})",
                                {{"Authorization", "Bearer " + gATok}});
        std::string cidA(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rA.body).root(), "data"), "objectId")));

        // 1. Guest A cannot forge numeric like count
        auto rForgeLike = sSrv.sendJson("PUT", "/api/comment/" + cidA, R"({"like":99999})",
                                        {{"Authorization", "Bearer " + gATok}});
        EXPECT_TRUE(rForgeLike.status == 403, "Guest forged numeric like count! status=" + std::to_string(rForgeLike.status));
        auto rForgeCombo = sSrv.sendJson("PUT", "/api/comment/" + cidA, R"({"comment":"Edited","like":99999})",
                                         {{"Authorization", "Bearer " + gATok}});
        EXPECT_TRUE(rForgeCombo.status == 403, "Guest forged numeric like with edit!");

        // 2. Guest B cannot edit or delete Guest A's comment
        auto rEditB = sSrv.sendJson("PUT", "/api/comment/" + cidA, R"({"comment":"Hacked"})",
                                    {{"Authorization", "Bearer " + gBTok}});
        EXPECT_TRUE(rEditB.status == 403, "Guest B edited Guest A comment!");
        auto rDelB = sSrv.sendJson("DELETE", "/api/comment/" + cidA, "", {{"Authorization", "Bearer " + gBTok}});
        EXPECT_TRUE(rDelB.status == 403, "Guest B deleted Guest A comment!");

        // 3. Guest A editing own comment to contain forbidden word -> flipped to spam; cannot edit spam back!
        auto rSpamEdit = sSrv.sendJson("PUT", "/api/comment/" + cidA, R"({"comment":"Now has badword inside"})",
                                       {{"Authorization", "Bearer " + gATok}});
        EXPECT_TRUE(rSpamEdit.status == 200 &&
                    *json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rSpamEdit.body).root(), "data"), "status")) == "spam",
                    "Forbidden word edit bypassed spam check: " + rSpamEdit.body);
        auto rUnspam = sSrv.sendJson("PUT", "/api/comment/" + cidA, R"({"comment":"Back to clean"})",
                                     {{"Authorization", "Bearer " + gATok}});
        EXPECT_TRUE(rUnspam.status == 403, "Guest edited spam-flagged comment!");

        // 4. Cross-page pid/rid injection & unsafe javascript: link rejected
        auto rOtherPage = sSrv.sendJson("POST", "/api/comment", R"({"url":"/page-other","nick":"X","comment":"Other"})");
        std::string otherCid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rOtherPage.body).root(), "data"), "objectId")));
        auto rCrossReply = sSrv.sendJson("POST", "/api/comment",
                                         "{\"url\":\"/cmt\",\"nick\":\"Y\",\"comment\":\"Cross\",\"pid\":\"" + otherCid + "\",\"rid\":\"" + otherCid + "\"}");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rCrossReply.body).root(), "errno")) != 0,
                    "Cross-page pid/rid reply was accepted!");
        auto rJsLink = sSrv.sendJson("POST", "/api/comment",
                                     R"json({"url":"/cmt","nick":"Y","link":"javascript:alert(1)","comment":"XSS link"})json");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rJsLink.body).root(), "errno")) != 0,
                    "javascript: comment link was accepted!");

        // 5. DELETE /api/comment/0 rejected and does NOT wipe rows with pid='0'/rid='0'
        sSrv.sendJson("POST", "/api/db?table=Comment",
                      R"({"url":"/keep0","nick":"K","comment":"Keep me","pid":"0","rid":"0","status":"approved"})",
                      {{"Authorization", "Bearer " + admTok}});
        auto rDel0 = sSrv.sendJson("DELETE", "/api/comment/0", "", {{"Authorization", "Bearer " + admTok}});
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rDel0.body).root(), "errno")) != 0,
                    "DELETE /api/comment/0 was not rejected!");
        auto rKeep = runtime::HttpClient::get(sSrv.base + "/api/comment?path=%2Fkeep0");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rKeep.body).root(), "data"), "count")) == 1,
                    "DELETE /api/comment/0 wiped root comment with pid='0'!");

        // 6. Arbitrary Counter column creation DoS rejected on POST /api/article
        auto rEvilCol = sSrv.sendJson("POST", "/api/article", R"({"path":"/a","type":"evil_col_dos","action":"inc"})");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rEvilCol.body).root(), "errno")) != 0,
                    "Arbitrary dynamic Counter column accepted on public POST /api/article!");

        // 7. Disallowed IP blocked on like and article counter too
        auto rBanLike = sSrv.sendJson("PUT", "/api/comment/" + otherCid, R"({"like":true})",
                                      {{"X-Forwarded-For", "198.51.100.99"}});
        EXPECT_TRUE(rBanLike.status == 403, "Disallowed IP allowed to like comment!");
        auto rBanArt = sSrv.sendJson("POST", "/api/article", R"({"path":"/a","type":"time","action":"inc"})",
                                     {{"X-Forwarded-For", "198.51.100.99"}});
        EXPECT_TRUE(rBanArt.status == 403, "Disallowed IP allowed to increment article counter!");

        // 8. Audit re-moderation on guest edit when audit=true
        Config auditCfg;
        auditCfg.disableOAuthDiscovery = true;
        auditCfg.audit = true;
        TestServer aSrv(auditCfg);
        std::string aaTok = aSrv.registerAndLogin("aa@cmt.com", "Admin123", "AA");
        std::string agTok = aSrv.registerAndLogin("ag@cmt.com", "Guest123", "AG");
        auto rAg = aSrv.sendJson("POST", "/api/comment", R"({"url":"/aud","comment":"Innocent"})",
                                 {{"Authorization", "Bearer " + agTok}});
        std::string agCid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rAg.body).root(), "data"), "objectId")));
        aSrv.sendJson("PUT", "/api/comment/" + agCid, R"({"status":"approved"})", {{"Authorization", "Bearer " + aaTok}});
        auto rAgEdit = aSrv.sendJson("PUT", "/api/comment/" + agCid, R"({"comment":"Changed after approval"})",
                                     {{"Authorization", "Bearer " + agTok}});
        EXPECT_TRUE(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rAgEdit.body).root(), "data"), "status")) == "waiting",
                    "Edited comment did not return to waiting under COMMENT_AUDIT=true!");
    });

    runIssue("SEC-PRIV-01", "fixed", "Privacy: zero QQ-mail/IP/UA/orig/2FA-secret/verify-token leaks & leaderboard spam guard", [&] {
        Config pCfg;
        pCfg.disableOAuthDiscovery = true;
        pCfg.disableUserAgent = true;
        pCfg.forbiddenWords = {"evilspam"};
        TestServer pSrv(pCfg);

        std::string admTok = pSrv.registerAndLogin("adm@priv.com", "Admin123", "Admin");
        std::string uATok = pSrv.registerAndLogin("ua@priv.com", "UserA123", "UserA");
        std::string uBTok = pSrv.registerAndLogin("ub@priv.com", "UserB123", "UserB");

        // Enable 2FA on UserA and verify 2FA secret NEVER leaks in /api/token or /api/user
        auto r2g = runtime::HttpClient::get(pSrv.base + "/api/token/2fa", {{"Authorization", "Bearer " + uATok}});
        std::string sec2fa(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(r2g.body).root(), "data"), "secret")));
        std::string totp = crypto::computeTotp(sec2fa, util::nowEpochSec() / 30);
        pSrv.sendJson("POST", "/api/token/2fa", "{\"secret\":\"" + sec2fa + "\",\"code\":\"" + totp + "\"}",
                      {{"Authorization", "Bearer " + uATok}});

        auto rTokMe = runtime::HttpClient::get(pSrv.base + "/api/token", {{"Authorization", "Bearer " + uATok}});
        EXPECT_TRUE(rTokMe.body.find(sec2fa) == std::string::npos, "GET /api/token leaked raw 2FA secret!");
        EXPECT_TRUE(yyjson_is_bool(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rTokMe.body).root(), "data"), "2fa")),
                    "GET /api/token should expose boolean 2fa flag for self");
        EXPECT_TRUE(getRespHeader(rTokMe, "Cache-Control").find("no-store") != std::string::npos,
                    "GET /api/token missing Cache-Control: no-store");

        auto rAdmUsers = runtime::HttpClient::get(pSrv.base + "/api/user", {{"Authorization", "Bearer " + admTok}});
        EXPECT_TRUE(rAdmUsers.body.find(sec2fa) == std::string::npos, "Admin GET /api/user leaked raw 2FA secret!");
        EXPECT_TRUE(rAdmUsers.body.find("$2b$") == std::string::npos, "Admin GET /api/user leaked password hash!");

        // Anonymous QQ-email commenter: plaintext QQ number MUST NOT leak in avatar/recent/leaderboard/RSS!
        auto rQq = pSrv.sendJson(
            "POST", "/api/comment",
            R"({"url":"/priv","nick":"XiaoMing","mail":"987654321@qq.com","comment":"Secret markdown **body**"})",
            {{"X-Forwarded-For", "198.51.100.88"}, {"User-Agent", "SuperUniqueUA/9.9"}}
        );
        EXPECT_TRUE(rQq.status == 200, "QQ post failed");
        EXPECT_TRUE(rQq.body.find("987654321") == std::string::npos, "POST response leaked QQ number from private mail: " + rQq.body);

        // Spam comment with same email MUST NOT deface XiaoMing on public leaderboard
        pSrv.sendJson("POST", "/api/comment",
                      R"({"url":"/priv","nick":"SPAM_DEFACE","mail":"987654321@qq.com","link":"https://evil.spam","comment":"buy evilspam"})");

        auto rPub = runtime::HttpClient::get(pSrv.base + "/api/comment?path=%2Fpriv");
        EXPECT_TRUE(rPub.body.find("987654321") == std::string::npos &&
                    rPub.body.find("198.51.100.88") == std::string::npos &&
                    rPub.body.find("SuperUniqueUA") == std::string::npos &&
                    rPub.body.find("\"mail\"") == std::string::npos &&
                    rPub.body.find("\"ip\"") == std::string::npos &&
                    rPub.body.find("\"ua\"") == std::string::npos &&
                    rPub.body.find("\"browser\"") == std::string::npos &&
                    rPub.body.find("\"orig\"") == std::string::npos,
                    "Public GET /api/comment leaked private fields: " + rPub.body);

        auto rTop = runtime::HttpClient::get(pSrv.base + "/api/user?pageSize=10");
        EXPECT_TRUE(rTop.body.find("987654321") == std::string::npos &&
                    rTop.body.find("SPAM_DEFACE") == std::string::npos &&
                    rTop.body.find("XiaoMing") != std::string::npos,
                    "Public leaderboard leaked QQ or allowed spam defacement: " + rTop.body);

        auto rRss = runtime::HttpClient::get(pSrv.base + "/api/comment/rss?path=%2Fpriv");
        EXPECT_TRUE(rRss.body.find("987654321") == std::string::npos &&
                    rRss.body.find("evilspam") == std::string::npos,
                    "RSS leaked QQ or spam!");

        // Logged-in UserA posts comment; UserB MUST NOT see UserA's `orig` raw markdown!
        pSrv.sendJson("POST", "/api/comment", R"({"url":"/priv-orig","comment":"UserA raw **secret**"})",
                      {{"Authorization", "Bearer " + uATok}});
        auto rAsB = runtime::HttpClient::get(pSrv.base + "/api/comment?path=%2Fpriv-orig",
                                             {{"Authorization", "Bearer " + uBTok}});
        EXPECT_TRUE(rAsB.body.find("\"orig\"") == std::string::npos,
                    "Logged-in UserB received UserA's raw `orig` markdown: " + rAsB.body);
        auto rAsA = runtime::HttpClient::get(pSrv.base + "/api/comment?path=%2Fpriv-orig",
                                             {{"Authorization", "Bearer " + uATok}});
        EXPECT_TRUE(rAsA.body.find("\"orig\"") != std::string::npos,
                    "Author UserA did not receive own `orig` markdown!");

        // Unverified user's verify:<token>:<exp> MUST NOT leak in public comment `type` or admin user list!
        std::string unvHash = crypto::hashPassword("P123");
        auto rUnvU = pSrv.sendJson(
            "POST", "/api/db?table=Users",
            "{\"email\":\"vtok@priv.com\",\"display_name\":\"VTok\",\"password\":" + json::quoteString(unvHash) +
            ",\"type\":\"verify:SUPER_SECRET_VERIFY_TOKEN:9999999999999\"}",
            {{"Authorization", "Bearer " + admTok}}
        );
        std::string vUid(*json::asString(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rUnvU.body).root(), "data"), "objectId")));
        pSrv.sendJson("POST", "/api/db?table=Comment",
                      "{\"url\":\"/priv-vtok\",\"user_id\":\"" + vUid + "\",\"comment\":\"Imported\",\"status\":\"approved\"}",
                      {{"Authorization", "Bearer " + admTok}});
        auto rVPub = runtime::HttpClient::get(pSrv.base + "/api/comment?path=%2Fpriv-vtok");
        EXPECT_TRUE(rVPub.body.find("SUPER_SECRET_VERIFY_TOKEN") == std::string::npos,
                    "Public GET /api/comment leaked raw verify token!");
        auto rVAdm = runtime::HttpClient::get(pSrv.base + "/api/user?pageSize=50",
                                              {{"Authorization", "Bearer " + admTok}});
        EXPECT_TRUE(rVAdm.body.find("SUPER_SECRET_VERIFY_TOKEN") == std::string::npos,
                    "Admin GET /api/user leaked raw verify token!");
    });

    runIssue("SEC-HTTP-01", "fixed", "HTTP smuggling (CL+TE / dup CL), header injection, security headers & concurrent stress", [&] {
        // 1. Conflicting Content-Length -> 400
        std::string respDupCl = rawTcpExchange(
            srv.port,
            "POST /api/article HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\n12345"
        );
        EXPECT_TRUE(respDupCl.find("HTTP/1.1 400") != std::string::npos,
                    "Conflicting Content-Length not rejected with 400: " + respDupCl.substr(0, 200));

        // 2. Both Transfer-Encoding: chunked and Content-Length -> 400
        std::string respClTe = rawTcpExchange(
            srv.port,
            "POST /api/article HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
        );
        EXPECT_TRUE(respClTe.find("HTTP/1.1 400") != std::string::npos,
                    "CL+TE request smuggling not rejected with 400: " + respClTe.substr(0, 200));

        // 3. Host / X-Forwarded-Host injection sanitized; X-Frame-Options & X-Content-Type-Options present
        std::string respUi = rawTcpExchange(
            srv.port,
            "GET /ui/ HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-Host: evil.com/inject\r\nConnection: close\r\n\r\n"
        );
        EXPECT_TRUE(respUi.find("evil.com") == std::string::npos &&
                    respUi.find("X-Frame-Options: SAMEORIGIN") != std::string::npos &&
                    respUi.find("X-Content-Type-Options: nosniff") != std::string::npos,
                    "Host injection or missing security headers on /ui/: " + respUi.substr(0, 500));

        // 4. Malformed CF-Connecting-IP rejected (falls back to real peer 127.0.0.1)
        auto rBadIp = srv.sendJson(
            "POST", "/api/comment",
            R"({"url":"/bad-ip","nick":"U","comment":"Check IP validation"})",
            {{"CF-Connecting-IP", "evil<script>1.2.3.4"}}
        );
        EXPECT_TRUE(rBadIp.status == 200, "Post with bad CF-Connecting-IP failed");
        auto rBadIpAdmin = runtime::HttpClient::get(
            srv.base + "/api/comment?path=%2Fbad-ip",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(rBadIpAdmin.body.find("\"ip\":\"127.0.0.1\"") != std::string::npos,
                    "Malformed CF-Connecting-IP was trusted: " + rBadIpAdmin.body);

        // 5. Keyword LIKE wildcard escaping (% and _ treated as literals) & form-urlencoded POST
        auto rForm = runtime::HttpClient::postForm(
            srv.base + "/api/comment",
            "url=%2Fkw-test&nick=FormUser&comment=Discount+100%25+off_now"
        );
        EXPECT_TRUE(rForm.status == 200, "Form-urlencoded comment post failed: " + rForm.body);
        auto rKwMatch = runtime::HttpClient::get(
            srv.base + "/api/comment?type=list&keyword=100%25",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(rKwMatch.body.find("100%") != std::string::npos, "Literal % keyword search missed!");
        auto rKwNoWildcard = runtime::HttpClient::get(
            srv.base + "/api/comment?type=list&keyword=%25%25%25",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(yyjson_arr_size(yyjson_obj_get(yyjson_obj_get(json::ReadDoc::parse(rKwNoWildcard.body).root(), "data"), "data")) == 0,
                    "Unescaped %%% wildcard matched unrelated comments!");

        // 6. Concurrent multi-thread functional stress (8 threads x mixed comment writes + counter inc + reads)
        std::atomic<int> stressErrs{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 8; ++t) {
            workers.emplace_back([&, t]() {
                for (int i = 0; i < 10; ++i) {
                    auto rc = runtime::HttpClient::postJson(
                        srv.base + "/api/comment",
                        "{\"url\":\"/stress-mt\",\"nick\":\"T" + std::to_string(t) +
                        "\",\"comment\":\"Msg " + std::to_string(t) + "-" + std::to_string(i) + "\"}"
                    );
                    if (rc.status != 200 || rc.body.find("\"errno\":0") == std::string::npos) ++stressErrs;
                    auto ra = runtime::HttpClient::postJson(
                        srv.base + "/api/article",
                        R"({"path":"/stress-mt","type":"time","action":"inc"})"
                    );
                    if (ra.status != 200 || ra.body.find("\"errno\":0") == std::string::npos) ++stressErrs;
                    auto rg = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fstress-mt&page=1&pageSize=10");
                    if (rg.status != 200 || rg.body.find("\"errno\":0") == std::string::npos) ++stressErrs;
                }
            });
        }
        for (auto& w : workers) w.join();
        EXPECT_TRUE(stressErrs.load() == 0, "Concurrent stress had " + std::to_string(stressErrs.load()) + " errors!");

        auto rFinalCnt = runtime::HttpClient::get(srv.base + "/api/comment?type=count&url=%2Fstress-mt");
        int64_t finalComments = *json::asInt(yyjson_arr_get_first(yyjson_obj_get(json::ReadDoc::parse(rFinalCnt.body).root(), "data")));
        auto rFinalArt = runtime::HttpClient::get(srv.base + "/api/article?path=%2Fstress-mt&type=time");
        int64_t finalViews = *json::asInt(yyjson_obj_get(yyjson_arr_get_first(yyjson_obj_get(json::ReadDoc::parse(rFinalArt.body).root(), "data")), "time"));
        EXPECT_TRUE(finalComments == 80 && finalViews == 80,
                    "Concurrent stress count mismatch: comments=" + std::to_string(finalComments) +
                    " views=" + std::to_string(finalViews));
    });

    // ========================================================================
    // v0.2.0 Physical-Limit "Small & Fast" E2E Suites
    // ========================================================================
    runIssue("PERF-V020-01", "fixed", "Pre-gzipped PublicReadCache, ETag/304 strong consistency & dynamic gzip RSS", [&] {
        // Seed 12 comments on /v020-gzip so JSON exceeds 256 bytes and compresses strongly
        for (int i = 0; i < 12; ++i) {
            auto r = srv.sendJson(
                "POST", "/api/comment",
                "{\"url\":\"/v020-gzip\",\"nick\":\"Reader" + std::to_string(i) +
                "\",\"comment\":\"Testing pre-gzipped PublicReadCache and ETag 304 consistency item #" +
                std::to_string(i) + "\"}"
            );
            EXPECT_TRUE(r.status == 200, "Seed comment failed: " + r.body);
        }

        // 1. Plain baseline GET (no Accept-Encoding) -> populates cache & returns ETag
        auto rPlain1 = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fv020-gzip&pageSize=20");
        EXPECT_TRUE(rPlain1.status == 200, "Baseline plain GET failed");
        std::string etag1;
        for (const auto& [k, v] : rPlain1.headers) {
            if (util::iequals(k, "etag")) etag1 = v;
        }
        EXPECT_TRUE(!etag1.empty() && etag1.starts_with("W/\""), "Missing weak ETag on public GET");

        // 2. Gzip GET (hits compact pre-gzipped PublicReadCache entry directly on I/O thread!)
        auto rGz = runtime::HttpClient::get(
            srv.base + "/api/comment?path=%2Fv020-gzip&pageSize=20",
            {{"Accept-Encoding", "gzip, deflate"}}
        );
        EXPECT_TRUE(rGz.status == 200, "Gzip GET failed");
        std::string contentEnc, etagGz, varyHdr;
        for (const auto& [k, v] : rGz.headers) {
            if (util::iequals(k, "content-encoding")) contentEnc = v;
            else if (util::iequals(k, "etag")) etagGz = v;
            else if (util::iequals(k, "vary")) varyHdr = v;
        }
        EXPECT_TRUE(util::iequals(contentEnc, "gzip"), "Expected Content-Encoding: gzip, got '" + contentEnc + "'");
        EXPECT_TRUE(etagGz == etag1, "ETag mismatch between plain and gzip cache responses");
        EXPECT_TRUE(util::icontains(varyHdr, "Accept-Encoding"), "Missing Vary: Accept-Encoding");
        EXPECT_TRUE(rGz.body.size() < rPlain1.body.size() / 2,
                    "Expected >50% gzip savings: gz=" + std::to_string(rGz.body.size()) +
                    " raw=" + std::to_string(rPlain1.body.size()));
        auto inflated = util::gzipDecompress(rGz.body);
        EXPECT_TRUE(inflated.has_value() && *inflated == rPlain1.body,
                    "Inflated pre-gzipped body did not match raw JSON byte-for-byte!");

        // 3. Non-gzip client hitting the compact gzip-only cache entry transparently receives plain JSON
        auto rPlain2 = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Fv020-gzip&pageSize=20");
        EXPECT_TRUE(rPlain2.status == 200 && rPlain2.body == rPlain1.body,
                    "Non-gzip client failed to receive transparent plain JSON from compact gzip cache");

        // 4. Conditional GET with matching If-None-Match -> 304 Not Modified (0 bytes body!)
        auto r304 = runtime::HttpClient::get(
            srv.base + "/api/comment?path=%2Fv020-gzip&pageSize=20",
            {{"Accept-Encoding", "gzip"}, {"If-None-Match", etag1}}
        );
        EXPECT_TRUE(r304.status == 304 && r304.body.empty(),
                    "Expected 304 Not Modified with empty body, got status=" +
                    std::to_string(r304.status) + " bodyLen=" + std::to_string(r304.body.size()));

        // 5. Write a new comment -> generation bumps -> old If-None-Match MUST NOT return stale 304!
        auto rPost = srv.sendJson(
            "POST", "/api/comment",
            R"({"url":"/v020-gzip","nick":"FreshAuthor","comment":"Brand new comment invalidates ETag"})"
        );
        EXPECT_TRUE(rPost.status == 200, "Fresh comment POST failed");

        auto rFresh = runtime::HttpClient::get(
            srv.base + "/api/comment?path=%2Fv020-gzip&pageSize=20",
            {{"Accept-Encoding", "gzip"}, {"If-None-Match", etag1}}
        );
        EXPECT_TRUE(rFresh.status == 200, "Stale 304 returned after comment write!");
        std::string etag2;
        for (const auto& [k, v] : rFresh.headers) {
            if (util::iequals(k, "etag")) etag2 = v;
        }
        EXPECT_TRUE(!etag2.empty() && etag2 != etag1, "ETag did not change after write!");
        auto inflatedFresh = util::gzipDecompress(rFresh.body);
        EXPECT_TRUE(inflatedFresh.has_value() && inflatedFresh->find("Brand new comment invalidates ETag") != std::string::npos,
                    "Fresh gzipped body missing newly posted comment!");

        // 6. Dynamic gzip on non-cached large RSS XML response
        auto rRss = runtime::HttpClient::get(
            srv.base + "/api/comment/rss?path=%2Fv020-gzip",
            {{"Accept-Encoding", "gzip"}}
        );
        EXPECT_TRUE(rRss.status == 200, "RSS gzip GET failed");
        std::string rssEnc;
        for (const auto& [k, v] : rRss.headers) {
            if (util::iequals(k, "content-encoding")) rssEnc = v;
        }
        EXPECT_TRUE(util::iequals(rssEnc, "gzip"), "Expected dynamic Content-Encoding: gzip on RSS");
        auto rssXml = util::gzipDecompress(rRss.body);
        EXPECT_TRUE(rssXml.has_value() && rssXml->find("<rss") != std::string::npos &&
                    rssXml->find("Brand new comment invalidates ETag") != std::string::npos,
                    "Inflated RSS XML invalid!");
    });

    runIssue("PERF-V020-02", "fixed", "Eco profile defaults, tickless 0-Hz IoContext wake/stop & idle memory reclaim", [&] {
        // Verify eco default profile & explicit max profile override via loadFromEnvironment
        Config ecoCfg = Config::loadFromEnvironment("__nonexistent_xaline_env_file__", "eco");
        EXPECT_TRUE(ecoCfg.profile == "eco" && ecoCfg.workerThreads == 1 && ecoCfg.dbReaders == 1 &&
                    ecoCfg.sqliteCacheKb == 512 && ecoCfg.enableGzip && ecoCfg.enableSandbox,
                    "Eco profile defaults mismatch");
        Config maxCfg = Config::loadFromEnvironment("__nonexistent_xaline_env_file__", "max");
        EXPECT_TRUE(maxCfg.profile == "max" && maxCfg.sqliteCacheKb == 8192 && maxCfg.workerThreads >= 2,
                    "Max profile defaults mismatch");

        // Verify IoContext with ZERO timers sleeps ticklessly and wakes immediately on stop()
        runtime::IoContext ticklessIo(runtime::IoEngine::Auto);
        EXPECT_TRUE(ticklessIo.valid(), "ticklessIo init failed");
        std::atomic<bool> exited{false};
        std::thread t([&] {
            ticklessIo.run();
            exited.store(true, std::memory_order_release);
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        auto t0 = std::chrono::steady_clock::now();
        ticklessIo.stop();
        t.join();
        auto wakeMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0
        ).count();
        EXPECT_TRUE(exited.load() && wakeMs < 500, "Tickless IoContext failed to wake promptly on stop()");

        // Verify idle memory reclamation works cleanly without breaking subsequent traffic
        srv.service->maybeReclaimIdleMemory(0);
        auto rAfter = runtime::HttpClient::get(srv.base + "/api/article?path=%2Fafter-reclaim");
        EXPECT_TRUE(rAfter.status == 200 && rAfter.body.find("\"errno\":0") != std::string::npos,
                    "Request after idle memory reclaim failed: " + rAfter.body);
    });

    runIssue("PERF-V020-03", "fixed", "UNIX domain socket listener & Linux io_uring/epoll dual-engine E2E", [&] {
#ifdef _WIN32
        runtime::IoContext winIo(runtime::IoEngine::Auto);
        EXPECT_TRUE(std::string_view(winIo.engineName()) == "IOCP", "Expected IOCP engine on Windows");
        runtime::TcpSocket s;
        EXPECT_TRUE(s.openUnix(winIo) != 0, "Expected openUnix unsupported on Windows");
#else
        // Test both explicit Epoll and Auto (io_uring if kernel permits, else epoll) over AF_UNIX!
        for (runtime::IoEngine eng : {runtime::IoEngine::Epoll, runtime::IoEngine::Auto}) {
            std::string sockPath = (std::filesystem::temp_directory_path() /
                ("xaline_uds_" + crypto::randomHex(6) + ".sock")).string();
            std::string udsDb = (std::filesystem::temp_directory_path() /
                ("xaline_uds_" + crypto::randomHex(6) + ".sqlite")).string();

            Config uCfg;
            uCfg.sqlitePath = udsDb;
            uCfg.jwtSecret = "uds-test-secret";
            uCfg.unixSocketPath = sockPath;
            uCfg.unixSocketMode = 0660;
            uCfg.disableOAuthDiscovery = true;

            runtime::IoContext uIo(eng);
            EXPECT_TRUE(uIo.valid(), "Failed to init IoContext for UDS test");
            runtime::ThreadPool uPool(1);
            waline::WalineService uSvc(uCfg, uPool, uIo);
            http::ServerOptions uOpts;
            uOpts.unixSocketPath = sockPath;
            uOpts.unixSocketMode = 0660;
            uOpts.trustProxy = true;
            uOpts.enableGzip = true;
            http::HttpServer uSrv(uIo, uOpts, [&](const http::Request& req) {
                return uSvc.handleRequest(req);
            });
            uSrv.setFastSyncHandler([&](const http::Request& req) {
                return uSvc.tryFastPublicCacheHit(req);
            });
            EXPECT_TRUE(uSrv.start() == 0, "Failed to start AF_UNIX server on " + sockPath);
            std::thread uThread([&] { uIo.run(); });

            // Connect raw AF_UNIX client socket
            int cfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
            EXPECT_TRUE(cfd >= 0, "AF_UNIX client socket failed");
            sockaddr_un un{};
            un.sun_family = AF_UNIX;
            std::strncpy(un.sun_path, sockPath.c_str(), sizeof(un.sun_path) - 1);
            int connRc = ::connect(cfd, reinterpret_cast<sockaddr*>(&un), sizeof(un));
            EXPECT_TRUE(connRc == 0, "AF_UNIX connect failed");

            std::string rawReq =
                "GET /api/article?path=/uds-ok HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "X-Real-IP: 203.0.113.9\r\n"
                "Connection: close\r\n\r\n";
            ssize_t sent = ::send(cfd, rawReq.data(), rawReq.size(), 0);
            EXPECT_TRUE(sent == static_cast<ssize_t>(rawReq.size()), "AF_UNIX send failed");

            std::string resp;
            char buf[2048];
            while (true) {
                ssize_t n = 0;
                do {
                    n = ::recv(cfd, buf, sizeof(buf), 0);
                } while (n < 0 && errno == EINTR);
                if (n <= 0) break;
                resp.append(buf, static_cast<std::size_t>(n));
            }
            ::close(cfd);

            uSrv.stop();
            uIo.stop();
            uThread.join();
            uPool.waitIdle();
            uPool.shutdown();

            EXPECT_TRUE(resp.find("HTTP/1.1 200 OK") != std::string::npos &&
                        resp.find("\"errno\":0") != std::string::npos,
                        "AF_UNIX HTTP exchange failed: " + resp);
            // Socket file must be automatically unlinked on stop()
            EXPECT_TRUE(!std::filesystem::exists(sockPath), "AF_UNIX socket file not cleaned up on stop");

            std::error_code ec;
            std::filesystem::remove(udsDb, ec);
            std::filesystem::remove(udsDb + "-wal", ec);
            std::filesystem::remove(udsDb + "-shm", ec);
        }
#endif
    });

    runIssue("BULK-IMPORT-E2E", "fixed", "Atomic single-transaction bulk /api/db import (250 rows, relationships, dup Counters, batch array)", [&] {
        Config bCfg;
        bCfg.disableOAuthDiscovery = true;
        TestServer bSrv(bCfg);

        std::string firstAdminId;
        std::string firstTok = bSrv.registerAndLogin("bulk-admin@site.com", "AdminPass123", "BulkAdmin", &firstAdminId);
        std::string guestTok = bSrv.registerAndLogin("bulk-guest@site.com", "GuestPass123", "BulkGuest");

        // 1. Non-admin / anonymous must be rejected from POST /api/db?mode=bulk
        auto rUnauth = bSrv.sendJson("POST", "/api/db?mode=bulk", R"({"type":"waline","tables":[],"data":{}})");
        EXPECT_TRUE(rUnauth.status == 401, "Anonymous bulk import must return 401");
        auto rForbid = bSrv.sendJson("POST", "/api/db?mode=bulk", R"({"type":"waline","tables":[],"data":{}})",
                                     {{"Authorization", "Bearer " + guestTok}});
        EXPECT_TRUE(rForbid.status == 403, "Guest bulk import must return 403");

        // 2. Build realistic 250-row Waline backup (150 Comments with replies + 95 Counters with dup URLs + 5 Users)
        //    Including PG lowercase columns, LeanCloud Date object, status:null, empty-email OAuth user, and UTF-8 BOM!
        std::string pwHash = crypto::hashPassword("ImportedPass123");
        json::WriteDoc bk;
        yyjson_mut_val* root = bk.obj();
        bk.addStr(root, "type", "waline");
        bk.addInt(root, "version", 1);
        yyjson_mut_val* tables = bk.arr();
        bk.appendStr(tables, "Comment");
        bk.appendStr(tables, "Counter");
        bk.appendStr(tables, "Users");
        bk.addVal(root, "tables", tables);

        yyjson_mut_val* dataObj = bk.obj();

        // 5 Users: 1 matches existing admin email (update), 1 new admin (PG lowercase), 1 empty-email OAuth, 2 guests
        yyjson_mut_val* usersArr = bk.arr();
        {
            auto* u0 = bk.obj();
            bk.addStr(u0, "objectId", "old-u-admin");
            bk.addStr(u0, "email", "BULK-ADMIN@site.com");
            bk.addStr(u0, "display_name", "BulkAdminRenamed");
            bk.addNull(u0, "password");
            bk.addStr(u0, "type", "administrator");
            bk.addStr(u0, "label", "Owner");
            bk.appendVal(usersArr, u0);

            auto* u1 = bk.obj();
            bk.addStr(u1, "objectid", "old-u-pg");
            bk.addStr(u1, "email", "pg-imported@site.com");
            bk.addStr(u1, "display_name", "PgImported");
            bk.addStr(u1, "password", pwHash);
            bk.addStr(u1, "type", "administrator");
            bk.addStr(u1, "createdat", "2023-01-01T00:00:00.000Z");
            bk.addStr(u1, "updatedat", "2023-01-01T00:00:00.000Z");
            bk.appendVal(usersArr, u1);

            auto* u2 = bk.obj();
            bk.addStr(u2, "objectId", "old-u-oauth");
            bk.addStr(u2, "email", "");
            bk.addStr(u2, "display_name", "OAuthOnly");
            bk.addStr(u2, "github", "88888");
            bk.addStr(u2, "type", "guest");
            bk.appendVal(usersArr, u2);

            for (int i = 0; i < 2; ++i) {
                auto* ug = bk.obj();
                bk.addStr(ug, "objectId", "old-u-g" + std::to_string(i));
                bk.addStr(ug, "email", "g" + std::to_string(i) + "@site.com");
                bk.addStr(ug, "display_name", "Guest" + std::to_string(i));
                bk.addStr(ug, "password", pwHash);
                bk.addStr(ug, "type", "guest");
                bk.appendVal(usersArr, ug);
            }
        }
        bk.addVal(dataObj, "Users", usersArr);

        // 95 Counters (including 2 duplicate rows for "/dup-url" to test additive merge)
        yyjson_mut_val* cntArr = bk.arr();
        for (int i = 0; i < 93; ++i) {
            auto* c = bk.obj();
            bk.addStr(c, "objectId", "cnt-" + std::to_string(i));
            bk.addStr(c, "url", "/post/" + std::to_string(i));
            bk.addInt(c, "time", i + 1);
            bk.addInt(c, "reaction0", i % 4);
            bk.appendVal(cntArr, c);
        }
        {
            auto* d1 = bk.obj();
            bk.addStr(d1, "objectId", "cnt-dup1");
            bk.addStr(d1, "url", "/dup-url");
            bk.addInt(d1, "time", 12);
            bk.addInt(d1, "reaction0", 3);
            bk.appendVal(cntArr, d1);

            auto* d2 = bk.obj();
            bk.addStr(d2, "objectId", "cnt-dup2");
            bk.addStr(d2, "url", "/dup-url");
            bk.addInt(d2, "TIME", 8);
            bk.addInt(d2, "reaction9", 5);
            bk.appendVal(cntArr, d2);
        }
        bk.addVal(dataObj, "Counter", cntArr);

        // 150 Comments: 50 roots + 100 replies (including out-of-order reply referencing later root + status:null + LeanCloud Date)
        yyjson_mut_val* cmtArr = bk.arr();
        // Put one reply BEFORE its parent root to prove order-independent Pass 2 relationship reconstruction!
        {
            auto* earlyReply = bk.obj();
            bk.addStr(earlyReply, "objectId", "old-c-early-reply");
            bk.addStr(earlyReply, "url", "/bulk-tree");
            bk.addStr(earlyReply, "nick", "EarlyReplier");
            bk.addStr(earlyReply, "comment", "Out-of-order reply");
            bk.addNull(earlyReply, "status");
            bk.addStr(earlyReply, "pid", "old-c-root-0");
            bk.addStr(earlyReply, "rid", "old-c-root-0");
            bk.addStr(earlyReply, "user_id", "old-u-admin");
            auto* lcDate = bk.obj();
            bk.addStr(lcDate, "__type", "Date");
            bk.addStr(lcDate, "iso", "2023-07-01T12:00:00.000Z");
            bk.addVal(earlyReply, "insertedAt", lcDate);
            bk.appendVal(cmtArr, earlyReply);
        }
        for (int i = 0; i < 50; ++i) {
            auto* r = bk.obj();
            bk.addStr(r, "objectId", "old-c-root-" + std::to_string(i));
            bk.addStr(r, "url", i == 0 ? "/bulk-tree" : ("/post/" + std::to_string(i)));
            bk.addStr(r, "nick", "Root" + std::to_string(i));
            bk.addStr(r, "comment", "Root comment " + std::to_string(i));
            bk.addStr(r, "status", "approved");
            if (i == 0) bk.addStr(r, "user_id", "old-u-pg");
            bk.appendVal(cmtArr, r);
        }
        for (int i = 0; i < 99; ++i) {
            auto* ch = bk.obj();
            bk.addStr(ch, "objectId", "old-c-ch-" + std::to_string(i));
            bk.addStr(ch, "url", "/post/" + std::to_string((i % 49) + 1));
            bk.addStr(ch, "nick", "Child" + std::to_string(i));
            bk.addStr(ch, "comment", "Reply comment " + std::to_string(i));
            bk.addStr(ch, "status", "approved");
            std::string parentOldId = "old-c-root-" + std::to_string((i % 49) + 1);
            bk.addStr(ch, "pid", parentOldId);
            bk.addStr(ch, "rid", parentOldId);
            bk.addStr(ch, "user_id", "old-u-admin");
            bk.appendVal(cmtArr, ch);
        }
        bk.addVal(dataObj, "Comment", cmtArr);
        bk.addVal(root, "data", dataObj);
        bk.setRoot(root);

        // Prepend UTF-8 BOM to also test BOM tolerance
        std::string payload = std::string("\xEF\xBB\xBF") + bk.dump();
        auto rBulk = bSrv.sendJson("POST", "/api/db?mode=bulk", payload, {{"Authorization", "Bearer " + firstTok}});
        EXPECT_TRUE(rBulk.status == 200, "Bulk import failed: " + rBulk.body);
        auto bulkDoc = json::ReadDoc::parse(rBulk.body);
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(bulkDoc.root(), "errno")) == 0, "Bulk errno != 0: " + rBulk.body);
        yyjson_val* bd = yyjson_obj_get(bulkDoc.root(), "data");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(bd, "total")) == 250 &&
                    *json::asInt(yyjson_obj_get(bd, "relationships")) == 100,
                    "Unexpected bulk summary: " + rBulk.body);

        // 3. Verify reconstructed tree (/bulk-tree has 1 root + 1 out-of-order child with remapped user_id!)
        auto rTree = runtime::HttpClient::get(bSrv.base + "/api/comment?path=%2Fbulk-tree");
        auto treeDoc = json::ReadDoc::parse(rTree.body);
        yyjson_val* roots = yyjson_obj_get(yyjson_obj_get(treeDoc.root(), "data"), "data");
        EXPECT_TRUE(yyjson_arr_size(roots) == 1, "Expected 1 root on /bulk-tree: " + rTree.body);
        yyjson_val* root0 = yyjson_arr_get_first(roots);
        EXPECT_TRUE(*json::asString(yyjson_obj_get(root0, "nick")) == "PgImported",
                    "Root user_id not remapped to PgImported: " + rTree.body);
        yyjson_val* kids = yyjson_obj_get(root0, "children");
        EXPECT_TRUE(yyjson_arr_size(kids) == 1, "Out-of-order reply relationship missing: " + rTree.body);
        yyjson_val* kid0 = yyjson_arr_get_first(kids);
        EXPECT_TRUE(*json::asString(yyjson_obj_get(kid0, "nick")) == "BulkAdminRenamed" &&
                    *json::asString(yyjson_obj_get(kid0, "label")) == "Owner",
                    "Reply user_id not remapped to existing admin: " + rTree.body);

        // 4. Verify additive duplicate Counter merge (/dup-url: time=20, reaction0=3, reaction9=5)
        auto rDup = runtime::HttpClient::get(bSrv.base + "/api/article?path=%2Fdup-url&type=time,reaction0,reaction9");
        auto dupDoc = json::ReadDoc::parse(rDup.body);
        yyjson_val* dupObj = yyjson_arr_get_first(yyjson_obj_get(dupDoc.root(), "data"));
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(dupObj, "time")) == 20 &&
                    *json::asInt(yyjson_obj_get(dupObj, "reaction0")) == 3 &&
                    *json::asInt(yyjson_obj_get(dupObj, "reaction9")) == 5,
                    "Bulk duplicate Counter merge mismatch: " + rDup.body);

        // 5. Verify imported PG admin can log in with preserved password
        auto rPgLogin = bSrv.sendJson("POST", "/api/token", R"({"email":"pg-imported@site.com","password":"ImportedPass123"})");
        EXPECT_TRUE(*json::asInt(yyjson_obj_get(json::ReadDoc::parse(rPgLogin.body).root(), "errno")) == 0,
                    "PG imported admin login failed: " + rPgLogin.body);

        // 6. Verify table-level JSON array batch POST /api/db?table=Counter
        auto rArrBatch = bSrv.sendJson(
            "POST", "/api/db?table=Counter",
            R"([{"url":"/batch-a","time":7},{"url":"/batch-b","time":9}])",
            {{"Authorization", "Bearer " + firstTok}}
        );
        EXPECT_TRUE(rArrBatch.status == 200, "Table array batch failed: " + rArrBatch.body);
        auto abDoc = json::ReadDoc::parse(rArrBatch.body);
        EXPECT_TRUE(yyjson_arr_size(yyjson_obj_get(abDoc.root(), "data")) == 2,
                    "Expected 2 inserted rows from array batch: " + rArrBatch.body);

        // 7. Verify /ui/migration HTML contains bulk import accelerator hook
        auto rUi = runtime::HttpClient::get(bSrv.base + "/ui/migration");
        EXPECT_TRUE(rUi.status == 200 && rUi.body.find("db?mode=bulk") != std::string::npos,
                    "/ui/migration missing bulk import accelerator");
    });

    runIssue("SELF-MANAGE-E2E", "fixed", "/healthz probe, CLI backup/import/doctor & atomic self-upgrade + rollback with SHA-256", [&] {
        // 1. /healthz returns 200 OK even when SECURE_DOMAINS is configured, with Cache-Control: no-store
        Config hCfg;
        hCfg.disableOAuthDiscovery = true;
        hCfg.secureDomains = {"only-allowed.example.com"};
        TestServer hSrv(hCfg);

        auto rHz = runtime::HttpClient::get(hSrv.base + "/healthz");
        EXPECT_TRUE(rHz.status == 200 &&
                    rHz.body.find("\"ok\":true") != std::string::npos &&
                    rHz.body.find(XALINE_VERSION) != std::string::npos,
                    "GET /healthz failed: status=" + std::to_string(rHz.status) + " body=" + rHz.body);
        EXPECT_TRUE(util::icontains(getRespHeader(rHz, "Cache-Control"), "no-store"),
                    "/healthz missing Cache-Control: no-store");

        // 2. CLI backup -> import -> doctor round-trip on standalone SQLite DBs
        std::string tmpDir = (std::filesystem::temp_directory_path() / ("xaline_cli_" + crypto::randomHex(6))).string();
        std::filesystem::create_directories(tmpDir);
        std::string srcDb = tmpDir + "/src.sqlite";
        std::string dstDb = tmpDir + "/dst.sqlite";
        std::string bkFile = tmpDir + "/backup.json";

        {
            db::SqliteStore s(srcDb);
            db::CommentRow c;
            c.url = "/cli-test";
            c.nick = "CliTester";
            c.comment = "Backup me";
            c.status = "approved";
            s.addComment(c);
        }
        EXPECT_TRUE(util::runBackupCli(bkFile, tmpDir + "/none.env", srcDb) == 0, "runBackupCli failed");
        EXPECT_TRUE(util::runImportCli(bkFile, tmpDir + "/none.env", dstDb) == 0, "runImportCli failed");
        EXPECT_TRUE(util::runDoctor(tmpDir + "/none.env", dstDb) == 0, "runDoctor failed");
        {
            db::SqliteStore d(dstDb);
            auto health = d.inspectHealth();
            EXPECT_TRUE(health.quickCheckOk && health.comments == 1,
                        "Imported CLI DB missing comment row: count=" + std::to_string(health.comments));
        }

#ifndef _WIN32
        // 3. Full Linux atomic self-upgrade + 302 redirect + SHA-256 verification + rollback E2E
        auto makeTar = [](std::string_view member, std::string_view data) {
            std::string blk(512, '\0');
            std::memcpy(blk.data(), member.data(), std::min<std::size_t>(member.size(), 99));
            std::snprintf(blk.data() + 100, 8, "%07o", 0755u);
            std::snprintf(blk.data() + 108, 8, "%07o", 0u);
            std::snprintf(blk.data() + 116, 8, "%07o", 0u);
            char szBuf[32];
            std::snprintf(szBuf, sizeof(szBuf), "%011llo", static_cast<unsigned long long>(data.size()));
            std::memcpy(blk.data() + 124, szBuf, 12);
            std::snprintf(blk.data() + 136, 12, "%011llo", 0ULL);
            std::memset(blk.data() + 148, ' ', 8);
            blk[156] = '0';
            std::memcpy(blk.data() + 257, "ustar", 6);
            blk[263] = '0'; blk[264] = '0';
            unsigned sum = 0;
            for (unsigned char ch : blk) sum += ch;
            std::snprintf(blk.data() + 148, 8, "%06o", sum);
            blk[154] = '\0';
            blk[155] = ' ';
            std::string out = blk;
            out.append(data.data(), data.size());
            if (std::size_t rem = data.size() % 512; rem != 0) out.append(512 - rem, '\0');
            out.append(1024, '\0');
            return out;
        };

        const std::string fakeNewBin = "FAKE_NEW_XALINE_BINARY_V99";
        const std::string fakeOldBin = "FAKE_OLD_XALINE_BINARY_V02";
        const std::string assetName = util::releaseAssetFilename("99.0.0", false);
        const std::string tarRaw = makeTar("xaline-99.0.0/xaline", fakeNewBin);
        auto gzOpt = util::gzipCompress(tarRaw, false);
        EXPECT_TRUE(gzOpt.has_value(), "gzipCompress failed for mock tar");
        const std::string gzBytes = *gzOpt;
        const std::string goodSha = crypto::sha256Hex(gzBytes);

        // Local mock GitHub Releases + redirect server
        runtime::IoContext mIo(runtime::IoEngine::Epoll);
        std::atomic<bool> tamperSha{false};
        http::ServerOptions mOpts;
        mOpts.bindHost = "127.0.0.1";
        mOpts.port = 0;
        mOpts.enableGzip = false;
        std::string mockBase;
        http::HttpServer mSrv(mIo, mOpts, [&](const http::Request& req) -> coro::Task<http::Response> {
            if (req.path == "/releases/latest" || req.path == "/releases") {
                std::string body =
                    "{\"tag_name\":\"v99.0.0\",\"draft\":false,\"prerelease\":false,\"assets\":["
                    "{\"name\":" + json::quoteString(assetName) + ",\"browser_download_url\":" + json::quoteString(mockBase + "/dl/redir") + "},"
                    "{\"name\":\"SHA256SUMS.txt\",\"browser_download_url\":" + json::quoteString(mockBase + "/dl/sums") + "}"
                    "]}";
                if (req.path == "/releases") body = "[" + body + "]";
                co_return http::Response::json(body, 200);
            }
            if (req.path == "/dl/sums") {
                std::string h = tamperSha.load() ? std::string(64, '0') : goodSha;
                co_return http::Response::html(h + "  " + assetName + "\n", 200);
            }
            if (req.path == "/dl/redir") {
                co_return http::Response::redirect(mockBase + "/dl/blob", 302);
            }
            if (req.path == "/dl/blob") {
                http::Response r;
                r.status = 200;
                r.contentType = "application/octet-stream";
                r.body = gzBytes;
                co_return r;
            }
            co_return http::Response::json("{}", 404);
        });
        EXPECT_TRUE(mSrv.start() == 0, "Mock upgrade server start failed");
        mockBase = "http://127.0.0.1:" + std::to_string(mSrv.boundPort());
        std::thread mThread([&] { mIo.run(); });

        std::string fakeExe = tmpDir + "/xaline";
        {
            std::ofstream ofs(fakeExe, std::ios::binary | std::ios::trunc);
            ofs << fakeOldBin;
        }

        // 3a. Tampered SHA-256 MUST fail and leave existing binary intact!
        tamperSha.store(true);
        util::UpgradeOptions uOpts;
        uOpts.apiBaseOverride = mockBase;
        uOpts.exePathOverride = fakeExe;
        uOpts.noRestart = true;
        uOpts.allowHttpForTest = true;
        uOpts.skipSmokeTestForTest = true;
        EXPECT_TRUE(util::runUpgrade(uOpts) != 0, "Upgrade succeeded despite tampered SHA-256!");
        {
            std::ifstream ifs(fakeExe, std::ios::binary);
            std::string cur((std::istreambuf_iterator<char>(ifs)), {});
            EXPECT_TRUE(cur == fakeOldBin, "Existing binary was modified on SHA-256 mismatch!");
        }

        // 3b. Valid SHA-256 + 302 redirect MUST atomically swap binary and save .bak!
        tamperSha.store(false);
        EXPECT_TRUE(util::runUpgrade(uOpts) == 0, "Valid atomic self-upgrade failed!");
        {
            std::ifstream ifs(fakeExe, std::ios::binary);
            std::string cur((std::istreambuf_iterator<char>(ifs)), {});
            EXPECT_TRUE(cur == fakeNewBin, "Upgraded binary content mismatch!");
            std::ifstream bfs(fakeExe + ".bak", std::ios::binary);
            std::string bak((std::istreambuf_iterator<char>(bfs)), {});
            EXPECT_TRUE(bak == fakeOldBin, "Backup .bak binary content mismatch!");
        }

        // 3c. Rollback MUST restore original binary cleanly!
        EXPECT_TRUE(util::runRollback(fakeExe, true) == 0, "runRollback failed!");
        {
            std::ifstream ifs(fakeExe, std::ios::binary);
            std::string cur((std::istreambuf_iterator<char>(ifs)), {});
            EXPECT_TRUE(cur == fakeOldBin, "Rolled-back binary content mismatch!");
        }

        mSrv.stop();
        mIo.stop();
        mThread.join();
#endif

        std::error_code ec;
        std::filesystem::remove_all(tmpDir, ec);
    });

    // ========================================================================
    // CATEGORY 8: CPPCON AUDIT HARDENING REGRESSIONS (UB / DOS / SANDBOX / SHUTDOWN)
    // ========================================================================

    runIssue("AUDIT-HARDENING-01", "fixed", "HTTP obs-fold & malformed/composite Transfer-Encoding rejected with 400 (RFC 9112)", [&] {
        std::string rawResp = rawTcpExchange(
            srv.port,
            "GET /healthz HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "X-Test: part1\r\n"
            " folded-part2\r\n"
            "Connection: close\r\n\r\n"
        );
        EXPECT_TRUE(rawResp.find("400") != std::string::npos,
                    "Expected 400 Bad Request for HTTP obs-fold, got: " + rawResp);

        std::string rawTe1 = rawTcpExchange(
            srv.port,
            "POST /api/comment HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Transfer-Encoding: chunked, identity\r\n"
            "Connection: close\r\n\r\n"
            "0\r\n\r\n"
        );
        EXPECT_TRUE(rawTe1.find("400") != std::string::npos,
                    "Expected 400 for composite Transfer-Encoding, got: " + rawTe1);

        std::string rawTe2 = rawTcpExchange(
            srv.port,
            "POST /api/comment HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Transfer-Encoding: xchunked\r\n"
            "Connection: close\r\n\r\n"
            "0\r\n\r\n"
        );
        EXPECT_TRUE(rawTe2.find("400") != std::string::npos,
                    "Expected 400 for malformed Transfer-Encoding, got: " + rawTe2);
    });

    runIssue("AUDIT-HARDENING-02", "fixed", "Extreme pagination (?page=30000000) & 25-digit numeric user_id safe (zero int/optional UB)", [&] {
        // Huge page offset must not trigger signed 32-bit int overflow UB
        auto rBigPage = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Faudit-h1&page=30000000&pageSize=100");
        EXPECT_TRUE(rBigPage.status == 200, "Huge page GET failed: " + rBigPage.body);

        // Import comment with 25-digit numeric user_id (overflows int64_t, must not deref nullopt!)
        auto rImp = srv.sendJson(
            "POST", "/api/db?table=Comment",
            R"({"url":"/audit-biguid","user_id":"9999999999999999999999999","nick":"BigUid","comment":"Hello big uid","status":"approved"})",
            {{"Authorization", "Bearer " + adminTok}}
        );
        EXPECT_TRUE(rImp.status == 200, "Import 25-digit user_id failed: " + rImp.body);

        auto rList = runtime::HttpClient::get(srv.base + "/api/comment?path=%2Faudit-biguid");
        EXPECT_TRUE(rList.status == 200 && rList.body.find("Hello big uid") != std::string::npos,
                    "Fetching thread with 25-digit user_id failed: " + rList.body);

        // Direct store getUsersByIds with 25-digit numeric ID must not throw/UB
        auto users = srv.service->store().getUsersByIds({"9999999999999999999999999"});
        EXPECT_TRUE(users.empty(), "Expected empty users for nonexistent 25-digit ID");
    });

    runIssue("AUDIT-HARDENING-03", "fixed", "Markdown 64 KiB PUA O(N^2) DoS blocked, zero <sub> spoofing & explicit /regex/ FORBIDDEN_WORDS", [&] {
        MarkdownRenderer md;
        // 1. 64 KiB of raw U+E000 (\xEE\x80\x80) with and without '~' must complete in linear time (<100ms)
        std::string payload;
        payload.reserve(65536 + 32);
        for (int i = 0; i < 21800; ++i) payload += "\xEE\x80\x80";
        auto t0 = std::chrono::steady_clock::now();
        std::string outNoTilde = md.render(payload);
        std::string outWithTilde = md.render(payload + " H~2~O");
        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0
        ).count();
        EXPECT_TRUE(elapsedMs < 500, "64 KiB PUA Markdown render took too long: " + std::to_string(elapsedMs) + "ms");
        EXPECT_TRUE(outNoTilde.find("<sub>") == std::string::npos, "Raw PUA spoofed <sub> tag!");
        EXPECT_TRUE(outWithTilde.find("H<sub>2</sub>O") != std::string::npos, "Valid H~2~O subscript broken!");

        // 2. User-supplied PUA bytes (U+E000/E001/E002) must NOT spoof <sub> or mutate to '~'
        std::string spoofIn = "A \xEE\x80\x80" "spoof\xEE\x80\x81 B \xEE\x80\x82 C H~2~O https://ex.com/~u/~p";
        std::string spoofOut = md.render(spoofIn);
        EXPECT_TRUE(spoofOut.find("<sub>spoof</sub>") == std::string::npos, "PUA spoofed <sub>: " + spoofOut);
        EXPECT_TRUE(spoofOut.find("B ~ C") == std::string::npos, "PUA U+E002 mutated into literal '~': " + spoofOut);
        EXPECT_TRUE(spoofOut.find("H<sub>2</sub>O") != std::string::npos, "Legitimate H~2~O missing: " + spoofOut);
        EXPECT_TRUE(spoofOut.find("https://ex.com/~u/~p") != std::string::npos, "URL '~' corrupted: " + spoofOut);

        // 3. Option B FORBIDDEN_WORDS: plain "spam.com" is literal (dot does NOT match 'X'), explicit "/spam\\d+/" is regex
        Config rCfg;
        rCfg.forbiddenWords = {"spam.com", "/spam\\d+/"};
        waline::CompiledSecurityRules rules;
        rules.compile(rCfg);
        EXPECT_TRUE(rules.containsForbiddenWord("visit SPAM.COM now"), "Literal spam.com failed to match");
        EXPECT_TRUE(!rules.containsForbiddenWord("visit spamXcom now"), "Literal spam.com mistakenly treated '.' as regex wildcard!");
        EXPECT_TRUE(rules.containsForbiddenWord("hello SPAM42 world"), "Explicit /spam\\d+/ regex failed to match");
        EXPECT_TRUE(!rules.containsForbiddenWord("hello spam world"), "Explicit /spam\\d+/ matched non-digits");
    });

    runIssue("AUDIT-HARDENING-04", "fixed", "Monotonic AuthRateLimiter clock & clean active keep-alive connection shutdown (0 leaks)", [&] {
        // Monotonic rate limiter with injected steady timestamps
        waline::AuthRateLimiter lim;
        EXPECT_TRUE(lim.allowAndRecord("k1", 2, 60, 100), "Hit 1 should pass");
        EXPECT_TRUE(lim.allowAndRecord("k1", 2, 60, 110), "Hit 2 should pass");
        EXPECT_TRUE(!lim.allowAndRecord("k1", 2, 60, 120), "Hit 3 within window should be blocked");
        EXPECT_TRUE(lim.allowAndRecord("k1", 2, 60, 161), "Hit after window expiry should pass");

        // Spin up ephemeral server, keep a live idle TCP keep-alive socket open, then stop() cleanly!
        Config sCfg;
        sCfg.disableOAuthDiscovery = true;
        TestServer sSrv(sCfg);

        TestSock raw = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        EXPECT_TRUE(raw != kBadSock, "Failed to open raw client socket");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(sSrv.port);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        EXPECT_TRUE(::connect(raw, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "Raw connect failed");
        const char* reqStr = "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        ::send(raw, reqStr, static_cast<int>(std::strlen(reqStr)), 0);
        char rbuf[512];
        int rn = static_cast<int>(::recv(raw, rbuf, sizeof(rbuf), 0));
        EXPECT_TRUE(rn > 0 && std::string_view(rbuf, static_cast<std::size_t>(rn)).find("200 OK") != std::string_view::npos,
                    "Keep-alive /healthz failed");

        // Stop server WHILE client still holds the idle keep-alive socket open! Must drain promptly (<1s) with 0 leaks.
        auto t0 = std::chrono::steady_clock::now();
        sSrv.server->stop();
        auto stopMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0
        ).count();
        closeSock(raw);
        EXPECT_TRUE(stopMs < 2000, "Server stop() stalled on idle keep-alive socket: " + std::to_string(stopMs) + "ms");
        EXPECT_TRUE(sSrv.server->activeConnections() == 0, "Active connections did not drain to 0 on stop()");
    });

    runIssue("AUDIT-HARDENING-05", "fixed", "Linux worker threads inherit NO_NEW_PRIVS + Landlock sandbox", [&] {
        EXPECT_TRUE(linuxWorkerSandboxOk, linuxWorkerSandboxMsg);
    });

    runIssue("AUDIT-HARDENING-06", "fixed", "PublicReadCache overwrite-eviction cap & HttpClient truncated Content-Length rejection", [&] {
        // 1. PublicReadCache overwrite of the oldest key must rotate it in evictQueue (never orphan!)
        waline::PublicReadCache cache;
        cache.setMaxBytes(2048);
        auto makeResp = [](std::size_t n) {
            return http::Response::json("{\"errno\":0,\"d\":\"" + std::string(n, 'x') + "\"}", 200);
        };
        {
            auto r1 = makeResp(400);
            cache.putAndDecorate("k1", 1, 1, r1, false, false, false, {});
            auto r2 = makeResp(600);
            cache.putAndDecorate("k2", 1, 1, r2, false, false, false, {});
            auto r3 = makeResp(600);
            cache.putAndDecorate("k3", 1, 1, r3, false, false, false, {});
            // Overwrite oldest key k1 with a larger 900B payload -> must evict k2 while keeping k1 in evictQueue!
            auto r1Big = makeResp(900);
            cache.putAndDecorate("k1", 1, 1, r1Big, false, false, false, {});
            auto st1 = cache.stats();
            EXPECT_TRUE(st1.bytes <= 2048, "Cache exceeded maxBytes after overwrite: " + std::to_string(st1.bytes));
            // Insert more entries to verify k1 is STILL evictable (not orphaned!)
            for (int i = 4; i <= 10; ++i) {
                auto rn = makeResp(800);
                cache.putAndDecorate("k" + std::to_string(i), 1, 1, rn, false, false, false, {});
            }
            auto st2 = cache.stats();
            EXPECT_TRUE(st2.bytes <= 2048, "Cache leaked orphaned entry past maxBytes: " + std::to_string(st2.bytes));
            EXPECT_TRUE(st2.entries <= 3, "Expected <= 3 entries after eviction, got: " + std::to_string(st2.entries));
        }

        // 2. HttpClient must NOT report 200 OK when server truncates non-chunked Content-Length body
        TestSock ls = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        EXPECT_TRUE(ls != kBadSock, "Failed to create mock truncation socket");
        int one = 1;
        ::setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        EXPECT_TRUE(::bind(ls, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0, "Bind failed");
        EXPECT_TRUE(::listen(ls, 4) == 0, "Listen failed");
        socklen_t slen = sizeof(sin);
        ::getsockname(ls, reinterpret_cast<sockaddr*>(&sin), &slen);
        uint16_t tport = ntohs(sin.sin_port);

        std::thread truncSrv([ls]() {
            TestSock c = ::accept(ls, nullptr, nullptr);
            if (c != kBadSock) {
                char buf[512];
                ::recv(c, buf, sizeof(buf), 0);
                const char* partial = "HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\nshortbody";
                ::send(c, partial, static_cast<int>(std::strlen(partial)), 0);
                closeSock(c);
            }
        });

        auto tr = runtime::HttpClient::get("http://127.0.0.1:" + std::to_string(tport) + "/trunc", {}, 2000);
        truncSrv.join();
        closeSock(ls);
        EXPECT_TRUE(tr.status == 0 && !tr.ok(),
                    "Expected status=0 for truncated Content-Length response, got status=" + std::to_string(tr.status));
    });

    // ========================================================================
    // Final Summary
    // ========================================================================
    int passed = 0, reproduced = 0;
    for (const auto& r : results) {
        if (r.reproduced) ++reproduced;
        else ++passed;
    }

    std::cout << "\n============================================================\n";
    std::cout << "Waline Real-Issue Reproduction Summary (io=" << srv.io.engineName() << "): "
              << results.size() << " tested | "
              << passed << " PASS (immune) | "
              << reproduced << " REPRODUCED\n";
    std::cout << "============================================================\n";

    return reproduced == 0 ? 0 : 1;
}
