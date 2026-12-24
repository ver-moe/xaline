#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>

#ifdef _WIN32
#include <windows.h>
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
#include "runtime/ThreadPool.h"
#include "util/Log.h"
#include "util/StringUtil.h"
#include "waline/WalineService.h"

namespace {

std::atomic<xaline::runtime::IoContext*> gIoCtx{nullptr};

void requestShutdown() noexcept {
    if (auto* io = gIoCtx.load(std::memory_order_acquire)) {
        io->stop();
    }
}

#ifdef _WIN32
BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        requestShutdown();
        return TRUE;
    }
    return FALSE;
}
#else
void posixSignalHandler(int) {
    requestShutdown();
}
#endif

void printUsage() {
    std::printf(
        "xaline " XALINE_VERSION " - Ultra-fast, ultra-low-footprint C++20 Waline server (protocol v1.45.0)\n\n"
        "Usage: xaline [options]\n"
        "  --host <addr>      Bind address (default: 0.0.0.0, env: HOST)\n"
        "  --port <port>      Listen port (default: 8360, env: PORT)\n"
        "  --db <path>        SQLite database path (default: ./waline.sqlite, env: SQLITE_PATH)\n"
        "  --env <file>       Path to .env file (default: .env)\n"
        "  --threads <n>      Worker thread count (env: XALINE_THREADS)\n"
        "  --log-level <lvl>  debug|info|warn|error|silent (env: LOG_LEVEL)\n"
        "  -v, --version      Print version and exit\n"
        "  -h, --help         Show this help message\n"
    );
}

} // namespace

int main(int argc, char** argv) {
    int miVer = 0;
#ifdef XALINE_USE_MIMALLOC
    // Ensure mimalloc is bound and purge unused OS pages promptly (VPS-friendly)
    miVer = mi_version();
    mi_option_set(mi_option_purge_delay, 100);
#endif
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif

    std::string envPath = ".env";
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "-v" || arg == "--version") {
            std::printf("xaline %s (Waline protocol v1.45.0)\n", XALINE_VERSION);
            return 0;
        }
        if (arg == "-h" || arg == "--help") {
            printUsage();
            return 0;
        }
        if (arg == "--env" && i + 1 < argc) {
            envPath = argv[++i];
        }
    }

    try {
        xaline::Config cfg = xaline::Config::loadFromEnvironment(envPath);

        for (int i = 1; i < argc; ++i) {
            std::string_view arg(argv[i]);
            if (arg == "--host" && i + 1 < argc) {
                cfg.host = argv[++i];
            } else if (arg == "--port" && i + 1 < argc) {
                if (auto p = xaline::util::parseInt64(argv[++i]); p && *p >= 0 && *p <= 65535) {
                    cfg.port = static_cast<uint16_t>(*p);
                }
            } else if (arg == "--db" && i + 1 < argc) {
                cfg.sqlitePath = argv[++i];
            } else if (arg == "--threads" && i + 1 < argc) {
                if (auto n = xaline::util::parseInt64(argv[++i]); n && *n >= 1 && *n <= 128) {
                    cfg.workerThreads = static_cast<int>(*n);
                }
            } else if (arg == "--log-level" && i + 1 < argc) {
                cfg.logLevel = xaline::util::toLower(argv[++i]);
            } else if (arg == "--env" && i + 1 < argc) {
                ++i;
            }
        }

        if (cfg.logLevel == "debug") xaline::log::setLevel(xaline::log::Level::Debug);
        else if (cfg.logLevel == "warn") xaline::log::setLevel(xaline::log::Level::Warn);
        else if (cfg.logLevel == "error") xaline::log::setLevel(xaline::log::Level::Error);
        else if (cfg.logLevel == "silent") xaline::log::setLevel(xaline::log::Level::Silent);
        else xaline::log::setLevel(xaline::log::Level::Info);

        xaline::runtime::IoContext io;
        if (!io.valid()) {
            xaline::log::error("Failed to initialize IOCP event loop");
            return 1;
        }
        gIoCtx.store(&io, std::memory_order_release);

#ifdef _WIN32
        SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
#else
        std::signal(SIGINT, posixSignalHandler);
        std::signal(SIGTERM, posixSignalHandler);
#endif

        xaline::runtime::ThreadPool pool(cfg.workerThreads);
        xaline::waline::WalineService waline(cfg, pool, io);

        xaline::http::ServerOptions srvOpts;
        srvOpts.bindHost = cfg.host;
        srvOpts.port = cfg.port;
        srvOpts.idleTimeoutSec = cfg.httpIdleTimeoutSec;
        srvOpts.readTimeoutSec = cfg.httpReadTimeoutSec;
        srvOpts.maxBodyBytes = cfg.maxBodyBytes;
        srvOpts.maxConnections = cfg.maxConnections;
        srvOpts.trustProxy = cfg.trustProxy;

        xaline::http::HttpServer server(
            io, srvOpts,
            [&waline](const xaline::http::Request& req) -> xaline::coro::Task<xaline::http::Response> {
                return waline.handleRequest(req);
            }
        );
        server.setFastSyncHandler([&waline](const xaline::http::Request& req) {
            return waline.tryFastPublicCacheHit(req);
        });

        int err = server.start();
        if (err != 0) {
            xaline::log::error("Failed to listen on {}:{} (error={})", cfg.host, cfg.port, err);
            return 1;
        }

        xaline::log::info(
            "xaline {} listening on http://{}:{} | io={} | db={} | workers={} | readers={} | cache={}KiB | readCache={}KiB | mimalloc={}",
            XALINE_VERSION, cfg.host, server.boundPort(),
#ifdef _WIN32
            "IOCP",
#else
            "epoll",
#endif
            cfg.sqlitePath, cfg.workerThreads, cfg.dbReaders, cfg.sqliteCacheKb,
            cfg.readCacheMaxBytes / 1024, miVer
        );

        // Periodic idle memory reclamation (releases SQLite page cache & mimalloc pages after traffic bursts)
        std::function<void()> scheduleReclaim;
        xaline::runtime::TimerHandle reclaimTimer;
        scheduleReclaim = [&]() {
            if (io.isStopping()) return;
            reclaimTimer = io.addTimer(std::chrono::milliseconds(1000), [&]() {
                waline.maybeReclaimIdleMemory(900);
                scheduleReclaim();
            });
        };
        scheduleReclaim();

        io.run();
        reclaimTimer.cancel();

        xaline::log::info("Shutting down xaline gracefully...");
        server.stop();
        pool.waitIdle();
        pool.shutdown();
        gIoCtx.store(nullptr, std::memory_order_release);
        return 0;
    } catch (const std::exception& ex) {
        xaline::log::error("Fatal error: {}", ex.what());
        return 1;
    }
}
