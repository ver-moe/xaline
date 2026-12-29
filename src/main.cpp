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
#include "util/Sandbox.h"
#include "util/SelfManage.h"
#include "util/StringUtil.h"
#include "waline/WalineService.h"

namespace {

std::atomic<xaline::runtime::IoContext*> gIoCtx{nullptr};
static_assert(std::atomic<xaline::runtime::IoContext*>::is_always_lock_free,
              "atomic<IoContext*> must be lock-free for signal safety");

void requestShutdown() noexcept {
    if (auto* io = gIoCtx.load(std::memory_order_acquire)) {
        io->requestGracefulStop();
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

struct SignalHandlerGuard {
    explicit SignalHandlerGuard(xaline::runtime::IoContext* io) noexcept {
        gIoCtx.store(io, std::memory_order_release);
#ifdef _WIN32
        SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
#else
        struct sigaction sa{};
        sa.sa_handler = posixSignalHandler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        sigaction(SIGINT, &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);
#endif
    }

    ~SignalHandlerGuard() noexcept {
#ifdef _WIN32
        SetConsoleCtrlHandler(consoleCtrlHandler, FALSE);
#else
        struct sigaction sa{};
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGINT, &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);
#endif
        gIoCtx.store(nullptr, std::memory_order_release);
    }

    SignalHandlerGuard(const SignalHandlerGuard&) = delete;
    SignalHandlerGuard& operator=(const SignalHandlerGuard&) = delete;
};

void printUsage() {
    std::printf(
        "xaline " XALINE_VERSION " - Ultra-fast, ultra-low-footprint C++20 Waline server (protocol v1.45.0)\n\n"
        "Usage:\n"
        "  xaline [server options]\n"
        "  xaline <command> [options]\n\n"
        "Management commands:\n"
        "  upgrade [--check] [--pre] [--version <tag>] [--mirror <https://...>]\n"
        "                          Self-upgrade via GitHub Releases with SHA-256 verification & auto-rollback\n"
        "  rollback [--no-restart] Restore previous binary (.bak) and restart systemd service\n"
        "  doctor [--env <file>]   Diagnose config, kernel io_uring/Landlock, SQLite DB & /healthz\n"
        "  backup <file.json>      Export full Waline JSON backup atomically from SQLite\n"
        "  import <file.json>      Import full Waline JSON backup atomically in one transaction\n\n"
        "Server options:\n"
        "  --host <addr>           Bind address or unix:/path (default: 0.0.0.0, env: HOST)\n"
        "  --port <port>           Listen port (default: 8360, env: PORT)\n"
        "  --unix <path>           Listen on POSIX UNIX domain socket (env: UNIX_SOCKET)\n"
        "  --db <path>             SQLite database path (default: ./waline.sqlite, env: SQLITE_PATH)\n"
        "  --env <file>            Path to .env file (default: .env)\n"
        "  --profile <eco|auto|max> Resource profile (default: eco, env: XALINE_PROFILE)\n"
        "  --io-engine <auto|io_uring|epoll> Linux I/O engine (default: auto, env: XALINE_IO_ENGINE)\n"
        "  --threads <n>           Worker thread count (env: XALINE_THREADS)\n"
        "  --no-sandbox            Disable Linux Landlock self-sandbox (env: XALINE_SANDBOX=false)\n"
        "  --log-level <lvl>       debug|info|warn|error|silent (env: LOG_LEVEL)\n"
        "  -v, --version           Print version and exit\n"
        "  -h, --help              Show this help message\n"
    );
}

} // namespace

int main(int argc, char** argv) {
    int miVer = 0;
#ifdef XALINE_USE_MIMALLOC
    // Promptly decommit unused OS pages back to kernel so co-located VPS services share RAM cleanly
    miVer = mi_version();
    mi_option_set(mi_option_purge_delay, 10);
    mi_option_set(mi_option_purge_decommits, 1);
#endif
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif

    try {
        if (auto subRc = xaline::util::tryRunCliSubcommand(argc, argv)) {
            return *subRc;
        }

        std::string envPath = ".env";
        std::string profileOverride;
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
            } else if (arg == "--profile" && i + 1 < argc) {
                profileOverride = argv[++i];
            }
        }

        xaline::Config cfg = xaline::Config::loadFromEnvironment(envPath, profileOverride);

        for (int i = 1; i < argc; ++i) {
            std::string_view arg(argv[i]);
            if (arg == "--host" && i + 1 < argc) {
                cfg.host = argv[++i];
                if (cfg.host.starts_with("unix:")) {
                    cfg.unixSocketPath = xaline::util::trim(cfg.host.substr(5));
                }
            } else if (arg == "--port" && i + 1 < argc) {
                if (auto p = xaline::util::parseInt64(argv[++i]); p && *p >= 0 && *p <= 65535) {
                    cfg.port = static_cast<uint16_t>(*p);
                }
            } else if (arg == "--unix" && i + 1 < argc) {
                cfg.unixSocketPath = xaline::util::trim(argv[++i]);
            } else if (arg == "--db" && i + 1 < argc) {
                cfg.sqlitePath = argv[++i];
            } else if (arg == "--profile" && i + 1 < argc) {
                std::string prof = xaline::util::toLower(argv[++i]);
                if (prof == "eco" || prof == "auto" || prof == "max") {
                    cfg.profile = prof;
                }
            } else if (arg == "--io-engine" && i + 1 < argc) {
                std::string eng = xaline::util::toLower(argv[++i]);
                if (eng == "auto" || eng == "io_uring" || eng == "epoll") {
                    cfg.ioEngine = eng;
                }
            } else if (arg == "--threads" && i + 1 < argc) {
                if (auto n = xaline::util::parseInt64(argv[++i]); n && *n >= 1 && *n <= 128) {
                    cfg.workerThreads = static_cast<int>(*n);
                }
            } else if (arg == "--no-sandbox") {
                cfg.enableSandbox = false;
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

        xaline::runtime::IoEngine ioEngine = xaline::runtime::IoEngine::Auto;
        if (cfg.ioEngine == "io_uring") ioEngine = xaline::runtime::IoEngine::IoUring;
        else if (cfg.ioEngine == "epoll") ioEngine = xaline::runtime::IoEngine::Epoll;

        xaline::runtime::IoContext io(ioEngine);
        if (!io.valid()) {
            xaline::log::error("Failed to initialize event loop");
            return 1;
        }
        SignalHandlerGuard signalGuard(&io);

        // Defer worker thread creation until AFTER applyProcessSandbox() so every worker inherits
        // Linux Landlock + PR_SET_NO_NEW_PRIVS (landlock_restrict_self only affects calling thread & children).
        xaline::runtime::ThreadPool pool(cfg.workerThreads, false);
        xaline::waline::WalineService waline(cfg, pool, io);

        xaline::http::ServerOptions srvOpts;
        srvOpts.bindHost = cfg.host;
        srvOpts.port = cfg.port;
        srvOpts.unixSocketPath = cfg.unixSocketPath;
        srvOpts.unixSocketMode = cfg.unixSocketMode;
        srvOpts.idleTimeoutSec = cfg.httpIdleTimeoutSec;
        srvOpts.readTimeoutSec = cfg.httpReadTimeoutSec;
        srvOpts.maxBodyBytes = cfg.maxBodyBytes;
        srvOpts.maxConnections = cfg.maxConnections;
        srvOpts.trustProxy = cfg.trustProxy;
        srvOpts.enableGzip = cfg.enableGzip;

        xaline::http::HttpServer server(
            io, srvOpts,
            [&waline](const xaline::http::Request& req) -> xaline::coro::Task<xaline::http::Response> {
                return waline.handleRequest(req);
            }
        );
        server.setFastSyncHandler([&waline](const xaline::http::Request& req) {
            return waline.tryFastPublicCacheHit(req);
        });

        // RAII shutdown guard: guarantees server stops and worker pool drains strictly BEFORE
        // ~WalineService() and ~HttpServer() even if an exception unwinds out of start() or io.run().
        struct ShutdownGuard {
            xaline::http::HttpServer& server;
            xaline::runtime::IoContext& io;
            xaline::runtime::ThreadPool& pool;
            ~ShutdownGuard() noexcept {
                try { server.stop(); } catch (...) {}
                io.stop();
                pool.waitIdle();
                pool.shutdown();
            }
        } shutdownGuard{server, io, pool};

        xaline::runtime::TimerHandle shutdownFallbackTimer;
        io.setGracefulStopHandler([&] {
            xaline::log::info("Shutting down xaline gracefully...");
            shutdownFallbackTimer = io.addTimer(std::chrono::seconds(5), [&io] {
                io.stop();
            });
            server.stopAsync([&io, &shutdownFallbackTimer] {
                shutdownFallbackTimer.cancel();
                io.stop();
            });
        });

        int err = server.start();
        if (err != 0) {
            if (!cfg.unixSocketPath.empty()) {
                xaline::log::error("Failed to listen on unix:{} (error={})", cfg.unixSocketPath, err);
            } else {
                xaline::log::error("Failed to listen on {}:{} (error={})", cfg.host, cfg.port, err);
            }
            return 1;
        }

        // Apply zero-cost Linux Landlock + PR_SET_NO_NEW_PRIVS self-sandbox after DB & listener are open
        // and strictly BEFORE spawning worker threads so every thread in the process is restricted.
        std::string sandboxStatus = "off";
        if (cfg.enableSandbox) {
            auto sb = xaline::util::applyProcessSandbox(
                cfg.sqlitePath, cfg.unixSocketPath, cfg.ip2regionDbV4, cfg.ip2regionDbV6
            );
            sandboxStatus = sb.landlockApplied ? sb.detail : (sb.noNewPrivs ? "no-new-privs" : sb.detail);
        }

        pool.start(cfg.workerThreads);

        std::string listenEndpoint = !cfg.unixSocketPath.empty()
            ? ("unix:" + cfg.unixSocketPath)
            : ("http://" + cfg.host + ":" + std::to_string(server.boundPort()));

        xaline::log::info(
            "xaline {} listening on {} | profile={} | io={} | db={} | workers={} | readers={} | cache={}KiB | readCache={}KiB | gzip={} | sandbox={} | mimalloc={}",
            XALINE_VERSION, listenEndpoint, cfg.profile, io.engineName(),
            cfg.sqlitePath, cfg.workerThreads, cfg.dbReaders, cfg.sqliteCacheKb,
            cfg.readCacheMaxBytes / 1024, cfg.enableGzip ? "on" : "off", sandboxStatus, miVer
        );

        // Event loop enters 0-Hz tickless sleep when idle (WalineService arms one-shot idle reclaim only on activity)
        io.run();
        return 0;
    } catch (const std::exception& ex) {
        try {
            xaline::log::error("Fatal error: {}", ex.what());
        } catch (...) {
        }
        return 1;
    } catch (...) {
        return 1;
    }
}
