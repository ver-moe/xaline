#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "http/HttpTypes.h"
#include "http/Router.h"
#include "runtime/IoContext.h"
#include "runtime/Task.h"
#include "runtime/TcpSocket.h"

namespace xaline::http {

struct ServerOptions {
    std::string bindHost = "0.0.0.0";
    uint16_t port = 8360;
    std::string unixSocketPath;
    uint32_t unixSocketMode = 0660;
    int idleTimeoutSec = 30;
    int readTimeoutSec = 15;
    std::size_t maxHeaderBytes = 32 * 1024;
    std::size_t maxBodyBytes = 5 * 1024 * 1024;
    std::size_t maxDbBodyBytes = 32 * 1024 * 1024;
    std::size_t maxConnections = 1024;
    bool trustProxy = true;
    bool enableGzip = true;
};

class HttpServer {
public:
    using FastSyncHandler = std::function<std::optional<Response>(const Request&)>;

private:
    runtime::IoContext& mIo;
    ServerOptions mOpts;
    RequestHandler mHandler;
    FastSyncHandler mFastSyncHandler;
    runtime::TcpSocket mListener;
    coro::TrackedScope mConnScope;
    std::atomic<bool> mRunning{false};

public:
    HttpServer(runtime::IoContext& io, ServerOptions opts, RequestHandler handler);
    ~HttpServer();

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // Optional synchronous fast-path handler (e.g., PublicReadCache hits) that bypasses coroutine allocation
    void setFastSyncHandler(FastSyncHandler fn) { mFastSyncHandler = std::move(fn); }

    int start();
    void stop();
    uint16_t boundPort() const noexcept { return mListener.localPort(); }
    std::size_t activeConnections() const noexcept { return mConnScope.active.load(std::memory_order_relaxed); }

private:
    coro::Task<void> acceptLoop();
    coro::Task<void> handleConnection(runtime::TcpSocket sock);
    static std::string_view cachedDateHeaderView();
};

} // namespace xaline::http
