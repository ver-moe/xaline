#include "coroutine/AsyncScope.h"
#include "coroutine/AsyncSemaphore.h"
#include "coroutine/File.h"
#include "coroutine/StaticThreadPool.h"
#include "coroutine/SyncWait.h"
#include "coroutine/WhenAll.h"
#include "macros.h"
#include "coroutine/AsyncMutex.h"
#include "coroutine/AsyncManualResetEvent.h"
#include "coroutine/Task.h"
#include "coroutine/IoContext.h"
#include "net/Socket.h"

#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <array>
#include <filesystem>

using namespace xaline;
namespace fs = std::filesystem;

using ThreadPool =            //
    coro::MultiLaneThreadPool //
    ;

// 模拟全局缓存状态
coro::AsyncMutex                                                    cacheMutex;
std::map<std::string, std::shared_ptr<coro::AsyncManualResetEvent>> downloadEvents;
coro::AsyncSemaphore                                                semaphore{128 * 2};

// 边缘代理核心处理
coro::Task<void> handleProxy(coro::IoContext &ctx, ThreadPool &tp, net::Socket clientSocket) {
    co_await tp.schedule();

    CO_TRY->coro::Task<net::NetResult<void>> {
        std::array<char, 1024> reqBuffer;
        CO_ASSIGN(size_t readLen, co_await clientSocket.recv(reqBuffer));
        co_await tp.schedule();

        auto filePath = fs::temp_directory_path() / "xaline" / "cache_test.bin";
        auto filePathStr = filePath.string();

        auto sem = co_await semaphore.acquire();

        std::shared_ptr<coro::AsyncManualResetEvent> waitEvent;

        bool isLeader = false;     // 只有它是 true，才去下载
        bool needDownload = false; // 是否需要从磁盘读或下载
        {
            auto lock = co_await cacheMutex.lockAsync();
            if (downloadEvents.contains(filePathStr)) {
                // 别人正在下载，我拿到事件准备挂起
                waitEvent = downloadEvents[filePathStr];
                needDownload = true;
            } else {
                // 没有人在下载。那是下载完了，还是还没开始？
                if (!fs::exists(filePath)) {
                    // 没下载完，且没人在下 -> 我就是唯一的 Leader！
                    waitEvent = std::make_shared<coro::AsyncManualResetEvent>();
                    downloadEvents[filePathStr] = waitEvent;
                    std::cout << std::format("fetch origin needed!\n");
                    isLeader = true;
                    needDownload = true;
                } else {
                    // 已经下载完落盘了，不需要网络，直接去读
                    needDownload = false;
                }
            }
        }
        co_await tp.schedule();

        if (isLeader) {
            // 我是天选打工人，负责回源下载
            CO_ASSIGN(net::NetResult<net::Socket> upstreamSocket, net::Socket::createTCPv4(ctx));

            // 注意这里填入你 Python 源站所在的 IP（WSL 测试用 127.0.0.1 或 宿主机 IP）
            auto endpoint = net::IPv4Endpoint::fromString("127.0.0.1:8000");
            CO_CHECK(upstreamSocket->bind(net::IPv4Endpoint{}));
            CO_CHECK(co_await upstreamSocket->connect(*endpoint));
            co_await tp.schedule();
            std::cout << std::format("connect\n");

            // HTTP 请求头（Host 字段可以随便填，因为我们直连了本地 Python 服务器）
            CO_CHECK(
                co_await upstreamSocket->send(
                    std::string_view{"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"}
                )
            );
            co_await tp.schedule();

            std::error_code ec;
            fs::create_directories(filePath.parent_path(), ec);
            CO_ASSIGN(auto file, coro::WriteOnlyFile::open(ctx, filePath, coro::FileCreationDisposition::CreateAlways));

            std::array<char, 8192> relayBuffer;
            size_t                 bytesRead;
            do {
                CO_ASSIGN(bytesRead, co_await upstreamSocket->recv(relayBuffer));
                co_await tp.schedule();
                if (bytesRead > 0) {
                    std::string_view chunk{relayBuffer.data(), bytesRead};
                    CO_CHECK(co_await file.append(chunk));
                }
            } while (bytesRead != 0);

            // std::cout << std::format("upstreamSocket->recv\n");

            file.close();

            waitEvent->set();
            {
                auto lock = co_await cacheMutex.lockAsync();
                // std::cout << std::format("downloadEvents.erase\n");
                downloadEvents.erase(filePathStr);
            }
            co_await tp.schedule();
            // std::cout << std::format("downloadEvents.erase done\n");
        } else if (needDownload) {
            // 解引用指针直接 co_await 等待事件，非常优雅
            co_await *waitEvent;
            co_await tp.schedule();
        }

        // 缓存命中或等待完毕，从本地读取
        CO_ASSIGN(auto file, coro::ReadOnlyFile::open(ctx, filePath));
        std::array<char, 8192 * 4> fileBuf;
        size_t                     bytesRead;
        size_t                     offset = 0;
        do {
            CO_ASSIGN(bytesRead, co_await file.read(offset, fileBuf));
            co_await tp.schedule();
            if (bytesRead > 0) {
                CO_CHECK(co_await clientSocket.send(fileBuf.data(), bytesRead));
                offset += bytesRead;
            }
        } while (bytesRead != 0);

        co_return net::NetResult<void>{};
    }
    CO_CATCH_IF(result, result.error().isOpAborted()) { //
        std::cout << "Client cancelled or operation aborted.\n";
    }
    else if (result.hasError()) { //
        std::cout << std::format("Proxy Error: {}\n", result.error().message());
    }
    co_return;
}

coro::Task<void> acceptLoop(coro::IoContext &ctx, ThreadPool &tp, net::Socket &listenSocket, coro::AsyncScope &aScope) {
    CO_TRY->coro::Task<net::NetResult<void>> {
        for (;;) {
            CO_ASSIGN(net::NetResult<net::Socket> socket, net::Socket::createTCPv4(ctx));
            CO_CHECK(co_await listenSocket.accept(*socket));
            aScope.spawn(handleProxy(ctx, tp, std::move(*socket)));
        }
        co_return {};
    }
    CO_CATCH_IF(result, result.error().isOpAborted()) {
        std::cout << std::format("Server Info: Server is shutting down... in\n");
    }
    else if (result.hasError()) { // NOLINT
        std::cout << std::format("Server Error: {}\n", result.error().message());
    }
}

coro::Task<void> server(coro::IoContext &ctx, ThreadPool &tp) {
    std::cout << std::format("CDN Proxy running on 0.0.0.0:8080\n");

    coro::AsyncScope aScope;

    net::NetResult<net::Socket> listenSocket = net::Socket::createTCPv4(ctx);
    CO_TRY->coro::Task<net::NetResult<void>> {
        CO_CHECK(listenSocket->bind(*net::IPv4Endpoint::fromString("0.0.0.0:8080")));
        CO_CHECK(listenSocket->listen());
        co_return {};
    }
    CO_CATCH(result) { //
        std::cout << std::format("Server Error: {}\n", result.error().message());
        co_return;
    }

    for (size_t i = 0; i < 1; ++i) { aScope.spawn(acceptLoop(ctx, tp, *listenSocket, aScope)); }

    ctx.run();
    std::cout << std::format("Server closing...\n");
    co_await aScope.join();
    co_return;
}

coro::IoContext *gIoCtx;
BOOL WINAPI      ConsoleHandler(DWORD ctrlType) {
    switch (ctrlType) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT: exit(0); return TRUE;
    default: return FALSE;
    }
}

int main() {
    SetConsoleCtrlHandler(ConsoleHandler, TRUE);

    using namespace std::chrono_literals;
    auto ctx = coro::IoContext::create();
    if (!ctx) {
        std::cout << std::format("Error: create IoContext\n");
        return 1;
    }

    gIoCtx = &*ctx;

    ThreadPool threadPool{};

    coro::syncWait(coro::whenAll(server(*ctx, threadPool)));
    std::cout << std::format("Server closed\n");
}