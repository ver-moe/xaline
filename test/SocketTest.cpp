#include <array>
#include <format>
#include <iostream>

#include "coroutine/AsyncScope.h"
#include "coroutine/IoContext.h"
#include "coroutine/SyncWait.h"
#include "coroutine/Task.h"
#include "coroutine/WhenAll.h"
#include "macros.h"
#include "net/Socket.h"

using namespace xaline;

coro::Task<void> handleConnection([[maybe_unused]] coro::IoContext &ctx, net::Socket socket) {
    CO_TRY->coro::Task<net::NetResult<void>> {
        std::array<char, 8192> buffer{};
        size_t                 bytesRead;

        do {
            CO_ASSIGN(bytesRead, co_await socket.recv(buffer));
            co_await ctx.yield();
            size_t bytesWritten = 0;
            while (bytesWritten < bytesRead) {
                CO_ASSIGN_OP(
                    bytesWritten, +=, co_await socket.send(buffer.data() + bytesWritten, bytesRead - bytesWritten)
                );
            }
        } while (bytesRead != 0);

        CO_CHECK(socket.closeSend());
        CO_CHECK(co_await socket.disconnect());
        co_return net::NetResult<void>{};
    }
    CO_CATCH(result) { //
        std::cout << std::format("Server Error: {}\n", result.error().message());
    }

    co_return;
}

coro::Task<void> server(coro::IoContext &ctx, std::stop_token stopToken) {
    coro::AsyncScope aScope;

    CO_TRY->coro::Task<net::NetResult<void>> {
        CO_ASSIGN(net::NetResult<net::Socket> listenSocket, net::Socket::createTCPv4(ctx));
        CO_CHECK(listenSocket->bind(*net::IPv4Endpoint::fromString("0.0.0.0:8080")));
        CO_CHECK(listenSocket->listen());

        for (;;) {
            CO_ASSIGN(net::NetResult<net::Socket> socket, net::Socket::createTCPv4(ctx));
            CO_CHECK(co_await listenSocket->accept(*socket, stopToken));
            aScope.spawn(handleConnection(ctx, std::move(*socket)));
        }
        co_return net::NetResult<void>{};
    }
    CO_CATCH_IF(result, result.error().isOpAborted()) {
        std::cout << std::format("Server Info: Server is shutting down...\n");
    }
    else if (result.hasError()) { // NOLINT
        std::cout << std::format("Server Error: {}\n", result.error().message());
    }

    co_await aScope.join();
    co_return;
}

coro::Task<void> client(coro::IoContext &ctx) {
    using namespace std::chrono_literals;
    CO_TRY->coro::Task<net::NetResult<void>> {
        for (size_t i = 0; i < 10; ++i) {
            CO_ASSIGN(net::NetResult<net::Socket> connectingSocket, net::Socket::createTCPv4(ctx));
            CO_CHECK(connectingSocket->bind(net::IPv4Endpoint{}));
            CO_CHECK(co_await connectingSocket->connect(*net::IPv4Endpoint::fromString("127.0.0.1:8080")));
            CO_CHECK(co_await connectingSocket->send("Hello, world!"));
            CO_CHECK(connectingSocket->closeSend());

            std::array<char, 128> buffer{};
            std::string           recvData;
            size_t                bytesRead;
            do {
                CO_ASSIGN(bytesRead, co_await connectingSocket->recv(buffer.data(), buffer.size()));
                recvData.append(buffer.data(), bytesRead);
            } while (bytesRead != 0);
            CO_CHECK(connectingSocket->closeRecv());
            CO_CHECK(co_await connectingSocket->disconnect());
            std::cout << std::format("[client] received message: {}\n", recvData);
            co_await ctx.scheduleAfter(1s);
        }

        co_return net::NetResult<void>{};
    }
    CO_CATCH(result) { std::cout << std::format("Client Error: {}\n", result.error().message()); }
    co_return;
}

int main() {
    using namespace std::chrono_literals;
    auto ctx = coro::IoContext::create();
    if (!ctx) {
        std::cout << std::format("Error: create IoContext\n");
        return 1;
    }
    std::stop_source stopSource;
    coro::syncWait(
        coro::whenAll(
            server(*ctx, stopSource.get_token()),
            // client(*ctx),
            [](coro::IoContext &ctx, std::stop_source &stopSource) -> coro::Task<void> {
                co_await ctx.scheduleAfter(600s);
                stopSource.request_stop();
                ctx.stop();
                co_return;
            }(*ctx, stopSource),
            [](coro::IoContext &ctx) -> coro::Task<void> {
                ctx.run();
                co_return;
            }(*ctx)
        )
    );
}