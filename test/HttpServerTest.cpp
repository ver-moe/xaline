#include "HttpServer.h"
#include "coroutine/SyncWait.h"
#include "coroutine/WhenAll.h"

using namespace xaline;

int main() {
    auto ctx = coro::IoContext::create();
    if (!ctx) {
        std::cout << std::format("Error: create IoContext\n");
        return 1;
    }

    HttpRouter router;
    HttpServer server{router};
    router.bind("/plaintext", [](const protocol::http::Request &) -> coro::Task<protocol::http::Response> {
        co_return {
            {0, {{"Date", "Wed, 27 May 2026 12:00:00 GMT"}}, {"Hello, World!", 13}},
            200, "OK"
        };
    });

    if (auto res = server.listen(*ctx, 8080); res.hasError()) {
        std::cerr << "[Error] " << res.error().message() << '\n';
        return -1;
    }

    coro::syncWait(coro::whenAll(server.run(*ctx), [](coro::IoContext &ctx) -> coro::Task<void> {
        ctx.run();
        co_return;
    }(*ctx)));
}