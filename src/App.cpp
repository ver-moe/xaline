#include "App.h"
#include "HttpServer.h"
#include "coroutine/SyncWait.h"
#include "coroutine/WhenAll.h"
#include "support/StringUtils.h"

namespace xaline {

    App::App(int, char **) : mCtx(coro::IoContext::create()) {
        bind<&App::handleHello>("/api/hello", this);

        bind<&App::handleApiArticle>("/api/article", this);
        bind<&App::handleApiComment>("/api/comment", this); // /api/comment and /api/comment/{id}
        // bind<&App::handleApiCommentRss>("/api/comment/rss", this);
        // bind<&App::handleApiDb>("/api/db", this);
        // bind<&App::handleApiIndex>("/api/index", this);
        // bind<&App::handleApiOAuth>("/api/oauth", this);
        // bind<&App::handleApiRest>("/api/rest", this);
        // bind<&App::handleApiToken>("/api/token", this);
        // bind<&App::handleApiToken2fa>("/api/token/2fa", this);
        // bind<&App::handleApiUser>("/api/user", this);
        // bind<&App::handleApiUserPassword>("/api/user/password", this);
        // bind<&App::handleApiVerification>("/api/verification", this);
    }

    App::~App() = default;

    int App::run() {
        if (!mCtx) return -1;

        HttpServer server{*this};
        if (auto res = server.listen(*mCtx, 9090); res.hasError()) {
            std::cerr << "[Error] " << res.error().message() << '\n';
            return -1;
        }

        std::stop_source stopSource;
        coro::syncWait(coro::whenAll(server.run(*mCtx), [](coro::IoContext &ctx) -> coro::Task<void> {
            ctx.run();
            co_return;
        }(*mCtx)));
        return 0;
    }

    coro::Task<protocol::http::Response> App::handleHello(const protocol::http::Request &) {
        protocol::http::Response res;
        res.status_code = 200;
        res.status_msg = {"OK"};
        res.body = {"{\"message\":\"Hello, World!\"}\n", 28};
        co_return res;
    }

    coro::Task<protocol::http::Response> App::handleApiArticle(const protocol::http::Request &) {
        protocol::http::Response res;
        res.status_code = 200;
        res.status_msg = {"OK"};
        res.body = {"{\"message\":\"Hello, World!\"}\n", 28};
        co_return res;
    }

    coro::Task<protocol::http::Response> App::handleApiComment(const protocol::http::Request &request) {
        if (request.method == "POST") { co_await mStorage->put("comment", {}); }
        protocol::http::Response res;
        res.status_code = 200;
        res.status_msg = {"OK"};
        res.body = {"{\"message\":\"Hello, World!\"}\n", 28};
        co_return res;
    }

} // namespace xaline