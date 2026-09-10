#pragma once

#include "HttpRouter.h"
#include "coroutine/IoContext.h"
#include "storage/Storage.h"

namespace xaline {

    class App : public HttpRouter {
        std::optional<xaline::coro::IoContext> mCtx;

        std::unique_ptr<IStorage> mStorage;

    public:
        App(int argc, char **argv);
        ~App();

        int run();

        coro::Task<protocol::http::Response> handleHello(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiArticle(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiCommentId(const protocol::http::Request &request, size_t id);
        coro::Task<protocol::http::Response> handleApiComment(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiCommentRss(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiDb(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiIndex(const protocol::http::Request &request);

        coro::Task<protocol::http::Response> handleApiOAuth(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiRest(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiToken(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiToken2fa(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiUser(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiUserPassword(const protocol::http::Request &request);
        coro::Task<protocol::http::Response> handleApiVerification(const protocol::http::Request &request);
    };

} // namespace xaline