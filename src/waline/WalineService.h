#pragma once

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "config/Config.h"
#include "db/SqliteStore.h"
#include "http/HttpTypes.h"
#include "markdown/MarkdownRenderer.h"
#include "runtime/IoContext.h"
#include "runtime/Task.h"
#include "runtime/ThreadPool.h"
#include "util/Ip2Region.h"
#include "util/Json.h"
#include "waline/Notify.h"
#include "waline/PowService.h"
#include "waline/Security.h"

namespace xaline::waline {

struct RequestCtx {
    const http::Request& req;
    std::string lang = "en-us";
    bool deprecated = false;
    std::string serverUrl;
    std::optional<db::UserRow> user;
    std::string token;

    explicit RequestCtx(const http::Request& r) : req(r) {}

    bool isLoggedIn() const noexcept { return user.has_value(); }
    bool isAdmin() const noexcept { return user.has_value() && user->type == "administrator"; }
    std::string_view userId() const noexcept { return user ? std::string_view(user->objectId) : std::string_view{}; }
};

class WalineService {
    Config mCfg;
    db::SqliteStore mStore;
    MarkdownRenderer mMarkdown;
    PowService mPow;
    NotifyService mNotify;
    util::Ip2Region mIp2Region;
    runtime::ThreadPool& mPool;
    runtime::IoContext& mIo;

    // Cached OAuth provider list (10 min TTL)
    mutable std::mutex mOAuthCacheMutex;
    mutable std::vector<OAuthServiceInfo> mOAuthServicesCache;
    mutable int64_t mOAuthCacheExpireSec = 0;

public:
    WalineService(Config cfg, runtime::ThreadPool& pool, runtime::IoContext& io);

    // Main async HTTP entry point called by HttpServer on IOCP thread
    coro::Task<http::Response> handleRequest(const http::Request& req);

    // Synchronous dispatch executed on worker thread
    http::Response dispatchSync(const http::Request& req);

    // Helpers shared by handler translation units
    const Config& config() const noexcept { return mCfg; }
    db::SqliteStore& store() noexcept { return mStore; }
    const MarkdownRenderer& markdown() const noexcept { return mMarkdown; }
    PowService& pow() noexcept { return mPow; }
    const NotifyService& notify() const noexcept { return mNotify; }
    const util::Ip2Region& ip2region() const noexcept { return mIp2Region; }
    runtime::ThreadPool& pool() noexcept { return mPool; }

    std::vector<OAuthServiceInfo> getOAuthServices(bool forceFetch = false);
    static int computeLevel(const std::vector<int>& levels, int64_t count) noexcept;

    // JSON response helpers
    static http::Response okResponse(std::string_view dataJson, bool raw = false, bool deprecated = false);
    static http::Response okEmptyResponse(bool deprecated = false);
    static http::Response failResponse(
        int httpStatus,
        int errnoVal,
        std::string_view message,
        std::string_view detailsJson = "",
        bool deprecated = false
    );
    static http::Response failLocalized(
        const RequestCtx& ctx,
        std::string_view keyOrCode,
        std::string_view detailsJson = "",
        int httpStatus = 200
    );
    static http::Response parseBodyAsJson(const http::Request& req, json::ReadDoc& outDoc);

    // Comment formatting helper
    yyjson_mut_val* formatCommentJson(
        const db::CommentRow& row,
        const RequestCtx& ctx,
        const std::unordered_map<std::string, db::UserRow>& usersById,
        std::optional<int> level,
        json::WriteDoc& doc,
        std::string* outRenderedHtml = nullptr
    ) const;

    // User formatting helper (omits password or sets null when requested)
    yyjson_mut_val* formatUserJson(
        const db::UserRow& u,
        json::WriteDoc& doc,
        bool includeToken = false,
        std::string_view token = "",
        bool passwordAsNull = false,
        bool includeStorage = false
    ) const;

private:
    // Route handlers implemented across modular .cpp files
    http::Response handlePowGet(const RequestCtx& ctx);

    http::Response handleCommentGet(const RequestCtx& ctx);
    http::Response handleCommentPost(const RequestCtx& ctx);
    http::Response handleCommentPut(const RequestCtx& ctx, std::string_view pathId);
    http::Response handleCommentDelete(const RequestCtx& ctx, std::string_view pathId);
    http::Response handleCommentRss(const RequestCtx& ctx);

    http::Response handleArticleGet(const RequestCtx& ctx);
    http::Response handleArticlePost(const RequestCtx& ctx);

    http::Response handleUserGet(const RequestCtx& ctx);
    http::Response handleUserPost(const RequestCtx& ctx);
    http::Response handleUserPut(const RequestCtx& ctx, std::string_view pathId);
    http::Response handleUserDelete(const RequestCtx& ctx, std::string_view pathId);
    http::Response handleUserPasswordPut(const RequestCtx& ctx);

    http::Response handleTokenGet(const RequestCtx& ctx);
    http::Response handleTokenPost(const RequestCtx& ctx);
    http::Response handleTokenDelete(const RequestCtx& ctx);
    http::Response handleToken2faGet(const RequestCtx& ctx);
    http::Response handleToken2faPost(const RequestCtx& ctx);

    http::Response handleVerificationGet(const RequestCtx& ctx);
    http::Response handleOAuthGet(const RequestCtx& ctx);

    http::Response handleDbGet(const RequestCtx& ctx);
    http::Response handleDbPost(const RequestCtx& ctx);
    http::Response handleDbPut(const RequestCtx& ctx);
    http::Response handleDbDelete(const RequestCtx& ctx);

    void resolveSession(RequestCtx& ctx);
};

} // namespace xaline::waline
