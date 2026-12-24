#pragma once

#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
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
    std::string tokenPurpose; // "" for normal session, "reset" for password reset link

    explicit RequestCtx(const http::Request& r) : req(r) {}

    bool isLoggedIn() const noexcept { return user.has_value(); }
    bool isAdmin() const noexcept { return user.has_value() && user->type == "administrator"; }
    bool isResetToken() const noexcept { return tokenPurpose == "reset"; }
    std::string_view userId() const noexcept { return user ? std::string_view(user->objectId) : std::string_view{}; }
};

class WalineService {
    Config mCfg;
    CompiledSecurityRules mSecurityRules;
    AuthRateLimiter mAuthLimiter;
    TotpReplayGuard mTotpReplay;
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

    // Strongly-consistent, zero-copy bounded cache for anonymous public GET responses.
    // Shared-lock reads + heterogeneous string_view lookup + shared_ptr<const string> body =
    // zero key alloc, zero body memcpy, zero writer-lock contention on cache hits!
    struct PublicReadCache {
        struct SvHash {
            using is_transparent = void;
            std::size_t operator()(std::string_view sv) const noexcept {
                return std::hash<std::string_view>{}(sv);
            }
            std::size_t operator()(const std::string& s) const noexcept {
                return std::hash<std::string_view>{}(s);
            }
        };
        struct Entry {
            std::shared_ptr<const std::string> body;
            bool deprecated = false;
        };
        mutable std::shared_mutex mutex;
        std::atomic<uint64_t> generation{0};
        std::size_t maxBytes = 0;
        std::size_t totalBytes = 0;
        std::deque<std::string> evictQueue;
        std::unordered_map<std::string, Entry, SvHash, std::equal_to<>> map;

        void setMaxBytes(std::size_t bytes) {
            std::unique_lock lock(mutex);
            maxBytes = bytes;
        }

        std::optional<http::Response> get(std::string_view key, uint64_t currentGen) const {
            if (maxBytes == 0 || generation.load(std::memory_order_acquire) != currentGen) {
                return std::nullopt;
            }
            std::shared_lock lock(mutex);
            if (generation.load(std::memory_order_relaxed) != currentGen) {
                return std::nullopt;
            }
            auto it = map.find(key);
            if (it == map.end()) return std::nullopt;
            http::Response r = http::Response::jsonShared(it->second.body, 200);
            if (it->second.deprecated) r.addHeader("Deprecation", "true");
            return r;
        }

        void put(const std::string& key, uint64_t snapGen, uint64_t nowGen, const http::Response& resp, bool deprecated) {
            if (maxBytes == 0 || snapGen != nowGen || resp.status != 200) return;
            std::string_view bv = resp.bodyView();
            if (!deprecated && !bv.starts_with("{\"errno\":0,")) return;
            std::size_t entrySize = key.size() + bv.size();
            if (entrySize == 0 || entrySize > maxBytes / 2) return;

            auto sharedBody = resp.sharedBody
                ? resp.sharedBody
                : std::make_shared<const std::string>(bv.data(), bv.size());

            std::unique_lock lock(mutex);
            if (generation.load(std::memory_order_relaxed) != snapGen) {
                map.clear();
                evictQueue.clear();
                totalBytes = 0;
                generation.store(snapGen, std::memory_order_release);
            }
            if (auto it = map.find(key); it != map.end()) {
                totalBytes -= (it->first.size() + it->second.body->size());
                it->second.body = std::move(sharedBody);
                it->second.deprecated = deprecated;
                totalBytes += entrySize;
                return;
            }
            while (!evictQueue.empty() && (totalBytes + entrySize > maxBytes || map.size() >= 64)) {
                auto it = map.find(evictQueue.front());
                if (it != map.end()) {
                    totalBytes -= (it->first.size() + it->second.body->size());
                    map.erase(it);
                }
                evictQueue.pop_front();
            }
            evictQueue.push_back(key);
            map.emplace(key, Entry{std::move(sharedBody), deprecated});
            totalBytes += entrySize;
        }

        void clear() {
            std::unique_lock lock(mutex);
            map.clear();
            evictQueue.clear();
            totalBytes = 0;
        }
    };
    PublicReadCache mCommentCache;
    PublicReadCache mCounterCache;

    // Idle tracking for periodic low-RAM memory reclamation
    mutable std::atomic<int64_t> mLastActivityMs{0};
    mutable std::atomic<bool> mIdleReclaimed{true};

    // Adaptive coroutine Group Commit queues (coalesce concurrent writes into 1 SQLite WAL txn)
    struct PendingArticleOp {
        db::SqliteStore::CounterOp op;
        std::optional<int64_t> result;
        std::exception_ptr ex;
        std::coroutine_handle<> continuation{};
    };
    std::mutex mArticleBatchMutex;
    std::vector<PendingArticleOp*> mArticleBatchQueue;
    bool mArticleBatchRunning = false;

    struct PendingCommentOp {
        db::SqliteStore::CommentBatchItem item;
        db::SqliteStore::CommentBatchResult result;
        std::exception_ptr ex;
        std::coroutine_handle<> continuation{};
    };
    std::mutex mCommentBatchMutex;
    std::vector<PendingCommentOp*> mCommentBatchQueue;
    bool mCommentBatchRunning = false;

    void enqueueArticleOp(PendingArticleOp* op);
    void runArticleBatchLoop();
    void enqueueCommentOp(PendingCommentOp* op);
    void runCommentBatchLoop();

    bool isFastInlineReadRoute(const http::Request& req) const noexcept;
    bool canUseAsyncCommentBatch() const noexcept;
    coro::Task<http::Response> handleArticlePostAsync(const http::Request& req);
    coro::Task<http::Response> handleCommentPostAsync(const http::Request& req);

public:
    WalineService(Config cfg, runtime::ThreadPool& pool, runtime::IoContext& io);

    // Zero-coro-alloc synchronous public GET cache fast path (safe on I/O thread)
    std::optional<http::Response> tryFastPublicCacheHit(const http::Request& req) const;

    // Main async HTTP entry point called by HttpServer on IOCP/epoll thread
    coro::Task<http::Response> handleRequest(const http::Request& req);

    // Reclaim unused SQLite cache & response caches after idle period (low-RAM VPS friendly)
    void maybeReclaimIdleMemory(int64_t idleThresholdMs = 1500);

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

    // User formatting helper (omits password & raw 2FA secret; emits boolean 2fa only for self)
    yyjson_mut_val* formatUserJson(
        const db::UserRow& u,
        json::WriteDoc& doc,
        bool includeToken = false,
        std::string_view token = "",
        bool passwordAsNull = false,
        bool includeStorage = false,
        bool isSelf = false
    ) const;

    std::string issueSessionToken(const db::UserRow& u) const;
    std::string issuePasswordResetToken(const db::UserRow& u) const;

private:
    // Route handlers implemented across modular .cpp files
    http::Response handlePowGet(const RequestCtx& ctx);

    http::Response handleCommentGet(const RequestCtx& ctx);
    http::Response handleCommentPost(const RequestCtx& ctx);
    std::optional<http::Response> prepareCommentPost(
        const RequestCtx& ctx,
        db::SqliteStore::CommentBatchItem& outItem,
        std::string& outRawComment
    );
    http::Response finishCommentPost(
        const RequestCtx& ctx,
        const db::CommentRow& saved,
        std::string_view rawComment
    );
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

    void resolveSession(RequestCtx& ctx, bool allowStateParam = false);
};

} // namespace xaline::waline
