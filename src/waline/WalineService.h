#pragma once

#include <atomic>
#include <chrono>
#include <cstring>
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
#include "util/Gzip.h"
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

    // Cached OAuth provider list (10 min TTL, monotonic steady_clock)
    mutable std::mutex mOAuthCacheMutex;
    mutable std::vector<OAuthServiceInfo> mOAuthServicesCache;
    mutable int64_t mOAuthCacheExpireSec = 0;
    mutable bool mOAuthCacheValid = false;

    // Strongly-consistent, zero-copy bounded cache for anonymous public GET responses.
    // Stores pre-compressed Gzip payloads (4-5x higher cache density, 0 per-request compression CPU)
    // and generation-bound weak ETags for zero-alloc I/O-thread 304 Not Modified short-circuits.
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
            std::shared_ptr<const std::string> rawBody;  // Populated on demand for non-gzip clients or <256B
            std::shared_ptr<const std::string> gzipBody; // Populated on demand for gzip clients (4-5x smaller!)
            char etag[32]{};
            uint8_t etagLen = 0;
            bool deprecated = false;
            bool gzipTried = false;

            std::size_t payloadBytes() const noexcept {
                return (rawBody ? rawBody->size() : 0u) + (gzipBody ? gzipBody->size() : 0u);
            }
            std::string_view etagView() const noexcept {
                return std::string_view(etag, etagLen);
            }
        };
        mutable std::shared_mutex mutex;
        std::atomic<uint64_t> generation{0};
        std::atomic<std::size_t> maxBytes{0};
        std::size_t totalBytes = 0;
        std::deque<std::string> evictQueue;
        std::unordered_map<std::string, Entry, SvHash, std::equal_to<>> map;

        void setMaxBytes(std::size_t bytes) {
            std::unique_lock lock(mutex);
            maxBytes.store(bytes, std::memory_order_release);
        }

        std::optional<http::Response> get(
            std::string_view key,
            uint64_t currentGen,
            bool enableGzip = true,
            bool clientAcceptsGzip = false,
            std::string_view ifNoneMatch = ""
        ) {
            const std::size_t limitBytes = maxBytes.load(std::memory_order_acquire);
            if (limitBytes == 0 || generation.load(std::memory_order_acquire) != currentGen) {
                return std::nullopt;
            }
            std::shared_ptr<const std::string> rawCopy;
            std::shared_ptr<const std::string> gzCopy;
            char etagLocal[32]{};
            uint8_t etagLenLocal = 0;
            bool depLocal = false;
            bool needPromoteGzip = false;
            {
                std::shared_lock lock(mutex);
                if (generation.load(std::memory_order_relaxed) != currentGen) {
                    return std::nullopt;
                }
                auto it = map.find(key);
                if (it == map.end()) return std::nullopt;
                const Entry& e = it->second;
                std::string_view ev = e.etagView();
                if (!ifNoneMatch.empty() && util::ifNoneMatchMatches(ifNoneMatch, ev)) {
                    return http::Response::notModified(ev, true, e.deprecated);
                }
                if (clientAcceptsGzip) {
                    if (e.gzipBody) {
                        http::Response r = http::Response::jsonGzipShared(e.gzipBody, ev, 200);
                        r.deprecatedHeader = e.deprecated;
                        return r;
                    }
                    if (!enableGzip || e.gzipTried || !e.rawBody || e.rawBody->size() < 256) {
                        if (e.rawBody) {
                            http::Response r = http::Response::jsonShared(e.rawBody, 200);
                            r.setEtag(ev);
                            r.varyAcceptEncoding = true;
                            r.deprecatedHeader = e.deprecated;
                            return r;
                        }
                        return std::nullopt;
                    }
                    // Lazy one-time gzip promotion outside shared_lock
                    rawCopy = e.rawBody;
                    needPromoteGzip = true;
                } else {
                    if (e.rawBody) {
                        http::Response r = http::Response::jsonShared(e.rawBody, 200);
                        r.setEtag(ev);
                        r.varyAcceptEncoding = true;
                        r.deprecatedHeader = e.deprecated;
                        return r;
                    }
                    // Lazy one-time raw promotion from gzip-only entry outside shared_lock
                    gzCopy = e.gzipBody;
                }
                etagLenLocal = e.etagLen;
                if (etagLenLocal > 0) std::memcpy(etagLocal, e.etag, etagLenLocal);
                depLocal = e.deprecated;
            }

            std::string_view evLocal(etagLocal, etagLenLocal);
            if (needPromoteGzip && rawCopy) {
                std::shared_ptr<const std::string> newGz;
                if (auto gz = util::gzipCompress(*rawCopy, true); gz && gz->size() * 100 <= rawCopy->size() * 88) {
                    newGz = std::make_shared<const std::string>(std::move(*gz));
                }
                {
                    std::unique_lock lock(mutex);
                    if (generation.load(std::memory_order_relaxed) == currentGen) {
                        if (auto it = map.find(key); it != map.end()) {
                            it->second.gzipTried = true;
                            if (newGz && !it->second.gzipBody &&
                                totalBytes + newGz->size() <= limitBytes) {
                                totalBytes += newGz->size();
                                it->second.gzipBody = newGz;
                            }
                        }
                    }
                }
                if (newGz) {
                    http::Response r = http::Response::jsonGzipShared(std::move(newGz), evLocal, 200);
                    r.deprecatedHeader = depLocal;
                    return r;
                }
                http::Response r = http::Response::jsonShared(std::move(rawCopy), 200);
                r.setEtag(evLocal);
                r.varyAcceptEncoding = true;
                r.deprecatedHeader = depLocal;
                return r;
            }

            if (gzCopy) {
                if (auto plain = util::gzipDecompress(*gzCopy)) {
                    auto newRaw = std::make_shared<const std::string>(std::move(*plain));
                    {
                        std::unique_lock lock(mutex);
                        if (generation.load(std::memory_order_relaxed) == currentGen) {
                            if (auto it = map.find(key); it != map.end() && !it->second.rawBody) {
                                if (newRaw->size() <= limitBytes / 2 && totalBytes + newRaw->size() <= limitBytes) {
                                    totalBytes += newRaw->size();
                                    it->second.rawBody = newRaw;
                                }
                            }
                        }
                    }
                    http::Response r = http::Response::jsonShared(std::move(newRaw), 200);
                    r.setEtag(evLocal);
                    r.varyAcceptEncoding = true;
                    r.deprecatedHeader = depLocal;
                    return r;
                }
            }
            return std::nullopt;
        }

        void putAndDecorate(
            const std::string& key,
            uint64_t snapGen,
            uint64_t nowGen,
            http::Response& resp,
            bool deprecated,
            bool enableGzip,
            bool clientAcceptsGzip,
            std::string_view ifNoneMatch
        ) {
            if (resp.status != 200) return;
            std::string_view bv = resp.bodyView();
            if (!deprecated && !bv.starts_with("{\"errno\":0,")) return;

            char etagBuf[32]{};
            std::size_t etagLen = util::formatWeakEtag(etagBuf, nowGen, bv);
            std::string_view etagSv(etagBuf, etagLen);

            std::shared_ptr<const std::string> gzPtr;
            std::shared_ptr<const std::string> rawPtr;
            bool gzipTried = false;
            // Demand-driven storage:
            // - Gzip clients (real browsers/CDNs) -> store compact pre-gzipped payload ONLY (4-5x cache density!)
            // - Non-gzip clients (raw API/bench)  -> store raw payload ONLY (0 compression & 0 inflate CPU!)
            if (enableGzip && clientAcceptsGzip && bv.size() >= 256) {
                gzipTried = true;
                if (auto gz = util::gzipCompress(bv, true); gz && gz->size() * 100 <= bv.size() * 88) {
                    gzPtr = std::make_shared<const std::string>(std::move(*gz));
                }
            }
            if (!gzPtr) {
                rawPtr = resp.sharedBody
                    ? resp.sharedBody
                    : std::make_shared<const std::string>(bv.data(), bv.size());
            }

            const std::size_t limitBytes = maxBytes.load(std::memory_order_acquire);
            if (limitBytes > 0 && snapGen == nowGen) {
                std::size_t storedPayload = gzPtr ? gzPtr->size() : rawPtr->size();
                std::size_t entrySize = key.size() + storedPayload;
                if (entrySize > 0 && entrySize <= limitBytes / 2) {
                    std::unique_lock lock(mutex);
                    uint64_t curGen = generation.load(std::memory_order_relaxed);
                    if (snapGen < curGen) {
                        // Never regress cache generation backwards on slow concurrent reads
                    } else {
                        if (snapGen > curGen) {
                            map.clear();
                            evictQueue.clear();
                            totalBytes = 0;
                            generation.store(snapGen, std::memory_order_release);
                        }
                        auto initEntry = [&](Entry& e) {
                            e.rawBody = rawPtr;
                            e.gzipBody = gzPtr;
                            e.etagLen = static_cast<uint8_t>(etagLen);
                            std::memcpy(e.etag, etagBuf, etagLen + 1);
                            e.deprecated = deprecated;
                            e.gzipTried = gzipTried;
                        };
                        if (auto it = map.find(key); it != map.end()) {
                            totalBytes -= (it->first.size() + it->second.payloadBytes());
                            initEntry(it->second);
                            totalBytes += entrySize;
                            while (!evictQueue.empty() && totalBytes > limitBytes) {
                                std::string oldest = std::move(evictQueue.front());
                                evictQueue.pop_front();
                                if (oldest == key) continue;
                                if (auto it2 = map.find(oldest); it2 != map.end()) {
                                    totalBytes -= (it2->first.size() + it2->second.payloadBytes());
                                    map.erase(it2);
                                }
                            }
                        } else {
                            while (!evictQueue.empty() && (totalBytes + entrySize > limitBytes || map.size() >= 128)) {
                                auto it2 = map.find(evictQueue.front());
                                if (it2 != map.end()) {
                                    totalBytes -= (it2->first.size() + it2->second.payloadBytes());
                                    map.erase(it2);
                                }
                                evictQueue.pop_front();
                            }
                            Entry e{};
                            initEntry(e);
                            evictQueue.push_back(key);
                            map.emplace(key, std::move(e));
                            totalBytes += entrySize;
                        }
                    }
                }
            }

            // Decorate the live miss response with ETag / 304 / pre-gzipped body
            if (!ifNoneMatch.empty() && util::ifNoneMatchMatches(ifNoneMatch, etagSv)) {
                resp = http::Response::notModified(etagSv, true, deprecated);
                return;
            }
            if (clientAcceptsGzip && gzPtr) {
                resp = http::Response::jsonGzipShared(std::move(gzPtr), etagSv, 200);
                resp.deprecatedHeader = deprecated;
                return;
            }
            resp.setEtag(etagSv);
            resp.varyAcceptEncoding = true;
            if (deprecated) resp.deprecatedHeader = true;
        }

        void clear() {
            std::unique_lock lock(mutex);
            map.clear();
            evictQueue.clear();
            totalBytes = 0;
        }
    };
    mutable PublicReadCache mCommentCache;
    mutable PublicReadCache mCounterCache;

    // Event-driven 0-Hz tickless idle memory reclamation (arms once per traffic burst, disarms when idle)
    mutable std::atomic<int64_t> mLastActivityMs{-1};
    mutable std::atomic<bool> mIdleReclaimed{true};
    mutable std::atomic<bool> mIdleTimerArmed{false};
    mutable runtime::IoTimerNode mIdleTimer{};
    int64_t mIdleThresholdMs = 1500;

    void markActivity() const noexcept;
    static void onIdleTimer(void* user) noexcept;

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
    ~WalineService();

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
