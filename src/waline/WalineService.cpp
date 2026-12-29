#include "waline/WalineService.h"

#include <algorithm>
#include <cstring>

#ifdef XALINE_USE_MIMALLOC
#include <mimalloc.h>
#elif defined(__GLIBC__)
#include <malloc.h>
#endif

#include "runtime/HttpClient.h"
#include "util/Crypto.h"
#include "util/Gzip.h"
#include "util/Locale.h"
#include "util/Log.h"
#include "util/StringUtil.h"
#include "util/UserAgent.h"
#include "waline/Anchor.h"
#include "waline/Avatar.h"
#include "waline/Pages.h"

namespace xaline::waline {

WalineService::WalineService(Config cfg, runtime::ThreadPool& pool, runtime::IoContext& io)
    : mCfg(std::move(cfg)),
      mStore(mCfg.sqlitePath, mCfg.tablePrefix, mCfg.dbReaders, mCfg.sqliteCacheKb),
      mMarkdown(MarkdownOptions{
          mCfg.mdEmoji, mCfg.mdSub, mCfg.mdSup, mCfg.mdSpoiler, mCfg.mdCacheCapacity
      }),
      mPow(mCfg.powSecret, mCfg.powMax, mCfg.powTtl),
      mNotify(mCfg),
      mPool(pool),
      mIo(io) {
    mSecurityRules.compile(mCfg);
    if (!mCfg.ip2regionDbV4.empty()) mIp2Region.loadV4(mCfg.ip2regionDbV4);
    if (!mCfg.ip2regionDbV6.empty()) mIp2Region.loadV6(mCfg.ip2regionDbV6);
    if (mCfg.readCacheMaxBytes > 0) {
        // Split budget: 75% comment threads, 25% article counters
        std::size_t counterBudget = std::max<std::size_t>(16384, mCfg.readCacheMaxBytes / 4);
        std::size_t commentBudget = (mCfg.readCacheMaxBytes > counterBudget)
                                        ? (mCfg.readCacheMaxBytes - counterBudget)
                                        : counterBudget;
        mCommentCache.setMaxBytes(commentBudget);
        mCounterCache.setMaxBytes(counterBudget);
    }
}

WalineService::~WalineService() {
    mIo.cancelIoTimer(mIdleTimer);
}

void WalineService::markActivity() const noexcept {
    mLastActivityMs.store(util::steadyNowMs(), std::memory_order_relaxed);
    if (mIdleReclaimed.load(std::memory_order_relaxed)) {
        mIdleReclaimed.store(false, std::memory_order_release);
    }
    if (!mIdleTimerArmed.exchange(true, std::memory_order_acq_rel)) {
        try {
            mIo.armIoTimer(
                mIdleTimer,
                std::chrono::milliseconds(mIdleThresholdMs),
                &WalineService::onIdleTimer,
                const_cast<WalineService*>(this)
            );
        } catch (...) {
            mIdleTimerArmed.store(false, std::memory_order_release);
        }
    }
}

void WalineService::onIdleTimer(void* user) noexcept {
    auto* self = static_cast<WalineService*>(user);
    if (!self || self->mIo.isStopping()) {
        if (self) self->mIdleTimerArmed.store(false, std::memory_order_release);
        return;
    }
    int64_t nowMs = util::steadyNowMs();
    int64_t lastMs = self->mLastActivityMs.load(std::memory_order_relaxed);
    int64_t elapsed = nowMs - lastMs;
    if (lastMs >= 0 && elapsed < self->mIdleThresholdMs) {
        int64_t rem = std::max<int64_t>(50, self->mIdleThresholdMs - elapsed);
        try {
            self->mIo.armIoTimer(self->mIdleTimer, std::chrono::milliseconds(rem), &WalineService::onIdleTimer, self);
            return;
        } catch (...) {
            self->mIdleTimerArmed.store(false, std::memory_order_release);
            return;
        }
    }
    // Disarm completely -> event loop enters 0-Hz tickless sleep until the next request arrives!
    self->mIdleTimerArmed.store(false, std::memory_order_release);
    try {
        self->maybeReclaimIdleMemory(0);
    } catch (...) {
    }
}

bool WalineService::isFastInlineReadRoute(const http::Request& req) const noexcept {
    // Only pure read routes run inline on the epoll loop; disk writes ALWAYS run on the background
    // worker so slow-SSD fdatasync/WAL checkpoints never stall concurrent readers!
    if (req.method != "GET") return false;
    if (!mCfg.secureDomains.empty()) {
        if (!mCfg.disableOAuthDiscovery || mSecurityRules.hasRegexSecureDomains()) {
            return false;
        }
    }
    if (req.path == "/" || req.path.empty() || req.path == "/ui" ||
        req.path == "/favicon.ico" || req.path == "/healthz") {
        return true;
    }
    if (req.path.starts_with("/ui/")) {
        return mCfg.disableOAuthDiscovery;
    }
    std::string_view sub = req.path;
    if (sub == "/api" || sub.starts_with("/api/")) sub.remove_prefix(4);
    while (sub.size() > 1 && sub.back() == '/') sub.remove_suffix(1);
    if (sub == "/pow") return true;
    // Never run heavy admin listing scans inline on the I/O thread
    if (sub == "/comment" && req.query.get("type").value_or("") == "list") {
        return false;
    }
    if (sub == "/article" || sub == "/comment" || sub == "/comment/rss" || sub == "/token") {
        // Avoid blocking the I/O thread on ReadLease when all reader connections are currently busy
        // (e.g., eco mode 1 reader running /api/db export on a worker thread)
        return mStore.hasIdleReadConn();
    }
    return false;
}

bool WalineService::canUseAsyncCommentBatch() const noexcept {
    return mCfg.turnstileSecret.empty() && mCfg.recaptchaV3Secret.empty() &&
           mCfg.akismetKey.empty() && mCfg.regionLookupUrl.empty() &&
           !mCfg.syncNotify &&
           (mCfg.secureDomains.empty() || (mCfg.disableOAuthDiscovery && !mSecurityRules.hasRegexSecureDomains())) &&
           !mSecurityRules.hasRegexForbiddenWords() &&
           mStore.hasIdleReadConn();
}

void WalineService::enqueueArticleOp(PendingArticleOp* op) {
    bool needStart = false;
    {
        std::lock_guard lock(mArticleBatchMutex);
        mArticleBatchQueue.push_back(op);
        if (!mArticleBatchRunning) {
            mArticleBatchRunning = true;
            needStart = true;
        }
    }
    if (needStart) {
        bool posted = mPool.post([this]() { runArticleBatchLoop(); });
        if (!posted) {
            std::vector<PendingArticleOp*> failed;
            {
                std::lock_guard lock(mArticleBatchMutex);
                failed.swap(mArticleBatchQueue);
                mArticleBatchRunning = false;
            }
            auto ex = std::make_exception_ptr(std::runtime_error("ThreadPool is shutting down"));
            for (auto* p : failed) {
                p->ex = ex;
                mIo.post(p->continuation);
            }
        }
    }
}

void WalineService::runArticleBatchLoop() {
    while (true) {
        std::vector<PendingArticleOp*> batch;
        {
            std::lock_guard lock(mArticleBatchMutex);
            if (mArticleBatchQueue.empty()) {
                mArticleBatchRunning = false;
                return;
            }
            batch.swap(mArticleBatchQueue);
        }
        try {
            std::vector<db::SqliteStore::CounterOp> ops;
            ops.reserve(batch.size());
            for (auto* p : batch) ops.push_back(p->op);
            auto results = mStore.changeCountersBatch(ops);
            for (std::size_t i = 0; i < batch.size(); ++i) {
                batch[i]->result = results[i];
            }
        } catch (...) {
            auto ex = std::current_exception();
            for (auto* p : batch) p->ex = ex;
        }
        for (auto* p : batch) {
            mIo.post(p->continuation);
        }
    }
}

void WalineService::enqueueCommentOp(PendingCommentOp* op) {
    bool needStart = false;
    {
        std::lock_guard lock(mCommentBatchMutex);
        mCommentBatchQueue.push_back(op);
        if (!mCommentBatchRunning) {
            mCommentBatchRunning = true;
            needStart = true;
        }
    }
    if (needStart) {
        bool posted = mPool.post([this]() { runCommentBatchLoop(); });
        if (!posted) {
            std::vector<PendingCommentOp*> failed;
            {
                std::lock_guard lock(mCommentBatchMutex);
                failed.swap(mCommentBatchQueue);
                mCommentBatchRunning = false;
            }
            auto ex = std::make_exception_ptr(std::runtime_error("ThreadPool is shutting down"));
            for (auto* p : failed) {
                p->ex = ex;
                mIo.post(p->continuation);
            }
        }
    }
}

void WalineService::runCommentBatchLoop() {
    while (true) {
        std::vector<PendingCommentOp*> batch;
        {
            std::lock_guard lock(mCommentBatchMutex);
            if (mCommentBatchQueue.empty()) {
                mCommentBatchRunning = false;
                return;
            }
            batch.swap(mCommentBatchQueue);
        }
        try {
            std::vector<db::SqliteStore::CommentBatchItem> items;
            items.reserve(batch.size());
            for (auto* p : batch) items.push_back(p->item);
            auto results = mStore.addCommentsBatch(items);
            for (std::size_t i = 0; i < batch.size(); ++i) {
                batch[i]->result = std::move(results[i]);
            }
        } catch (...) {
            auto ex = std::current_exception();
            for (auto* p : batch) p->ex = ex;
        }
        for (auto* p : batch) {
            mIo.post(p->continuation);
        }
    }
}

coro::Task<http::Response> WalineService::handleArticlePostAsync(const http::Request& req) {
    std::string_view subPath = req.path;
    bool deprecated = false;
    if (subPath == "/api" || subPath.starts_with("/api/")) subPath.remove_prefix(4);
    else deprecated = true;

    if (!mCfg.secureDomains.empty()) {
        bool hasOAuthCode = req.query.has("code");
        auto oauthSvcs = getOAuthServices(false);
        if (!checkReferrerSecureDomains(
                mCfg, oauthSvcs, req.path, hasOAuthCode,
                req.header("referer").value_or(""),
                req.header("origin").value_or(""),
                &mSecurityRules)) {
            co_return failResponse(403, 403, "FORBIDDEN", "", deprecated);
        }
    }

    if (isIpDisallowed(mCfg, req.clientIp)) {
        co_return failResponse(403, 403, "FORBIDDEN", "", deprecated);
    }

    RequestCtx ctx{req};
    ctx.deprecated = deprecated;
    if (auto l = req.query.get("lang"); l && !l->empty()) ctx.lang = std::string(*l);

    json::ReadDoc bodyDoc;
    parseBodyAsJson(req, bodyDoc);
    yyjson_val* body = bodyDoc.root();

    auto pathOpt = json::asString(yyjson_obj_get(body, "path"));
    if (!pathOpt || pathOpt->empty() || pathOpt->size() > 2048) {
        co_return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"path","rule":"required"})");
    }

    std::string type = "time";
    if (yyjson_val* tv = yyjson_obj_get(body, "type")) {
        auto ts = json::asString(tv);
        if (!ts || ts->empty()) co_return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"type"})");
        type = std::string(*ts);
    }
    if (!util::isValidPublicCounterType(type) && !mStore.hasCounterColumn(type)) {
        co_return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"type"})");
    }

    std::string action = "inc";
    if (yyjson_val* av = yyjson_obj_get(body, "action")) {
        auto as = json::asString(av);
        if (!as || (*as != "inc" && *as != "desc")) {
            co_return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"action"})");
        }
        action = std::string(*as);
    }

    struct ArticleBatchAwaiter {
        WalineService* svc;
        PendingArticleOp op;
        bool await_ready() const noexcept { return false; }
        void await_suspend(std::coroutine_handle<> h) {
            op.continuation = h;
            svc->enqueueArticleOp(&op);
        }
        std::optional<int64_t> await_resume() {
            if (op.ex) std::rethrow_exception(op.ex);
            return op.result;
        }
    };

    ArticleBatchAwaiter aw{
        this,
        PendingArticleOp{
            db::SqliteStore::CounterOp{
                std::string(*pathOpt), type, action == "inc",
                util::formatIso8601Utc(util::nowEpochMs())
            },
            std::nullopt, nullptr, {}
        }
    };

    auto updated = co_await aw;
    if (!updated.has_value()) {
        co_return okResponse(ctx.deprecated ? "0" : "[0]", ctx.deprecated, ctx.deprecated);
    }
    if (ctx.deprecated) {
        co_return okResponse(std::to_string(*updated), true, true);
    }

    json::WriteDoc doc;
    auto* arr = doc.arr();
    auto* obj = doc.obj();
    doc.addIntKey(obj, type, *updated);
    doc.appendVal(arr, obj);
    doc.setRoot(arr);
    co_return okResponse(doc.dump(), false, false);
}

coro::Task<http::Response> WalineService::handleCommentPostAsync(const http::Request& req) {
    bool deprecated = !(req.path == "/api" || req.path.starts_with("/api/"));
    if (!mCfg.secureDomains.empty()) {
        bool hasOAuthCode = req.query.has("code");
        auto oauthSvcs = getOAuthServices(false);
        if (!checkReferrerSecureDomains(
                mCfg, oauthSvcs, req.path, hasOAuthCode,
                req.header("referer").value_or(""),
                req.header("origin").value_or(""),
                &mSecurityRules)) {
            co_return failResponse(403, 403, "FORBIDDEN", "", deprecated);
        }
    }

    RequestCtx ctx{req};
    ctx.deprecated = deprecated;
    if (auto l = req.query.get("lang"); l && !l->empty()) ctx.lang = std::string(*l);
    ctx.serverUrl = !mCfg.serverUrl.empty() ? mCfg.serverUrl : req.serverOrigin;
    while (!ctx.serverUrl.empty() && ctx.serverUrl.back() == '/') ctx.serverUrl.pop_back();
    resolveSession(ctx, false);
    if (ctx.isResetToken()) {
        co_return failResponse(403, 403, "FORBIDDEN", "", deprecated);
    }

    db::SqliteStore::CommentBatchItem batchItem;
    std::string rawComment;
    if (auto errResp = prepareCommentPost(ctx, batchItem, rawComment)) {
        co_return std::move(*errResp);
    }

    struct CommentBatchAwaiter {
        WalineService* svc;
        PendingCommentOp op;
        bool await_ready() const noexcept { return false; }
        void await_suspend(std::coroutine_handle<> h) {
            op.continuation = h;
            svc->enqueueCommentOp(&op);
        }
        db::SqliteStore::CommentBatchResult await_resume() {
            if (op.ex) std::rethrow_exception(op.ex);
            return std::move(op.result);
        }
    };

    CommentBatchAwaiter aw{
        this,
        PendingCommentOp{std::move(batchItem), {}, nullptr, {}}
    };

    auto res = co_await aw;
    if (res.status == db::SqliteStore::CommentBatchResult::Status::Duplicate) {
        co_return failLocalized(ctx, "Duplicate Content");
    }
    if (res.status == db::SqliteStore::CommentBatchResult::Status::TooFast) {
        co_return failLocalized(ctx, "Comment too fast!");
    }
    co_return finishCommentPost(ctx, res.saved, rawComment);
}

void WalineService::maybeReclaimIdleMemory(int64_t idleThresholdMs) {
    if (mIdleReclaimed.load(std::memory_order_acquire)) return;
    int64_t lastMs = mLastActivityMs.load(std::memory_order_relaxed);
    if (lastMs < 0 || (idleThresholdMs > 0 && (util::steadyNowMs() - lastMs) < idleThresholdMs)) return;
    if (!mIdleReclaimed.exchange(true, std::memory_order_acq_rel)) {
        // Offload SQLite release + worker-thread allocator purge to worker pool, and purge ioThread heap here
        mPool.post([this]() {
            mStore.releaseMemory();
#ifdef XALINE_USE_MIMALLOC
            mi_collect(true);
#elif defined(__GLIBC__)
            malloc_trim(0);
#endif
        });
#ifdef XALINE_USE_MIMALLOC
        mi_collect(true);
#elif defined(__GLIBC__)
        malloc_trim(0);
#endif
    }
}

int WalineService::computeLevel(const std::vector<int>& levels, int64_t count) noexcept {
    if (count <= 0 || levels.empty()) return 0;
    int result = 0;
    for (std::size_t i = 0; i < levels.size(); ++i) {
        if (levels[i] <= count) result = static_cast<int>(i);
    }
    return result;
}

std::vector<OAuthServiceInfo> WalineService::getOAuthServices(bool forceFetch) {
    if (mCfg.disableOAuthDiscovery || mCfg.oauthUrl.empty()) return {};

    int64_t now = util::steadyNowSec();
    {
        std::lock_guard lock(mOAuthCacheMutex);
        if (!forceFetch && mOAuthCacheValid && now < mOAuthCacheExpireSec) {
            return mOAuthServicesCache;
        }
    }

    std::vector<OAuthServiceInfo> fetched;
    auto resp = runtime::HttpClient::get(mCfg.oauthUrl, {{"User-Agent", "@waline"}}, 3000);
    if (resp.ok()) {
        auto doc = json::ReadDoc::parse(resp.body);
        if (doc && yyjson_is_obj(doc.root())) {
            yyjson_val* svcs = yyjson_obj_get(doc.root(), "services");
            if (svcs && yyjson_is_arr(svcs)) {
                std::size_t idx = 0, max = 0;
                yyjson_val* item = nullptr;
                yyjson_arr_foreach(svcs, idx, max, item) {
                    if (!yyjson_is_obj(item)) continue;
                    auto name = json::asString(yyjson_obj_get(item, "name"));
                    if (!name || !util::isValidOAuthProviderName(*name)) continue;
                    auto origin = json::asString(yyjson_obj_get(item, "origin"));
                    fetched.push_back({std::string(*name), origin ? std::string(*origin) : ""});
                }
            }
        }
    }

    {
        std::lock_guard lock(mOAuthCacheMutex);
        mOAuthServicesCache = fetched;
        // Cache successful fetches for 10 minutes, failures for 60 seconds
        mOAuthCacheExpireSec = now + (resp.ok() ? 600 : 60);
        mOAuthCacheValid = true;
    }
    return fetched;
}

http::Response WalineService::okResponse(std::string_view dataJson, bool raw, bool deprecated) {
    http::Response r;
    if (raw) {
        r = http::Response::json(std::string(dataJson), 200);
    } else {
        std::string body;
        body.reserve(dataJson.size() + 32);
        body += "{\"errno\":0,\"errmsg\":\"\",\"data\":";
        body += dataJson;
        body += '}';
        r = http::Response::json(std::move(body), 200);
    }
    if (deprecated) r.setHeader("Deprecation", "true");
    return r;
}

http::Response WalineService::okEmptyResponse(bool deprecated) {
    http::Response r = http::Response::json("{\"errno\":0,\"errmsg\":\"\",\"data\":\"\"}", 200);
    if (deprecated) r.setHeader("Deprecation", "true");
    return r;
}

http::Response WalineService::failResponse(
    int httpStatus,
    int errnoVal,
    std::string_view message,
    std::string_view detailsJson,
    bool deprecated
) {
    std::string body = "{\"errno\":" + std::to_string(errnoVal) +
                       ",\"errmsg\":" + json::quoteString(message);
    if (!detailsJson.empty()) {
        body += ",\"data\":";
        body += detailsJson;
    }
    body += '}';
    http::Response r = http::Response::json(std::move(body), httpStatus);
    if (deprecated) r.setHeader("Deprecation", "true");
    return r;
}

http::Response WalineService::failLocalized(
    const RequestCtx& ctx,
    std::string_view keyOrCode,
    std::string_view detailsJson,
    int httpStatus
) {
    std::string msg = util::localize(keyOrCode, ctx.lang);
    return failResponse(httpStatus, 1001, msg, detailsJson, ctx.deprecated);
}

http::Response WalineService::parseBodyAsJson(const http::Request& req, json::ReadDoc& outDoc) {
    auto ct = req.header("content-type").value_or("");
    if (ct.find("application/x-www-form-urlencoded") != std::string_view::npos) {
        auto form = util::parseQueryString(req.body);
        json::WriteDoc wd;
        auto* root = wd.obj();
        for (const auto& [k, v] : form.pairs) {
            wd.addStrKey(root, k, v);
        }
        wd.setRoot(root);
        outDoc = json::ReadDoc::parse(wd.dump());
        return http::Response{};
    }

    if (util::trimView(req.body).empty()) {
        outDoc = json::ReadDoc::parse("{}");
        return http::Response{};
    }

    outDoc = json::ReadDoc::parse(req.body);
    if (!outDoc || !yyjson_is_obj(outDoc.root())) {
        outDoc = json::ReadDoc::parse("{}");
    }
    return http::Response{};
}

yyjson_mut_val* WalineService::formatCommentJson(
    const db::CommentRow& row,
    const RequestCtx& ctx,
    const std::unordered_map<std::string, db::UserRow>& usersById,
    std::optional<int> level,
    json::WriteDoc& doc,
    std::string* outRenderedHtml
) const {
    const bool admin = ctx.isAdmin();
    yyjson_mut_val* obj = doc.obj();

    const db::UserRow* author = nullptr;
    if (!row.userId.empty()) {
        if (auto it = usersById.find(row.userId); it != usersById.end()) {
            author = &it->second;
        }
    }

    std::string_view nick = author ? std::string_view(author->displayName) : std::string_view(row.nick);
    std::string_view mail = author ? std::string_view(author->email) : std::string_view(row.mail);
    std::string_view rawLink = author ? std::string_view(author->url) : std::string_view(row.link);
    std::string_view link = util::isSafeExternalUrl(rawLink) ? rawLink : std::string_view{};
    std::string_view explicitAvatar = author ? std::string_view(author->avatar) : std::string_view{};

    doc.addStr(obj, "objectId", row.objectId);
    if (!row.userId.empty()) doc.addStr(obj, "user_id", row.userId);
    doc.addStr(obj, "status", row.status.empty() ? "approved" : row.status);
    doc.addInt(obj, "like", std::max<int64_t>(0, row.like));
    doc.addStr(obj, "link", link);
    doc.addStr(obj, "nick", nick);
    doc.addStr(obj, "url", row.url);

    if (admin) {
        doc.addStr(obj, "mail", mail);
        doc.addStr(obj, "ip", row.ip);
        doc.addStr(obj, "ua", row.ua);
    }

    if (author) {
        // Never leak raw verify:<secret_token>:<expiry> or banned moderation state publicly!
        std::string_view publicType;
        if (admin) {
            publicType = author->type.starts_with("verify:") ? std::string_view("verify") : std::string_view(author->type);
        } else {
            publicType = (author->type == "administrator") ? std::string_view("administrator") : std::string_view("guest");
        }
        doc.addStr(obj, "type", publicType);
        if (!author->label.empty()) doc.addStr(obj, "label", author->label);
    }

    if (!row.rid.empty() && row.rid != "0") doc.addStr(obj, "rid", row.rid);
    if (!row.pid.empty() && row.pid != "0") doc.addStr(obj, "pid", row.pid);

    if ((row.rid.empty() || row.rid == "0") && (row.pid.empty() || row.pid == "0")) {
        if (auto* anchorVal = readNormalizedAnchor(row.anchor, doc)) {
            doc.addVal(obj, "anchor", anchorVal);
        }
        doc.addBool(obj, "sticky", row.sticky);
    } else if (row.sticky) {
        doc.addBool(obj, "sticky", true);
    }

    if (level.has_value()) {
        doc.addInt(obj, "level", *level);
    }

    if (admin || !mCfg.disableUserAgent) {
        util::withParsedUserAgent(row.ua, [&](std::string_view browser, std::string_view os) {
            doc.addStr(obj, "browser", browser);
            doc.addStr(obj, "os", os);
        });
    }

    doc.addStr(obj, "avatar", resolveAvatar(mCfg, explicitAvatar, mail, nick));

    // Only expose raw Markdown `orig` to administrators or the comment's own author
    if (admin || (ctx.user.has_value() && !row.userId.empty() && row.userId == ctx.user->objectId)) {
        doc.addStr(obj, "orig", row.comment);
    }

    if ((admin || !mCfg.disableRegion) && !row.ip.empty() && mIp2Region.hasAny()) {
        std::string addr = mIp2Region.lookup(row.ip, admin ? 3 : 1);
        if (!addr.empty()) doc.addStr(obj, "addr", addr);
    }

    if (outRenderedHtml) {
        *outRenderedHtml = mMarkdown.render(row.comment);
        doc.addStr(obj, "comment", *outRenderedHtml);
    } else {
        mMarkdown.withRendered(row.comment, [&](std::string_view rendered) {
            doc.addStr(obj, "comment", rendered);
        });
    }

    int64_t tsMs = util::parseTimestampMs(row.insertedAt);
    doc.addInt(obj, "time", tsMs);
    if (ctx.deprecated) {
        doc.addStr(obj, "insertedAt", row.insertedAt);
    }

    return obj;
}

yyjson_mut_val* WalineService::formatUserJson(
    const db::UserRow& u,
    json::WriteDoc& doc,
    bool includeToken,
    std::string_view token,
    bool passwordAsNull,
    bool includeStorage,
    bool isSelf
) const {
    yyjson_mut_val* obj = doc.obj();
    doc.addStr(obj, "objectId", u.objectId);
    doc.addStr(obj, "email", u.email);
    doc.addStr(obj, "display_name", u.displayName);
    doc.addStr(obj, "url", util::isSafeExternalUrl(u.url) ? std::string_view(u.url) : std::string_view{});
    // Never expose raw verify:<secret_token>:<expiry> verification token in API responses
    std::string_view safeType = u.type.starts_with("verify:") ? std::string_view("verify") : std::string_view(u.type);
    doc.addStr(obj, "type", safeType);
    if (!u.label.empty()) doc.addStr(obj, "label", u.label);
    // Never leak raw TOTP 2FA secret in user/token JSON; only emit boolean flag for the user themselves
    if (isSelf && !u.twoFa.empty()) doc.addBool(obj, "2fa", true);
    doc.addStr(obj, "avatar", resolveAvatar(mCfg, u.avatar, u.email, u.displayName));
    for (const auto& [prov, val] : u.oauthIds) {
        if (!val.empty()) doc.addStrKey(obj, prov, val);
    }
    if (passwordAsNull) doc.addNull(obj, "password");
    if (includeToken && !token.empty()) doc.addStr(obj, "token", token);
    if (includeStorage) doc.addStr(obj, "storage", "sqlite");
    return obj;
}

std::string WalineService::issueSessionToken(const db::UserRow& u) const {
    std::string pv = crypto::computePasswordVersion(u.password, mCfg.jwtSecret);
    return crypto::jwtSignClaimsHs256(u.objectId, mCfg.jwtSecret, mCfg.jwtTtlSec, "", pv);
}

std::string WalineService::issuePasswordResetToken(const db::UserRow& u) const {
    std::string pv = crypto::computePasswordVersion(u.password, mCfg.jwtSecret);
    return crypto::jwtSignClaimsHs256(u.objectId, mCfg.jwtSecret, 3600, "reset", pv);
}

void WalineService::resolveSession(RequestCtx& ctx, bool allowStateParam) {
    std::string token;
    if (allowStateParam) {
        if (auto stateTok = ctx.req.query.get("state"); stateTok && !stateTok->empty()) {
            token = std::string(*stateTok);
        }
    }
    if (token.empty()) {
        if (auto auth = ctx.req.header("authorization")) {
            if (auth->starts_with("Bearer ") || auth->starts_with("bearer ")) {
                token = std::string(auth->substr(7));
            }
        }
    }
    if (token.empty()) return;

    auto claims = crypto::jwtVerifyDetailedHs256(token, mCfg.jwtSecret);
    if (!claims || claims->subject.empty()) return;

    auto user = mStore.getUserById(claims->subject, true);
    if (!user) return;

    // If token carries a password-version fingerprint, revoke immediately if password changed!
    if (!claims->passwordVersion.empty()) {
        std::string currentPv = crypto::computePasswordVersion(user->password, mCfg.jwtSecret);
        if (!crypto::timingSafeEqual(claims->passwordVersion, currentPv)) {
            return;
        }
    }

    ctx.user = std::move(user);
    ctx.token = std::move(token);
    ctx.tokenPurpose = std::move(claims->purpose);
}

std::optional<http::Response> WalineService::tryFastPublicCacheHit(const http::Request& req) const {
    if (req.method == "GET" && req.path == "/healthz") {
        http::Response r = http::Response::json(
            "{\"ok\":true,\"version\":\"" XALINE_VERSION "\",\"protocol\":\"1.45.0\"}", 200
        );
        r.setHeader("Cache-Control", "no-store");
        return r;
    }
    if (req.method != "GET" || mCfg.readCacheMaxBytes == 0) return std::nullopt;
    // Skip fast path if SECURE_DOMAINS requires OAuth discovery, regex matching, or request carries auth
    if (!mCfg.secureDomains.empty()) {
        if (!mCfg.disableOAuthDiscovery || mSecurityRules.hasRegexSecureDomains()) return std::nullopt;
        if (!checkReferrerSecureDomains(
                mCfg, {}, req.path, false,
                req.header("referer").value_or(""),
                req.header("origin").value_or(""),
                &mSecurityRules)) {
            return std::nullopt;
        }
    }

    std::string_view sub = req.path;
    bool deprecated = false;
    if (sub == "/api" || sub.starts_with("/api/")) sub.remove_prefix(4);
    else deprecated = true;
    while (sub.size() > 1 && sub.back() == '/') sub.remove_suffix(1);

    bool isArticle = (sub == "/article");
    bool isComment = (sub == "/comment");
    if (!isArticle && !isComment) return std::nullopt;

    if (isComment) {
        if (req.header("authorization").has_value()) return std::nullopt;
        if (req.query.get("type").value_or("") == "list") return std::nullopt;
    }

    std::string_view lang = req.query.get("lang").value_or("en-us");
    if (lang.empty()) lang = "en-us";

    // Build cache key on stack buffer when <= 512 bytes (zero heap allocation!)
    char stackBuf[512];
    std::string heapBuf;
    std::string_view keyView;
    std::size_t keyLen = 2 + lang.size() + 1 + req.rawTarget.size();
    if (keyLen <= sizeof(stackBuf)) {
        char* p = stackBuf;
        *p++ = deprecated ? 'D' : 'M';
        *p++ = '|';
        std::memcpy(p, lang.data(), lang.size());
        p += lang.size();
        *p++ = '|';
        std::memcpy(p, req.rawTarget.data(), req.rawTarget.size());
        keyView = std::string_view(stackBuf, keyLen);
    } else {
        heapBuf.reserve(keyLen);
        heapBuf += deprecated ? "D|" : "M|";
        heapBuf += lang;
        heapBuf.push_back('|');
        heapBuf += req.rawTarget;
        keyView = heapBuf;
    }

    bool clientAcceptsGzip = mCfg.enableGzip &&
                             util::acceptsGzipEncoding(req.header("accept-encoding").value_or(""));
    std::string_view ifNoneMatch = req.header("if-none-match").value_or("");

    auto hit = isArticle
        ? mCounterCache.get(keyView, mStore.counterGeneration(), mCfg.enableGzip, clientAcceptsGzip, ifNoneMatch)
        : mCommentCache.get(keyView, mStore.commentGeneration(), mCfg.enableGzip, clientAcceptsGzip, ifNoneMatch);
    if (hit) {
        markActivity();
    }
    return hit;
}

coro::Task<http::Response> WalineService::handleRequest(const http::Request& req) {
    markActivity();

    // Zero-copy I/O-thread cache hit fast path (avoids ThreadPool + IOCP/eventfd bounce on BOTH 1-core & multi-core!)
    if (auto hit = tryFastPublicCacheHit(req)) {
        co_return std::move(*hit);
    }

    // Adaptive Group Commit for high-frequency write routes (coalesces concurrent writes into
    // a single SQLite WAL transaction on the worker thread without blocking epoll readers)
    if (req.method == "POST") {
        std::string_view sub = req.path;
        if (sub == "/api" || sub.starts_with("/api/")) sub.remove_prefix(4);
        while (sub.size() > 1 && sub.back() == '/') sub.remove_suffix(1);

        if (sub == "/article" &&
            (mCfg.secureDomains.empty() || (mCfg.disableOAuthDiscovery && !mSecurityRules.hasRegexSecureDomains()))) {
            co_return co_await handleArticlePostAsync(req);
        }
        if (sub == "/comment" && canUseAsyncCommentBatch()) {
            co_return co_await handleCommentPostAsync(req);
        }
    }

    // On single-core (1 worker) hosts, run pure read routes inline on the epoll loop to eliminate
    // redundant context switches, eventfd syscalls, and ThreadPool futex overhead.
    if (mPool.threadCount() <= 1 && isFastInlineReadRoute(req)) {
        co_return dispatchSync(req);
    }

    co_return co_await runtime::offload(mPool, mIo, [this, &req]() {
        return dispatchSync(req);
    });
}

http::Response WalineService::dispatchSync(const http::Request& req) {
    // 1. Static HTML endpoints (no SECURE_DOMAINS block, no DB required)
    if (req.method == "GET") {
        if (req.path == "/" || req.path.empty()) {
            return http::Response::html(renderDemoHtml(mCfg));
        }
        if (req.path == "/ui") {
            return http::Response::redirect("/ui/", 302);
        }
        if (req.path.starts_with("/ui/")) {
            auto svcs = getOAuthServices(false);
            http::Response resp = http::Response::html(renderDashboardHtml(mCfg, svcs, req.serverOrigin));
            resp.setHeader("X-Frame-Options", "SAMEORIGIN");
            return resp;
        }
        if (req.path == "/healthz") {
            http::Response r = http::Response::json(
                "{\"ok\":true,\"version\":\"" XALINE_VERSION "\",\"protocol\":\"1.45.0\"}", 200
            );
            r.setHeader("Cache-Control", "no-store");
            return r;
        }
        if (req.path == "/favicon.ico") {
            return http::Response::noContent();
        }
    }

    // 2. Determine API route prefix (/api/... modern vs /... deprecated)
    std::string_view subPath = req.path;
    bool deprecated = false;
    if (subPath == "/api" || subPath.starts_with("/api/")) {
        subPath.remove_prefix(4);
    } else {
        deprecated = true;
    }
    // Trim trailing slash except root
    while (subPath.size() > 1 && subPath.back() == '/') {
        subPath.remove_suffix(1);
    }

    // 3. SECURE_DOMAINS referrer/origin enforcement
    if (!mCfg.secureDomains.empty()) {
        bool hasOAuthCode = req.query.has("code");
        auto oauthSvcs = getOAuthServices(false);
        if (!checkReferrerSecureDomains(
                mCfg, oauthSvcs, req.path, hasOAuthCode,
                req.header("referer").value_or(""),
                req.header("origin").value_or(""),
                &mSecurityRules)) {
            return failResponse(403, 403, "FORBIDDEN", "", deprecated);
        }
    }

    // 4. Build RequestCtx and resolve JWT session (?state= auth allowed ONLY on /oauth)
    RequestCtx ctx{req};
    ctx.deprecated = deprecated;
    if (auto l = req.query.get("lang"); l && !l->empty()) {
        ctx.lang = std::string(*l);
    }
    ctx.serverUrl = !mCfg.serverUrl.empty() ? mCfg.serverUrl : req.serverOrigin;
    while (!ctx.serverUrl.empty() && ctx.serverUrl.back() == '/') ctx.serverUrl.pop_back();
    resolveSession(ctx, subPath == "/oauth");

    // Password-reset tokens may ONLY inspect session, update own profile/password, or manage 2FA
    if (ctx.isResetToken()) {
        bool allowedForReset =
            (subPath == "/token" && req.method == "GET") ||
            (subPath == "/token/2fa" && (req.method == "GET" || req.method == "POST")) ||
            (subPath == "/user" && req.method == "PUT" && !req.query.has("id"));
        if (!allowedForReset) {
            return failResponse(403, 403, "FORBIDDEN", "", deprecated);
        }
    }

    auto noStore = [](http::Response r) {
        r.setHeader("Cache-Control", "no-store");
        return r;
    };

    // 5. Route dispatch
    // /api/pow (modern only, also allow /pow if called)
    if (subPath == "/pow" && req.method == "GET") {
        return handlePowGet(ctx);
    }

    // /comment/rss
    if (subPath == "/comment/rss" && req.method == "GET") {
        return handleCommentRss(ctx);
    }

    // /comment and /comment/:id
    if (subPath == "/comment") {
        if (req.method == "GET") {
            bool cacheable = !ctx.isLoggedIn() && req.query.get("type").value_or("") != "list";
            if (cacheable) {
                bool clientAcceptsGzip = mCfg.enableGzip &&
                                         util::acceptsGzipEncoding(req.header("accept-encoding").value_or(""));
                std::string_view ifNoneMatch = req.header("if-none-match").value_or("");

                std::string cacheKey;
                cacheKey.reserve(req.rawTarget.size() + ctx.lang.size() + 4);
                cacheKey += deprecated ? "D|" : "M|";
                cacheKey += ctx.lang;
                cacheKey.push_back('|');
                cacheKey += req.rawTarget;

                uint64_t gen = mStore.commentGeneration();
                if (mCfg.readCacheMaxBytes > 0) {
                    if (auto hit = mCommentCache.get(cacheKey, gen, mCfg.enableGzip, clientAcceptsGzip, ifNoneMatch)) {
                        return *hit;
                    }
                }
                http::Response resp = handleCommentGet(ctx);
                mCommentCache.putAndDecorate(
                    cacheKey, gen, mStore.commentGeneration(), resp, deprecated,
                    mCfg.enableGzip, clientAcceptsGzip, ifNoneMatch
                );
                return resp;
            }
            return handleCommentGet(ctx);
        }
        if (req.method == "POST") return handleCommentPost(ctx);
        if (req.method == "PUT") return handleCommentPut(ctx, "");
        if (req.method == "DELETE") return handleCommentDelete(ctx, "");
    } else if (subPath.starts_with("/comment/")) {
        std::string_view id = subPath.substr(9);
        if (id.find('/') == std::string_view::npos) {
            if (req.method == "PUT") return handleCommentPut(ctx, id);
            if (req.method == "DELETE") return handleCommentDelete(ctx, id);
        }
    }

    // /article
    if (subPath == "/article") {
        if (req.method == "GET") {
            bool clientAcceptsGzip = mCfg.enableGzip &&
                                     util::acceptsGzipEncoding(req.header("accept-encoding").value_or(""));
            std::string_view ifNoneMatch = req.header("if-none-match").value_or("");

            std::string cacheKey;
            cacheKey.reserve(req.rawTarget.size() + ctx.lang.size() + 4);
            cacheKey += deprecated ? "D|" : "M|";
            cacheKey += ctx.lang;
            cacheKey.push_back('|');
            cacheKey += req.rawTarget;

            uint64_t gen = mStore.counterGeneration();
            if (mCfg.readCacheMaxBytes > 0) {
                if (auto hit = mCounterCache.get(cacheKey, gen, mCfg.enableGzip, clientAcceptsGzip, ifNoneMatch)) {
                    return *hit;
                }
            }
            http::Response resp = handleArticleGet(ctx);
            mCounterCache.putAndDecorate(
                cacheKey, gen, mStore.counterGeneration(), resp, deprecated,
                mCfg.enableGzip, clientAcceptsGzip, ifNoneMatch
            );
            return resp;
        }
        if (req.method == "POST") return handleArticlePost(ctx);
    }

    // /user/password
    if (subPath == "/user/password" && req.method == "PUT") {
        return noStore(handleUserPasswordPut(ctx));
    }

    // /user and /user/:id
    if (subPath == "/user") {
        if (req.method == "GET") {
            auto r = handleUserGet(ctx);
            if (ctx.isAdmin() || req.query.has("email")) r.setHeader("Cache-Control", "no-store");
            return r;
        }
        if (req.method == "POST") return noStore(handleUserPost(ctx));
        if (req.method == "PUT") return noStore(handleUserPut(ctx, ""));
        if (req.method == "DELETE") return noStore(handleUserDelete(ctx, ""));
    } else if (subPath.starts_with("/user/")) {
        std::string_view id = subPath.substr(6);
        if (id.find('/') == std::string_view::npos) {
            if (req.method == "PUT") return noStore(handleUserPut(ctx, id));
            if (req.method == "DELETE") return noStore(handleUserDelete(ctx, id));
        }
    }

    // /token/2fa
    if (subPath == "/token/2fa") {
        if (req.method == "GET") return noStore(handleToken2faGet(ctx));
        if (req.method == "POST") return noStore(handleToken2faPost(ctx));
    }

    // /token
    if (subPath == "/token") {
        if (req.method == "GET") return noStore(handleTokenGet(ctx));
        if (req.method == "POST") return noStore(handleTokenPost(ctx));
        if (req.method == "DELETE") return noStore(handleTokenDelete(ctx));
    }

    // /verification
    if (subPath == "/verification" && req.method == "GET") {
        return noStore(handleVerificationGet(ctx));
    }

    // /oauth
    if (subPath == "/oauth" && req.method == "GET") {
        return noStore(handleOAuthGet(ctx));
    }

    // /db
    if (subPath == "/db") {
        if (req.method == "GET") return noStore(handleDbGet(ctx));
        if (req.method == "POST") return noStore(handleDbPost(ctx));
        if (req.method == "PUT") return noStore(handleDbPut(ctx));
        if (req.method == "DELETE") return noStore(handleDbDelete(ctx));
    }

    return failResponse(404, 404, "Not Found", "", false);
}

http::Response WalineService::handlePowGet(const RequestCtx& ctx) {
    if (!mPow.enabled()) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }
    auto ch = mPow.issue();
    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "salt", ch.salt);
    doc.addStr(root, "challenge", ch.challenge);
    doc.addInt(root, "max", ch.max);
    doc.addInt(root, "expires", ch.expires);
    doc.addStr(root, "signature", ch.signature);
    doc.setRoot(root);

    http::Response resp = okResponse(doc.dump(), false, ctx.deprecated);
    resp.setHeader("Cache-Control", "no-store");
    return resp;
}

} // namespace xaline::waline
