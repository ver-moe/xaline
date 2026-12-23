#include "waline/WalineService.h"

#include <algorithm>

#include "runtime/HttpClient.h"
#include "util/Crypto.h"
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
    if (!mCfg.ip2regionDbV4.empty()) mIp2Region.loadV4(mCfg.ip2regionDbV4);
    if (!mCfg.ip2regionDbV6.empty()) mIp2Region.loadV6(mCfg.ip2regionDbV6);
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

    int64_t now = util::nowEpochSec();
    {
        std::lock_guard lock(mOAuthCacheMutex);
        if (!forceFetch && now < mOAuthCacheExpireSec) {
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
        body += "}";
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
    body += "}";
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
    std::string_view link = author ? std::string_view(author->url) : std::string_view(row.link);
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
        doc.addStr(obj, "type", author->type);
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
        auto ua = util::parseUserAgent(row.ua);
        doc.addStr(obj, "browser", ua.formatBrowser());
        doc.addStr(obj, "os", ua.formatOs());
    }

    doc.addStr(obj, "avatar", resolveAvatar(mCfg, explicitAvatar, mail, nick));

    if (ctx.isLoggedIn()) {
        doc.addStr(obj, "orig", row.comment);
    }

    if ((admin || !mCfg.disableRegion) && !row.ip.empty() && mIp2Region.hasAny()) {
        std::string addr = mIp2Region.lookup(row.ip, admin ? 3 : 1);
        if (!addr.empty()) doc.addStr(obj, "addr", addr);
    }

    std::string rendered = mMarkdown.render(row.comment);
    doc.addStr(obj, "comment", rendered);
    if (outRenderedHtml) *outRenderedHtml = std::move(rendered);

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
    bool includeStorage
) const {
    yyjson_mut_val* obj = doc.obj();
    doc.addStr(obj, "objectId", u.objectId);
    doc.addStr(obj, "email", u.email);
    doc.addStr(obj, "display_name", u.displayName);
    doc.addStr(obj, "url", u.url);
    doc.addStr(obj, "type", u.type);
    if (!u.label.empty()) doc.addStr(obj, "label", u.label);
    if (!u.twoFa.empty()) doc.addStr(obj, "2fa", u.twoFa);
    doc.addStr(obj, "avatar", resolveAvatar(mCfg, u.avatar, u.email, u.displayName));
    for (const auto& [prov, val] : u.oauthIds) {
        if (!val.empty()) doc.addStrKey(obj, prov, val);
    }
    if (passwordAsNull) doc.addNull(obj, "password");
    if (includeToken && !token.empty()) doc.addStr(obj, "token", token);
    if (includeStorage) doc.addStr(obj, "storage", "sqlite");
    return obj;
}

void WalineService::resolveSession(RequestCtx& ctx) {
    std::string token;
    if (auto stateTok = ctx.req.query.get("state"); stateTok && !stateTok->empty()) {
        token = std::string(*stateTok);
    } else if (auto auth = ctx.req.header("authorization")) {
        if (auth->starts_with("Bearer ") || auth->starts_with("bearer ")) {
            token = std::string(auth->substr(7));
        }
    }
    if (token.empty()) return;

    auto subject = crypto::jwtVerifyHs256(token, mCfg.jwtSecret);
    if (!subject || subject->empty()) return;

    auto user = mStore.getUserById(*subject, true);
    if (!user) return;

    ctx.user = std::move(user);
    ctx.token = std::move(token);
}

coro::Task<http::Response> WalineService::handleRequest(const http::Request& req) {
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
            return http::Response::html(renderDashboardHtml(mCfg, svcs, req.serverOrigin));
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
                req.header("origin").value_or(""))) {
            return failResponse(403, 403, "FORBIDDEN", "", deprecated);
        }
    }

    // 4. Build RequestCtx and resolve JWT session
    RequestCtx ctx{req};
    ctx.deprecated = deprecated;
    if (auto l = req.query.get("lang"); l && !l->empty()) {
        ctx.lang = std::string(*l);
    }
    ctx.serverUrl = !mCfg.serverUrl.empty() ? mCfg.serverUrl : req.serverOrigin;
    while (!ctx.serverUrl.empty() && ctx.serverUrl.back() == '/') ctx.serverUrl.pop_back();
    resolveSession(ctx);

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
        if (req.method == "GET") return handleCommentGet(ctx);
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
        if (req.method == "GET") return handleArticleGet(ctx);
        if (req.method == "POST") return handleArticlePost(ctx);
    }

    // /user/password
    if (subPath == "/user/password" && req.method == "PUT") {
        return handleUserPasswordPut(ctx);
    }

    // /user and /user/:id
    if (subPath == "/user") {
        if (req.method == "GET") return handleUserGet(ctx);
        if (req.method == "POST") return handleUserPost(ctx);
        if (req.method == "PUT") return handleUserPut(ctx, "");
        if (req.method == "DELETE") return handleUserDelete(ctx, "");
    } else if (subPath.starts_with("/user/")) {
        std::string_view id = subPath.substr(6);
        if (id.find('/') == std::string_view::npos) {
            if (req.method == "PUT") return handleUserPut(ctx, id);
            if (req.method == "DELETE") return handleUserDelete(ctx, id);
        }
    }

    // /token/2fa
    if (subPath == "/token/2fa") {
        if (req.method == "GET") return handleToken2faGet(ctx);
        if (req.method == "POST") return handleToken2faPost(ctx);
    }

    // /token
    if (subPath == "/token") {
        if (req.method == "GET") return handleTokenGet(ctx);
        if (req.method == "POST") return handleTokenPost(ctx);
        if (req.method == "DELETE") return handleTokenDelete(ctx);
    }

    // /verification
    if (subPath == "/verification" && req.method == "GET") {
        return handleVerificationGet(ctx);
    }

    // /oauth
    if (subPath == "/oauth" && req.method == "GET") {
        return handleOAuthGet(ctx);
    }

    // /db
    if (subPath == "/db") {
        if (req.method == "GET") return handleDbGet(ctx);
        if (req.method == "POST") return handleDbPost(ctx);
        if (req.method == "PUT") return handleDbPut(ctx);
        if (req.method == "DELETE") return handleDbDelete(ctx);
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
