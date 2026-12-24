#include "waline/WalineService.h"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

#include "runtime/HttpClient.h"
#include "util/Crypto.h"
#include "util/Json.h"
#include "util/StringUtil.h"
#include "waline/Avatar.h"
#include "waline/Security.h"

namespace xaline::waline {

// ============================================================================
// /api/user
// ============================================================================

http::Response WalineService::handleUserGet(const RequestCtx& ctx) {
    // Admin single user lookup by ?email=... (used by @waline/admin migration import)
    if (ctx.req.query.has("email")) {
        if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
        if (!ctx.isAdmin()) return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);

        auto email = ctx.req.query.get("email").value_or("");
        if (email.empty()) return okEmptyResponse(ctx.deprecated);
        auto u = mStore.getUserByEmail(email);
        if (!u) return okEmptyResponse(ctx.deprecated);
        json::WriteDoc doc;
        doc.setRoot(formatUserJson(*u, doc));
        return okResponse(doc.dump(), false, ctx.deprecated);
    }

    // Public top commenters leaderboard (non-admin)
    if (!ctx.isAdmin()) {
        int pageSize = 20;
        if (auto ps = ctx.req.query.get("pageSize"); ps && !ps->empty()) {
            auto parsed = util::parsePositiveInt(*ps, 50);
            if (!parsed) return failLocalized(ctx, "VALIDATION_ERROR");
            pageSize = static_cast<int>(*parsed);
        }

        auto top = mStore.topCommenters(pageSize);
        std::vector<std::string> uids;
        for (const auto& item : top) {
            if (!item.userId.empty()) uids.push_back(item.userId);
        }
        auto accounts = mStore.getUsersByIds(uids);
        std::unordered_map<std::string, db::UserRow> byId;
        for (auto& a : accounts) byId[a.objectId] = std::move(a);

        json::WriteDoc doc;
        auto* arr = doc.arr();
        for (const auto& item : top) {
            auto* entry = doc.obj();
            doc.addInt(entry, "count", item.count);
            if (mCfg.levels.has_value()) {
                doc.addInt(entry, "level", computeLevel(*mCfg.levels, item.count));
            }
            if (!item.userId.empty()) {
                if (auto it = byId.find(item.userId); it != byId.end()) {
                    const auto& acc = it->second;
                    doc.addStr(entry, "nick", acc.displayName);
                    doc.addStr(entry, "link", util::isSafeExternalUrl(acc.url) ? std::string_view(acc.url) : std::string_view{});
                    doc.addStr(entry, "avatar", resolveAvatar(mCfg, acc.avatar, acc.email, acc.displayName));
                    if (!acc.label.empty()) doc.addStr(entry, "label", acc.label);
                    doc.appendVal(arr, entry);
                    continue;
                }
            }
            if (!item.mail.empty()) {
                auto last = mStore.findLatestCommentByMail(item.mail);
                if (!last) continue;
                doc.addStr(entry, "nick", last->nick);
                doc.addStr(entry, "link", util::isSafeExternalUrl(last->link) ? std::string_view(last->link) : std::string_view{});
                doc.addStr(entry, "avatar", resolveAvatar(mCfg, "", last->mail, last->nick));
                doc.appendVal(arr, entry);
            }
        }
        doc.setRoot(arr);
        return okResponse(doc.dump(), false, ctx.deprecated);
    }

    // Admin paginated user list
    int page = 1;
    int pageSize = 10;
    if (auto p = ctx.req.query.get("page"); p && !p->empty()) {
        auto parsed = util::parsePositiveInt(*p, 1000000000);
        if (!parsed) return failLocalized(ctx, "VALIDATION_ERROR");
        page = static_cast<int>(*parsed);
    }
    if (auto ps = ctx.req.query.get("pageSize"); ps && !ps->empty()) {
        auto parsed = util::parsePositiveInt(*ps, 100);
        if (!parsed) return failLocalized(ctx, "VALIDATION_ERROR");
        pageSize = static_cast<int>(*parsed);
    }

    auto res = mStore.listUsers(page, pageSize);
    int64_t totalPages = (res.total + pageSize - 1) / pageSize;

    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addInt(root, "page", page);
    doc.addInt(root, "totalPages", totalPages);
    doc.addInt(root, "pageSize", pageSize);
    auto* arr = doc.arr();
    for (const auto& u : res.rows) {
        doc.appendVal(arr, formatUserJson(u, doc));
    }
    doc.addVal(root, "data", arr);
    doc.setRoot(root);
    return okResponse(doc.dump(), false, ctx.deprecated);
}

http::Response WalineService::handleUserPost(const RequestCtx& ctx) {
    if (isIpDisallowed(mCfg, ctx.req.clientIp)) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }
    if (mCfg.authRateLimit && !ctx.req.clientIp.empty()) {
        if (!mAuthLimiter.allowAndRecord("reg:" + ctx.req.clientIp, 20, 600)) {
            return failResponse(429, 429, "Too Many Requests", "", ctx.deprecated);
        }
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    yyjson_val* body = bodyDoc.root();

    auto tsTok = json::asString(yyjson_obj_get(body, "turnstile")).value_or("");
    auto rcTok = json::asString(yyjson_obj_get(body, "recaptchaV3")).value_or("");
    if (!verifyCaptcha(mCfg, tsTok, rcTok, ctx.req.clientIp)) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    auto emailOpt = json::asString(yyjson_obj_get(body, "email"));
    auto passwordOpt = json::asString(yyjson_obj_get(body, "password"));
    std::string_view emailTrimmed = emailOpt ? util::trimView(*emailOpt) : std::string_view{};
    if (!emailOpt || !util::isValidEmail(emailTrimmed)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"email","rule":"email"})");
    }
    if (!passwordOpt || passwordOpt->empty() || passwordOpt->size() > 1024) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"password","rule":"required"})");
    }

    db::UserRow user;
    user.email = std::string(emailTrimmed);
    user.password = crypto::hashPassword(*passwordOpt);
    if (auto dn = json::asString(yyjson_obj_get(body, "display_name"))) {
        if (dn->size() > 256) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"display_name"})");
        user.displayName = std::string(*dn);
    }
    if (auto u = json::asString(yyjson_obj_get(body, "url"))) {
        if (!util::isSafeExternalUrl(*u)) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"url"})");
        user.url = std::string(util::trimView(*u));
    }
    if (auto av = json::asString(yyjson_obj_get(body, "avatar"))) {
        if (!util::isSafeAvatarUrl(*av)) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"avatar"})");
        user.avatar = std::string(util::trimView(*av));
    }

    bool needVerify = mNotify.hasMailTransport() && !ctx.serverUrl.empty();
    if (needVerify) {
        std::string code = crypto::randomHex(16); // 32 hex chars (accepted by Waline verification regex)
        int64_t expireMs = util::nowEpochMs() + 3600000LL;
        user.type = "verify:" + code + ":" + std::to_string(expireMs);
    } else {
        user.type = "guest";
    }

    auto created = mStore.createUserAccount(user, true);
    if (!created) {
        return failLocalized(ctx, "USER_EXIST");
    }

    bool verify = created->type.starts_with("verify:");
    if (verify) {
        if (!mNotify.sendVerificationEmail(*created, ctx.serverUrl, ctx.lang)) {
            return failLocalized(ctx, "Registration confirm mail send failed");
        }
    }

    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addBool(root, "verify", verify);
    doc.setRoot(root);
    return okResponse(doc.dump(), false, ctx.deprecated);
}

http::Response WalineService::handleUserPut(const RequestCtx& ctx, std::string_view pathId) {
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);

    std::string_view explicitId = ctx.req.query.get("id").value_or(pathId);
    std::string targetId = explicitId.empty() ? ctx.user->objectId : std::string(explicitId);
    if (targetId != ctx.user->objectId && !ctx.isAdmin()) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    yyjson_val* body = bodyDoc.root();
    if (!body || !yyjson_is_obj(body)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"data","rule":"object"})");
    }

    db::UserPatch patch;
    if (auto v = json::asString(yyjson_obj_get(body, "display_name"))) {
        if (v->size() > 256) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"display_name"})");
        patch.displayName = std::string(*v);
    }
    if (auto v = json::asString(yyjson_obj_get(body, "url"))) {
        if (!util::isSafeExternalUrl(*v)) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"url"})");
        patch.url = std::string(util::trimView(*v));
    }
    if (auto v = json::asString(yyjson_obj_get(body, "avatar"))) {
        if (!util::isSafeAvatarUrl(*v)) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"avatar"})");
        patch.avatar = std::string(util::trimView(*v));
    }
    // Only administrators may set/modify exclusive badges (`label`) — prevents guest impersonation!
    // Silently ignored for non-admins so @waline/admin's /ui/profile form submits cleanly.
    if (ctx.isAdmin()) {
        if (auto v = json::asString(yyjson_obj_get(body, "label"))) {
            if (v->size() > 128) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"label"})");
            patch.label = std::string(*v);
        }
    }
    // PUT /api/user may only DISABLE 2FA ("2fa": ""); enabling 2FA requires verified TOTP via POST /api/token/2fa
    if (auto v = json::asString(yyjson_obj_get(body, "2fa"))) {
        if (!v->empty()) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"2fa"})");
        }
        patch.twoFa = "";
    }

    if (auto v = json::asString(yyjson_obj_get(body, "email"))) {
        auto trimmedEmail = util::trimView(*v);
        if (!util::isValidEmail(trimmedEmail)) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"email","rule":"email"})");
        }
        if (mStore.emailExistsForOtherUser(trimmedEmail, targetId)) {
            return failLocalized(ctx, "USER_EXIST");
        }
        patch.email = std::string(trimmedEmail);
    }

    if (auto v = json::asString(yyjson_obj_get(body, "password")); v && !v->empty()) {
        if (v->size() > 1024) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"password"})");
        patch.password = crypto::hashPassword(*v);
    }

    if (ctx.isAdmin() && !explicitId.empty()) {
        if (auto v = json::asString(yyjson_obj_get(body, "type"))) {
            if (targetId == ctx.user->objectId) {
                return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
            }
            if (*v != "administrator" && *v != "guest" && *v != "banned") {
                return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"type"})");
            }
            patch.type = std::string(*v);
        }
    }

    // Allow clearing OAuth provider link when value === ""
    static constexpr const char* kKnownOAuth[] = {
        "github", "twitter", "facebook", "google", "weibo", "qq", "oidc", "huawei"
    };
    for (const char* prov : kKnownOAuth) {
        if (auto v = json::asString(yyjson_obj_get(body, prov)); v && v->empty()) {
            patch.oauthUpdates[prov] = "";
        }
    }
    for (const auto& svc : getOAuthServices(false)) {
        if (auto v = json::asString(yyjson_obj_get(body, svc.name.c_str())); v && v->empty()) {
            patch.oauthUpdates[svc.name] = "";
        }
    }

    auto updated = mStore.updateUser(targetId, patch);
    if (!updated) return okEmptyResponse(ctx.deprecated);

    json::WriteDoc doc;
    doc.setRoot(formatUserJson(*updated, doc, false, "", false, false, targetId == ctx.user->objectId));
    return okResponse(doc.dump(), false, ctx.deprecated);
}

http::Response WalineService::handleUserDelete(const RequestCtx& ctx, std::string_view pathId) {
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
    if (!ctx.isAdmin()) return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);

    std::string id(ctx.req.query.get("id").value_or(pathId));
    if (id.empty()) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"objectId","rule":"required"})");
    }
    if (id == ctx.user->objectId) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    auto target = mStore.getUserById(id, false);
    if (!target) return failLocalized(ctx, "USER_NOT_EXIST");

    if (target->type.starts_with("verify:")) {
        mStore.deleteUser(id);
    } else {
        db::UserPatch ban;
        ban.type = "banned";
        mStore.updateUser(id, ban);
    }
    return okEmptyResponse(ctx.deprecated);
}

http::Response WalineService::handleUserPasswordPut(const RequestCtx& ctx) {
    if (isIpDisallowed(mCfg, ctx.req.clientIp)) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }
    if (!mNotify.hasMailTransport()) {
        return failLocalized(ctx, "CAPABILITY_UNAVAILABLE");
    }
    auto parsedServer = util::parseHttpUrl(mCfg.serverUrl);
    if (!parsedServer || !parsedServer->userinfo.empty()) {
        return failLocalized(ctx, "SERVER_URL_REQUIRED");
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    auto emailOpt = json::asString(yyjson_obj_get(bodyDoc.root(), "email"));
    auto emailTrimmed = emailOpt ? util::trimView(*emailOpt) : std::string_view{};
    if (!emailOpt || emailTrimmed.empty()) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"email","rule":"required"})");
    }

    if (mCfg.authRateLimit) {
        std::string lowEmail = util::toLower(emailTrimmed);
        if (!mAuthLimiter.allowAndRecord("pwreset_ip:" + ctx.req.clientIp, 10, 900) ||
            !mAuthLimiter.allowAndRecord("pwreset:" + ctx.req.clientIp + ":" + lowEmail, 3, 900)) {
            return failResponse(429, 429, "Too Many Requests", "", ctx.deprecated);
        }
    }

    auto account = mStore.getUserByEmail(emailTrimmed);
    if (!account) return failLocalized(ctx, "USER_NOT_EXIST");
    if (account->type == "banned" || account->type.starts_with("verify:")) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    std::string baseUrl = mCfg.serverUrl;
    while (!baseUrl.empty() && baseUrl.back() == '/') baseUrl.pop_back();
    // Single-use (bound to current password hash) + 1-hour expiry reset token!
    std::string token = issuePasswordResetToken(*account);
    std::string profileUrl = baseUrl + "/ui/profile?token=" + util::urlEncode(token);

    if (!mNotify.sendPasswordResetEmail(*account, profileUrl, ctx.lang)) {
        return failLocalized(ctx, "MAIL_SEND_FAILED");
    }
    return okEmptyResponse(ctx.deprecated);
}

// ============================================================================
// /api/token & /api/token/2fa
// ============================================================================

http::Response WalineService::handleTokenGet(const RequestCtx& ctx) {
    if (!ctx.isLoggedIn()) {
        return okResponse("{}", false, ctx.deprecated);
    }
    json::WriteDoc doc;
    doc.setRoot(formatUserJson(*ctx.user, doc, true, ctx.token, false, ctx.isAdmin(), true));
    return okResponse(doc.dump(), false, ctx.deprecated);
}

http::Response WalineService::handleTokenPost(const RequestCtx& ctx) {
    if (isIpDisallowed(mCfg, ctx.req.clientIp)) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    yyjson_val* body = bodyDoc.root();

    auto tsTok = json::asString(yyjson_obj_get(body, "turnstile")).value_or("");
    auto rcTok = json::asString(yyjson_obj_get(body, "recaptchaV3")).value_or("");
    if (!verifyCaptcha(mCfg, tsTok, rcTok, ctx.req.clientIp)) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    auto emailOpt = json::asString(yyjson_obj_get(body, "email"));
    auto passwordOpt = json::asString(yyjson_obj_get(body, "password"));
    auto emailTrimmed = emailOpt ? util::trimView(*emailOpt) : std::string_view{};
    if (!emailOpt || !util::isValidEmail(emailTrimmed)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"email","rule":"email"})");
    }
    if (!passwordOpt || passwordOpt->empty() || passwordOpt->size() > 1024) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"password","rule":"required"})");
    }

    std::string code;
    if (yyjson_val* cv = yyjson_obj_get(body, "code"); cv && !yyjson_is_null(cv)) {
        if (!yyjson_is_str(cv)) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"code","rule":"string"})");
        code.assign(yyjson_get_str(cv), yyjson_get_len(cv));
    }

    std::string lowEmail = util::toLower(emailTrimmed);
    std::string pairKey = "login:" + ctx.req.clientIp + ":" + lowEmail;
    std::string ipKey = "login_ip:" + ctx.req.clientIp;
    if (mCfg.authRateLimit) {
        if (mAuthLimiter.isLimited(pairKey, 10, 300) || mAuthLimiter.isLimited(ipKey, 30, 300)) {
            return failResponse(429, 429, "Too Many Requests", "", ctx.deprecated);
        }
    }

    auto recordLoginFail = [&]() {
        if (mCfg.authRateLimit) {
            mAuthLimiter.recordFailure(pairKey, 300);
            mAuthLimiter.recordFailure(ipKey, 300);
        }
    };

    auto account = mStore.getUserByEmail(emailTrimmed);
    if (!account || account->password.empty()) {
        // Equalize response latency to thwart email-existence timing attacks
        crypto::dummyVerifyPassword(*passwordOpt);
        recordLoginFail();
        return failLocalized(ctx, "LOGIN_FAILED");
    }
    if (account->type.starts_with("verify:") ||
        account->type == "banned" ||
        !crypto::verifyPassword(*passwordOpt, account->password)) {
        recordLoginFail();
        return failLocalized(ctx, "LOGIN_FAILED");
    }

    if (!account->twoFa.empty()) {
        auto matchedStep = code.empty() ? std::nullopt : crypto::verifyTotpStep(account->twoFa, code, 1);
        if (!matchedStep || !mTotpReplay.consumeStep(account->objectId, *matchedStep)) {
            recordLoginFail();
            return failLocalized(ctx, "TWO_FACTOR_AUTH_ERROR");
        }
    }

    if (mCfg.authRateLimit) {
        mAuthLimiter.clear(pairKey);
    }

    // Transparently upgrade legacy phpass / PBKDF2 hashes to bcrypt BEFORE issuing session token
    if (auto upgraded = crypto::maybeUpgradePasswordHash(*passwordOpt, account->password)) {
        if (mStore.upgradeUserPasswordIfMatch(account->objectId, account->password, *upgraded)) {
            account->password = *upgraded;
        }
    }

    std::string token = issueSessionToken(*account);
    json::WriteDoc doc;
    doc.setRoot(formatUserJson(*account, doc, true, token, true, false, true));
    return okResponse(doc.dump(), false, ctx.deprecated);
}

http::Response WalineService::handleTokenDelete(const RequestCtx& ctx) {
    return okEmptyResponse(ctx.deprecated);
}

http::Response WalineService::handleToken2faGet(const RequestCtx& ctx) {
    if (auto emailOpt = ctx.req.query.get("email"); emailOpt && !emailOpt->empty()) {
        auto account = mStore.getUserByEmail(*emailOpt);
        json::WriteDoc doc;
        auto* root = doc.obj();
        doc.addBool(root, "enable", account.has_value() && !account->twoFa.empty());
        doc.setRoot(root);
        return okResponse(doc.dump(), false, ctx.deprecated);
    }

    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);

    std::string secret;
    std::string otpauthUrl;
    if (ctx.user->twoFa.size() == 32) {
        secret = ctx.user->twoFa;
        otpauthUrl = "otpauth://totp/waline_" + util::urlEncode(ctx.user->objectId) + "?secret=" + secret;
    } else {
        auto gen = crypto::generateTotpSecret(ctx.user->objectId);
        secret = std::move(gen.secret);
        otpauthUrl = std::move(gen.otpauthUrl);
    }

    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "secret", secret);
    doc.addStr(root, "otpauth_url", otpauthUrl);
    doc.setRoot(root);
    return okResponse(doc.dump(), false, ctx.deprecated);
}

http::Response WalineService::handleToken2faPost(const RequestCtx& ctx) {
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);

    std::string rateKey = "2fa_en:" + ctx.user->objectId;
    if (mCfg.authRateLimit && mAuthLimiter.isLimited(rateKey, 10, 300)) {
        return failResponse(429, 429, "Too Many Requests", "", ctx.deprecated);
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    yyjson_val* body = bodyDoc.root();

    auto secretOpt = json::asString(yyjson_obj_get(body, "secret"));
    auto codeOpt = json::asString(yyjson_obj_get(body, "code"));
    if (!secretOpt || secretOpt->size() != 32) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"secret","rule":"required"})");
    }
    auto decodedSecret = crypto::base32Decode(*secretOpt);
    if (!decodedSecret || decodedSecret->size() < 20) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"secret"})");
    }
    if (!codeOpt || codeOpt->size() != 6 || !util::isDigitsOnly(*codeOpt)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"code","rule":"sixDigits"})");
    }

    if (!crypto::verifyTotpStep(*secretOpt, *codeOpt, 1)) {
        if (mCfg.authRateLimit) mAuthLimiter.recordFailure(rateKey, 300);
        return failLocalized(ctx, "TWO_FACTOR_AUTH_ERROR_DETAIL");
    }

    if (mCfg.authRateLimit) mAuthLimiter.clear(rateKey);
    db::UserPatch patch;
    patch.twoFa = std::string(*secretOpt);
    mStore.updateUser(ctx.user->objectId, patch);
    return okEmptyResponse(ctx.deprecated);
}

// ============================================================================
// /api/verification & /api/oauth
// ============================================================================

http::Response WalineService::handleVerificationGet(const RequestCtx& ctx) {
    auto emailOpt = ctx.req.query.get("email");
    auto tokenOpt = ctx.req.query.get("token");
    if (!emailOpt || emailOpt->empty() || !tokenOpt || tokenOpt->empty()) {
        return failLocalized(ctx, "VALIDATION_ERROR");
    }

    auto account = mStore.getUserByEmail(*emailOpt);
    if (!account) return failLocalized(ctx, "USER_NOT_EXIST");

    if (!account->type.starts_with("verify:")) {
        return failLocalized(ctx, "USER_REGISTERED");
    }
    auto parts = util::split(account->type, ':', false, false);
    if (parts.size() != 3) return failLocalized(ctx, "USER_REGISTERED");

    auto expiryMs = util::parseInt64(parts[2]);
    if (expiryMs && crypto::timingSafeEqual(*tokenOpt, parts[1]) && util::nowEpochMs() < *expiryMs) {
        db::UserPatch patch;
        patch.type = "guest";
        mStore.updateUser(account->objectId, patch);
        return http::Response::redirect("/ui/login", 302);
    }

    return failLocalized(ctx, "TOKEN_EXPIRED");
}

http::Response WalineService::handleOAuthGet(const RequestCtx& ctx) {
    std::string_view type = ctx.req.query.get("type").value_or("");
    std::string_view code = ctx.req.query.get("code").value_or("");
    std::string_view redirectRaw = ctx.req.query.get("redirect").value_or("");

    std::string validatedRedirect;
    if (!redirectRaw.empty()) {
        auto v = validateOAuthRedirect(redirectRaw, mCfg.serverUrl, mCfg.secureDomains);
        if (!v) return failResponse(400, 1001, "Invalid OAuth redirect", "", ctx.deprecated);
        validatedRedirect = std::move(*v);
    }

    auto oauthServices = getOAuthServices(false);
    bool providerValid = util::isValidOAuthProviderName(type) &&
        std::any_of(oauthServices.begin(), oauthServices.end(),
                    [&](const OAuthServiceInfo& s) { return s.name == type; });
    if (!providerValid) {
        return failResponse(400, 1001, "Invalid OAuth provider", "", ctx.deprecated);
    }

    std::string callbackUrl = util::buildUrlWithQuery(
        ctx.serverUrl + "/api/oauth",
        {{"redirect", validatedRedirect}, {"type", std::string(type)}}
    );

    if (code.empty()) {
        std::string target = util::buildUrlWithQuery(
            mCfg.oauthUrl + "/" + std::string(type),
            {{"redirect", callbackUrl}, {"state", ctx.token}}
        );
        return http::Response::redirect(std::move(target), 302);
    }

    std::string state = std::string(ctx.req.query.get("state").value_or(""));
    if (type == "facebook") {
        state = "?" + util::buildUrlWithQuery("", {{"redirect", callbackUrl}, {"state", ctx.token}});
    }

    std::string exchangeUrl = util::buildUrlWithQuery(
        mCfg.oauthUrl + "/" + std::string(type),
        {{"code", std::string(code)}, {"state", state}}
    );
    auto resp = runtime::HttpClient::get(exchangeUrl, {{"User-Agent", "@waline"}}, 5000);
    if (!resp.ok()) {
        return failResponse(502, 1001, "OAUTH_FAILED", "", ctx.deprecated);
    }

    auto pdoc = json::ReadDoc::parse(resp.body);
    if (!pdoc || !yyjson_is_obj(pdoc.root())) {
        return failResponse(400, 1001, "OAUTH_FAILED", "", ctx.deprecated);
    }

    yyjson_val* idVal = yyjson_obj_get(pdoc.root(), "id");
    std::string profileId;
    if (auto s = json::asString(idVal); s && !s->empty()) profileId = std::string(*s);
    else if (auto n = json::asInt(idVal)) profileId = std::to_string(*n);
    if (profileId.empty()) {
        return failResponse(400, 1001, "OAUTH_FAILED", "", ctx.deprecated);
    }

    std::string pEmail(util::trimView(json::asString(yyjson_obj_get(pdoc.root(), "email")).value_or("")));
    std::string pName(json::asString(yyjson_obj_get(pdoc.root(), "name")).value_or(""));
    std::string pUrl(util::trimView(json::asString(yyjson_obj_get(pdoc.root(), "url")).value_or("")));
    std::string pAvatar(util::trimView(json::asString(yyjson_obj_get(pdoc.root(), "avatar")).value_or("")));
    if (!util::isSafeExternalUrl(pUrl)) pUrl.clear();
    if (!util::isSafeAvatarUrl(pAvatar)) pAvatar.clear();
    if (pName.size() > 256) pName.resize(256);

    // 1. Existing linked account -> login (reject banned/unverified accounts!)
    if (auto linked = mStore.getUserByOAuth(type, profileId)) {
        if (linked->type == "banned" || linked->type.starts_with("verify:")) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
        std::string tok = issueSessionToken(*linked);
        if (!validatedRedirect.empty()) {
            return http::Response::redirect(util::buildUrlWithQuery(validatedRedirect, {{"token", tok}}), 302);
        }
        return okEmptyResponse(ctx.deprecated);
    }

    // 2. Currently logged-in user -> link OAuth provider
    if (ctx.isLoggedIn()) {
        db::UserPatch patch;
        patch.oauthUpdates[std::string(type)] = profileId;
        if (ctx.user->avatar.empty() && !pAvatar.empty()) patch.avatar = pAvatar;
        mStore.updateUser(ctx.user->objectId, patch);
        return http::Response::redirect("/ui/profile", 302);
    }

    // 3. New user via OAuth
    db::UserRow newUser;
    newUser.email = pEmail;
    newUser.displayName = pName;
    newUser.url = pUrl;
    newUser.avatar = pAvatar;
    newUser.password = crypto::hashPassword(crypto::randomHex(16));
    newUser.type = "guest";
    newUser.oauthIds[std::string(type)] = profileId;

    auto created = mStore.createUserAccount(newUser, false);
    if (!created) return failResponse(400, 1001, "OAUTH_FAILED", "", ctx.deprecated);

    std::string tok = issueSessionToken(*created);
    if (!validatedRedirect.empty()) {
        return http::Response::redirect(util::buildUrlWithQuery(validatedRedirect, {{"token", tok}}), 302);
    }
    return okEmptyResponse(ctx.deprecated);
}

} // namespace xaline::waline
