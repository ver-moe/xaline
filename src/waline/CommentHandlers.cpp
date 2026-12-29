#include "waline/WalineService.h"

#include <algorithm>
#include <cmath>
#include <unordered_map>
#include <unordered_set>

#include "util/Crypto.h"
#include "util/Json.h"
#include "util/Log.h"
#include "util/StringUtil.h"
#include "waline/Anchor.h"
#include "waline/Avatar.h"
#include "waline/Pages.h"
#include "waline/Security.h"

namespace xaline::waline {

namespace {

std::optional<std::string> parseOptionalReplyId(yyjson_val* v, bool& ok) {
    ok = true;
    if (!v || yyjson_is_null(v)) return std::nullopt;
    if (yyjson_is_str(v)) {
        return std::string(yyjson_get_str(v), yyjson_get_len(v));
    }
    if (yyjson_is_int(v)) {
        int64_t n = yyjson_get_sint(v);
        if (n > 0) return std::to_string(n);
    }
    ok = false;
    return std::nullopt;
}

} // namespace

http::Response WalineService::handleCommentGet(const RequestCtx& ctx) {
    std::string_view type = ctx.req.query.get("type").value_or("");

    // 1. Recent comments: ?type=recent&count=10
    if (type == "recent") {
        int count = 10;
        if (auto c = ctx.req.query.get("count"); c && !c->empty()) {
            auto parsed = util::parsePositiveInt(*c, 50);
            if (!parsed) return failLocalized(ctx, "VALIDATION_ERROR", R"({"rule":"int","max":50})");
            count = static_cast<int>(*parsed);
        }

        auto rows = mStore.listRecentComments(count, ctx.userId());
        std::unordered_set<std::string> uidSet;
        for (const auto& r : rows) {
            if (!r.userId.empty()) uidSet.insert(r.userId);
        }
        std::vector<std::string> uids(uidSet.begin(), uidSet.end());
        auto users = mStore.getUsersByIds(uids);
        std::unordered_map<std::string, db::UserRow> usersById;
        for (auto& u : users) usersById[u.objectId] = std::move(u);

        json::WriteDoc doc;
        auto* arr = doc.arr();
        for (const auto& row : rows) {
            doc.appendVal(arr, formatCommentJson(row, ctx, usersById, std::nullopt, doc));
        }
        doc.setRoot(arr);
        return okResponse(doc.dump(), ctx.deprecated, ctx.deprecated);
    }

    // 2. Comment counts: ?type=count&url=/a,/b
    if (type == "count") {
        std::vector<std::string> urls;
        auto rawUrls = ctx.req.query.getAll("url");
        for (const auto& raw : rawUrls) {
            if (raw.empty()) continue;
            for (auto& part : util::split(raw, ',', false, false)) {
                urls.push_back(std::move(part));
                if (urls.size() > 200) {
                    return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"url","rule":"max200"})");
                }
            }
        }

        if (urls.empty()) {
            int64_t total = mStore.countAllVisibleComments(ctx.userId());
            return okResponse(std::to_string(total), ctx.deprecated, ctx.deprecated);
        }

        auto counts = mStore.countCommentsByUrls(urls, ctx.userId());
        if (urls.size() == 1 && ctx.deprecated) {
            return okResponse(std::to_string(counts[0]), true, true);
        }

        json::WriteDoc doc;
        auto* arr = doc.arr();
        for (int64_t c : counts) doc.appendInt(arr, c);
        doc.setRoot(arr);
        return okResponse(doc.dump(), ctx.deprecated, ctx.deprecated);
    }

    // 3. Admin comment list: ?type=list&owner=...&status=...&keyword=...&page=...&pageSize=...
    if (type == "list") {
        if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
        if (!ctx.isAdmin()) return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);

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

        std::string_view owner = ctx.req.query.get("owner").value_or("");
        std::string_view status = ctx.req.query.get("status").value_or("");
        std::string_view keyword = ctx.req.query.get("keyword").value_or("");
        bool filterMine = (owner == "mine");

        auto res = mStore.listCommentsForAdmin(
            filterMine,
            filterMine ? std::string_view(ctx.user->objectId) : std::string_view{},
            filterMine ? std::string_view(ctx.user->email) : std::string_view{},
            status, keyword, page, pageSize
        );

        std::unordered_set<std::string> uidSet;
        for (const auto& r : res.rows) {
            if (!r.userId.empty()) uidSet.insert(r.userId);
        }
        std::vector<std::string> uids(uidSet.begin(), uidSet.end());
        auto users = mStore.getUsersByIds(uids);
        std::unordered_map<std::string, db::UserRow> usersById;
        for (auto& u : users) usersById[u.objectId] = std::move(u);

        int64_t totalPages = (res.total + pageSize - 1) / pageSize;
        json::WriteDoc doc;
        auto* root = doc.obj();
        doc.addInt(root, "page", page);
        doc.addInt(root, "totalPages", totalPages);
        doc.addInt(root, "pageSize", pageSize);
        doc.addInt(root, "spamCount", res.spamCount);
        doc.addInt(root, "waitingCount", res.waitingCount);
        auto* dataArr = doc.arr();
        for (const auto& row : res.rows) {
            doc.appendVal(dataArr, formatCommentJson(row, ctx, usersById, std::nullopt, doc));
        }
        doc.addVal(root, "data", dataArr);
        doc.setRoot(root);
        return okResponse(doc.dump(), ctx.deprecated, ctx.deprecated);
    }

    // 4. Selection/Image anchors: ?type=anchors&path=...&page=...&pageSize=...
    if (type == "anchors") {
        auto pathOpt = ctx.req.query.get("path");
        if (!pathOpt || pathOpt->empty()) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"path","rule":"required"})");
        }
        int page = 1;
        int pageSize = 100;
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

        auto res = mStore.listAnchors(*pathOpt, ctx.userId(), ctx.isAdmin(), page, pageSize);
        int64_t totalPages = (res.total + pageSize - 1) / pageSize;

        json::WriteDoc doc;
        auto* root = doc.obj();
        auto* arr = doc.arr();
        for (const auto& a : res.anchors) {
            auto* anchorVal = readNormalizedAnchor(a.anchorJson, doc);
            if (!anchorVal) continue;
            auto* item = doc.obj();
            doc.addStr(item, "objectId", a.objectId);
            doc.addVal(item, "anchor", anchorVal);
            doc.addInt(item, "replyCount", a.replyCount);
            doc.appendVal(arr, item);
        }
        doc.addVal(root, "anchors", arr);
        doc.addInt(root, "page", page);
        doc.addInt(root, "totalPages", totalPages);
        doc.setRoot(root);
        return okResponse(doc.dump(), ctx.deprecated, ctx.deprecated);
    }

    // 5. Default comment thread list: ?path=...&page=1&pageSize=10&sortBy=... OR ?path=...&ids=1,2
    auto pathOpt = ctx.req.query.get("path");
    if (!pathOpt || pathOpt->empty()) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"path","rule":"required"})");
    }

    auto formatThreadsFromData = [&](
        const std::vector<db::CommentRow>& roots,
        const std::vector<db::CommentRow>& children,
        const std::vector<db::UserRow>& users,
        const std::vector<db::AuthorCount>& authorCounts,
        int page,
        int pageSize,
        int64_t totalPages,
        int64_t totalCount,
        bool countFromRendered
    ) -> http::Response {
        std::unordered_map<std::string, db::UserRow> usersById;
        usersById.reserve(users.size() * 2);
        for (const auto& u : users) usersById.emplace(u.objectId, u);

        auto levelForRow = [&](const db::CommentRow& c) -> std::optional<int> {
            if (!mCfg.levels.has_value()) return std::nullopt;
            int64_t cnt = 0;
            bool hasUid = !c.userId.empty() && c.userId != "0";
            std::string normMail = hasUid ? std::string{} : util::toLower(util::trimView(c.mail));
            for (const auto& ac : authorCounts) {
                if (hasUid) {
                    if (ac.userId == c.userId) cnt += ac.count;
                } else if (!normMail.empty() && (ac.userId.empty() || ac.userId == "0") && ac.mail == normMail) {
                    cnt += ac.count;
                }
            }
            return computeLevel(*mCfg.levels, cnt);
        };

        // Group children by rid
        std::unordered_map<std::string_view, std::vector<const db::CommentRow*>> childrenByRid;
        childrenByRid.reserve(roots.size() * 2);
        for (const auto& c : children) {
            childrenByRid[c.rid].push_back(&c);
        }

        json::WriteDoc doc;
        auto* respObj = doc.obj();
        auto* dataArr = doc.arr();

        struct ReplyMetaView {
            std::string_view nick;
            std::string_view link;
            std::string_view avatar;
        };
        auto readMetaFromMut = [](yyjson_mut_val* obj) -> ReplyMetaView {
            auto getSv = [&](const char* k) -> std::string_view {
                yyjson_mut_val* v = yyjson_mut_obj_get(obj, k);
                if (v && yyjson_mut_is_str(v)) return {yyjson_mut_get_str(v), yyjson_mut_get_len(v)};
                return {};
            };
            return {getSv("nick"), getSv("link"), getSv("avatar")};
        };

        for (const auto& root : roots) {
            auto* rootJson = formatCommentJson(root, ctx, usersById, levelForRow(root), doc);
            auto* childArr = doc.arr();

            if (auto it = childrenByRid.find(root.objectId); it != childrenByRid.end() && !it->second.empty()) {
                std::unordered_map<std::string_view, ReplyMetaView> threadMeta;
                threadMeta.reserve((it->second.size() + 1) * 2);
                threadMeta.emplace(root.objectId, readMetaFromMut(rootJson));

                // Format each child ONCE (zero double resolveAvatar / MD5 computation!)
                std::vector<std::pair<const db::CommentRow*, yyjson_mut_val*>> formattedChildren;
                formattedChildren.reserve(it->second.size());
                for (const db::CommentRow* ch : it->second) {
                    auto* chJson = formatCommentJson(*ch, ctx, usersById, levelForRow(*ch), doc);
                    threadMeta.emplace(ch->objectId, readMetaFromMut(chJson));
                    formattedChildren.emplace_back(ch, chJson);
                }
                for (auto& [ch, chJson] : formattedChildren) {
                    if (!ch->pid.empty()) {
                        if (auto pit = threadMeta.find(ch->pid); pit != threadMeta.end()) {
                            auto* ru = doc.obj();
                            doc.addStr(ru, "nick", pit->second.nick);
                            doc.addStr(ru, "link", pit->second.link);
                            doc.addStr(ru, "avatar", pit->second.avatar);
                            doc.addVal(chJson, "reply_user", ru);
                        }
                    }
                    doc.appendVal(childArr, chJson);
                }
            }
            doc.addVal(rootJson, "children", childArr);
            doc.appendVal(dataArr, rootJson);
        }

        int64_t finalCount = countFromRendered
            ? static_cast<int64_t>(roots.size() + children.size())
            : totalCount;

        doc.addInt(respObj, "page", page);
        doc.addInt(respObj, "totalPages", totalPages);
        doc.addInt(respObj, "pageSize", pageSize);
        doc.addInt(respObj, "count", finalCount);
        doc.addVal(respObj, "data", dataArr);
        doc.setRoot(respObj);
        return okResponse(doc.dump(), ctx.deprecated, ctx.deprecated);
    };

    // 5a. Batch by ?ids=1,2,3
    if (auto idsOpt = ctx.req.query.get("ids")) {
        auto rawParts = util::split(*idsOpt, ',', false, false);
        if (rawParts.empty() || rawParts.size() > 100) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"ids","rule":"commaSeparatedIds"})");
        }
        std::vector<std::string> dedupIds;
        std::unordered_set<std::string> seen;
        for (const auto& id : rawParts) {
            if (id.empty() || util::trimView(id) != id) {
                return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"ids","rule":"commaSeparatedIds"})");
            }
            if (seen.insert(id).second) dedupIds.push_back(id);
        }

        auto roots = mStore.listRootCommentsByIds(*pathOpt, dedupIds, ctx.userId(), ctx.isAdmin());
        std::vector<std::string> rootIds;
        rootIds.reserve(roots.size());
        for (const auto& r : roots) rootIds.push_back(r.objectId);
        auto children = mStore.listRepliesForRoots(*pathOpt, rootIds, ctx.userId(), ctx.isAdmin());

        std::unordered_set<std::string> uidSet;
        std::unordered_set<std::string> mailSet;
        for (const auto& r : roots) {
            if (!r.userId.empty() && r.userId != "0") uidSet.insert(r.userId);
            else if (!r.mail.empty()) mailSet.insert(r.mail);
        }
        for (const auto& c : children) {
            if (!c.userId.empty() && c.userId != "0") uidSet.insert(c.userId);
            else if (!c.mail.empty()) mailSet.insert(c.mail);
        }
        std::vector<std::string> uids(uidSet.begin(), uidSet.end());
        auto users = mStore.getUsersByIds(uids);
        std::vector<db::AuthorCount> authorCounts;
        if (mCfg.levels.has_value()) {
            std::vector<std::string> mails(mailSet.begin(), mailSet.end());
            authorCounts = mStore.countApprovedByAuthors(uids, mails);
        }
        return formatThreadsFromData(
            roots, children, users, authorCounts,
            1, static_cast<int>(dedupIds.size()), roots.empty() ? 0 : 1, 0, true
        );
    }

    // 5b. Standard paginated list (single-snapshot bundled query!)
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

    std::string_view sortBy = ctx.req.query.get("sortBy").value_or("insertedAt_desc");
    db::CommentSort sort = db::CommentSort::InsertedAtDesc;
    if (sortBy == "insertedAt_desc") sort = db::CommentSort::InsertedAtDesc;
    else if (sortBy == "insertedAt_asc") sort = db::CommentSort::InsertedAtAsc;
    else if (sortBy == "like_desc") sort = db::CommentSort::PopularityDesc;
    else return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"sortBy"})");

    auto bundle = mStore.listCommentThreadBundle(
        *pathOpt, ctx.userId(), ctx.isAdmin(), sort, page, pageSize, mCfg.levels.has_value()
    );
    int64_t totalPages = (bundle.page.rootCount + pageSize - 1) / pageSize;
    return formatThreadsFromData(
        bundle.page.roots, bundle.replies, bundle.users, bundle.authorCounts,
        page, pageSize, totalPages, bundle.page.totalCount, false
    );
}

std::optional<http::Response> WalineService::prepareCommentPost(
    const RequestCtx& ctx,
    db::SqliteStore::CommentBatchItem& outItem,
    std::string& outRawComment
) {
    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    yyjson_val* body = bodyDoc.root();

    auto commentOpt = json::asString(yyjson_obj_get(body, "comment"));
    auto urlOpt = json::asString(yyjson_obj_get(body, "url"));
    if (!commentOpt || commentOpt->empty() || commentOpt->size() > 65536) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"comment","rule":"required"})");
    }
    if (!urlOpt || urlOpt->empty() || urlOpt->size() > 2048) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"url","rule":"required"})");
    }

    auto readOptStr = [&](const char* key, bool& valid) -> std::string {
        valid = true;
        yyjson_val* v = yyjson_obj_get(body, key);
        if (!v || yyjson_is_null(v)) return {};
        if (!yyjson_is_str(v)) {
            valid = false;
            return {};
        }
        return std::string(yyjson_get_str(v), yyjson_get_len(v));
    };

    bool okField = true;
    std::string link = readOptStr("link", okField);
    if (!okField || link.size() > 2048 || !util::isSafeExternalUrl(link)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"link","rule":"string"})");
    }
    std::string mail = readOptStr("mail", okField);
    if (!okField || mail.size() > 320) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"mail","rule":"string"})");
    }
    mail = util::trim(mail);
    if (!ctx.isLoggedIn() && !mail.empty() && !util::isValidEmail(mail)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"mail","rule":"email"})");
    }
    std::string nick = readOptStr("nick", okField);
    if (!okField || nick.size() > 256) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"nick","rule":"string"})");
    std::string ua = readOptStr("ua", okField);
    if (!okField || ua.size() > 1024) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"ua","rule":"string"})");
    std::string at = readOptStr("at", okField);
    if (!okField || at.size() > 256) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"at","rule":"string"})");
    if (ua.empty()) ua = ctx.req.headerStr("user-agent");
    if (ua.size() > 1024) ua.resize(1024);

    bool pidOk = true, ridOk = true;
    auto pidOpt = parseOptionalReplyId(yyjson_obj_get(body, "pid"), pidOk);
    if (!pidOk || (pidOpt && *pidOpt == "0")) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"pid","rule":"stringOrPositiveInteger"})");
    }
    auto ridOpt = parseOptionalReplyId(yyjson_obj_get(body, "rid"), ridOk);
    if (!ridOk || (ridOpt && *ridOpt == "0")) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"rid","rule":"stringOrPositiveInteger"})");
    }

    auto isVisibleToPoster = [&](const db::CommentRow& target) -> bool {
        if (ctx.isAdmin()) return true;
        if (target.status != "waiting" && target.status != "spam") return true;
        return ctx.isLoggedIn() && !target.userId.empty() && target.userId == ctx.user->objectId;
    };
    if (ridOpt && !ridOpt->empty()) {
        auto rootRow = mStore.getCommentById(*ridOpt);
        if (!rootRow || rootRow->url != *urlOpt ||
            (!rootRow->rid.empty() && rootRow->rid != "0") ||
            !isVisibleToPoster(*rootRow)) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"rid"})");
        }
    }
    if (pidOpt && !pidOpt->empty()) {
        auto parentRow = mStore.getCommentById(*pidOpt);
        if (!parentRow || parentRow->url != *urlOpt || !isVisibleToPoster(*parentRow)) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"pid"})");
        }
        if (ridOpt && !ridOpt->empty() &&
            parentRow->objectId != *ridOpt && parentRow->rid != *ridOpt) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"pid"})");
        }
    }

    yyjson_val* anchorVal = yyjson_obj_get(body, "anchor");
    std::string anchorSerialized;
    if (anchorVal != nullptr && !yyjson_is_null(anchorVal)) {
        if ((pidOpt && !pidOpt->empty()) || (ridOpt && !ridOpt->empty())) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"anchor","rule":"rootOnly"})");
        }
        auto ser = normalizeAndSerializeAnchor(anchorVal);
        if (!ser) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"anchor"})");
        }
        anchorSerialized = std::move(*ser);
    }

    // Auth / PoW / Captcha enforcement (exact match with @waline/core)
    if (!ctx.isLoggedIn() && mCfg.forceLogin) {
        return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
    }
    if (!ctx.isLoggedIn() && mPow.enabled()) {
        auto authHdr = ctx.req.header("authorization").value_or("");
        if (authHdr.starts_with("Bearer ")) {
            return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
        }
        if (!mPow.consume(yyjson_obj_get(body, "pow"))) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
    }
    if (!ctx.isLoggedIn()) {
        auto tsTok = json::asString(yyjson_obj_get(body, "turnstile")).value_or("");
        auto rcTok = json::asString(yyjson_obj_get(body, "recaptchaV3")).value_or("");
        if (!verifyCaptcha(mCfg, tsTok, rcTok, ctx.req.clientIp)) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
    }

    outRawComment = std::string(*commentOpt);
    db::CommentRow row;
    row.comment = outRawComment;
    if (pidOpt && !pidOpt->empty() && ctx.deprecated) {
        auto trimmedBody = util::trimView(row.comment);
        bool startsBlock = trimmedBody.starts_with("```") || trimmedBody.starts_with("~~~") ||
                           trimmedBody.starts_with(">") || trimmedBody.starts_with("#");
        row.comment = "[@" + at + "](#" + *pidOpt + "):" + (startsBlock ? "\n\n" : " ") + row.comment;
    }
    row.url = std::string(*urlOpt);
    row.link = std::move(link);
    row.mail = std::move(mail);
    row.nick = std::move(nick);
    row.pid = pidOpt.value_or("");
    row.rid = ridOpt.value_or("");
    row.ua = std::move(ua);
    row.ip = ctx.req.clientIp;
    row.anchor = std::move(anchorSerialized);
    row.insertedAt = util::formatIso8601Utc(util::nowEpochMs());
    if (ctx.isLoggedIn()) {
        // Always bind canonical account identity unconditionally (never trust body mail/nick/link when logged in)
        row.userId = ctx.user->objectId;
        row.mail = ctx.user->email;
        row.nick = ctx.user->displayName;
        row.link = ctx.user->url;
    }

    outItem.skipChecks = ctx.isAdmin();
    outItem.ipQpsSinceIso.clear();
    if (ctx.isAdmin()) {
        row.status = "approved";
    } else {
        if (isIpDisallowed(mCfg, ctx.req.clientIp)) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
        if (mCfg.ipQps > 0 && !ctx.req.clientIp.empty()) {
            outItem.ipQpsSinceIso = util::formatIso8601Utc(
                util::nowEpochMs() - static_cast<int64_t>(mCfg.ipQps) * 1000LL
            );
        }
        row.status = mCfg.audit ? "waiting" : "approved";
        // Anti-impersonation: anonymous comments using a registered account's email or AUTHOR_EMAIL
        // cannot publish immediately — route to admin moderation ("waiting").
        if (!ctx.isLoggedIn() && row.status == "approved" && !row.mail.empty()) {
            bool matchesAuthor = !mCfg.authorEmail.empty() &&
                                 util::iequals(util::trimView(row.mail), util::trimView(mCfg.authorEmail));
            if (matchesAuthor || mStore.hasActiveUserWithEmail(row.mail)) {
                row.status = "waiting";
            }
        }
        if (row.status == "approved" && !mCfg.akismetKey.empty()) {
            if (checkAkismetSpam(mCfg, row, ctx.serverUrl)) {
                row.status = "spam";
            }
        }
        if (row.status != "spam" && mSecurityRules.containsForbiddenWord(outRawComment)) {
            row.status = "spam";
        }
    }

    outItem.row = std::move(row);
    return std::nullopt;
}

http::Response WalineService::finishCommentPost(
    const RequestCtx& ctx,
    const db::CommentRow& saved,
    std::string_view rawComment
) {
    // Prepare formatted response
    std::unordered_map<std::string, db::UserRow> usersById;
    if (ctx.user) usersById[ctx.user->objectId] = *ctx.user;

    std::string renderedHtml;
    json::WriteDoc respDoc;
    respDoc.setRoot(formatCommentJson(saved, ctx, usersById, std::nullopt, respDoc, &renderedHtml));
    std::string respJson = respDoc.dump();

    // Build async webhook + notification payloads
    bool needWebhook = !mCfg.webhookUrl.empty();
    bool needNotify = (saved.status != "spam") && (
        mNotify.hasMailTransport() || !mCfg.discordWebhook.empty() || !mCfg.tgBotToken.empty() ||
        !mCfg.larkWebhook.empty() || !mCfg.scKey.empty() || !mCfg.pushPlusKey.empty() ||
        !mCfg.qmsgKey.empty() || !mCfg.qywxAm.empty()
    );

    if (needWebhook || needNotify) {
        std::optional<db::CommentRow> parentRow;
        std::optional<db::UserRow> parentUser;
        if (!saved.pid.empty() && saved.pid != "0") {
            auto candidate = mStore.getCommentById(saved.pid);
            if (candidate && candidate->url == saved.url &&
                candidate->status != "waiting" && candidate->status != "spam") {
                parentRow = std::move(candidate);
                if (!parentRow->userId.empty()) {
                    parentUser = mStore.getUserById(parentRow->userId);
                }
            }
        }

        NotifyCommentPayload selfPayload;
        selfPayload.objectId = saved.objectId;
        selfPayload.nick = ctx.user ? ctx.user->displayName : saved.nick;
        selfPayload.mail = ctx.user ? ctx.user->email : saved.mail;
        selfPayload.link = ctx.user ? ctx.user->url : saved.link;
        selfPayload.url = saved.url;
        selfPayload.commentHtml = renderedHtml;
        selfPayload.rawComment = std::string(rawComment);
        selfPayload.status = saved.status;
        selfPayload.userId = saved.userId;
        selfPayload.userType = ctx.user ? ctx.user->type : "";

        std::optional<NotifyCommentPayload> parentPayload;
        if (parentRow) {
            NotifyCommentPayload p;
            p.objectId = parentRow->objectId;
            p.nick = parentUser ? parentUser->displayName : parentRow->nick;
            p.mail = parentUser ? parentUser->email : parentRow->mail;
            p.link = parentUser ? parentUser->url : parentRow->link;
            p.url = parentRow->url;
            p.commentHtml = mMarkdown.render(parentRow->comment);
            p.rawComment = parentRow->comment;
            p.status = parentRow->status;
            p.userId = parentRow->userId;
            p.userType = parentUser ? parentUser->type : "";
            parentPayload = std::move(p);
        }

        std::string langCopy = ctx.lang;
        std::string webhookData;
        if (needWebhook) {
            json::WriteDoc wd;
            auto* wobj = wd.obj();
            auto* cobj = wd.obj();
            wd.addStr(cobj, "objectId", saved.objectId);
            wd.addStr(cobj, "comment", saved.comment);
            wd.addStr(cobj, "rawComment", rawComment);
            wd.addStr(cobj, "nick", selfPayload.nick);
            wd.addStr(cobj, "mail", selfPayload.mail);
            wd.addStr(cobj, "url", saved.url);
            wd.addStr(cobj, "status", saved.status);
            wd.addVal(wobj, "comment", cobj);
            if (parentRow) {
                auto* pobj = wd.obj();
                wd.addStr(pobj, "objectId", parentRow->objectId);
                wd.addStr(pobj, "comment", parentRow->comment);
                wd.addStr(pobj, "nick", parentPayload->nick);
                wd.addVal(wobj, "reply", pobj);
            }
            wd.setRoot(wobj);
            webhookData = wd.dump();
        }

        auto doDispatch = [this, needWebhook, needNotify, webhookData = std::move(webhookData),
                           selfPayload = std::move(selfPayload), parentPayload = std::move(parentPayload),
                           langCopy = std::move(langCopy)]() {
            if (needWebhook) mNotify.emitWebhook("new_comment", webhookData);
            if (needNotify) mNotify.notifyNewComment(selfPayload, parentPayload, false, langCopy);
        };

        if (mCfg.syncNotify) {
            doDispatch();
        } else {
            mPool.post(std::move(doDispatch));
        }
    }

    return okResponse(respJson, false, ctx.deprecated);
}

http::Response WalineService::handleCommentPost(const RequestCtx& ctx) {
    db::SqliteStore::CommentBatchItem item;
    std::string rawComment;
    if (auto errResp = prepareCommentPost(ctx, item, rawComment)) {
        return std::move(*errResp);
    }
    auto results = mStore.addCommentsBatch({std::move(item)});
    if (results[0].status == db::SqliteStore::CommentBatchResult::Status::Duplicate) {
        return failLocalized(ctx, "Duplicate Content");
    }
    if (results[0].status == db::SqliteStore::CommentBatchResult::Status::TooFast) {
        return failLocalized(ctx, "Comment too fast!");
    }
    return finishCommentPost(ctx, results[0].saved, rawComment);
}

http::Response WalineService::handleCommentPut(const RequestCtx& ctx, std::string_view pathId) {
    std::string id(ctx.req.query.get("id").value_or(pathId));
    if (id.empty()) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"objectId","rule":"required"})");
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    yyjson_val* body = bodyDoc.root();
    if (!body || !yyjson_is_obj(body)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"data","rule":"object"})");
    }

    yyjson_val* commentVal = yyjson_obj_get(body, "comment");
    if (commentVal != nullptr) {
        auto s = json::asString(commentVal);
        if (!s || s->empty() || s->size() > 65536) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"comment","rule":"required"})");
        }
    }

    yyjson_val* likeVal = yyjson_obj_get(body, "like");
    if (likeVal != nullptr && !yyjson_is_bool(likeVal) && !yyjson_is_num(likeVal)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"like"})");
    }

    if (!ctx.isAdmin() && isIpDisallowed(mCfg, ctx.req.clientIp)) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    auto oldOpt = mStore.getCommentById(id);
    if (!oldOpt) return okEmptyResponse(ctx.deprecated);
    const db::CommentRow& old = *oldOpt;

    bool isLikeOnly = (likeVal != nullptr && yyjson_is_bool(likeVal) && yyjson_obj_size(body) == 1);

    if (isLikeOnly) {
        if ((old.status == "waiting" || old.status == "spam") &&
            !ctx.isAdmin() &&
            (!ctx.isLoggedIn() || old.userId != ctx.user->objectId)) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
    } else {
        if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
        if (!ctx.isAdmin() && old.userId != ctx.user->objectId) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
        // Only administrators may set an explicit numeric like count (prevents guest like-count forgery)
        if (!ctx.isAdmin() && likeVal != nullptr && !yyjson_is_bool(likeVal)) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
        // Non-admins may not edit comments already rejected as spam
        if (!ctx.isAdmin() && commentVal != nullptr && old.status == "spam") {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
    }

    // Atomic like-only fast path
    if (isLikeOnly) {
        bool inc = yyjson_get_bool(likeVal);
        int64_t delta = inc
            ? static_cast<int64_t>(crypto::randomUniform(static_cast<uint32_t>(mCfg.likeIncMax)) + 1)
            : -1;
        auto updated = mStore.adjustCommentLike(id, delta);
        if (!updated) return okEmptyResponse(ctx.deprecated);

        std::unordered_map<std::string, db::UserRow> usersById;
        if (!updated->userId.empty()) {
            if (auto u = mStore.getUserById(updated->userId)) usersById[u->objectId] = std::move(*u);
        }
        json::WriteDoc doc;
        doc.setRoot(formatCommentJson(*updated, ctx, usersById, std::nullopt, doc));
        return okResponse(doc.dump(), false, ctx.deprecated);
    }

    db::CommentPatch patch;
    if (commentVal) {
        patch.comment = std::string(yyjson_get_str(commentVal), yyjson_get_len(commentVal));
        // Re-apply spam/forbidden-word/audit controls when a non-admin edits their comment text
        if (!ctx.isAdmin()) {
            std::string nextStatus = mCfg.audit ? "waiting" : old.status;
            if (mSecurityRules.containsForbiddenWord(*patch.comment)) {
                nextStatus = "spam";
            } else if (nextStatus == "approved" && !mCfg.akismetKey.empty()) {
                db::CommentRow probe = old;
                probe.comment = *patch.comment;
                probe.ip = ctx.req.clientIp;
                if (checkAkismetSpam(mCfg, probe, ctx.serverUrl)) {
                    nextStatus = "spam";
                }
            }
            if (nextStatus != old.status) {
                patch.status = std::move(nextStatus);
            }
        }
    }
    if (likeVal) {
        if (yyjson_is_bool(likeVal)) {
            int64_t delta = yyjson_get_bool(likeVal)
                ? static_cast<int64_t>(crypto::randomUniform(static_cast<uint32_t>(mCfg.likeIncMax)) + 1)
                : -1;
            patch.like = std::max<int64_t>(0, old.like + delta);
        } else if (ctx.isAdmin()) {
            if (auto n = json::asInt(likeVal)) {
                patch.like = std::max<int64_t>(0, *n);
            } else if (yyjson_is_real(likeVal)) {
                double d = yyjson_get_real(likeVal);
                if (std::isfinite(d) && d >= 0.0 && d <= 1e15) {
                    patch.like = static_cast<int64_t>(d);
                } else {
                    patch.like = 0;
                }
            }
        }
    }

    if (ctx.isAdmin()) {
        if (auto v = json::asString(yyjson_obj_get(body, "status"))) {
            if (*v != "approved" && *v != "waiting" && *v != "spam") {
                return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"status"})");
            }
            patch.status = std::string(*v);
        }
        if (auto v = json::asString(yyjson_obj_get(body, "nick"))) patch.nick = std::string(*v);
        if (auto v = json::asString(yyjson_obj_get(body, "mail"))) patch.mail = std::string(*v);
        if (auto v = json::asString(yyjson_obj_get(body, "link"))) {
            if (!util::isSafeExternalUrl(*v)) {
                return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"link"})");
            }
            patch.link = std::string(*v);
        }
        if (auto v = json::asString(yyjson_obj_get(body, "url"))) patch.url = std::string(*v);
        if (yyjson_val* sv = yyjson_obj_get(body, "sticky")) {
            if (yyjson_is_bool(sv)) patch.sticky = yyjson_get_bool(sv);
            else if (yyjson_is_int(sv)) patch.sticky = (yyjson_get_sint(sv) != 0);
            else if (yyjson_is_null(sv)) patch.sticky = false;
            else if (yyjson_is_str(sv)) {
                auto trimmed = util::trimView({yyjson_get_str(sv), yyjson_get_len(sv)});
                patch.sticky = !trimmed.empty() && !util::isFalseString(trimmed);
            }
        }
        bool pidOk = true, ridOk = true;
        if (yyjson_obj_get(body, "pid")) {
            auto p = parseOptionalReplyId(yyjson_obj_get(body, "pid"), pidOk);
            if (!pidOk) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"pid"})");
            patch.pid = p.value_or("");
        }
        if (yyjson_obj_get(body, "rid")) {
            auto r = parseOptionalReplyId(yyjson_obj_get(body, "rid"), ridOk);
            if (!ridOk) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"rid"})");
            patch.rid = r.value_or("");
        }
    }

    if (yyjson_val* anchorVal = yyjson_obj_get(body, "anchor")) {
        auto nonEmptyId = [](const std::string& s) { return !s.empty() && s != "0"; };
        bool hasParent = nonEmptyId(old.pid) || nonEmptyId(old.rid) ||
                         (patch.pid && nonEmptyId(*patch.pid)) || (patch.rid && nonEmptyId(*patch.rid));
        if (hasParent) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"anchor","rule":"rootOnly"})");
        }
        auto ser = normalizeAndSerializeAnchor(anchorVal);
        if (!ser) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"anchor"})");
        patch.anchor = std::move(*ser);
    }

    bool hasAnyChange = patch.comment || patch.anchor || patch.status || patch.sticky || patch.like ||
                        patch.nick || patch.mail || patch.link || patch.url || patch.pid || patch.rid;
    if (!hasAnyChange) {
        std::unordered_map<std::string, db::UserRow> usersById;
        if (!old.userId.empty()) {
            if (auto u = mStore.getUserById(old.userId)) usersById[u->objectId] = std::move(*u);
        }
        json::WriteDoc doc;
        doc.setRoot(formatCommentJson(old, ctx, usersById, std::nullopt, doc));
        return okResponse(doc.dump(), false, ctx.deprecated);
    }

    auto updated = mStore.updateComment(id, patch);
    if (!updated) return okEmptyResponse(ctx.deprecated);

    // Notify parent if a waiting reply was just approved (#1313: resolve user_id for both self & parent)
    if (old.status == "waiting" && patch.status && *patch.status == "approved" && !old.pid.empty()) {
        auto parentRow = mStore.getCommentById(old.pid);
        if (parentRow) {
            std::optional<db::UserRow> selfUser;
            if (!updated->userId.empty()) selfUser = mStore.getUserById(updated->userId);
            std::optional<db::UserRow> parentUser;
            if (!parentRow->userId.empty()) parentUser = mStore.getUserById(parentRow->userId);

            NotifyCommentPayload selfP;
            selfP.objectId = updated->objectId;
            selfP.nick = selfUser ? selfUser->displayName : updated->nick;
            selfP.mail = selfUser ? selfUser->email : updated->mail;
            selfP.link = selfUser ? selfUser->url : updated->link;
            selfP.url = updated->url;
            selfP.commentHtml = mMarkdown.render(updated->comment);
            selfP.rawComment = updated->comment;
            selfP.status = updated->status;
            selfP.userId = updated->userId;
            selfP.userType = selfUser ? selfUser->type : "";

            NotifyCommentPayload parentP;
            parentP.objectId = parentRow->objectId;
            parentP.nick = parentUser ? parentUser->displayName : parentRow->nick;
            parentP.mail = parentUser ? parentUser->email : parentRow->mail;
            parentP.link = parentUser ? parentUser->url : parentRow->link;
            parentP.url = parentRow->url;
            parentP.commentHtml = mMarkdown.render(parentRow->comment);
            parentP.rawComment = parentRow->comment;
            parentP.status = parentRow->status;
            parentP.userId = parentRow->userId;
            parentP.userType = parentUser ? parentUser->type : "";

            std::string langCopy = ctx.lang;
            auto task = [this, selfP = std::move(selfP), parentP = std::move(parentP), langCopy = std::move(langCopy)]() {
                mNotify.notifyNewComment(selfP, parentP, true, langCopy);
            };
            if (mCfg.syncNotify) task();
            else mPool.post(std::move(task));
        }
    }

    std::unordered_map<std::string, db::UserRow> usersById;
    if (!updated->userId.empty()) {
        if (auto u = mStore.getUserById(updated->userId)) usersById[u->objectId] = std::move(*u);
    }
    json::WriteDoc doc;
    doc.setRoot(formatCommentJson(*updated, ctx, usersById, std::nullopt, doc));
    return okResponse(doc.dump(), false, ctx.deprecated);
}

http::Response WalineService::handleCommentDelete(const RequestCtx& ctx, std::string_view pathId) {
    std::string id(ctx.req.query.get("id").value_or(pathId));
    if (id.empty() || id == "0") {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"objectId","rule":"required"})");
    }
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);

    if (!ctx.isAdmin()) {
        auto existing = mStore.getCommentById(id);
        if (!existing || existing->userId != ctx.user->objectId) {
            return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
        }
    }

    mStore.deleteCommentCascade(id);
    return okEmptyResponse(ctx.deprecated);
}

http::Response WalineService::handleCommentRss(const RequestCtx& ctx) {
    std::string_view path = ctx.req.query.get("path").value_or("");
    std::string_view email = ctx.req.query.get("email").value_or("");
    std::string_view userId = ctx.req.query.get("user_id").value_or("");
    int count = 20;
    if (auto c = ctx.req.query.get("count"); c && !c->empty()) {
        if (auto parsed = util::parseInt64(*c)) {
            count = static_cast<int>(std::clamp<int64_t>(*parsed, 1, 50));
        }
    }
    std::string xml = renderRssXml(mCfg, mStore, mMarkdown, path, email, userId, count, ctx.req.serverOrigin);
    http::Response resp = http::Response::xml(std::move(xml), 200);
    if (ctx.deprecated) resp.setHeader("Deprecation", "true");
    return resp;
}

} // namespace xaline::waline
