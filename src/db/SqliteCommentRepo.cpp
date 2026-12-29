#include "db/SqliteStoreInternal.h"

#include <algorithm>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace xaline::db {

using namespace detail;

// ============================================================================
// Comment Queries
// ============================================================================

SqliteStore::CommentThreadBundle SqliteStore::listCommentThreadBundle(
    std::string_view url,
    std::string_view viewerUserId,
    bool isAdmin,
    CommentSort sort,
    int page,
    int pageSize,
    bool needLevels
) {
    CommentThreadBundle bundle;
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    const std::string tUsers = tableName("Users");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, isAdmin, visBinds);

    // Hold a single WAL read snapshot for all 4-5 queries (1 file lock/unlock instead of 6!)
    bool inReadTxn = false;
    if (!mIsMemory) {
        CachedStmt beg(*lease.conn, "BEGIN DEFERRED;");
        if (sqlite3_step(beg.stmt) == SQLITE_DONE) {
            inReadTxn = true;
        }
    }
    struct ReadTxnGuard {
        PooledConn* conn;
        bool active;
        ~ReadTxnGuard() noexcept {
            if (active && conn) {
                try {
                    CachedStmt end(*conn, "COMMIT;");
                    if (sqlite3_step(end.stmt) != SQLITE_DONE) {
                        sqlite3_exec(conn->db, "COMMIT;", nullptr, nullptr, nullptr);
                    }
                } catch (...) {
                    sqlite3_exec(conn->db, "COMMIT;", nullptr, nullptr, nullptr);
                }
            }
        }
    } txnGuard{lease.conn, inReadTxn};

    // 1) Combined total + root count in ONE covering index scan!
    {
        CachedStmt sg(
            *lease.conn,
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN (\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0) THEN 1 ELSE 0 END), 0) "
            "FROM " + t + " WHERE \"url\" = ? AND " + vis
        );
        int idx = 1;
        bindTextStatic(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindTextStatic(sg.stmt, idx++, b);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            bundle.page.totalCount = colInt64(sg.stmt, 0);
            bundle.page.rootCount = colInt64(sg.stmt, 1);
        }
    }
    if (bundle.page.rootCount == 0) return bundle;

    // 2) Ordered root comments (uses partial ordered index idx_wl_comment_roots_desc on default sort!
    //    Emit validated integer literal LIMIT <pageSize> instead of LIMIT ? to prevent SQLite from
    //    auto-repreparing the statement on EVERY single execution!)
    const std::string rootPred = "(\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0)";
    const std::string stickyOrder =
        "(CASE WHEN LOWER(COALESCE(CAST(\"sticky\" AS TEXT), '')) IN ('1', 'true') "
        "OR CAST(COALESCE(\"sticky\", 0) AS INTEGER) != 0 THEN 1 ELSE 0 END) DESC";
    std::string orderBy;
    switch (sort) {
    case CommentSort::InsertedAtAsc:
        orderBy = stickyOrder + ", \"insertedAt\" ASC NULLS LAST, \"id\" ASC";
        break;
    case CommentSort::PopularityDesc: {
        std::string popExpr =
            "(COALESCE(" + t + ".\"like\", 0) + ("
            "SELECT COALESCE(SUM(1 + COALESCE(r.\"like\", 0)), 0) FROM " + t + " AS r "
            "WHERE r.\"rid\" = CAST(" + t + ".\"id\" AS TEXT) "
            "AND r.\"url\" = " + t + ".\"url\" "
            "AND COALESCE(r.\"status\", '') NOT IN ('waiting', 'spam')))";
        orderBy = stickyOrder + ", " + popExpr + " DESC, \"id\" DESC";
        break;
    }
    case CommentSort::InsertedAtDesc:
    default:
        // Note: SQLite DESC natively orders NULLs last, matching idx_wl_comment_roots_desc with zero temp sort!
        orderBy = stickyOrder + ", \"insertedAt\" DESC, \"id\" DESC";
        break;
    }

    int safeLimit = std::clamp(pageSize, 1, 100);
    int64_t offset = safePageOffset(page, safeLimit);
    {
        CachedStmt sg(
            *lease.conn,
            std::string("SELECT ") + kCommentSelectCols + " FROM " + t +
            " WHERE \"url\" = ? AND " + rootPred + " AND " + vis +
            " ORDER BY " + orderBy + " LIMIT " + std::to_string(safeLimit) + " OFFSET ?"
        );
        int idx = 1;
        bindTextStatic(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindTextStatic(sg.stmt, idx++, b);
        sqlite3_bind_int64(sg.stmt, idx++, offset);
        bundle.page.roots.reserve(static_cast<std::size_t>(std::min<int64_t>(safeLimit, bundle.page.rootCount)));
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            bundle.page.roots.push_back(readCommentRowFast(sg.stmt));
        }
    }
    if (bundle.page.roots.empty()) return bundle;

    // 3) Replies for roots (uses idx_wl_comment_url_rid_status directly; sort tiny reply list in C++
    //    to avoid SQLite allocating a temp B-tree for ORDER BY across IN (...))
    {
        std::string sql =
            std::string("SELECT ") + kCommentSelectCols + " FROM " + t +
            " WHERE \"url\" = ? AND \"rid\" IN (" + makePlaceholders(bundle.page.roots.size()) + ") AND " +
            vis;
        CachedStmt sg(*lease.conn, sql);
        int idx = 1;
        bindTextStatic(sg.stmt, idx++, url);
        for (const auto& r : bundle.page.roots) bindTextStatic(sg.stmt, idx++, r.objectId);
        for (const auto& b : visBinds) bindTextStatic(sg.stmt, idx++, b);
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            bundle.replies.push_back(readCommentRowFast(sg.stmt));
        }
        if (bundle.replies.size() > 1) {
            std::sort(bundle.replies.begin(), bundle.replies.end(), [](const CommentRow& a, const CommentRow& b) {
                auto na = util::parseInt64(a.objectId);
                auto nb = util::parseInt64(b.objectId);
                if (na && nb) return *na < *nb;
                return a.objectId < b.objectId;
            });
        }
    }

    // Collect distinct user_ids and unlinked lowercased mails
    std::vector<std::string> uids;
    std::vector<std::string> mails;
    std::unordered_set<std::string> seenUids;
    std::unordered_set<std::string> seenMails;
    auto collectAuthor = [&](const CommentRow& c) {
        if (!c.userId.empty() && c.userId != "0") {
            if (seenUids.insert(c.userId).second) uids.push_back(c.userId);
        } else if (needLevels && !c.mail.empty()) {
            std::string lm = util::toLower(util::trimView(c.mail));
            if (!lm.empty() && seenMails.insert(lm).second) mails.push_back(std::move(lm));
        }
    };
    for (const auto& r : bundle.page.roots) collectAuthor(r);
    for (const auto& c : bundle.replies) collectAuthor(c);

    // 4) Batch user lookup using INTEGER PRIMARY KEY directly when numeric (guarded against int64 overflow!)
    if (!uids.empty()) {
        std::vector<int64_t> numUids;
        numUids.reserve(uids.size());
        bool allNumeric = true;
        for (const auto& s : uids) {
            if (util::isDigitsOnly(s)) {
                if (auto n = util::parseInt64(s)) {
                    numUids.push_back(*n);
                    continue;
                }
            }
            allNumeric = false;
            break;
        }
        std::string sql = "SELECT * FROM " + tUsers +
            (allNumeric ? " WHERE \"id\" IN (" : " WHERE CAST(\"id\" AS TEXT) IN (") +
            makePlaceholders(uids.size()) + ")";
        CachedStmt sg(*lease.conn, sql);
        int idx = 1;
        if (allNumeric) {
            for (int64_t num : numUids) sqlite3_bind_int64(sg.stmt, idx++, num);
        } else {
            for (const auto& uid : uids) bindTextStatic(sg.stmt, idx++, uid);
        }
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            bundle.users.push_back(readUserRow(sg.stmt));
        }
    }

    // 5) Indexed author level counts (Q5 uses COVERING index idx_wl_comment_user_id_status!)
    if (needLevels) {
        if (!uids.empty()) {
            CachedStmt sg(
                *lease.conn,
                "SELECT \"user_id\", COUNT(*) FROM " + t +
                " WHERE \"user_id\" IN (" + makePlaceholders(uids.size()) + ")"
                " AND COALESCE(\"status\", '') NOT IN ('waiting', 'spam')"
                " GROUP BY \"user_id\""
            );
            int idx = 1;
            for (const auto& uid : uids) bindTextStatic(sg.stmt, idx++, uid);
            while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                bundle.authorCounts.push_back({colText(sg.stmt, 0), {}, colInt64(sg.stmt, 1)});
            }
        }
        if (!mails.empty()) {
            CachedStmt sg(
                *lease.conn,
                "SELECT LOWER(TRIM(COALESCE(\"mail\", ''))), COUNT(*) FROM " + t +
                " WHERE LOWER(TRIM(COALESCE(\"mail\", ''))) IN (" + makePlaceholders(mails.size()) + ")"
                " AND COALESCE(\"user_id\", '') IN ('', '0')"
                " AND COALESCE(\"status\", '') NOT IN ('waiting', 'spam')"
                " GROUP BY LOWER(TRIM(COALESCE(\"mail\", '')))"
            );
            int idx = 1;
            for (const auto& m : mails) bindTextStatic(sg.stmt, idx++, m);
            while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                bundle.authorCounts.push_back({{}, colText(sg.stmt, 0), colInt64(sg.stmt, 1)});
            }
        }
    }

    return bundle;
}

CommentPageResult SqliteStore::listRootComments(
    std::string_view url,
    std::string_view viewerUserId,
    bool isAdmin,
    CommentSort sort,
    int page,
    int pageSize
) {
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, isAdmin, visBinds);

    CommentPageResult res;

    // 1) Combined total + root visible comment count in one scan
    {
        CachedStmt sg(
            *lease.conn,
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN (\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0) THEN 1 ELSE 0 END), 0) "
            "FROM " + t + " WHERE \"url\" = ? AND " + vis
        );
        int idx = 1;
        bindText(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            res.totalCount = colInt64(sg.stmt, 0);
            res.rootCount = colInt64(sg.stmt, 1);
        }
    }

    if (res.rootCount == 0) return res;

    // 2) Ordered root comments
    const std::string rootPred = "(\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0)";
    const std::string stickyOrder =
        "(CASE WHEN LOWER(COALESCE(CAST(\"sticky\" AS TEXT), '')) IN ('1', 'true') "
        "OR CAST(COALESCE(\"sticky\", 0) AS INTEGER) != 0 THEN 1 ELSE 0 END) DESC";
    std::string orderBy;
    switch (sort) {
    case CommentSort::InsertedAtAsc:
        orderBy = stickyOrder + ", \"insertedAt\" ASC NULLS LAST, \"id\" ASC";
        break;
    case CommentSort::PopularityDesc: {
        std::string popExpr =
            "(COALESCE(" + t + ".\"like\", 0) + ("
            "SELECT COALESCE(SUM(1 + COALESCE(r.\"like\", 0)), 0) FROM " + t + " AS r "
            "WHERE r.\"rid\" = CAST(" + t + ".\"id\" AS TEXT) "
            "AND r.\"url\" = " + t + ".\"url\" "
            "AND COALESCE(r.\"status\", '') NOT IN ('waiting', 'spam')))";
        orderBy = stickyOrder + ", " + popExpr + " DESC, \"id\" DESC";
        break;
    }
    case CommentSort::InsertedAtDesc:
    default:
        orderBy = stickyOrder + ", \"insertedAt\" DESC, \"id\" DESC";
        break;
    }

    int safeLimit = std::clamp(pageSize, 1, 100);
    int64_t offset = safePageOffset(page, safeLimit);
    CachedStmt sg(
        *lease.conn,
        std::string("SELECT ") + kCommentSelectCols + " FROM " + t +
        " WHERE \"url\" = ? AND " + rootPred + " AND " + vis +
        " ORDER BY " + orderBy + " LIMIT " + std::to_string(safeLimit) + " OFFSET ?"
    );
    int idx = 1;
    bindTextStatic(sg.stmt, idx++, url);
    for (const auto& b : visBinds) bindTextStatic(sg.stmt, idx++, b);
    sqlite3_bind_int64(sg.stmt, idx++, offset);

    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        res.roots.push_back(readCommentRowFast(sg.stmt));
    }
    return res;
}

std::vector<CommentRow> SqliteStore::listRootCommentsByIds(
    std::string_view url,
    const std::vector<std::string>& ids,
    std::string_view viewerUserId,
    bool isAdmin
) {
    if (ids.empty()) return {};
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, isAdmin, visBinds);

    std::string sql =
        "SELECT * FROM " + t +
        " WHERE \"url\" = ? AND (\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0) AND " + vis +
        " AND CAST(\"id\" AS TEXT) IN (" + makePlaceholders(ids.size()) + ")";
    StmtGuard sg;
    sg.stmt = prepareOrThrow(lease.conn->db, sql);
    int idx = 1;
    bindText(sg.stmt, idx++, url);
    for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
    for (const auto& id : ids) bindText(sg.stmt, idx++, id);

    std::unordered_map<std::string, CommentRow> byId;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        auto row = readCommentRow(sg.stmt);
        byId[row.objectId] = std::move(row);
    }

    // Preserve requested input order
    std::vector<CommentRow> ordered;
    ordered.reserve(byId.size());
    for (const auto& id : ids) {
        if (auto it = byId.find(id); it != byId.end()) {
            ordered.push_back(std::move(it->second));
            byId.erase(it);
        }
    }
    return ordered;
}

std::vector<CommentRow> SqliteStore::listRepliesForRoots(
    std::string_view url,
    const std::vector<std::string>& rootIds,
    std::string_view viewerUserId,
    bool isAdmin
) {
    if (rootIds.empty()) return {};
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, isAdmin, visBinds);

    std::string sql =
        std::string("SELECT ") + kCommentSelectCols + " FROM " + t +
        " WHERE \"url\" = ? AND \"rid\" IN (" + makePlaceholders(rootIds.size()) + ") AND " +
        vis + " ORDER BY \"id\" ASC";
    CachedStmt sg(*lease.conn, sql);
    int idx = 1;
    bindText(sg.stmt, idx++, url);
    for (const auto& rid : rootIds) bindText(sg.stmt, idx++, rid);
    for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);

    std::vector<CommentRow> rows;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        rows.push_back(readCommentRowFast(sg.stmt));
    }
    return rows;
}

AnchorPageResult SqliteStore::listAnchors(
    std::string_view url,
    std::string_view viewerUserId,
    bool isAdmin,
    int page,
    int pageSize
) {
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, isAdmin, visBinds);

    const std::string basePred =
        "\"url\" = ? AND (\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0) AND \"anchor\" LIKE '{%' AND " + vis;

    AnchorPageResult res;
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(lease.conn->db, "SELECT COUNT(*) FROM " + t + " WHERE " + basePred);
        int idx = 1;
        bindText(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) res.total = colInt64(sg.stmt, 0);
    }

    if (res.total == 0) return res;

    int safeLimit = std::clamp(pageSize, 1, 100);
    int64_t offset = safePageOffset(page, safeLimit);
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(
            lease.conn->db,
            "SELECT \"id\", \"anchor\" FROM " + t + " WHERE " + basePred +
            " ORDER BY \"id\" ASC LIMIT ? OFFSET ?"
        );
        int idx = 1;
        bindText(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
        sqlite3_bind_int(sg.stmt, idx++, safeLimit);
        sqlite3_bind_int64(sg.stmt, idx++, offset);
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            AnchorItemRow item;
            item.objectId = colText(sg.stmt, 0);
            item.anchorJson = colText(sg.stmt, 1);
            res.anchors.push_back(std::move(item));
        }
    }

    if (!res.anchors.empty()) {
        std::vector<std::string> rids;
        rids.reserve(res.anchors.size());
        for (const auto& a : res.anchors) rids.push_back(a.objectId);

        StmtGuard sg;
        sg.stmt = prepareOrThrow(
            lease.conn->db,
            "SELECT CAST(\"rid\" AS TEXT), COUNT(*) FROM " + t +
            " WHERE \"url\" = ? AND " + vis +
            " AND CAST(\"rid\" AS TEXT) IN (" + makePlaceholders(rids.size()) + ") GROUP BY CAST(\"rid\" AS TEXT)"
        );
        int idx = 1;
        bindText(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
        for (const auto& rid : rids) bindText(sg.stmt, idx++, rid);

        std::unordered_map<std::string, int64_t> counts;
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            counts[colText(sg.stmt, 0)] = colInt64(sg.stmt, 1);
        }
        for (auto& a : res.anchors) {
            if (auto it = counts.find(a.objectId); it != counts.end()) {
                a.replyCount = it->second;
            }
        }
    }
    return res;
}

std::vector<CommentRow> SqliteStore::listRecentComments(int count, std::string_view viewerUserId) {
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, false, visBinds);

    int safeCount = std::clamp(count, 1, 100);
    CachedStmt sg(
        *lease.conn,
        std::string("SELECT ") + kCommentSelectCols + " FROM " + t + " WHERE " + vis +
        " ORDER BY \"insertedAt\" DESC, \"id\" DESC LIMIT " + std::to_string(safeCount)
    );
    int idx = 1;
    for (const auto& b : visBinds) bindTextStatic(sg.stmt, idx++, b);

    std::vector<CommentRow> rows;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        rows.push_back(readCommentRowFast(sg.stmt));
    }
    return rows;
}

AdminCommentPageResult SqliteStore::listCommentsForAdmin(
    bool filterMine,
    std::string_view ownerUserId,
    std::string_view ownerMail,
    std::string_view status,
    std::string_view keyword,
    int page,
    int pageSize
) {
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    const std::string tUsers = tableName("Users");
    AdminCommentPageResult res;

    std::vector<std::string> clauses;
    std::vector<std::string> binds;
    if (filterMine) {
        std::string_view mailTrimmed = util::trimView(ownerMail);
        if (!ownerUserId.empty() && !mailTrimmed.empty()) {
            clauses.push_back(
                "(CAST(\"user_id\" AS TEXT) = ? OR ("
                "(COALESCE(CAST(\"user_id\" AS TEXT), '') IN ('', '0') "
                "OR NOT EXISTS (SELECT 1 FROM " + tUsers + " AS u WHERE CAST(u.\"id\" AS TEXT) = CAST(" + t + ".\"user_id\" AS TEXT))) "
                "AND COALESCE(\"status\", '') NOT IN ('waiting', 'spam') "
                "AND LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?)))"
            );
            binds.emplace_back(ownerUserId);
            binds.emplace_back(mailTrimmed);
        } else if (!ownerUserId.empty()) {
            clauses.push_back("CAST(\"user_id\" AS TEXT) = ?");
            binds.emplace_back(ownerUserId);
        } else if (!mailTrimmed.empty()) {
            clauses.push_back("COALESCE(\"status\", '') NOT IN ('waiting', 'spam') AND LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?)");
            binds.emplace_back(mailTrimmed);
        } else {
            clauses.push_back("1=0");
        }
    }
    if (!status.empty()) {
        if (status == "approved") {
            clauses.push_back("COALESCE(\"status\", '') NOT IN ('waiting', 'spam')");
        } else {
            clauses.push_back("\"status\" = ?");
            binds.emplace_back(status);
        }
    }
    if (!keyword.empty()) {
        std::string escapedKw;
        escapedKw.reserve(keyword.size() + 4);
        escapedKw.push_back('%');
        for (char c : keyword) {
            if (c == '%' || c == '_' || c == '\\') escapedKw.push_back('\\');
            escapedKw.push_back(c);
        }
        escapedKw.push_back('%');
        clauses.push_back("\"comment\" LIKE ? ESCAPE '\\'");
        binds.push_back(std::move(escapedKw));
    }

    std::string whereSql = "1=1";
    for (const auto& c : clauses) {
        whereSql += " AND " + c;
    }

    // Filtered count
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(lease.conn->db, "SELECT COUNT(*) FROM " + t + " WHERE " + whereSql);
        int idx = 1;
        for (const auto& b : binds) bindText(sg.stmt, idx++, b);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) res.total = colInt64(sg.stmt, 0);
    }
    // Global spamCount & waitingCount (matches @waline/core)
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(
            lease.conn->db,
            "SELECT SUM(CASE WHEN \"status\"='spam' THEN 1 ELSE 0 END), "
            "SUM(CASE WHEN \"status\"='waiting' THEN 1 ELSE 0 END) FROM " + t
        );
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            res.spamCount = colInt64(sg.stmt, 0);
            res.waitingCount = colInt64(sg.stmt, 1);
        }
    }
    // Page rows
    {
        int safeLimit = std::clamp(pageSize, 1, 100);
        int64_t offset = safePageOffset(page, safeLimit);
        StmtGuard sg;
        sg.stmt = prepareOrThrow(
            lease.conn->db,
            "SELECT * FROM " + t + " WHERE " + whereSql +
            " ORDER BY \"insertedAt\" DESC, \"id\" DESC LIMIT ? OFFSET ?"
        );
        int idx = 1;
        for (const auto& b : binds) bindText(sg.stmt, idx++, b);
        sqlite3_bind_int(sg.stmt, idx++, safeLimit);
        sqlite3_bind_int64(sg.stmt, idx++, offset);
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            res.rows.push_back(readCommentRow(sg.stmt));
        }
    }
    return res;
}

int64_t SqliteStore::countAllVisibleComments(std::string_view viewerUserId) {
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, false, visBinds);

    StmtGuard sg;
    sg.stmt = prepareOrThrow(lease.conn->db, "SELECT COUNT(*) FROM " + t + " WHERE " + vis);
    int idx = 1;
    for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
    return (sqlite3_step(sg.stmt) == SQLITE_ROW) ? colInt64(sg.stmt, 0) : 0;
}

std::vector<int64_t> SqliteStore::countCommentsByUrls(
    const std::vector<std::string>& urls,
    std::string_view viewerUserId
) {
    if (urls.empty()) return {};
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<std::string> visBinds;
    std::string vis = visibilityClause(viewerUserId, false, visBinds);

    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT \"url\", COUNT(*) FROM " + t + " WHERE \"url\" IN (" +
        makePlaceholders(urls.size()) + ") AND " + vis + " GROUP BY \"url\""
    );
    int idx = 1;
    for (const auto& u : urls) bindText(sg.stmt, idx++, u);
    for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);

    std::unordered_map<std::string, int64_t> byUrl;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        byUrl[colText(sg.stmt, 0)] = colInt64(sg.stmt, 1);
    }

    std::vector<int64_t> out;
    out.reserve(urls.size());
    for (const auto& u : urls) {
        auto it = byUrl.find(u);
        out.push_back(it != byUrl.end() ? it->second : 0);
    }
    return out;
}

std::vector<AuthorCount> SqliteStore::countApprovedByAuthors(
    const std::vector<std::string>& userIds,
    const std::vector<std::string>& mails
) {
    if (userIds.empty() && mails.empty()) return {};
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    std::vector<AuthorCount> out;

    // Split into 2 indexed queries (idx_wl_comment_user_id + idx_wl_comment_mail_lower) instead of full table scan!
    if (!userIds.empty()) {
        CachedStmt sg(
            *lease.conn,
            "SELECT \"user_id\", COUNT(*) FROM " + t +
            " WHERE \"user_id\" IN (" + makePlaceholders(userIds.size()) + ")"
            " AND COALESCE(\"status\", '') NOT IN ('waiting', 'spam')"
            " GROUP BY \"user_id\""
        );
        int idx = 1;
        for (const auto& id : userIds) bindText(sg.stmt, idx++, id);
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            out.push_back({colText(sg.stmt, 0), {}, colInt64(sg.stmt, 1)});
        }
    }
    if (!mails.empty()) {
        CachedStmt sg(
            *lease.conn,
            "SELECT LOWER(TRIM(COALESCE(\"mail\", ''))), COUNT(*) FROM " + t +
            " WHERE LOWER(TRIM(COALESCE(\"mail\", ''))) IN (" + makePlaceholders(mails.size()) + ")"
            " AND COALESCE(\"user_id\", '') IN ('', '0')"
            " AND COALESCE(\"status\", '') NOT IN ('waiting', 'spam')"
            " GROUP BY LOWER(TRIM(COALESCE(\"mail\", '')))"
        );
        int idx = 1;
        for (const auto& m : mails) bindText(sg.stmt, idx++, util::toLower(util::trimView(m)));
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            out.push_back({{}, colText(sg.stmt, 0), colInt64(sg.stmt, 1)});
        }
    }
    return out;
}

std::vector<AuthorCount> SqliteStore::topCommenters(int limit) {
    ReadLease lease(this);
    const std::string t = tableName("Comment");
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT "
        "CASE WHEN COALESCE(CAST(\"user_id\" AS TEXT), '') NOT IN ('', '0') "
        "THEN CAST(\"user_id\" AS TEXT) ELSE '' END AS grp_uid, "
        "MAX(LOWER(TRIM(COALESCE(\"mail\", '')))) AS any_mail, "
        "COUNT(*) AS cnt FROM " + t +
        " WHERE COALESCE(\"status\", '') NOT IN ('waiting', 'spam') "
        "AND (COALESCE(CAST(\"user_id\" AS TEXT), '') NOT IN ('', '0') OR TRIM(COALESCE(\"mail\", '')) != '') "
        "GROUP BY grp_uid, "
        "CASE WHEN COALESCE(CAST(\"user_id\" AS TEXT), '') NOT IN ('', '0') "
        "THEN '' ELSE LOWER(TRIM(COALESCE(\"mail\", ''))) END "
        "ORDER BY cnt DESC LIMIT ?"
    );
    sqlite3_bind_int(sg.stmt, 1, limit);
    std::vector<AuthorCount> out;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        out.push_back({colText(sg.stmt, 0), colText(sg.stmt, 1), colInt64(sg.stmt, 2)});
    }
    return out;
}

std::optional<CommentRow> SqliteStore::findLatestCommentByMail(std::string_view mail) {
    ReadLease lease(this);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT * FROM " + tableName("Comment") +
        " WHERE COALESCE(\"status\", '') NOT IN ('waiting', 'spam') "
        "AND COALESCE(CAST(\"user_id\" AS TEXT), '') IN ('', '0') "
        "AND LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?) ORDER BY \"id\" DESC LIMIT 1"
    );
    bindText(sg.stmt, 1, util::trimView(mail));
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) return readCommentRow(sg.stmt);
    return std::nullopt;
}

std::optional<CommentRow> SqliteStore::getCommentById(std::string_view id) {
    if (id.empty()) return std::nullopt;
    ReadLease lease(this);
    if (util::isDigitsOnly(id)) {
        if (auto num = util::parseInt64(id)) {
            CachedStmt sg(
                *lease.conn,
                std::string("SELECT ") + kCommentSelectCols + " FROM " + tableName("Comment") + " WHERE \"id\" = ? LIMIT 1"
            );
            sqlite3_bind_int64(sg.stmt, 1, *num);
            if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                CommentRow row = readCommentRowFast(sg.stmt);
                drainStmt(sg.stmt);
                return row;
            }
            return std::nullopt;
        }
    }
    CachedStmt sg(
        *lease.conn,
        std::string("SELECT ") + kCommentSelectCols + " FROM " + tableName("Comment") + " WHERE CAST(\"id\" AS TEXT) = ? LIMIT 1"
    );
    bindText(sg.stmt, 1, id);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        CommentRow row = readCommentRowFast(sg.stmt);
        drainStmt(sg.stmt);
        return row;
    }
    return std::nullopt;
}

bool SqliteStore::hasDuplicateComment(
    std::string_view url,
    std::string_view userId,
    std::string_view ip,
    std::string_view mail,
    std::string_view nick,
    std::string_view link,
    std::string_view comment,
    std::string_view anchor
) {
    ReadLease lease(this);
    if (!userId.empty()) {
        CachedStmt sg(
            *lease.conn,
            "SELECT COALESCE(\"anchor\", '') FROM " + tableName("Comment") +
            " WHERE \"url\" = ? AND CAST(\"user_id\" AS TEXT) = ? AND \"comment\" = ?"
        );
        bindText(sg.stmt, 1, url);
        bindText(sg.stmt, 2, userId);
        bindText(sg.stmt, 3, comment);
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            if (colText(sg.stmt, 0) == anchor) return true;
        }
    } else if (!mail.empty()) {
        CachedStmt sg(
            *lease.conn,
            "SELECT COALESCE(\"anchor\", '') FROM " + tableName("Comment") +
            " WHERE \"url\" = ? AND COALESCE(CAST(\"user_id\" AS TEXT), '') = '' "
            "AND COALESCE(\"mail\", '') = ? AND COALESCE(\"nick\", '') = ? "
            "AND COALESCE(\"link\", '') = ? AND \"comment\" = ?"
        );
        bindText(sg.stmt, 1, url);
        bindText(sg.stmt, 2, mail);
        bindText(sg.stmt, 3, nick);
        bindText(sg.stmt, 4, link);
        bindText(sg.stmt, 5, comment);
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            if (colText(sg.stmt, 0) == anchor) return true;
        }
    } else {
        // Anonymous visitor with no mail: scope by client IP so unrelated visitors do not collide (#4044)
        CachedStmt sg(
            *lease.conn,
            "SELECT COALESCE(\"anchor\", '') FROM " + tableName("Comment") +
            " WHERE \"url\" = ? AND COALESCE(CAST(\"user_id\" AS TEXT), '') = '' "
            "AND COALESCE(\"mail\", '') = '' AND COALESCE(\"ip\", '') = ? "
            "AND COALESCE(\"nick\", '') = ? AND COALESCE(\"link\", '') = ? AND \"comment\" = ?"
        );
        bindText(sg.stmt, 1, url);
        bindText(sg.stmt, 2, ip);
        bindText(sg.stmt, 3, nick);
        bindText(sg.stmt, 4, link);
        bindText(sg.stmt, 5, comment);
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            if (colText(sg.stmt, 0) == anchor) return true;
        }
    }
    return false;
}

bool SqliteStore::hasRecentCommentFromIp(std::string_view ip, std::string_view sinceIso) {
    if (ip.empty()) return false;
    ReadLease lease(this);
    CachedStmt sg(
        *lease.conn,
        "SELECT 1 FROM " + tableName("Comment") + " WHERE \"ip\" = ? AND \"insertedAt\" > ? LIMIT 1"
    );
    bindText(sg.stmt, 1, ip);
    bindText(sg.stmt, 2, sinceIso);
    return sqlite3_step(sg.stmt) == SQLITE_ROW;
}

CommentRow SqliteStore::addComment(const CommentRow& data) {
    std::lock_guard lock(mWriteMutex);
    std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
    std::string insertedAt = data.insertedAt.empty() ? nowIso : data.insertedAt;
    std::string createdAt = data.createdAt.empty() ? nowIso : data.createdAt;
    std::string updatedAt = data.updatedAt.empty() ? nowIso : data.updatedAt;

    CachedStmt sg(
        mWriteConn,
        "INSERT INTO " + tableName("Comment") +
        " (\"user_id\",\"comment\",\"anchor\",\"insertedAt\",\"ip\",\"link\",\"mail\",\"nick\","
        "\"rid\",\"pid\",\"sticky\",\"status\",\"like\",\"ua\",\"url\",\"createdAt\",\"updatedAt\") "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *"
    );
    bindTextOrNull(sg.stmt, 1, data.userId);
    bindText(sg.stmt, 2, data.comment);
    bindTextOrNull(sg.stmt, 3, data.anchor);
    bindText(sg.stmt, 4, insertedAt);
    bindTextOrNull(sg.stmt, 5, data.ip);
    bindTextOrNull(sg.stmt, 6, data.link);
    bindTextOrNull(sg.stmt, 7, data.mail);
    bindTextOrNull(sg.stmt, 8, data.nick);
    bindTextOrNull(sg.stmt, 9, data.rid);
    bindTextOrNull(sg.stmt, 10, data.pid);
    sqlite3_bind_int(sg.stmt, 11, data.sticky ? 1 : 0);
    bindText(sg.stmt, 12, data.status.empty() ? "approved" : data.status);
    sqlite3_bind_int64(sg.stmt, 13, data.like);
    bindTextOrNull(sg.stmt, 14, data.ua);
    bindText(sg.stmt, 15, data.url);
    bindText(sg.stmt, 16, createdAt);
    bindText(sg.stmt, 17, updatedAt);

    if (sqlite3_step(sg.stmt) != SQLITE_ROW) {
        throw std::runtime_error(std::string("Failed to insert comment: ") + sqlite3_errmsg(mWriteConn));
    }
    CommentRow row = readCommentRow(sg.stmt);
    drainStmt(sg.stmt); // Step RETURNING to SQLITE_DONE so sqlite3_wal_hook/autocheckpoint fires!
    sqlite3_clear_bindings(sg.stmt); // Release large comment text buffer immediately
    mCommentGen.fetch_add(1, std::memory_order_release);
    return row;
}

std::vector<SqliteStore::CommentBatchResult> SqliteStore::addCommentsBatch(
    const std::vector<CommentBatchItem>& items
) {
    std::vector<CommentBatchResult> results(items.size());
    if (items.empty()) return results;

    std::lock_guard lock(mWriteMutex);
    const std::string t = tableName("Comment");
    std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
    bool anyInserted = false;

    const std::string insertSql =
        "INSERT INTO " + t +
        " (\"user_id\",\"comment\",\"anchor\",\"insertedAt\",\"ip\",\"link\",\"mail\",\"nick\","
        "\"rid\",\"pid\",\"sticky\",\"status\",\"like\",\"ua\",\"url\",\"createdAt\",\"updatedAt\") "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING " + std::string(kCommentSelectCols);

    bool useTxn = (items.size() > 1);
    std::optional<WriteTxnGuard> txn;
    if (useTxn) txn.emplace(mWriteConn);
    for (std::size_t i = 0; i < items.size(); ++i) {
        const auto& item = items[i];
        const auto& data = item.row;

        if (!item.skipChecks) {
            bool isDup = false;
            if (!data.userId.empty()) {
                // Uses idx_wl_comment_url_uid directly (O(1) instead of scanning all comments on URL!)
                CachedStmt sg(
                    mWriteConn,
                    "SELECT COALESCE(\"anchor\", '') FROM " + t +
                    " WHERE \"url\" = ? AND \"user_id\" = ? AND \"comment\" = ?"
                );
                bindText(sg.stmt, 1, data.url);
                bindText(sg.stmt, 2, data.userId);
                bindText(sg.stmt, 3, data.comment);
                while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                    if (colText(sg.stmt, 0) == data.anchor) { isDup = true; break; }
                }
            } else if (!data.mail.empty()) {
                // Uses idx_wl_comment_url_mail directly (O(1) instead of scanning all comments on URL!)
                CachedStmt sg(
                    mWriteConn,
                    "SELECT COALESCE(\"anchor\", '') FROM " + t +
                    " WHERE \"url\" = ? AND \"mail\" = ? AND \"comment\" = ? "
                    "AND COALESCE(\"user_id\", '') = '' AND COALESCE(\"nick\", '') = ? AND COALESCE(\"link\", '') = ?"
                );
                bindText(sg.stmt, 1, data.url);
                bindText(sg.stmt, 2, data.mail);
                bindText(sg.stmt, 3, data.comment);
                bindText(sg.stmt, 4, data.nick);
                bindText(sg.stmt, 5, data.link);
                while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                    if (colText(sg.stmt, 0) == data.anchor) { isDup = true; break; }
                }
            } else {
                // Uses idx_wl_comment_ip_insertedAt when ip is set
                CachedStmt sg(
                    mWriteConn,
                    "SELECT COALESCE(\"anchor\", '') FROM " + t +
                    " WHERE \"ip\" = ? AND \"url\" = ? AND \"comment\" = ? "
                    "AND COALESCE(\"user_id\", '') = '' AND COALESCE(\"mail\", '') = '' "
                    "AND COALESCE(\"nick\", '') = ? AND COALESCE(\"link\", '') = ?"
                );
                bindText(sg.stmt, 1, data.ip);
                bindText(sg.stmt, 2, data.url);
                bindText(sg.stmt, 3, data.comment);
                bindText(sg.stmt, 4, data.nick);
                bindText(sg.stmt, 5, data.link);
                while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                    if (colText(sg.stmt, 0) == data.anchor) { isDup = true; break; }
                }
            }
            if (isDup) {
                results[i].status = CommentBatchResult::Status::Duplicate;
                continue;
            }

            if (!item.ipQpsSinceIso.empty() && !data.ip.empty()) {
                CachedStmt sg(
                    mWriteConn,
                    "SELECT 1 FROM " + t + " WHERE \"ip\" = ? AND \"insertedAt\" > ? LIMIT 1"
                );
                bindText(sg.stmt, 1, data.ip);
                bindText(sg.stmt, 2, item.ipQpsSinceIso);
                if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                    results[i].status = CommentBatchResult::Status::TooFast;
                    continue;
                }
            }
        }

        std::string insertedAt = data.insertedAt.empty() ? nowIso : data.insertedAt;
        std::string createdAt = data.createdAt.empty() ? nowIso : data.createdAt;
        std::string updatedAt = data.updatedAt.empty() ? nowIso : data.updatedAt;

        CachedStmt sg(mWriteConn, insertSql);
        bindTextOrNull(sg.stmt, 1, data.userId);
        bindText(sg.stmt, 2, data.comment);
        bindTextOrNull(sg.stmt, 3, data.anchor);
        bindText(sg.stmt, 4, insertedAt);
        bindTextOrNull(sg.stmt, 5, data.ip);
        bindTextOrNull(sg.stmt, 6, data.link);
        bindTextOrNull(sg.stmt, 7, data.mail);
        bindTextOrNull(sg.stmt, 8, data.nick);
        bindTextOrNull(sg.stmt, 9, data.rid);
        bindTextOrNull(sg.stmt, 10, data.pid);
        sqlite3_bind_int(sg.stmt, 11, data.sticky ? 1 : 0);
        bindText(sg.stmt, 12, data.status.empty() ? "approved" : data.status);
        sqlite3_bind_int64(sg.stmt, 13, data.like);
        bindTextOrNull(sg.stmt, 14, data.ua);
        bindText(sg.stmt, 15, data.url);
        bindText(sg.stmt, 16, createdAt);
        bindText(sg.stmt, 17, updatedAt);

        if (sqlite3_step(sg.stmt) != SQLITE_ROW) {
            throw std::runtime_error(std::string("Failed to insert comment: ") + sqlite3_errmsg(mWriteConn));
        }
        results[i].status = CommentBatchResult::Status::Ok;
        results[i].saved = readCommentRowFast(sg.stmt);
        drainStmt(sg.stmt);
        sqlite3_clear_bindings(sg.stmt);
        anyInserted = true;
    }
    if (txn) txn->commit();

    if (anyInserted) {
        mCommentGen.fetch_add(1, std::memory_order_release);
    }
    return results;
}

std::optional<CommentRow> SqliteStore::updateComment(std::string_view id, const CommentPatch& patch) {
    std::lock_guard lock(mWriteMutex);
    std::vector<std::string> sets;
    enum class Kind { Text, TextOrNull, Int };
    struct BindVal {
        Kind kind;
        std::string s;
        int64_t n = 0;
    };
    std::vector<BindVal> binds;

    auto addText = [&](const char* col, const std::optional<std::string>& val, bool nullable = false) {
        if (!val) return;
        sets.push_back(std::string("\"") + col + "\" = ?");
        binds.push_back({nullable ? Kind::TextOrNull : Kind::Text, *val, 0});
    };

    addText("comment", patch.comment);
    addText("anchor", patch.anchor, true);
    addText("status", patch.status);
    if (patch.sticky) {
        sets.push_back("\"sticky\" = ?");
        binds.push_back({Kind::Int, {}, *patch.sticky ? 1 : 0});
    }
    if (patch.like) {
        sets.push_back("\"like\" = ?");
        binds.push_back({Kind::Int, {}, *patch.like});
    }
    addText("nick", patch.nick);
    addText("mail", patch.mail);
    addText("link", patch.link);
    addText("url", patch.url);
    addText("pid", patch.pid, true);
    addText("rid", patch.rid, true);

    sets.push_back("\"updatedAt\" = ?");
    binds.push_back({Kind::Text, util::formatIso8601Utc(util::nowEpochMs()), 0});

    std::string setSql;
    for (std::size_t i = 0; i < sets.size(); ++i) {
        if (i > 0) setSql += ", ";
        setSql += sets[i];
    }

    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        mWriteConn,
        "UPDATE " + tableName("Comment") + " SET " + setSql + " WHERE CAST(\"id\" AS TEXT) = ? RETURNING *"
    );
    int idx = 1;
    for (const auto& b : binds) {
        if (b.kind == Kind::Int) sqlite3_bind_int64(sg.stmt, idx++, b.n);
        else if (b.kind == Kind::TextOrNull) bindTextOrNull(sg.stmt, idx++, b.s);
        else bindText(sg.stmt, idx++, b.s);
    }
    bindText(sg.stmt, idx++, id);

    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        CommentRow row = readCommentRow(sg.stmt);
        drainStmt(sg.stmt);
        mCommentGen.fetch_add(1, std::memory_order_release);
        return row;
    }
    return std::nullopt;
}

std::optional<CommentRow> SqliteStore::adjustCommentLike(std::string_view id, int64_t delta) {
    std::lock_guard lock(mWriteMutex);
    CachedStmt sg(
        mWriteConn,
        "UPDATE " + tableName("Comment") +
        " SET \"like\" = MAX(COALESCE(\"like\", 0) + ?, 0), \"updatedAt\" = ? "
        "WHERE CAST(\"id\" AS TEXT) = ? RETURNING *"
    );
    sqlite3_bind_int64(sg.stmt, 1, delta);
    bindText(sg.stmt, 2, util::formatIso8601Utc(util::nowEpochMs()));
    bindText(sg.stmt, 3, id);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        CommentRow row = readCommentRow(sg.stmt);
        drainStmt(sg.stmt);
        mCommentGen.fetch_add(1, std::memory_order_release);
        return row;
    }
    return std::nullopt;
}

void SqliteStore::deleteCommentCascade(std::string_view id) {
    if (id.empty() || id == "0") return;
    std::lock_guard lock(mWriteMutex);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        mWriteConn,
        "DELETE FROM " + tableName("Comment") +
        " WHERE CAST(\"id\" AS TEXT) = ? OR CAST(\"pid\" AS TEXT) = ? OR CAST(\"rid\" AS TEXT) = ?"
    );
    bindText(sg.stmt, 1, id);
    bindText(sg.stmt, 2, id);
    bindText(sg.stmt, 3, id);
    stepDoneOrThrow(sg.stmt, mWriteConn, "Failed to delete comment");
    mCommentGen.fetch_add(1, std::memory_order_release);
}

std::vector<CommentRow> SqliteStore::listRssComments(
    std::string_view path,
    std::string_view email,
    std::string_view userId,
    int limit
) {
    ReadLease lease(this);
    const std::string t = tableName("Comment");

    if (!path.empty()) {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(
            lease.conn->db,
            "SELECT * FROM " + t +
            " WHERE COALESCE(\"status\", '') NOT IN ('waiting', 'spam') AND \"url\" = ? "
            "ORDER BY \"insertedAt\" DESC, \"id\" DESC LIMIT ?"
        );
        bindText(sg.stmt, 1, path);
        sqlite3_bind_int(sg.stmt, 2, limit);
        std::vector<CommentRow> out;
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) out.push_back(readCommentRow(sg.stmt));
        return out;
    }

    if (!email.empty() || !userId.empty()) {
        const std::string tUsers = tableName("Users");
        std::string_view mailTrimmed = util::trimView(email);
        std::vector<std::string> condParts;
        std::vector<std::string> condBinds;
        if (!mailTrimmed.empty()) {
            condParts.push_back(
                "(LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?) "
                "OR CAST(\"user_id\" AS TEXT) IN (SELECT CAST(\"id\" AS TEXT) FROM " + tUsers + " WHERE LOWER(\"email\") = LOWER(?)))"
            );
            condBinds.emplace_back(mailTrimmed);
            condBinds.emplace_back(mailTrimmed);
        }
        if (!userId.empty()) {
            condParts.push_back("CAST(\"user_id\" AS TEXT) = ?");
            condBinds.emplace_back(userId);
        }
        std::string cond = (condParts.size() == 2)
            ? ("(" + condParts[0] + " OR " + condParts[1] + ")")
            : condParts[0];
        StmtGuard sg;
        sg.stmt = prepareOrThrow(
            lease.conn->db,
            "SELECT * FROM " + t +
            " WHERE COALESCE(\"status\", '') NOT IN ('waiting', 'spam') AND CAST(\"pid\" AS TEXT) IN ("
            "SELECT CAST(\"id\" AS TEXT) FROM " + t +
            " WHERE COALESCE(\"status\", '') NOT IN ('waiting', 'spam') AND " + cond +
            ") ORDER BY \"insertedAt\" DESC, \"id\" DESC LIMIT ?"
        );
        int idx = 1;
        for (const auto& b : condBinds) bindText(sg.stmt, idx++, b);
        sqlite3_bind_int(sg.stmt, idx++, limit);
        std::vector<CommentRow> out;
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) out.push_back(readCommentRow(sg.stmt));
        return out;
    }

    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT * FROM " + t +
        " WHERE COALESCE(\"status\", '') NOT IN ('waiting', 'spam') "
        "ORDER BY \"insertedAt\" DESC, \"id\" DESC LIMIT ?"
    );
    sqlite3_bind_int(sg.stmt, 1, limit);
    std::vector<CommentRow> out;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) out.push_back(readCommentRow(sg.stmt));
    return out;
}

} // namespace xaline::db
