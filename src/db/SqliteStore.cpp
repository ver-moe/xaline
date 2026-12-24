#include "db/SqliteStore.h"

#include <algorithm>
#include <filesystem>
#include <stdexcept>
#include <unordered_map>

#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::db {

namespace {

struct StmtGuard {
    sqlite3_stmt* stmt = nullptr;
    ~StmtGuard() {
        if (stmt) sqlite3_finalize(stmt);
    }
    StmtGuard() = default;
    StmtGuard(const StmtGuard&) = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;
};

inline void drainStmt(sqlite3_stmt* stmt) noexcept {
    if (!stmt) return;
    while (sqlite3_step(stmt) == SQLITE_ROW) {}
}

sqlite3_stmt* prepareOrThrow(sqlite3* conn, const std::string& sql) {
    sqlite3_stmt* stmt = nullptr;
    int rc = sqlite3_prepare_v2(conn, sql.c_str(), static_cast<int>(sql.size()), &stmt, nullptr);
    if (rc != SQLITE_OK) {
        std::string err = sqlite3_errmsg(conn);
        throw std::runtime_error("SQLite prepare error: " + err + " | SQL: " + sql);
    }
    return stmt;
}

} // namespace

void SqliteStore::PooledConn::clearCache() {
    for (auto& [_, st] : stmtCache) {
        if (st) sqlite3_finalize(st);
    }
    stmtCache.clear();
}

void SqliteStore::PooledConn::close() {
    clearCache();
    if (db) {
        sqlite3_close_v2(db);
        db = nullptr;
    }
}

sqlite3_stmt* SqliteStore::PooledConn::acquireStmt(const std::string& sql) {
    if (auto it = stmtCache.find(sql); it != stmtCache.end()) {
        sqlite3_reset(it->second);
        sqlite3_clear_bindings(it->second);
        return it->second;
    }
    if (stmtCache.size() >= kMaxCachedStmts) {
        auto victim = stmtCache.begin();
        if (victim->second) sqlite3_finalize(victim->second);
        stmtCache.erase(victim);
    }
    sqlite3_stmt* stmt = prepareOrThrow(db, sql);
    stmtCache.emplace(sql, stmt);
    return stmt;
}

namespace {

void bindText(sqlite3_stmt* stmt, int idx, std::string_view v) {
    sqlite3_bind_text(stmt, idx, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
}

void bindTextOrNull(sqlite3_stmt* stmt, int idx, std::string_view v) {
    if (v.empty()) sqlite3_bind_null(stmt, idx);
    else bindText(stmt, idx, v);
}

std::string colText(sqlite3_stmt* stmt, int idx) {
    const unsigned char* p = sqlite3_column_text(stmt, idx);
    if (!p) return {};
    int len = sqlite3_column_bytes(stmt, idx);
    return std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(len));
}

int64_t colInt64(sqlite3_stmt* stmt, int idx) {
    return sqlite3_column_int64(stmt, idx);
}

bool colBool(sqlite3_stmt* stmt, int idx) {
    int t = sqlite3_column_type(stmt, idx);
    if (t == SQLITE_NULL) return false;
    if (t == SQLITE_INTEGER) return sqlite3_column_int64(stmt, idx) != 0;
    if (t == SQLITE_FLOAT) return sqlite3_column_double(stmt, idx) != 0.0;
    std::string s = colText(stmt, idx);
    return !s.empty() && s != "0" && !util::iequals(s, "false");
}

std::string makePlaceholders(std::size_t count) {
    std::string out;
    out.reserve(count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        if (i > 0) out.push_back(',');
        out.push_back('?');
    }
    return out;
}

// Visibility SQL predicate matching @waline/core visibleComments()
std::string visibilityClause(std::string_view viewerUserId, bool isAdmin, std::vector<std::string>& binds) {
    if (isAdmin) return "1=1";
    if (!viewerUserId.empty()) {
        binds.emplace_back(viewerUserId);
        return "(COALESCE(status, '') NOT IN ('waiting', 'spam') OR CAST(user_id AS TEXT) = ?)";
    }
    return "COALESCE(status, '') NOT IN ('waiting', 'spam')";
}

const std::unordered_set<std::string_view>& coreUserColumns() {
    static const std::unordered_set<std::string_view> kCore = {
        "id", "display_name", "email", "password", "type", "label",
        "2fa", "avatar", "url", "createdAt", "updatedAt"
    };
    return kCore;
}

std::string quoteCol(std::string_view col) {
    if (!util::isValidSqlIdentifier(col)) {
        throw std::invalid_argument("Invalid SQL identifier: " + std::string(col));
    }
    return "\"" + std::string(col) + "\"";
}

} // namespace

SqliteStore::ReadLease::ReadLease(SqliteStore* s) : store(s) {
    if (store->mIsMemory) {
        store->mWriteMutex.lock();
        lockedWrite = true;
        conn = &store->mWriteConn;
        return;
    }
    std::unique_lock lock(store->mReadPoolMutex);
    store->mReadPoolCv.wait(lock, [this] { return !store->mReadPool.empty(); });
    conn = store->mReadPool.front();
    store->mReadPool.pop_front();
}

SqliteStore::ReadLease::~ReadLease() {
    if (!store || !conn) return;
    if (lockedWrite) {
        store->mWriteMutex.unlock();
        return;
    }
    {
        std::lock_guard lock(store->mReadPoolMutex);
        store->mReadPool.push_back(conn);
    }
    store->mReadPoolCv.notify_one();
}

SqliteStore::SqliteStore(std::string dbPath, std::string tablePrefix, int readerCount, int cacheKb)
    : mDbPath(std::move(dbPath)),
      mPrefix(std::move(tablePrefix)),
      mCacheKb(std::max(512, cacheKb)),
      mIsMemory(mDbPath == ":memory:") {
    if (!util::isValidSqlIdentifier(mPrefix)) mPrefix = "wl_";
    if (!mIsMemory) {
        std::filesystem::path p(mDbPath);
        if (p.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(p.parent_path(), ec);
        }
    }
    mWriteConn.db = openConnection(false);
    init();

    if (!mIsMemory) {
        int readers = std::max(1, readerCount);
        for (int i = 0; i < readers; ++i) {
            auto rc = std::make_unique<PooledConn>();
            rc->db = openConnection(true);
            mReadPool.push_back(rc.get());
            mAllReadConns.push_back(std::move(rc));
        }
    }
}

SqliteStore::~SqliteStore() {
    mReadPool.clear();
    mAllReadConns.clear();
    mWriteConn.close();
}

std::string SqliteStore::tableName(std::string_view logical) const {
    if (logical != "Comment" && logical != "Counter" && logical != "Users") {
        throw std::invalid_argument("Unsupported table: " + std::string(logical));
    }
    return "\"" + mPrefix + std::string(logical) + "\"";
}

sqlite3* SqliteStore::openConnection(bool readOnly) {
    sqlite3* conn = nullptr;
    // Every connection is exclusively leased under mWriteMutex or ReadLease -> NOMUTEX avoids redundant SQLite mutexes
    int flags = SQLITE_OPEN_NOMUTEX |
                (readOnly ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
    int rc = sqlite3_open_v2(mDbPath.c_str(), &conn, flags, nullptr);
    if (rc != SQLITE_OK) {
        std::string err = conn ? sqlite3_errmsg(conn) : "sqlite3_open_v2 failed";
        if (conn) sqlite3_close_v2(conn);
        throw std::runtime_error("Cannot open SQLite DB '" + mDbPath + "': " + err);
    }
    sqlite3_busy_timeout(conn, 5000);
    if (!mIsMemory) {
        if (!readOnly) {
            execSql(conn, "PRAGMA journal_mode=WAL;");
            execSql(conn, "PRAGMA synchronous=NORMAL;");
            execSql(conn, "PRAGMA wal_autocheckpoint=256;");     // ~1 MiB WAL cap: halves slow-SSD checkpoint tail latency & page cache
            execSql(conn, "PRAGMA journal_size_limit=2097152;"); // <= 2 MiB on-disk WAL retention
        }
        execSql(conn, "PRAGMA temp_store=MEMORY;");
        execSql(conn, "PRAGMA cache_size=-" + std::to_string(mCacheKb) + ";");
        execSql(conn, "PRAGMA mmap_size=0;"); // Keep RSS tightly bounded on small VPSes
    }
    return conn;
}

void SqliteStore::releaseMemory() {
    {
        std::lock_guard lock(mWriteMutex);
        if (mWriteConn.db) {
            if (!mIsMemory) {
                sqlite3_wal_checkpoint_v2(mWriteConn.db, nullptr, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
            }
            sqlite3_db_release_memory(mWriteConn.db);
        }
    }
    if (!mIsMemory) {
        std::lock_guard lock(mReadPoolMutex);
        for (PooledConn* rc : mReadPool) {
            if (rc && rc->db) {
                sqlite3_db_release_memory(rc->db);
            }
        }
    }
}

void SqliteStore::execSql(sqlite3* conn, const std::string& sql) {
    char* errMsg = nullptr;
    int rc = sqlite3_exec(conn, sql.c_str(), nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        std::string msg = errMsg ? errMsg : sqlite3_errmsg(conn);
        if (errMsg) sqlite3_free(errMsg);
        throw std::runtime_error("SQLite exec error: " + msg + " | SQL: " + sql);
    }
}

void SqliteStore::init() {
    std::lock_guard lock(mWriteMutex);
    const std::string tComment = tableName("Comment");
    const std::string tCounter = tableName("Counter");
    const std::string tUsers = tableName("Users");

    // 100% compatible with official assets/waline.sqlite.sql
    execSql(mWriteConn,
        "CREATE TABLE IF NOT EXISTS " + tComment + " ("
        "\"id\" INTEGER PRIMARY KEY AUTOINCREMENT,"
        "\"user_id\" TEXT,"
        "\"comment\" TEXT,"
        "\"anchor\" TEXT,"
        "\"insertedAt\" DATETIME DEFAULT (datetime('now')),"
        "\"ip\" TEXT,"
        "\"link\" TEXT,"
        "\"mail\" TEXT,"
        "\"nick\" TEXT,"
        "\"rid\" TEXT,"
        "\"pid\" TEXT,"
        "\"sticky\" NUMERIC,"
        "\"status\" TEXT NOT NULL DEFAULT 'approved',"
        "\"like\" INTEGER DEFAULT 0,"
        "\"ua\" TEXT,"
        "\"url\" TEXT,"
        "\"createdAt\" DATETIME DEFAULT (datetime('now')),"
        "\"updatedAt\" DATETIME DEFAULT (datetime('now'))"
        ");"
    );

    execSql(mWriteConn,
        "CREATE TABLE IF NOT EXISTS " + tCounter + " ("
        "\"id\" INTEGER PRIMARY KEY AUTOINCREMENT,"
        "\"time\" INTEGER DEFAULT 0,"
        "\"reaction0\" INTEGER DEFAULT 0,"
        "\"reaction1\" INTEGER DEFAULT 0,"
        "\"reaction2\" INTEGER DEFAULT 0,"
        "\"reaction3\" INTEGER DEFAULT 0,"
        "\"reaction4\" INTEGER DEFAULT 0,"
        "\"reaction5\" INTEGER DEFAULT 0,"
        "\"reaction6\" INTEGER DEFAULT 0,"
        "\"reaction7\" INTEGER DEFAULT 0,"
        "\"reaction8\" INTEGER DEFAULT 0,"
        "\"url\" TEXT,"
        "\"createdAt\" DATETIME DEFAULT (datetime('now')),"
        "\"updatedAt\" DATETIME DEFAULT (datetime('now'))"
        ");"
    );

    execSql(mWriteConn,
        "CREATE TABLE IF NOT EXISTS " + tUsers + " ("
        "\"id\" INTEGER PRIMARY KEY AUTOINCREMENT,"
        "\"display_name\" TEXT NOT NULL DEFAULT '',"
        "\"email\" TEXT NOT NULL DEFAULT '',"
        "\"password\" TEXT NOT NULL DEFAULT '',"
        "\"type\" TEXT NOT NULL DEFAULT '',"
        "\"label\" TEXT,"
        "\"github\" TEXT,"
        "\"twitter\" TEXT,"
        "\"facebook\" TEXT,"
        "\"google\" TEXT,"
        "\"weibo\" TEXT,"
        "\"qq\" TEXT,"
        "\"oidc\" TEXT,"
        "\"huawei\" TEXT,"
        "\"2fa\" TEXT,"
        "\"avatar\" TEXT,"
        "\"url\" TEXT,"
        "\"createdAt\" DATETIME DEFAULT (datetime('now')),"
        "\"updatedAt\" DATETIME DEFAULT (datetime('now'))"
        ");"
    );

    // Ensure `anchor` column exists when upgrading from pre-1.45 waline.sqlite
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + tComment + ");");
        bool hasAnchor = false;
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            if (colText(sg.stmt, 1) == "anchor") hasAnchor = true;
        }
        if (!hasAnchor) {
            execSql(mWriteConn, "ALTER TABLE " + tComment + " ADD COLUMN \"anchor\" TEXT;");
        }
    }

    // Performance indexes
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_url_rid_status\" ON " + tComment + " (\"url\", \"rid\", \"status\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_rid_url_status\" ON " + tComment + " (\"rid\", \"url\", \"status\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_insertedAt\" ON " + tComment + " (\"insertedAt\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_ip_insertedAt\" ON " + tComment + " (\"ip\", \"insertedAt\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_mail\" ON " + tComment + " (\"mail\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_user_id\" ON " + tComment + " (\"user_id\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "users_email\" ON " + tUsers + " (\"email\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "users_email_lower\" ON " + tUsers + " (LOWER(\"email\"));");

    // Try creating UNIQUE index on Counter(url) for atomic ON CONFLICT upsert; fall back safely on dirty legacy DBs
    try {
        execSql(mWriteConn, "CREATE UNIQUE INDEX IF NOT EXISTS \"idx_" + mPrefix + "counter_url_uniq\" ON " + tCounter + " (\"url\");");
        mCounterUrlUnique = true;
    } catch (...) {
        mCounterUrlUnique = false;
        execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "counter_url\" ON " + tCounter + " (\"url\");");
    }

    refreshSchemaColumns();
}

void SqliteStore::refreshSchemaColumns() {
    std::lock_guard slock(mSchemaMutex);
    mCounterCols.clear();
    mUserCols.clear();

    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + tableName("Counter") + ");");
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            mCounterCols.insert(colText(sg.stmt, 1));
        }
    }
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + tableName("Users") + ");");
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            mUserCols.insert(colText(sg.stmt, 1));
        }
    }
}

bool SqliteStore::ensureCounterColumn(std::string_view col) {
    if (!util::isValidCounterType(col)) {
        throw std::invalid_argument("Invalid counter column: " + std::string(col));
    }
    {
        std::lock_guard slock(mSchemaMutex);
        for (const auto& existing : mCounterCols) {
            if (util::iequals(existing, col)) return true;
        }
    }
    // Caller holds mWriteMutex
    std::string sql = "ALTER TABLE " + tableName("Counter") + " ADD COLUMN " + quoteCol(col) + " INTEGER DEFAULT 0;";
    try {
        execSql(mWriteConn, sql);
        mWriteConn.clearCache();
    } catch (...) {
        // Ignore if column already exists concurrently
    }
    refreshSchemaColumns();
    std::lock_guard slock(mSchemaMutex);
    for (const auto& existing : mCounterCols) {
        if (util::iequals(existing, col)) return true;
    }
    return false;
}

bool SqliteStore::ensureUserOAuthColumn(std::string_view col) {
    if (!util::isValidOAuthProviderName(col)) return false;
    {
        std::lock_guard slock(mSchemaMutex);
        for (const auto& existing : mUserCols) {
            if (util::iequals(existing, col)) return true;
        }
    }
    // Caller holds mWriteMutex
    std::string sql = "ALTER TABLE " + tableName("Users") + " ADD COLUMN \"" + std::string(col) + "\" TEXT;";
    try {
        execSql(mWriteConn, sql);
        mWriteConn.clearCache();
    } catch (...) {
    }
    refreshSchemaColumns();
    std::lock_guard slock(mSchemaMutex);
    for (const auto& existing : mUserCols) {
        if (util::iequals(existing, col)) return true;
    }
    return false;
}

CommentRow SqliteStore::readCommentRow(sqlite3_stmt* stmt) {
    CommentRow r;
    int cols = sqlite3_column_count(stmt);
    for (int i = 0; i < cols; ++i) {
        std::string_view name(sqlite3_column_name(stmt, i));
        if (name == "id") r.objectId = colText(stmt, i);
        else if (name == "user_id") r.userId = colText(stmt, i);
        else if (name == "comment") r.comment = colText(stmt, i);
        else if (name == "anchor") r.anchor = colText(stmt, i);
        else if (name == "insertedAt") r.insertedAt = colText(stmt, i);
        else if (name == "ip") r.ip = colText(stmt, i);
        else if (name == "link") r.link = colText(stmt, i);
        else if (name == "mail") r.mail = colText(stmt, i);
        else if (name == "nick") r.nick = colText(stmt, i);
        else if (name == "rid") r.rid = colText(stmt, i);
        else if (name == "pid") r.pid = colText(stmt, i);
        else if (name == "sticky") r.sticky = colBool(stmt, i);
        else if (name == "status") r.status = colText(stmt, i);
        else if (name == "like") r.like = colInt64(stmt, i);
        else if (name == "ua") r.ua = colText(stmt, i);
        else if (name == "url") r.url = colText(stmt, i);
        else if (name == "createdAt") r.createdAt = colText(stmt, i);
        else if (name == "updatedAt") r.updatedAt = colText(stmt, i);
    }
    return r;
}

UserRow SqliteStore::readUserRow(sqlite3_stmt* stmt) {
    UserRow r;
    int cols = sqlite3_column_count(stmt);
    const auto& coreCols = coreUserColumns();
    for (int i = 0; i < cols; ++i) {
        std::string_view name(sqlite3_column_name(stmt, i));
        if (name == "id") r.objectId = colText(stmt, i);
        else if (name == "display_name") r.displayName = colText(stmt, i);
        else if (name == "email") r.email = colText(stmt, i);
        else if (name == "password") r.password = colText(stmt, i);
        else if (name == "type") r.type = colText(stmt, i);
        else if (name == "label") r.label = colText(stmt, i);
        else if (name == "2fa") r.twoFa = colText(stmt, i);
        else if (name == "avatar") r.avatar = colText(stmt, i);
        else if (name == "url") r.url = colText(stmt, i);
        else if (name == "createdAt") r.createdAt = colText(stmt, i);
        else if (name == "updatedAt") r.updatedAt = colText(stmt, i);
        else if (!coreCols.contains(name)) {
            std::string val = colText(stmt, i);
            if (!val.empty()) r.oauthIds[std::string(name)] = std::move(val);
        }
    }
    return r;
}

yyjson_mut_val* SqliteStore::stmtRowToJson(sqlite3_stmt* stmt, json::WriteDoc& doc) {
    yyjson_mut_val* obj = doc.obj();
    int cols = sqlite3_column_count(stmt);
    for (int i = 0; i < cols; ++i) {
        std::string_view colName(sqlite3_column_name(stmt, i));
        std::string_view outKey = (colName == "id") ? "objectId" : colName;
        int t = sqlite3_column_type(stmt, i);
        if (outKey == "objectId") {
            doc.addStrKey(obj, outKey, colText(stmt, i));
            continue;
        }
        switch (t) {
        case SQLITE_NULL:
            doc.addValKey(obj, outKey, doc.nullVal());
            break;
        case SQLITE_INTEGER:
            doc.addIntKey(obj, outKey, sqlite3_column_int64(stmt, i));
            break;
        case SQLITE_FLOAT:
            doc.addValKey(obj, outKey, doc.realVal(sqlite3_column_double(stmt, i)));
            break;
        default:
            doc.addStrKey(obj, outKey, colText(stmt, i));
            break;
        }
    }
    return obj;
}

// ============================================================================
// Comment Queries
// ============================================================================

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

    // 1) Total visible comments on page (roots + replies)
    {
        CachedStmt sg(*lease.conn, "SELECT COUNT(*) FROM " + t + " WHERE \"url\" = ? AND " + vis);
        int idx = 1;
        bindText(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) res.totalCount = colInt64(sg.stmt, 0);
    }

    // 2) Root visible comment count
    const std::string rootPred = "(\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0)";
    {
        CachedStmt sg(*lease.conn, "SELECT COUNT(*) FROM " + t + " WHERE \"url\" = ? AND " + rootPred + " AND " + vis);
        int idx = 1;
        bindText(sg.stmt, idx++, url);
        for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) res.rootCount = colInt64(sg.stmt, 0);
    }

    if (res.rootCount == 0) return res;

    // 3) Ordered root comments
    // Normalize sticky as boolean integer so legacy TEXT '' does not sort above INTEGER 1 in SQLite
    const std::string stickyOrder =
        "CASE WHEN LOWER(COALESCE(CAST(\"sticky\" AS TEXT), '')) IN ('1', 'true') "
        "OR CAST(COALESCE(\"sticky\", 0) AS INTEGER) != 0 THEN 1 ELSE 0 END DESC";
    std::string orderBy;
    switch (sort) {
    case CommentSort::InsertedAtAsc:
        orderBy = stickyOrder + ", \"insertedAt\" ASC NULLS LAST, \"id\" ASC";
        break;
    case CommentSort::PopularityDesc: {
        std::string popExpr =
            "(COALESCE(" + t + ".\"like\", 0) + ("
            "SELECT COALESCE(SUM(1 + COALESCE(r.\"like\", 0)), 0) FROM " + t + " AS r "
            "WHERE CAST(r.\"rid\" AS TEXT) = CAST(" + t + ".\"id\" AS TEXT) "
            "AND r.\"url\" = " + t + ".\"url\" "
            "AND COALESCE(r.\"status\", '') NOT IN ('waiting', 'spam')))";
        orderBy = stickyOrder + ", " + popExpr + " DESC, \"id\" DESC";
        break;
    }
    case CommentSort::InsertedAtDesc:
    default:
        orderBy = stickyOrder + ", \"insertedAt\" DESC NULLS LAST, \"id\" DESC";
        break;
    }

    int offset = std::max((page - 1) * pageSize, 0);
    CachedStmt sg(
        *lease.conn,
        "SELECT * FROM " + t + " WHERE \"url\" = ? AND " + rootPred + " AND " + vis +
        " ORDER BY " + orderBy + " LIMIT ? OFFSET ?"
    );
    int idx = 1;
    bindText(sg.stmt, idx++, url);
    for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
    sqlite3_bind_int(sg.stmt, idx++, pageSize);
    sqlite3_bind_int(sg.stmt, idx++, offset);

    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        res.roots.push_back(readCommentRow(sg.stmt));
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
        "SELECT * FROM " + t +
        " WHERE \"url\" = ? AND " + vis +
        " AND CAST(\"rid\" AS TEXT) IN (" + makePlaceholders(rootIds.size()) + ") ORDER BY \"id\" ASC";
    CachedStmt sg(*lease.conn, sql);
    int idx = 1;
    bindText(sg.stmt, idx++, url);
    for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
    for (const auto& rid : rootIds) bindText(sg.stmt, idx++, rid);

    std::vector<CommentRow> rows;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        rows.push_back(readCommentRow(sg.stmt));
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

    int offset = std::max((page - 1) * pageSize, 0);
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
        sqlite3_bind_int(sg.stmt, idx++, pageSize);
        sqlite3_bind_int(sg.stmt, idx++, offset);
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

    CachedStmt sg(
        *lease.conn,
        "SELECT * FROM " + t + " WHERE " + vis + " ORDER BY \"insertedAt\" DESC, \"id\" DESC LIMIT ?"
    );
    int idx = 1;
    for (const auto& b : visBinds) bindText(sg.stmt, idx++, b);
    sqlite3_bind_int(sg.stmt, idx++, count);

    std::vector<CommentRow> rows;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        rows.push_back(readCommentRow(sg.stmt));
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
                "AND LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?)))"
            );
            binds.emplace_back(ownerUserId);
            binds.emplace_back(mailTrimmed);
        } else if (!ownerUserId.empty()) {
            clauses.push_back("CAST(\"user_id\" AS TEXT) = ?");
            binds.emplace_back(ownerUserId);
        } else if (!mailTrimmed.empty()) {
            clauses.push_back("LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?)");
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
        clauses.push_back("\"comment\" LIKE ?");
        binds.push_back("%" + std::string(keyword) + "%");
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
        int offset = std::max((page - 1) * pageSize, 0);
        StmtGuard sg;
        sg.stmt = prepareOrThrow(
            lease.conn->db,
            "SELECT * FROM " + t + " WHERE " + whereSql +
            " ORDER BY \"insertedAt\" DESC, \"id\" DESC LIMIT ? OFFSET ?"
        );
        int idx = 1;
        for (const auto& b : binds) bindText(sg.stmt, idx++, b);
        sqlite3_bind_int(sg.stmt, idx++, pageSize);
        sqlite3_bind_int(sg.stmt, idx++, offset);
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

    std::vector<std::string> orParts;
    if (!userIds.empty()) {
        orParts.push_back("CAST(\"user_id\" AS TEXT) IN (" + makePlaceholders(userIds.size()) + ")");
    }
    if (!mails.empty()) {
        orParts.push_back("\"mail\" IN (" + makePlaceholders(mails.size()) + ")");
    }
    std::string cond = (orParts.size() == 2) ? ("(" + orParts[0] + " OR " + orParts[1] + ")") : orParts[0];

    CachedStmt sg(
        *lease.conn,
        "SELECT CAST(\"user_id\" AS TEXT), \"mail\", COUNT(*) FROM " + t +
        " WHERE COALESCE(\"status\", '') NOT IN ('waiting', 'spam') AND " + cond +
        " GROUP BY CAST(\"user_id\" AS TEXT), \"mail\""
    );
    int idx = 1;
    for (const auto& id : userIds) bindText(sg.stmt, idx++, id);
    for (const auto& m : mails) bindText(sg.stmt, idx++, m);

    std::vector<AuthorCount> out;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        out.push_back({colText(sg.stmt, 0), colText(sg.stmt, 1), colInt64(sg.stmt, 2)});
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
        " WHERE LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?) ORDER BY \"id\" DESC LIMIT 1"
    );
    bindText(sg.stmt, 1, util::trimView(mail));
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) return readCommentRow(sg.stmt);
    return std::nullopt;
}

std::optional<CommentRow> SqliteStore::getCommentById(std::string_view id) {
    if (id.empty()) return std::nullopt;
    ReadLease lease(this);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT * FROM " + tableName("Comment") + " WHERE CAST(\"id\" AS TEXT) = ? LIMIT 1"
    );
    bindText(sg.stmt, 1, id);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) return readCommentRow(sg.stmt);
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
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *";

    bool useTxn = (items.size() > 1);
    if (useTxn) execSql(mWriteConn, "BEGIN IMMEDIATE;");
    try {
        for (std::size_t i = 0; i < items.size(); ++i) {
            const auto& item = items[i];
            const auto& data = item.row;

            if (!item.skipChecks) {
                bool isDup = false;
                if (!data.userId.empty()) {
                    CachedStmt sg(
                        mWriteConn,
                        "SELECT COALESCE(\"anchor\", '') FROM " + t +
                        " WHERE \"url\" = ? AND CAST(\"user_id\" AS TEXT) = ? AND \"comment\" = ?"
                    );
                    bindText(sg.stmt, 1, data.url);
                    bindText(sg.stmt, 2, data.userId);
                    bindText(sg.stmt, 3, data.comment);
                    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                        if (colText(sg.stmt, 0) == data.anchor) { isDup = true; break; }
                    }
                } else if (!data.mail.empty()) {
                    CachedStmt sg(
                        mWriteConn,
                        "SELECT COALESCE(\"anchor\", '') FROM " + t +
                        " WHERE \"url\" = ? AND COALESCE(CAST(\"user_id\" AS TEXT), '') = '' "
                        "AND COALESCE(\"mail\", '') = ? AND COALESCE(\"nick\", '') = ? "
                        "AND COALESCE(\"link\", '') = ? AND \"comment\" = ?"
                    );
                    bindText(sg.stmt, 1, data.url);
                    bindText(sg.stmt, 2, data.mail);
                    bindText(sg.stmt, 3, data.nick);
                    bindText(sg.stmt, 4, data.link);
                    bindText(sg.stmt, 5, data.comment);
                    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                        if (colText(sg.stmt, 0) == data.anchor) { isDup = true; break; }
                    }
                } else {
                    CachedStmt sg(
                        mWriteConn,
                        "SELECT COALESCE(\"anchor\", '') FROM " + t +
                        " WHERE \"url\" = ? AND COALESCE(CAST(\"user_id\" AS TEXT), '') = '' "
                        "AND COALESCE(\"mail\", '') = '' AND COALESCE(\"ip\", '') = ? "
                        "AND COALESCE(\"nick\", '') = ? AND COALESCE(\"link\", '') = ? AND \"comment\" = ?"
                    );
                    bindText(sg.stmt, 1, data.url);
                    bindText(sg.stmt, 2, data.ip);
                    bindText(sg.stmt, 3, data.nick);
                    bindText(sg.stmt, 4, data.link);
                    bindText(sg.stmt, 5, data.comment);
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
            results[i].saved = readCommentRow(sg.stmt);
            drainStmt(sg.stmt);
            anyInserted = true;
        }
        if (useTxn) execSql(mWriteConn, "COMMIT;");
    } catch (...) {
        if (useTxn) sqlite3_exec(mWriteConn, "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }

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
    sqlite3_step(sg.stmt);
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

// ============================================================================
// Counter Queries
// ============================================================================

std::unordered_map<std::string, std::unordered_map<std::string, int64_t>> SqliteStore::getCounters(
    const std::vector<std::string>& paths,
    const std::vector<std::string>& types
) {
    std::unordered_map<std::string, std::unordered_map<std::string, int64_t>> result;
    if (paths.empty() || types.empty()) return result;

    // Filter to columns that actually exist in wl_Counter (missing columns naturally read as 0)
    std::vector<std::string> existingCols;
    {
        std::lock_guard slock(mSchemaMutex);
        for (const auto& ty : types) {
            if (mCounterCols.contains(ty)) existingCols.push_back(ty);
        }
    }
    if (existingCols.empty()) return result;

    ReadLease lease(this);
    std::string selectList = "\"url\"";
    for (const auto& c : existingCols) {
        selectList += ", COALESCE(" + quoteCol(c) + ", 0)";
    }

    CachedStmt sg(
        *lease.conn,
        "SELECT " + selectList + " FROM " + tableName("Counter") +
        " WHERE \"url\" IN (" + makePlaceholders(paths.size()) + ")"
    );
    int idx = 1;
    for (const auto& p : paths) bindText(sg.stmt, idx++, p);

    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        std::string u = colText(sg.stmt, 0);
        auto& entry = result[u];
        for (std::size_t i = 0; i < existingCols.size(); ++i) {
            entry[existingCols[i]] = colInt64(sg.stmt, static_cast<int>(i + 1));
        }
    }
    return result;
}

std::optional<int64_t> SqliteStore::changeCounter(
    std::string_view path,
    std::string_view type,
    bool increment,
    std::string_view updatedAtIso
) {
    std::lock_guard lock(mWriteMutex);
    ensureCounterColumn(type);

    const std::string t = tableName("Counter");
    const std::string col = quoteCol(type);
    std::string ts = updatedAtIso.empty() ? util::formatIso8601Utc(util::nowEpochMs()) : std::string(updatedAtIso);

    if (increment) {
        if (mCounterUrlUnique) {
            CachedStmt sg(
                mWriteConn,
                "INSERT INTO " + t + " (\"url\", " + col + ", \"createdAt\", \"updatedAt\") VALUES (?, 1, ?, ?) "
                "ON CONFLICT(\"url\") DO UPDATE SET " + col + " = COALESCE(" + col + ", 0) + 1, "
                "\"updatedAt\" = excluded.\"updatedAt\" RETURNING " + col
            );
            bindText(sg.stmt, 1, path);
            bindText(sg.stmt, 2, ts);
            bindText(sg.stmt, 3, ts);
            if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                int64_t v = colInt64(sg.stmt, 0);
                drainStmt(sg.stmt); // Critical: trigger sqlite3_wal_hook / wal_autocheckpoint!
                mCounterGen.fetch_add(1, std::memory_order_release);
                return v;
            }
            return std::nullopt;
        }
        // Fallback for legacy DBs without unique constraint on url
        execSql(mWriteConn, "BEGIN IMMEDIATE;");
        try {
            std::optional<int64_t> updatedVal;
            {
                StmtGuard upd;
                upd.stmt = prepareOrThrow(
                    mWriteConn,
                    "UPDATE " + t + " SET " + col + " = COALESCE(" + col + ", 0) + 1, \"updatedAt\" = ? "
                    "WHERE \"url\" = ? RETURNING " + col
                );
                bindText(upd.stmt, 1, ts);
                bindText(upd.stmt, 2, path);
                if (sqlite3_step(upd.stmt) == SQLITE_ROW) {
                    updatedVal = colInt64(upd.stmt, 0);
                    drainStmt(upd.stmt);
                }
            }
            if (updatedVal) {
                execSql(mWriteConn, "COMMIT;");
                mCounterGen.fetch_add(1, std::memory_order_release);
                return *updatedVal;
            }
            {
                StmtGuard ins;
                ins.stmt = prepareOrThrow(
                    mWriteConn,
                    "INSERT INTO " + t + " (\"url\", " + col + ", \"createdAt\", \"updatedAt\") VALUES (?, 1, ?, ?)"
                );
                bindText(ins.stmt, 1, path);
                bindText(ins.stmt, 2, ts);
                bindText(ins.stmt, 3, ts);
                sqlite3_step(ins.stmt);
            }
            execSql(mWriteConn, "COMMIT;");
            mCounterGen.fetch_add(1, std::memory_order_release);
            return 1;
        } catch (...) {
            sqlite3_exec(mWriteConn, "ROLLBACK;", nullptr, nullptr, nullptr);
            throw;
        }
    } else {
        CachedStmt sg(
            mWriteConn,
            "UPDATE " + t + " SET " + col + " = COALESCE(NULLIF(" + col + ", 0), 1) - 1, \"updatedAt\" = ? "
            "WHERE \"url\" = ? RETURNING " + col
        );
        bindText(sg.stmt, 1, ts);
        bindText(sg.stmt, 2, path);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            int64_t v = colInt64(sg.stmt, 0);
            drainStmt(sg.stmt);
            mCounterGen.fetch_add(1, std::memory_order_release);
            return v;
        }
        return std::nullopt;
    }
}

std::vector<std::optional<int64_t>> SqliteStore::changeCountersBatch(const std::vector<CounterOp>& ops) {
    std::vector<std::optional<int64_t>> results(ops.size(), std::nullopt);
    if (ops.empty()) return results;
    if (ops.size() == 1) {
        results[0] = changeCounter(ops[0].path, ops[0].type, ops[0].increment, ops[0].updatedAtIso);
        return results;
    }

    std::lock_guard lock(mWriteMutex);
    const std::string t = tableName("Counter");
    for (const auto& op : ops) {
        ensureCounterColumn(op.type);
    }
    std::string defaultTs = util::formatIso8601Utc(util::nowEpochMs());

    execSql(mWriteConn, "BEGIN IMMEDIATE;");
    try {
        for (std::size_t i = 0; i < ops.size(); ++i) {
            const auto& op = ops[i];
            const std::string col = quoteCol(op.type);
            const std::string& ts = op.updatedAtIso.empty() ? defaultTs : op.updatedAtIso;

            if (op.increment) {
                if (mCounterUrlUnique) {
                    CachedStmt sg(
                        mWriteConn,
                        "INSERT INTO " + t + " (\"url\", " + col + ", \"createdAt\", \"updatedAt\") VALUES (?, 1, ?, ?) "
                        "ON CONFLICT(\"url\") DO UPDATE SET " + col + " = COALESCE(" + col + ", 0) + 1, "
                        "\"updatedAt\" = excluded.\"updatedAt\" RETURNING " + col
                    );
                    bindText(sg.stmt, 1, op.path);
                    bindText(sg.stmt, 2, ts);
                    bindText(sg.stmt, 3, ts);
                    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                        results[i] = colInt64(sg.stmt, 0);
                        drainStmt(sg.stmt);
                    }
                } else {
                    std::optional<int64_t> updatedVal;
                    {
                        CachedStmt upd(
                            mWriteConn,
                            "UPDATE " + t + " SET " + col + " = COALESCE(" + col + ", 0) + 1, \"updatedAt\" = ? "
                            "WHERE \"url\" = ? RETURNING " + col
                        );
                        bindText(upd.stmt, 1, ts);
                        bindText(upd.stmt, 2, op.path);
                        if (sqlite3_step(upd.stmt) == SQLITE_ROW) {
                            updatedVal = colInt64(upd.stmt, 0);
                            drainStmt(upd.stmt);
                        }
                    }
                    if (updatedVal) {
                        results[i] = *updatedVal;
                    } else {
                        CachedStmt ins(
                            mWriteConn,
                            "INSERT INTO " + t + " (\"url\", " + col + ", \"createdAt\", \"updatedAt\") VALUES (?, 1, ?, ?)"
                        );
                        bindText(ins.stmt, 1, op.path);
                        bindText(ins.stmt, 2, ts);
                        bindText(ins.stmt, 3, ts);
                        sqlite3_step(ins.stmt);
                        results[i] = 1;
                    }
                }
            } else {
                CachedStmt sg(
                    mWriteConn,
                    "UPDATE " + t + " SET " + col + " = COALESCE(NULLIF(" + col + ", 0), 1) - 1, \"updatedAt\" = ? "
                    "WHERE \"url\" = ? RETURNING " + col
                );
                bindText(sg.stmt, 1, ts);
                bindText(sg.stmt, 2, op.path);
                if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                    results[i] = colInt64(sg.stmt, 0);
                    drainStmt(sg.stmt);
                }
            }
        }
        execSql(mWriteConn, "COMMIT;");
    } catch (...) {
        sqlite3_exec(mWriteConn, "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }

    mCounterGen.fetch_add(1, std::memory_order_release);
    return results;
}

// ============================================================================
// User Queries
// ============================================================================

std::optional<UserRow> SqliteStore::getUserById(std::string_view id, bool excludeBanned) {
    if (id.empty()) return std::nullopt;
    ReadLease lease(this);
    std::string sql = "SELECT * FROM " + tableName("Users") + " WHERE CAST(\"id\" AS TEXT) = ?";
    if (excludeBanned) sql += " AND \"type\" != 'banned'";
    sql += " LIMIT 1";
    CachedStmt sg(*lease.conn, sql);
    bindText(sg.stmt, 1, id);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        UserRow row = readUserRow(sg.stmt);
        drainStmt(sg.stmt);
        return row;
    }
    return std::nullopt;
}

std::optional<UserRow> SqliteStore::getUserByEmail(std::string_view email) {
    email = util::trimView(email);
    if (email.empty()) return std::nullopt;
    ReadLease lease(this);
    CachedStmt sg(
        *lease.conn,
        "SELECT * FROM " + tableName("Users") + " WHERE LOWER(\"email\") = LOWER(?) LIMIT 1"
    );
    bindText(sg.stmt, 1, email);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        UserRow row = readUserRow(sg.stmt);
        drainStmt(sg.stmt);
        return row;
    }
    return std::nullopt;
}

std::optional<UserRow> SqliteStore::getUserByOAuth(std::string_view provider, std::string_view profileId) {
    if (!util::isValidOAuthProviderName(provider) || profileId.empty()) return std::nullopt;
    {
        std::lock_guard slock(mSchemaMutex);
        if (!mUserCols.contains(std::string(provider))) return std::nullopt;
    }
    ReadLease lease(this);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT * FROM " + tableName("Users") + " WHERE \"" + std::string(provider) + "\" = ? LIMIT 1"
    );
    bindText(sg.stmt, 1, profileId);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        UserRow row = readUserRow(sg.stmt);
        drainStmt(sg.stmt);
        return row;
    }
    return std::nullopt;
}

std::vector<UserRow> SqliteStore::getUsersByIds(const std::vector<std::string>& ids) {
    if (ids.empty()) return {};
    ReadLease lease(this);
    CachedStmt sg(
        *lease.conn,
        "SELECT * FROM " + tableName("Users") + " WHERE CAST(\"id\" AS TEXT) IN (" +
        makePlaceholders(ids.size()) + ")"
    );
    int idx = 1;
    for (const auto& id : ids) bindText(sg.stmt, idx++, id);
    std::vector<UserRow> out;
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) out.push_back(readUserRow(sg.stmt));
    return out;
}

UserPageResult SqliteStore::listUsers(int page, int pageSize) {
    ReadLease lease(this);
    const std::string t = tableName("Users");
    UserPageResult res;
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(lease.conn->db, "SELECT COUNT(*) FROM " + t);
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) res.total = colInt64(sg.stmt, 0);
    }
    int offset = std::max((page - 1) * pageSize, 0);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT * FROM " + t + " ORDER BY \"createdAt\" DESC, \"id\" DESC LIMIT ? OFFSET ?"
    );
    sqlite3_bind_int(sg.stmt, 1, pageSize);
    sqlite3_bind_int(sg.stmt, 2, offset);
    while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        res.rows.push_back(readUserRow(sg.stmt));
    }
    return res;
}

std::optional<UserRow> SqliteStore::createUserAccount(const UserRow& user, bool replacePending) {
    std::lock_guard lock(mWriteMutex);
    const std::string t = tableName("Users");

    for (const auto& [prov, _] : user.oauthIds) {
        ensureUserOAuthColumn(prov);
    }

    execSql(mWriteConn, "BEGIN IMMEDIATE;");
    try {
        // Check existing account with same email (if email provided)
        std::optional<UserRow> existing;
        if (!user.email.empty()) {
            StmtGuard check;
            check.stmt = prepareOrThrow(mWriteConn, "SELECT * FROM " + t + " WHERE LOWER(\"email\") = LOWER(?) LIMIT 1");
            bindText(check.stmt, 1, util::trimView(user.email));
            if (sqlite3_step(check.stmt) == SQLITE_ROW) {
                existing = readUserRow(check.stmt);
            }
        }

        if (existing) {
            if (!replacePending || !existing->type.starts_with("verify:")) {
                execSql(mWriteConn, "ROLLBACK;");
                return std::nullopt;
            }
            // Replace pending unverified user
            std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
            std::optional<UserRow> out;
            {
                StmtGuard upd;
                upd.stmt = prepareOrThrow(
                    mWriteConn,
                    "UPDATE " + t +
                    " SET \"display_name\"=?, \"password\"=?, \"url\"=?, \"avatar\"=?, \"type\"=?, \"updatedAt\"=? "
                    "WHERE CAST(\"id\" AS TEXT)=? RETURNING *"
                );
                bindText(upd.stmt, 1, user.displayName);
                bindText(upd.stmt, 2, user.password);
                bindTextOrNull(upd.stmt, 3, user.url);
                bindTextOrNull(upd.stmt, 4, user.avatar);
                bindText(upd.stmt, 5, user.type.empty() ? "guest" : user.type);
                bindText(upd.stmt, 6, nowIso);
                bindText(upd.stmt, 7, existing->objectId);
                if (sqlite3_step(upd.stmt) == SQLITE_ROW) {
                    out = readUserRow(upd.stmt);
                    drainStmt(upd.stmt);
                }
            }
            execSql(mWriteConn, "COMMIT;");
            mCommentGen.fetch_add(1, std::memory_order_release);
            return out;
        }

        // First user ever registered becomes 'administrator' atomically!
        int64_t totalUsers = 0;
        {
            StmtGuard cnt;
            cnt.stmt = prepareOrThrow(mWriteConn, "SELECT COUNT(*) FROM " + t);
            if (sqlite3_step(cnt.stmt) == SQLITE_ROW) totalUsers = colInt64(cnt.stmt, 0);
        }
        std::string effectiveType = (totalUsers == 0) ? "administrator" : (user.type.empty() ? "guest" : user.type);
        std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());

        std::vector<std::string> cols = {
            "display_name", "email", "password", "type", "label", "avatar", "url", "createdAt", "updatedAt"
        };
        std::vector<std::string> vals = {
            user.displayName, user.email, user.password, effectiveType, user.label, user.avatar, user.url, nowIso, nowIso
        };
        for (const auto& [prov, pid] : user.oauthIds) {
            if (util::isValidOAuthProviderName(prov) && !pid.empty()) {
                cols.push_back(prov);
                vals.push_back(pid);
            }
        }

        std::string colSql;
        for (std::size_t i = 0; i < cols.size(); ++i) {
            if (i > 0) colSql += ",";
            colSql += "\"" + cols[i] + "\"";
        }
        std::optional<UserRow> out;
        {
            StmtGuard ins;
            ins.stmt = prepareOrThrow(
                mWriteConn,
                "INSERT INTO " + t + " (" + colSql + ") VALUES (" + makePlaceholders(cols.size()) + ") RETURNING *"
            );
            for (std::size_t i = 0; i < vals.size(); ++i) {
                bindText(ins.stmt, static_cast<int>(i + 1), vals[i]);
            }
            if (sqlite3_step(ins.stmt) == SQLITE_ROW) {
                out = readUserRow(ins.stmt);
                drainStmt(ins.stmt);
            }
        }
        execSql(mWriteConn, "COMMIT;");
        mCommentGen.fetch_add(1, std::memory_order_release);
        return out;
    } catch (...) {
        sqlite3_exec(mWriteConn, "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }
}

std::optional<UserRow> SqliteStore::updateUser(std::string_view id, const UserPatch& patch) {
    std::lock_guard lock(mWriteMutex);
    for (const auto& [prov, _] : patch.oauthUpdates) {
        ensureUserOAuthColumn(prov);
    }

    std::vector<std::string> sets;
    std::vector<std::string> binds;
    auto addField = [&](const char* col, const std::optional<std::string>& v) {
        if (!v) return;
        sets.push_back(std::string("\"") + col + "\" = ?");
        binds.push_back(*v);
    };
    addField("display_name", patch.displayName);
    addField("email", patch.email);
    addField("password", patch.password);
    addField("type", patch.type);
    addField("label", patch.label);
    addField("avatar", patch.avatar);
    addField("url", patch.url);
    addField("2fa", patch.twoFa);
    for (const auto& [prov, val] : patch.oauthUpdates) {
        if (util::isValidOAuthProviderName(prov)) {
            sets.push_back("\"" + prov + "\" = ?");
            binds.push_back(val);
        }
    }
    if (sets.empty()) return std::nullopt;

    const std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
    sets.push_back("\"updatedAt\" = ?");
    binds.push_back(nowIso);

    std::string setSql;
    for (std::size_t i = 0; i < sets.size(); ++i) {
        if (i > 0) setSql += ", ";
        setSql += sets[i];
    }

    const std::string tUsers = tableName("Users");
    const std::string tComment = tableName("Comment");

    execSql(mWriteConn, "BEGIN IMMEDIATE;");
    try {
        std::optional<UserRow> oldUser;
        {
            StmtGuard sel;
            sel.stmt = prepareOrThrow(mWriteConn, "SELECT * FROM " + tUsers + " WHERE CAST(\"id\" AS TEXT) = ? LIMIT 1");
            bindText(sel.stmt, 1, id);
            if (sqlite3_step(sel.stmt) == SQLITE_ROW) {
                oldUser = readUserRow(sel.stmt);
                drainStmt(sel.stmt);
            }
        }
        if (!oldUser) {
            execSql(mWriteConn, "ROLLBACK;");
            return std::nullopt;
        }

        std::optional<UserRow> updatedUser;
        {
            StmtGuard sg;
            sg.stmt = prepareOrThrow(
                mWriteConn,
                "UPDATE " + tUsers + " SET " + setSql + " WHERE CAST(\"id\" AS TEXT) = ? RETURNING *"
            );
            int idx = 1;
            for (const auto& b : binds) bindText(sg.stmt, idx++, b);
            bindText(sg.stmt, idx++, id);
            if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                updatedUser = readUserRow(sg.stmt);
                drainStmt(sg.stmt);
            }
        }
        if (!updatedUser) {
            execSql(mWriteConn, "ROLLBACK;");
            return std::nullopt;
        }

        // Propagate profile changes (email / display_name / url) to the user's comments atomically
        // so DB fields, admin "mine" filtering, RSS, levels, exports, and unlinked legacy comments stay consistent.
        if (patch.email || patch.displayName || patch.url) {
            std::vector<std::string> cSets;
            std::vector<std::string> cBinds;
            if (patch.email) {
                cSets.push_back("\"mail\" = ?");
                cBinds.push_back(*patch.email);
            }
            if (patch.displayName) {
                cSets.push_back("\"nick\" = ?");
                cBinds.push_back(*patch.displayName);
            }
            if (patch.url) {
                cSets.push_back("\"link\" = ?");
                cBinds.push_back(*patch.url);
            }
            cSets.push_back("\"updatedAt\" = ?");
            cBinds.push_back(nowIso);

            std::string cSetSql;
            for (std::size_t i = 0; i < cSets.size(); ++i) {
                if (i > 0) cSetSql += ", ";
                cSetSql += cSets[i];
            }

            // 1) All comments linked via user_id (including any previously stale or NULL mail rows)
            {
                StmtGuard updByUid;
                updByUid.stmt = prepareOrThrow(
                    mWriteConn,
                    "UPDATE " + tComment + " SET " + cSetSql + " WHERE CAST(\"user_id\" AS TEXT) = ?"
                );
                int idx = 1;
                for (const auto& b : cBinds) bindText(updByUid.stmt, idx++, b);
                bindText(updByUid.stmt, idx++, id);
                sqlite3_step(updByUid.stmt);
            }

            // 2) Unlinked/orphaned approved comments matching the user's previous non-empty email
            //    (e.g. pre-login comments or migrated Valine/Waline rows without user_id).
            //    Never touch waiting/spam comments, empty emails, or comments owned by another user.
            std::string_view oldEmailTrimmed = util::trimView(oldUser->email);
            bool activeAccount = !oldUser->type.starts_with("verify:") && oldUser->type != "banned";
            bool profileChanged =
                (patch.email && oldUser->email != *patch.email) ||
                (patch.displayName && oldUser->displayName != *patch.displayName) ||
                (patch.url && oldUser->url != *patch.url);
            if (activeAccount && !oldEmailTrimmed.empty() && profileChanged) {
                StmtGuard updByMail;
                updByMail.stmt = prepareOrThrow(
                    mWriteConn,
                    "UPDATE " + tComment + " SET " + cSetSql +
                    " WHERE (COALESCE(CAST(\"user_id\" AS TEXT), '') IN ('', '0') "
                    "OR NOT EXISTS (SELECT 1 FROM " + tUsers + " AS u WHERE CAST(u.\"id\" AS TEXT) = CAST(" + tComment + ".\"user_id\" AS TEXT))) "
                    "AND COALESCE(\"status\", '') NOT IN ('waiting', 'spam') "
                    "AND LOWER(TRIM(COALESCE(\"mail\", ''))) = LOWER(?)"
                );
                int idx = 1;
                for (const auto& b : cBinds) bindText(updByMail.stmt, idx++, b);
                bindText(updByMail.stmt, idx++, oldEmailTrimmed);
                sqlite3_step(updByMail.stmt);
            }
        }

        execSql(mWriteConn, "COMMIT;");
        mCommentGen.fetch_add(1, std::memory_order_release);
        return updatedUser;
    } catch (...) {
        sqlite3_exec(mWriteConn, "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }
}

bool SqliteStore::upgradeUserPasswordIfMatch(
    std::string_view id,
    std::string_view oldHash,
    std::string_view newHash
) {
    std::lock_guard lock(mWriteMutex);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        mWriteConn,
        "UPDATE " + tableName("Users") +
        " SET \"password\" = ?, \"updatedAt\" = ? WHERE CAST(\"id\" AS TEXT) = ? AND \"password\" = ?"
    );
    bindText(sg.stmt, 1, newHash);
    bindText(sg.stmt, 2, util::formatIso8601Utc(util::nowEpochMs()));
    bindText(sg.stmt, 3, id);
    bindText(sg.stmt, 4, oldHash);
    sqlite3_step(sg.stmt);
    return sqlite3_changes(mWriteConn) > 0;
}

void SqliteStore::deleteUser(std::string_view id) {
    std::lock_guard lock(mWriteMutex);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        mWriteConn,
        "DELETE FROM " + tableName("Users") + " WHERE CAST(\"id\" AS TEXT) = ?"
    );
    bindText(sg.stmt, 1, id);
    sqlite3_step(sg.stmt);
    mCommentGen.fetch_add(1, std::memory_order_release);
}

bool SqliteStore::emailExistsForOtherUser(std::string_view email, std::string_view excludeUserId) {
    email = util::trimView(email);
    if (email.empty()) return false;
    ReadLease lease(this);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT 1 FROM " + tableName("Users") + " WHERE LOWER(\"email\") = LOWER(?) AND CAST(\"id\" AS TEXT) != ? LIMIT 1"
    );
    bindText(sg.stmt, 1, email);
    bindText(sg.stmt, 2, excludeUserId);
    return sqlite3_step(sg.stmt) == SQLITE_ROW;
}

// ============================================================================
// Admin Database Export / Import / Update / Clear
// ============================================================================

std::string SqliteStore::exportAllTablesJson(int64_t nowMs) {
    ReadLease lease(this);
    json::WriteDoc doc;
    yyjson_mut_val* root = doc.obj();
    doc.setRoot(root);

    doc.addStr(root, "type", "waline");
    doc.addInt(root, "version", 1);
    doc.addInt(root, "time", nowMs);

    yyjson_mut_val* tablesArr = doc.arr();
    doc.appendStr(tablesArr, "Comment");
    doc.appendStr(tablesArr, "Counter");
    doc.appendStr(tablesArr, "Users");
    doc.addVal(root, "tables", tablesArr);

    yyjson_mut_val* dataObj = doc.obj();
    for (const char* logical : {"Comment", "Counter", "Users"}) {
        yyjson_mut_val* rowsArr = doc.arr();
        StmtGuard sg;
        sg.stmt = prepareOrThrow(lease.conn->db, "SELECT * FROM " + tableName(logical));
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            doc.appendVal(rowsArr, stmtRowToJson(sg.stmt, doc));
        }
        doc.addVal(dataObj, logical, rowsArr);
    }
    doc.addVal(root, "data", dataObj);
    return doc.dump();
}

static void bindJsonVal(sqlite3_stmt* stmt, int idx, yyjson_val* v) {
    if (!v || yyjson_is_null(v)) {
        sqlite3_bind_null(stmt, idx);
    } else if (yyjson_is_bool(v)) {
        sqlite3_bind_int(stmt, idx, yyjson_get_bool(v) ? 1 : 0);
    } else if (yyjson_is_sint(v)) {
        sqlite3_bind_int64(stmt, idx, yyjson_get_sint(v));
    } else if (yyjson_is_uint(v)) {
        sqlite3_bind_int64(stmt, idx, static_cast<int64_t>(yyjson_get_uint(v)));
    } else if (yyjson_is_real(v)) {
        sqlite3_bind_double(stmt, idx, yyjson_get_real(v));
    } else if (yyjson_is_str(v)) {
        sqlite3_bind_text(stmt, idx, yyjson_get_str(v), static_cast<int>(yyjson_get_len(v)), SQLITE_TRANSIENT);
    } else {
        // Unwrap LeanCloud / legacy export Date objects: {"__type":"Date","iso":"2023-...Z"}
        if (yyjson_is_obj(v)) {
            auto ty = json::asString(yyjson_obj_get(v, "__type"));
            auto iso = json::asString(yyjson_obj_get(v, "iso"));
            if (ty && *ty == "Date" && iso && !iso->empty()) {
                sqlite3_bind_text(stmt, idx, iso->data(), static_cast<int>(iso->size()), SQLITE_TRANSIENT);
                return;
            }
        }
        std::string s = json::serializeVal(v);
        sqlite3_bind_text(stmt, idx, s.data(), static_cast<int>(s.size()), SQLITE_TRANSIENT);
    }
}

static bool isNonOAuthUserMetadataKey(std::string_view low) noexcept {
    static constexpr std::string_view kIgnored[] = {
        "id", "objectid", "createdat", "updatedat", "insertedat",
        "acl", "username", "emailverified", "sessiontoken", "authdata",
        "mailmd5", "classname", "twofactorauth", "storage", "token"
    };
    for (auto s : kIgnored) {
        if (low == s) return true;
    }
    return false;
}

static bool isNotNullColumn(std::string_view logicalTable, std::string_view low) noexcept {
    if (low == "createdat" || low == "updatedat") return true;
    if (logicalTable == "Comment" && low == "status") return true;
    if (logicalTable == "Users" &&
        (low == "display_name" || low == "email" || low == "password" || low == "type")) {
        return true;
    }
    return false;
}

std::string SqliteStore::importRowJson(std::string_view logicalTable, yyjson_val* obj) {
    std::lock_guard lock(mWriteMutex);
    const std::string t = tableName(logicalTable);

    // Map lowercase column name -> canonical SQLite column name (SQLite columns are case-insensitive)
    std::unordered_map<std::string, std::string> canonicalCols;
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + t + ");");
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            std::string col = colText(sg.stmt, 1);
            canonicalCols[util::toLower(col)] = std::move(col);
        }
    }

    std::vector<std::string> cols;
    std::vector<yyjson_val*> vals;
    std::unordered_set<std::string> seenLower;
    bool hasCreated = false, hasUpdated = false, hasStatus = false;
    bool hasDisplayName = false, hasEmail = false, hasPassword = false, hasType = false;
    bool hasNonNullUrl = false;

    std::size_t idx = 0, max = 0;
    yyjson_val *key = nullptr, *val = nullptr;
    yyjson_obj_foreach(obj, idx, max, key, val) {
        std::string_view k(yyjson_get_str(key), yyjson_get_len(key));
        std::string low = util::toLower(k);
        if (low == "objectid" || low == "id") continue;
        if (seenLower.contains(low)) continue;

        auto it = canonicalCols.find(low);
        if (it == canonicalCols.end()) {
            if (logicalTable == "Counter" && util::isValidCounterType(k)) {
                if (ensureCounterColumn(k)) {
                    canonicalCols[low] = std::string(k);
                    it = canonicalCols.find(low);
                }
            } else if (logicalTable == "Users" &&
                       !isNonOAuthUserMetadataKey(low) &&
                       util::isValidOAuthProviderName(k)) {
                if (ensureUserOAuthColumn(k)) {
                    canonicalCols[low] = std::string(k);
                    it = canonicalCols.find(low);
                }
            }
        }
        if (it == canonicalCols.end()) continue;

        // Skip JSON null on NOT NULL columns so schema/import defaults apply cleanly (#3006)
        if (yyjson_is_null(val) && isNotNullColumn(logicalTable, low)) {
            continue;
        }

        seenLower.insert(low);
        if (low == "createdat") hasCreated = true;
        else if (low == "updatedat") hasUpdated = true;
        else if (low == "status") hasStatus = true;
        else if (low == "display_name") hasDisplayName = true;
        else if (low == "email") hasEmail = true;
        else if (low == "password") hasPassword = true;
        else if (low == "type") hasType = true;
        else if (low == "url" && !yyjson_is_null(val)) hasNonNullUrl = true;

        cols.push_back(it->second);
        vals.push_back(val);
    }

    std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
    std::vector<std::pair<std::string, std::string>> defaults;
    if (!hasCreated && canonicalCols.contains("createdat")) {
        defaults.emplace_back(canonicalCols["createdat"], nowIso);
    }
    if (!hasUpdated && canonicalCols.contains("updatedat")) {
        defaults.emplace_back(canonicalCols["updatedat"], nowIso);
    }
    if (logicalTable == "Comment" && !hasStatus && canonicalCols.contains("status")) {
        defaults.emplace_back(canonicalCols["status"], "approved");
    }
    if (logicalTable == "Users") {
        if (!hasDisplayName && canonicalCols.contains("display_name")) {
            defaults.emplace_back(canonicalCols["display_name"], "");
        }
        if (!hasEmail && canonicalCols.contains("email")) {
            defaults.emplace_back(canonicalCols["email"], "");
        }
        if (!hasPassword && canonicalCols.contains("password")) {
            defaults.emplace_back(canonicalCols["password"], "");
        }
        if (!hasType && canonicalCols.contains("type")) {
            defaults.emplace_back(canonicalCols["type"], "guest");
        }
    }

    std::string colSql;
    for (const auto& c : cols) {
        if (!colSql.empty()) colSql += ",";
        colSql += "\"" + c + "\"";
    }
    for (const auto& [c, _] : defaults) {
        if (!colSql.empty()) colSql += ",";
        colSql += "\"" + c + "\"";
    }

    // Official Waline exports (LeanCloud/MySQL/PG/SQLite) may contain duplicate Counter rows
    // for the same URL; merge them atomically instead of failing UNIQUE constraint on wl_Counter.url.
    std::string conflictSql;
    if (logicalTable == "Counter" && mCounterUrlUnique && hasNonNullUrl) {
        std::string updates;
        for (const auto& c : cols) {
            std::string clow = util::toLower(c);
            if (clow == "url" || clow == "createdat" || clow == "updatedat") continue;
            if (!updates.empty()) updates += ", ";
            updates += "\"" + c + "\" = COALESCE(CAST(" + t + ".\"" + c +
                       "\" AS INTEGER), 0) + COALESCE(CAST(excluded.\"" + c + "\" AS INTEGER), 0)";
        }
        if (canonicalCols.contains("updatedat")) {
            if (!updates.empty()) updates += ", ";
            const std::string& updCol = canonicalCols["updatedat"];
            updates += "\"" + updCol + "\" = excluded.\"" + updCol + "\"";
        }
        if (!updates.empty()) {
            conflictSql = " ON CONFLICT(\"" + canonicalCols["url"] + "\") DO UPDATE SET " + updates;
        }
    }

    std::size_t totalParams = cols.size() + defaults.size();
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        mWriteConn,
        "INSERT INTO " + t + " (" + colSql + ") VALUES (" + makePlaceholders(totalParams) + ")" +
        conflictSql + " RETURNING *"
    );
    int bIdx = 1;
    for (yyjson_val* v : vals) bindJsonVal(sg.stmt, bIdx++, v);
    for (const auto& [_, s] : defaults) bindText(sg.stmt, bIdx++, s);

    if (sqlite3_step(sg.stmt) != SQLITE_ROW) {
        throw std::runtime_error(std::string("Import row failed: ") + sqlite3_errmsg(mWriteConn));
    }
    json::WriteDoc doc;
    doc.setRoot(stmtRowToJson(sg.stmt, doc));
    drainStmt(sg.stmt);
    if (logicalTable == "Counter") mCounterGen.fetch_add(1, std::memory_order_release);
    else mCommentGen.fetch_add(1, std::memory_order_release);
    return doc.dump();
}

std::string SqliteStore::updateRowJson(std::string_view logicalTable, std::string_view objectId, yyjson_val* obj) {
    std::lock_guard lock(mWriteMutex);
    const std::string t = tableName(logicalTable);

    std::unordered_map<std::string, std::string> canonicalCols;
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + t + ");");
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            std::string col = colText(sg.stmt, 1);
            canonicalCols[util::toLower(col)] = std::move(col);
        }
    }

    std::vector<std::string> cols;
    std::vector<yyjson_val*> vals;
    std::unordered_set<std::string> seenLower;
    std::size_t idx = 0, max = 0;
    yyjson_val *key = nullptr, *val = nullptr;
    yyjson_obj_foreach(obj, idx, max, key, val) {
        std::string_view k(yyjson_get_str(key), yyjson_get_len(key));
        std::string low = util::toLower(k);
        if (low == "objectid" || low == "id" || low == "createdat" || low == "updatedat") continue;
        if (seenLower.contains(low)) continue;

        auto it = canonicalCols.find(low);
        if (it == canonicalCols.end()) {
            if (logicalTable == "Counter" && util::isValidCounterType(k)) {
                if (ensureCounterColumn(k)) {
                    canonicalCols[low] = std::string(k);
                    it = canonicalCols.find(low);
                }
            } else if (logicalTable == "Users" &&
                       !isNonOAuthUserMetadataKey(low) &&
                       util::isValidOAuthProviderName(k)) {
                if (ensureUserOAuthColumn(k)) {
                    canonicalCols[low] = std::string(k);
                    it = canonicalCols.find(low);
                }
            }
        }
        if (it == canonicalCols.end()) continue;
        if (yyjson_is_null(val) && isNotNullColumn(logicalTable, low)) continue;

        seenLower.insert(low);
        cols.push_back(it->second);
        vals.push_back(val);
    }

    std::string setSql;
    for (const auto& c : cols) {
        if (!setSql.empty()) setSql += ", ";
        setSql += "\"" + c + "\" = ?";
    }
    if (canonicalCols.contains("updatedat")) {
        if (!setSql.empty()) setSql += ", ";
        setSql += "\"" + canonicalCols["updatedat"] + "\" = ?";
    }
    if (setSql.empty()) {
        return "[]";
    }

    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        mWriteConn,
        "UPDATE " + t + " SET " + setSql + " WHERE CAST(\"id\" AS TEXT) = ? RETURNING *"
    );
    int bIdx = 1;
    for (yyjson_val* v : vals) bindJsonVal(sg.stmt, bIdx++, v);
    if (canonicalCols.contains("updatedat")) {
        bindText(sg.stmt, bIdx++, util::formatIso8601Utc(util::nowEpochMs()));
    }
    bindText(sg.stmt, bIdx++, objectId);

    json::WriteDoc doc;
    yyjson_mut_val* arr = doc.arr();
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(sg.stmt)) == SQLITE_ROW) {
        doc.appendVal(arr, stmtRowToJson(sg.stmt, doc));
    }
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("Update row failed: ") + sqlite3_errmsg(mWriteConn));
    }
    doc.setRoot(arr);
    if (logicalTable == "Counter") mCounterGen.fetch_add(1, std::memory_order_release);
    else mCommentGen.fetch_add(1, std::memory_order_release);
    return doc.dump();
}

void SqliteStore::clearTable(std::string_view logicalTable) {
    std::lock_guard lock(mWriteMutex);
    execSql(mWriteConn, "DELETE FROM " + tableName(logicalTable) + ";");
    if (logicalTable == "Counter") mCounterGen.fetch_add(1, std::memory_order_release);
    else mCommentGen.fetch_add(1, std::memory_order_release);
}

} // namespace xaline::db
