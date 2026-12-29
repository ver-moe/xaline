#include "db/SqliteStoreInternal.h"

#include <algorithm>
#include <filesystem>
#include <stdexcept>
#include <unordered_map>

#include "util/Log.h"

namespace xaline::db {

using namespace detail;

void SqliteStore::PooledConn::clearCache() {
    for (auto& [_, ent] : stmtCache) {
        if (ent.stmt) sqlite3_finalize(ent.stmt);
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

SqliteStore::PooledConn::StmtEntry* SqliteStore::PooledConn::acquireStmt(std::string_view sql) {
    if (auto it = stmtCache.find(sql); it != stmtCache.end()) {
        if (!it->second.inUse) {
            sqlite3_reset(it->second.stmt);
            return &it->second;
        }
        // Same SQL is already active on this connection; caller falls back to a transient non-cached stmt
        return nullptr;
    }
    if (stmtCache.size() >= kMaxCachedStmts) {
        // Evict only an idle (not currently in-use) cached statement
        for (auto it = stmtCache.begin(); it != stmtCache.end(); ++it) {
            if (!it->second.inUse) {
                if (it->second.stmt) sqlite3_finalize(it->second.stmt);
                stmtCache.erase(it);
                break;
            }
        }
    }
    std::string sqlOwned(sql);
    StmtGuard guard;
    guard.stmt = prepareOrThrow(db, sqlOwned, true);
    auto [it, inserted] = stmtCache.emplace(std::move(sqlOwned), StmtEntry{guard.stmt, false});
    if (inserted) {
        guard.stmt = nullptr; // Ownership transferred to stmtCache
        return &it->second;
    }
    return nullptr;
}

sqlite3_stmt* SqliteStore::PooledConn::prepareTransient(std::string_view sql) {
    return prepareOrThrow(db, std::string(sql), false);
}

SqliteStore::ReadLease::ReadLease(SqliteStore* s) : store(s) {
    if (store->mIsMemory) {
        store->mWriteMutex.lock();
        lockedWrite = true;
        conn = &store->mWriteConn;
        return;
    }
    std::unique_lock lock(store->mReadPoolMutex);
    store->mReadPoolCv.wait(lock, [this] { return store->mReadPoolCount > 0; });
    conn = store->mReadPool[--store->mReadPoolCount];
    store->mReadPool[store->mReadPoolCount] = nullptr;
    store->mFreeReadConns.fetch_sub(1, std::memory_order_acq_rel);
}

SqliteStore::ReadLease::~ReadLease() noexcept {
    if (!store || !conn) return;
    if (lockedWrite) {
        store->mWriteMutex.unlock();
        return;
    }
    {
        std::lock_guard lock(store->mReadPoolMutex);
        store->mReadPool[store->mReadPoolCount++] = conn;
        store->mFreeReadConns.fetch_add(1, std::memory_order_release);
    }
    store->mReadPoolCv.notify_one();
}

SqliteStore::WriteTxnGuard::WriteTxnGuard(PooledConn& c) : conn(&c) {
    CachedStmt beg(*conn, "BEGIN IMMEDIATE;");
    stepDoneOrThrow(beg.stmt, conn->db, "BEGIN IMMEDIATE failed");
    active = true;
}

void SqliteStore::WriteTxnGuard::commit() {
    if (!active || !conn) return;
    CachedStmt com(*conn, "COMMIT;");
    stepDoneOrThrow(com.stmt, conn->db, "COMMIT failed");
    active = false;
}

void SqliteStore::WriteTxnGuard::rollback() noexcept {
    if (!active || !conn) return;
    sqlite3_exec(conn->db, "ROLLBACK;", nullptr, nullptr, nullptr);
    active = false;
}

SqliteStore::WriteTxnGuard::~WriteTxnGuard() noexcept {
    rollback();
}

SqliteStore::SqliteStore(std::string dbPath, std::string tablePrefix, int readerCount, int cacheKb)
    : mDbPath(std::move(dbPath)),
      mPrefix(std::move(tablePrefix)),
      mCacheKb(std::max(256, cacheKb)),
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
        mReadPool.resize(static_cast<std::size_t>(readers), nullptr);
        mAllReadConns.reserve(static_cast<std::size_t>(readers));
        for (int i = 0; i < readers; ++i) {
            auto rc = std::make_unique<PooledConn>();
            rc->db = openConnection(true);
            mReadPool[mReadPoolCount++] = rc.get();
            mAllReadConns.push_back(std::move(rc));
        }
        mFreeReadConns.store(readers, std::memory_order_release);
    }
}

SqliteStore::~SqliteStore() {
    mReadPoolCount = 0;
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
    // Disable SQLite's global MEMSTATUS stats mutex once before first DB open:
    // eliminates ~12% cross-thread RtlEnterCriticalSection contention in sqlite3Malloc!
    static std::once_flag sMemStatusOnce;
    std::call_once(sMemStatusOnce, []() {
        sqlite3_config(SQLITE_CONFIG_MEMSTATUS, 0);
    });

    sqlite3* rawConn = nullptr;
    // Every connection is exclusively leased under mWriteMutex or ReadLease -> NOMUTEX avoids redundant SQLite mutexes
    int flags = SQLITE_OPEN_NOMUTEX |
                (readOnly ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
    int rc = sqlite3_open_v2(mDbPath.c_str(), &rawConn, flags, nullptr);
    auto closeConn = [](sqlite3* p) noexcept {
        if (p) sqlite3_close_v2(p);
    };
    std::unique_ptr<sqlite3, decltype(closeConn)> conn(rawConn, closeConn);
    if (rc != SQLITE_OK) {
        std::string err = conn ? sqlite3_errmsg(conn.get()) : "sqlite3_open_v2 failed";
        throw std::runtime_error("Cannot open SQLite DB '" + mDbPath + "': " + err);
    }
    // Shrink SQLite per-connection lookaside buffer from default 120 KiB (1200x100B) to 16 KiB (32x512B)
    sqlite3_db_config(conn.get(), SQLITE_DBCONFIG_LOOKASIDE, nullptr, 512, 32);
    sqlite3_busy_timeout(conn.get(), 5000);
    if (!mIsMemory) {
        if (!readOnly) {
            execSql(conn.get(), "PRAGMA journal_mode=WAL;");
            execSql(conn.get(), "PRAGMA synchronous=NORMAL;");
            execSql(conn.get(), "PRAGMA wal_autocheckpoint=256;");     // ~1 MiB WAL cap: halves slow-SSD checkpoint tail latency & page cache
            execSql(conn.get(), "PRAGMA journal_size_limit=2097152;"); // <= 2 MiB on-disk WAL retention
        } else {
            execSql(conn.get(), "PRAGMA query_only=ON;");
        }
        execSql(conn.get(), "PRAGMA temp_store=MEMORY;");
        execSql(conn.get(), "PRAGMA cache_size=-" + std::to_string(mCacheKb) + ";");
        execSql(conn.get(), "PRAGMA mmap_size=0;"); // Keep RSS tightly bounded on small VPSes
    }
    return conn.release();
}

void SqliteStore::releaseMemory() {
    {
        std::lock_guard lock(mWriteMutex);
        if (mWriteConn.db) {
            if (!mIsMemory) {
                sqlite3_wal_checkpoint_v2(mWriteConn.db, nullptr, SQLITE_CHECKPOINT_PASSIVE, nullptr, nullptr);
            }
            sqlite3_db_release_memory(mWriteConn.db);
            sqlite3_exec(mWriteConn.db, "PRAGMA shrink_memory;", nullptr, nullptr, nullptr);
        }
    }
    if (!mIsMemory) {
        std::lock_guard lock(mReadPoolMutex);
        for (std::size_t i = 0; i < mReadPoolCount; ++i) {
            PooledConn* rc = mReadPool[i];
            if (rc && rc->db) {
                sqlite3_db_release_memory(rc->db);
                sqlite3_exec(rc->db, "PRAGMA shrink_memory;", nullptr, nullptr, nullptr);
            }
        }
    }
}

SqliteStore::DbHealthInfo SqliteStore::inspectHealth() {
    ReadLease lease(this);
    DbHealthInfo info{};
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(lease.conn->db, "PRAGMA quick_check(1);");
        if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            info.quickCheckMsg = colText(sg.stmt, 0);
            info.quickCheckOk = (info.quickCheckMsg == "ok");
        }
    }
    auto countTable = [&](std::string_view logical) -> int64_t {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(lease.conn->db, "SELECT COUNT(*) FROM " + tableName(logical));
        return (sqlite3_step(sg.stmt) == SQLITE_ROW) ? colInt64(sg.stmt, 0) : 0;
    };
    info.comments = countTable("Comment");
    info.counters = countTable("Counter");
    info.users = countTable("Users");
    return info;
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

    // Performance indexes (kept lean to minimize write amplification on slow SSDs)
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_url_rid_status\" ON " + tComment + " (\"url\", \"rid\", \"status\");");
    execSql(mWriteConn,
        "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_roots_desc\" ON " + tComment +
        " (\"url\", "
        "(CASE WHEN LOWER(COALESCE(CAST(\"sticky\" AS TEXT), '')) IN ('1', 'true') "
        "OR CAST(COALESCE(\"sticky\", 0) AS INTEGER) != 0 THEN 1 ELSE 0 END) DESC, "
        "\"insertedAt\" DESC, \"id\" DESC) WHERE (\"rid\" IS NULL OR \"rid\" = '' OR \"rid\" = 0);"
    );
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_insertedAt\" ON " + tComment + " (\"insertedAt\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_ip_insertedAt\" ON " + tComment + " (\"ip\", \"insertedAt\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_mail_lower\" ON " + tComment + " (LOWER(TRIM(COALESCE(\"mail\", ''))));");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_url_mail\" ON " + tComment + " (\"url\", \"mail\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_url_uid\" ON " + tComment + " (\"url\", \"user_id\");");
    execSql(mWriteConn, "CREATE INDEX IF NOT EXISTS \"idx_" + mPrefix + "comment_user_id_status\" ON " + tComment + " (\"user_id\", \"status\");");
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
    mCommentColMap.clear();
    mCounterColMap.clear();
    mUserColMap.clear();

    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + tableName("Comment") + ");");
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            std::string col = colText(sg.stmt, 1);
            mCommentColMap[util::toLower(col)] = std::move(col);
        }
    }
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + tableName("Counter") + ");");
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            std::string col = colText(sg.stmt, 1);
            mCounterCols.insert(col);
            mCounterColMap[util::toLower(col)] = std::move(col);
        }
    }
    {
        StmtGuard sg;
        sg.stmt = prepareOrThrow(mWriteConn, "PRAGMA table_info(" + tableName("Users") + ");");
        while (sqlite3_step(sg.stmt) == SQLITE_ROW) {
            std::string col = colText(sg.stmt, 1);
            mUserCols.insert(col);
            mUserColMap[util::toLower(col)] = std::move(col);
        }
    }
}

const std::unordered_map<std::string, std::string, util::TransparentSvHash, std::equal_to<>>&
SqliteStore::canonicalColsForTableLocked(
    std::string_view logical
) const {
    if (logical == "Comment") return mCommentColMap;
    if (logical == "Counter") return mCounterColMap;
    if (logical == "Users") return mUserColMap;
    throw std::invalid_argument("Unsupported table: " + std::string(logical));
}

bool SqliteStore::hasCounterColumn(std::string_view col) const {
    if (col.empty()) return false;
    if (isBuiltinCounterCol(col)) return true;
    std::lock_guard slock(mSchemaMutex);
    for (const auto& existing : mCounterCols) {
        if (util::iequals(existing, col)) return true;
    }
    return false;
}

bool SqliteStore::ensureCounterColumn(std::string_view col) {
    if (isBuiltinCounterCol(col)) return true;
    if (!util::isValidCounterType(col)) {
        throw std::invalid_argument("Invalid counter column: " + std::string(col));
    }
    {
        std::lock_guard slock(mSchemaMutex);
        for (const auto& existing : mCounterCols) {
            if (util::iequals(existing, col)) return true;
        }
        // Bound table width strictly to prevent SQLITE_MAX_COLUMN exhaustion DoS
        if (mCounterCols.size() >= 64) {
            throw std::runtime_error("Counter column limit reached");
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

CommentRow SqliteStore::readCommentRowFast(sqlite3_stmt* stmt) {
    // Fixed column order matching kCommentSelectCols (zero sqlite3_column_name calls!)
    CommentRow r;
    r.objectId   = colText(stmt, 0);
    r.userId     = colText(stmt, 1);
    r.comment    = colText(stmt, 2);
    r.anchor     = colText(stmt, 3);
    r.insertedAt = colText(stmt, 4);
    r.ip         = colText(stmt, 5);
    r.link       = colText(stmt, 6);
    r.mail       = colText(stmt, 7);
    r.nick       = colText(stmt, 8);
    r.rid        = colText(stmt, 9);
    r.pid        = colText(stmt, 10);
    r.sticky     = colBool(stmt, 11);
    r.status     = colText(stmt, 12);
    r.like       = colInt64(stmt, 13);
    r.ua         = colText(stmt, 14);
    r.url        = colText(stmt, 15);
    r.createdAt  = colText(stmt, 16);
    r.updatedAt  = colText(stmt, 17);
    return r;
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
        if (sqlite3_column_type(stmt, i) == SQLITE_NULL) continue;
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

SqliteStore::MemoryStats SqliteStore::memoryStats() {
    MemoryStats stats{};
    auto accumConn = [&](PooledConn* c) {
        if (!c || !c->db) return;
        int cur = 0, hi = 0;
        if (sqlite3_db_status(c->db, SQLITE_DBSTATUS_CACHE_USED, &cur, &hi, 0) == SQLITE_OK) {
            stats.cacheUsedBytes += cur;
        }
        if (sqlite3_db_status(c->db, SQLITE_DBSTATUS_LOOKASIDE_USED, &cur, &hi, 0) == SQLITE_OK) {
            stats.lookasideUsedSlots += cur;
        }
        if (sqlite3_db_status(c->db, SQLITE_DBSTATUS_STMT_USED, &cur, &hi, 0) == SQLITE_OK) {
            stats.stmtUsedBytes += cur;
        }
        stats.cachedStmtCount += static_cast<int64_t>(c->stmtCache.size());
    };
    {
        std::lock_guard lock(mWriteMutex);
        accumConn(&mWriteConn);
    }
    if (!mIsMemory) {
        std::lock_guard lock(mReadPoolMutex);
        for (std::size_t i = 0; i < mReadPoolCount; ++i) {
            accumConn(mReadPool[i]);
        }
    }
    return stats;
}

} // namespace xaline::db
