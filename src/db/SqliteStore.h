#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <sqlite3.h>

#include "db/Database.h"
#include "util/StringUtil.h"

namespace xaline::db {

class SqliteStore {
    std::string mDbPath;
    std::string mPrefix;
    int mCacheKb;
    bool mIsMemory = false;

    struct PooledConn {
        struct StmtEntry {
            sqlite3_stmt* stmt = nullptr;
            bool inUse = false;
        };
        sqlite3* db = nullptr;
        std::unordered_map<std::string, StmtEntry, util::TransparentSvHash, std::equal_to<>> stmtCache;
        static constexpr std::size_t kMaxCachedStmts = 64;

        ~PooledConn() { close(); }
        operator sqlite3*() const noexcept { return db; }
        void clearCache();
        void close();
        StmtEntry* acquireStmt(std::string_view sql);
        sqlite3_stmt* prepareTransient(std::string_view sql);
    };

    struct CachedStmt {
        PooledConn::StmtEntry* entry = nullptr;
        sqlite3_stmt* stmt = nullptr;
        bool owned = false;
        CachedStmt(PooledConn& c, std::string_view sql) {
            entry = c.acquireStmt(sql);
            if (entry) {
                stmt = entry->stmt;
                entry->inUse = true;
            } else {
                stmt = c.prepareTransient(sql);
                owned = true;
            }
        }
        ~CachedStmt() noexcept {
            if (stmt) {
                if (owned) {
                    sqlite3_finalize(stmt);
                } else {
                    sqlite3_reset(stmt);
                    sqlite3_clear_bindings(stmt);
                }
            }
            if (entry) entry->inUse = false;
        }
        CachedStmt(const CachedStmt&) = delete;
        CachedStmt& operator=(const CachedStmt&) = delete;
    };

    // Writer connection (serialized via mWriteMutex)
    PooledConn mWriteConn;
    mutable std::mutex mWriteMutex;

    // Pooled read connections for concurrent WAL reads (shares write conn if :memory:)
    // Pre-sized stack array + count gives hot-cache LIFO reuse AND statically-verifiable noexcept ~ReadLease()
    mutable std::mutex mReadPoolMutex;
    std::condition_variable mReadPoolCv;
    std::vector<PooledConn*> mReadPool;
    std::size_t mReadPoolCount = 0;
    std::vector<std::unique_ptr<PooledConn>> mAllReadConns;
    std::atomic<int> mFreeReadConns{0};

    // Cached known column names & lowercase->canonical column maps per table (transparent lookup)
    mutable std::mutex mSchemaMutex;
    std::unordered_set<std::string, util::TransparentSvHash, std::equal_to<>> mCounterCols;
    std::unordered_set<std::string, util::TransparentSvHash, std::equal_to<>> mUserCols;
    std::unordered_map<std::string, std::string, util::TransparentSvHash, std::equal_to<>> mCommentColMap;
    std::unordered_map<std::string, std::string, util::TransparentSvHash, std::equal_to<>> mCounterColMap;
    std::unordered_map<std::string, std::string, util::TransparentSvHash, std::equal_to<>> mUserColMap;
    bool mCounterUrlUnique = false;

    // Monotonic write generation counters for strongly-consistent public GET cache invalidation
    std::atomic<uint64_t> mCommentGen{1};
    std::atomic<uint64_t> mCounterGen{1};

    struct ReadLease {
        SqliteStore* store = nullptr;
        PooledConn* conn = nullptr;
        bool lockedWrite = false;

        explicit ReadLease(SqliteStore* s);
        ~ReadLease() noexcept;
        ReadLease(const ReadLease&) = delete;
        ReadLease& operator=(const ReadLease&) = delete;
    };

    // RAII SQLite write transaction: checks sqlite3_step on BOTH BEGIN IMMEDIATE and COMMIT,
    // and automatically executes ROLLBACK on destruction if not explicitly committed.
    struct WriteTxnGuard {
        PooledConn* conn = nullptr;
        bool active = false;

        explicit WriteTxnGuard(PooledConn& c);
        void commit();
        void rollback() noexcept;
        ~WriteTxnGuard() noexcept;
        WriteTxnGuard(const WriteTxnGuard&) = delete;
        WriteTxnGuard& operator=(const WriteTxnGuard&) = delete;
    };

public:
    SqliteStore(std::string dbPath, std::string tablePrefix = "wl_", int readerCount = 2, int cacheKb = 4096);
    ~SqliteStore();

    SqliteStore(const SqliteStore&) = delete;
    SqliteStore& operator=(const SqliteStore&) = delete;

    void init();
    const std::string& tablePrefix() const noexcept { return mPrefix; }
    uint64_t commentGeneration() const noexcept { return mCommentGen.load(std::memory_order_acquire); }
    uint64_t counterGeneration() const noexcept { return mCounterGen.load(std::memory_order_acquire); }
    // Lock-free hint used by I/O thread to avoid stalling on ReadLease when all readers are busy
    bool hasIdleReadConn() const noexcept {
        return !mIsMemory && mFreeReadConns.load(std::memory_order_acquire) > 0;
    }
    void releaseMemory();

    struct DbHealthInfo {
        bool quickCheckOk = false;
        std::string quickCheckMsg;
        int64_t comments = 0;
        int64_t counters = 0;
        int64_t users = 0;
    };
    DbHealthInfo inspectHealth();

    struct MemoryStats {
        int64_t cacheUsedBytes = 0;
        int64_t lookasideUsedSlots = 0;
        int64_t stmtUsedBytes = 0;
        int64_t cachedStmtCount = 0;
    };
    MemoryStats memoryStats();

    // --- Comments ---
    struct CommentThreadBundle {
        CommentPageResult page;
        std::vector<CommentRow> replies;
        std::vector<UserRow> users;
        std::vector<AuthorCount> authorCounts;
    };

    // Single-snapshot thread fetch: executes counts + roots + replies + users + author levels
    // under ONE ReadLease & ONE WAL read transaction (1 file lock instead of 6!)
    CommentThreadBundle listCommentThreadBundle(
        std::string_view url,
        std::string_view viewerUserId,
        bool isAdmin,
        CommentSort sort,
        int page,
        int pageSize,
        bool needLevels
    );

    CommentPageResult listRootComments(
        std::string_view url,
        std::string_view viewerUserId,
        bool isAdmin,
        CommentSort sort,
        int page,
        int pageSize
    );

    std::vector<CommentRow> listRootCommentsByIds(
        std::string_view url,
        const std::vector<std::string>& ids,
        std::string_view viewerUserId,
        bool isAdmin
    );

    std::vector<CommentRow> listRepliesForRoots(
        std::string_view url,
        const std::vector<std::string>& rootIds,
        std::string_view viewerUserId,
        bool isAdmin
    );

    AnchorPageResult listAnchors(
        std::string_view url,
        std::string_view viewerUserId,
        bool isAdmin,
        int page,
        int pageSize
    );

    std::vector<CommentRow> listRecentComments(int count, std::string_view viewerUserId);

    AdminCommentPageResult listCommentsForAdmin(
        bool filterMine,
        std::string_view ownerUserId,
        std::string_view ownerMail,
        std::string_view status,
        std::string_view keyword,
        int page,
        int pageSize
    );

    int64_t countAllVisibleComments(std::string_view viewerUserId);
    std::vector<int64_t> countCommentsByUrls(const std::vector<std::string>& urls, std::string_view viewerUserId);
    std::vector<AuthorCount> countApprovedByAuthors(
        const std::vector<std::string>& userIds,
        const std::vector<std::string>& mails
    );
    std::vector<AuthorCount> topCommenters(int limit);
    std::optional<CommentRow> findLatestCommentByMail(std::string_view mail);

    std::optional<CommentRow> getCommentById(std::string_view id);
    bool hasDuplicateComment(
        std::string_view url,
        std::string_view userId,
        std::string_view ip,
        std::string_view mail,
        std::string_view nick,
        std::string_view link,
        std::string_view comment,
        std::string_view anchor
    );
    bool hasRecentCommentFromIp(std::string_view ip, std::string_view sinceIso);

    CommentRow addComment(const CommentRow& data);

    struct CommentBatchItem {
        CommentRow row;
        bool skipChecks = false;
        std::string ipQpsSinceIso;
    };
    struct CommentBatchResult {
        enum class Status { Ok, Duplicate, TooFast } status = Status::Ok;
        CommentRow saved;
    };
    std::vector<CommentBatchResult> addCommentsBatch(const std::vector<CommentBatchItem>& items);

    std::optional<CommentRow> updateComment(std::string_view id, const CommentPatch& patch);
    std::optional<CommentRow> adjustCommentLike(std::string_view id, int64_t delta);
    void deleteCommentCascade(std::string_view id);

    std::vector<CommentRow> listRssComments(
        std::string_view path,
        std::string_view email,
        std::string_view userId,
        int limit
    );

    // --- Counters ---
    bool hasCounterColumn(std::string_view col) const;
    std::unordered_map<std::string, std::unordered_map<std::string, int64_t>> getCounters(
        const std::vector<std::string>& paths,
        const std::vector<std::string>& types
    );
    std::optional<int64_t> changeCounter(
        std::string_view path,
        std::string_view type,
        bool increment,
        std::string_view updatedAtIso
    );
    struct CounterOp {
        std::string path;
        std::string type;
        bool increment = true;
        std::string updatedAtIso;
    };
    std::vector<std::optional<int64_t>> changeCountersBatch(const std::vector<CounterOp>& ops);

    // --- Users ---
    std::optional<UserRow> getUserById(std::string_view id, bool excludeInactive = false);
    std::optional<UserRow> getUserByEmail(std::string_view email);
    bool hasActiveUserWithEmail(std::string_view email);
    std::optional<UserRow> getUserByOAuth(std::string_view provider, std::string_view profileId);
    std::vector<UserRow> getUsersByIds(const std::vector<std::string>& ids);
    UserPageResult listUsers(int page, int pageSize);
    std::optional<UserRow> createUserAccount(const UserRow& user, bool replacePending);
    std::optional<UserRow> updateUser(std::string_view id, const UserPatch& patch);
    bool upgradeUserPasswordIfMatch(std::string_view id, std::string_view oldHash, std::string_view newHash);
    void deleteUser(std::string_view id);
    bool emailExistsForOtherUser(std::string_view email, std::string_view excludeUserId);

    // --- Admin Database Export / Import / Update / Clear ---
    struct BulkImportResult {
        int64_t comments = 0;
        int64_t counters = 0;
        int64_t users = 0;
        int64_t relationships = 0;
    };
    std::string exportAllTablesJson(int64_t nowMs);
    std::string importRowJson(std::string_view tableName, yyjson_val* obj);
    std::string importRowsBatchJson(std::string_view tableName, yyjson_val* rowsArr);
    BulkImportResult importBackupJson(yyjson_val* backupRoot);
    std::string updateRowJson(std::string_view tableName, std::string_view objectId, yyjson_val* obj);
    void clearTable(std::string_view tableName);

private:
    std::string tableName(std::string_view logical) const;
    sqlite3* openConnection(bool readOnly);
    void execSql(sqlite3* conn, const std::string& sql);
    void refreshSchemaColumns();
    const std::unordered_map<std::string, std::string, util::TransparentSvHash, std::equal_to<>>&
    canonicalColsForTableLocked(std::string_view logical) const;
    std::optional<std::string> findUserIdByEmailLocked(std::string_view email);
    std::string importRowJsonLocked(
        std::string_view logicalTable,
        yyjson_val* obj,
        bool returnFullRow,
        const std::string& nowIso,
        const std::string* overrideUserId = nullptr,
        bool skipRelFields = false
    );
    std::string updateRowJsonLocked(
        std::string_view logicalTable,
        std::string_view objectId,
        yyjson_val* obj,
        bool returnFullRow,
        const std::string& nowIso
    );
    bool ensureCounterColumn(std::string_view col);
    bool ensureUserOAuthColumn(std::string_view col);
    static CommentRow readCommentRow(sqlite3_stmt* stmt);
    static CommentRow readCommentRowFast(sqlite3_stmt* stmt);
    static UserRow readUserRow(sqlite3_stmt* stmt);
    static yyjson_mut_val* stmtRowToJson(sqlite3_stmt* stmt, json::WriteDoc& doc);
};

} // namespace xaline::db
