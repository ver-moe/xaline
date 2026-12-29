#include "db/SqliteStoreInternal.h"

#include <stdexcept>
#include <unordered_map>

namespace xaline::db {

using namespace detail;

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
        WriteTxnGuard txn(mWriteConn);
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
            txn.commit();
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
            stepDoneOrThrow(ins.stmt, mWriteConn, "Failed to insert counter row");
        }
        txn.commit();
        mCounterGen.fetch_add(1, std::memory_order_release);
        return 1;
    } else {
        CachedStmt sg(
            mWriteConn,
            "UPDATE " + t + " SET " + col + " = MAX(COALESCE(" + col + ", 0) - 1, 0), \"updatedAt\" = ? "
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

    WriteTxnGuard txn(mWriteConn);
    std::string sqlBuf;
    sqlBuf.reserve(256);
    for (std::size_t i = 0; i < ops.size(); ++i) {
        const auto& op = ops[i];
        const std::string col = quoteCol(op.type);
        const std::string& ts = op.updatedAtIso.empty() ? defaultTs : op.updatedAtIso;

        if (op.increment) {
            if (mCounterUrlUnique) {
                sqlBuf.clear();
                sqlBuf.append("INSERT INTO ").append(t).append(" (\"url\", ").append(col)
                      .append(", \"createdAt\", \"updatedAt\") VALUES (?, 1, ?, ?) ON CONFLICT(\"url\") DO UPDATE SET ")
                      .append(col).append(" = COALESCE(").append(col)
                      .append(", 0) + 1, \"updatedAt\" = excluded.\"updatedAt\" RETURNING ").append(col);
                CachedStmt sg(mWriteConn, sqlBuf);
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
                    sqlBuf.clear();
                    sqlBuf.append("UPDATE ").append(t).append(" SET ").append(col)
                          .append(" = COALESCE(").append(col)
                          .append(", 0) + 1, \"updatedAt\" = ? WHERE \"url\" = ? RETURNING ").append(col);
                    CachedStmt upd(mWriteConn, sqlBuf);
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
                    sqlBuf.clear();
                    sqlBuf.append("INSERT INTO ").append(t).append(" (\"url\", ").append(col)
                          .append(", \"createdAt\", \"updatedAt\") VALUES (?, 1, ?, ?)");
                    CachedStmt ins(mWriteConn, sqlBuf);
                    bindText(ins.stmt, 1, op.path);
                    bindText(ins.stmt, 2, ts);
                    bindText(ins.stmt, 3, ts);
                    stepDoneOrThrow(ins.stmt, mWriteConn, "Failed to insert counter row");
                    results[i] = 1;
                }
            }
        } else {
            sqlBuf.clear();
            sqlBuf.append("UPDATE ").append(t).append(" SET ").append(col)
                  .append(" = MAX(COALESCE(").append(col)
                  .append(", 0) - 1, 0), \"updatedAt\" = ? WHERE \"url\" = ? RETURNING ").append(col);
            CachedStmt sg(mWriteConn, sqlBuf);
            bindText(sg.stmt, 1, ts);
            bindText(sg.stmt, 2, op.path);
            if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
                results[i] = colInt64(sg.stmt, 0);
                drainStmt(sg.stmt);
            }
        }
    }
    txn.commit();

    mCounterGen.fetch_add(1, std::memory_order_release);
    return results;
}

} // namespace xaline::db
