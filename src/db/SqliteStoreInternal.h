#pragma once

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include <sqlite3.h>

#include "db/SqliteStore.h"
#include "util/StringUtil.h"

namespace xaline::db::detail {

inline constexpr const char* kCommentSelectCols =
    "\"id\",\"user_id\",\"comment\",\"anchor\",\"insertedAt\",\"ip\",\"link\",\"mail\",\"nick\","
    "\"rid\",\"pid\",\"sticky\",\"status\",\"like\",\"ua\",\"url\",\"createdAt\",\"updatedAt\"";

inline bool isBuiltinCounterCol(std::string_view col) noexcept {
    if (col == "time") return true;
    return col.size() == 9 && col.starts_with("reaction") && col[8] >= '0' && col[8] <= '8';
}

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

inline void stepDoneOrThrow(sqlite3_stmt* stmt, sqlite3* db, const char* context) {
    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_DONE) {
        std::string msg = db ? sqlite3_errmsg(db) : "sqlite error";
        throw std::runtime_error(std::string(context) + ": " + msg + " (rc=" + std::to_string(rc) + ")");
    }
}

constexpr int64_t safePageOffset(int page, int safeLimit) noexcept {
    int64_t p = (page < 1) ? 1 : static_cast<int64_t>(page);
    int64_t lim = (safeLimit < 1) ? 1 : static_cast<int64_t>(safeLimit);
    return (p - 1) * lim;
}

inline sqlite3_stmt* prepareOrThrow(sqlite3* conn, const std::string& sql, bool persistent = false) {
    sqlite3_stmt* stmt = nullptr;
    int rc = persistent
        ? sqlite3_prepare_v3(conn, sql.c_str(), static_cast<int>(sql.size()), SQLITE_PREPARE_PERSISTENT, &stmt, nullptr)
        : sqlite3_prepare_v2(conn, sql.c_str(), static_cast<int>(sql.size()), &stmt, nullptr);
    if (rc != SQLITE_OK) {
        std::string err = sqlite3_errmsg(conn);
        throw std::runtime_error("SQLite prepare error: " + err + " | SQL: " + sql);
    }
    return stmt;
}

inline void bindText(sqlite3_stmt* stmt, int idx, std::string_view v) {
    sqlite3_bind_text(stmt, idx, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
}

inline void bindTextStatic(sqlite3_stmt* stmt, int idx, std::string_view v) {
    sqlite3_bind_text(stmt, idx, v.data(), static_cast<int>(v.size()), SQLITE_STATIC);
}

inline void bindTextOrNull(sqlite3_stmt* stmt, int idx, std::string_view v) {
    if (v.empty()) sqlite3_bind_null(stmt, idx);
    else bindText(stmt, idx, v);
}

inline std::string colText(sqlite3_stmt* stmt, int idx) {
    const unsigned char* p = sqlite3_column_text(stmt, idx);
    if (!p) return {};
    int len = sqlite3_column_bytes(stmt, idx);
    return std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(len));
}

inline int64_t colInt64(sqlite3_stmt* stmt, int idx) {
    return sqlite3_column_int64(stmt, idx);
}

inline bool colBool(sqlite3_stmt* stmt, int idx) {
    int t = sqlite3_column_type(stmt, idx);
    if (t == SQLITE_NULL) return false;
    if (t == SQLITE_INTEGER) return sqlite3_column_int64(stmt, idx) != 0;
    if (t == SQLITE_FLOAT) return sqlite3_column_double(stmt, idx) != 0.0;
    std::string s = colText(stmt, idx);
    return !s.empty() && s != "0" && !util::iequals(s, "false");
}

inline std::string makePlaceholders(std::size_t count) {
    std::string out;
    out.reserve(count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        if (i > 0) out.push_back(',');
        out.push_back('?');
    }
    return out;
}

// Visibility SQL predicate matching @waline/core visibleComments()
inline std::string visibilityClause(std::string_view viewerUserId, bool isAdmin, std::vector<std::string>& binds) {
    if (isAdmin) return "1=1";
    if (!viewerUserId.empty()) {
        binds.emplace_back(viewerUserId);
        return "(COALESCE(status, '') NOT IN ('waiting', 'spam') OR CAST(user_id AS TEXT) = ?)";
    }
    return "COALESCE(status, '') NOT IN ('waiting', 'spam')";
}

inline const std::unordered_set<std::string_view>& coreUserColumns() {
    static const std::unordered_set<std::string_view> kCore = {
        "id", "display_name", "email", "password", "type", "label",
        "2fa", "avatar", "url", "createdAt", "updatedAt"
    };
    return kCore;
}

inline std::string quoteCol(std::string_view col) {
    if (!util::isValidSqlIdentifier(col)) {
        throw std::invalid_argument("Invalid SQL identifier: " + std::string(col));
    }
    return "\"" + std::string(col) + "\"";
}

} // namespace xaline::db::detail
