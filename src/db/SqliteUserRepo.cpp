#include "db/SqliteStoreInternal.h"

#include <algorithm>
#include <stdexcept>

namespace xaline::db {

using namespace detail;

// ============================================================================
// User Queries
// ============================================================================

std::optional<UserRow> SqliteStore::getUserById(std::string_view id, bool excludeInactive) {
    if (id.empty()) return std::nullopt;
    ReadLease lease(this);
    bool isNum = util::isDigitsOnly(id);
    std::optional<int64_t> numVal = isNum ? util::parseInt64(id) : std::nullopt;
    std::string sql = "SELECT * FROM " + tableName("Users") +
        (numVal ? " WHERE \"id\" = ?" : " WHERE CAST(\"id\" AS TEXT) = ?");
    if (excludeInactive) sql += " AND \"type\" != 'banned' AND \"type\" NOT LIKE 'verify:%'";
    sql += " LIMIT 1";
    CachedStmt sg(*lease.conn, sql);
    if (numVal) sqlite3_bind_int64(sg.stmt, 1, *numVal);
    else bindText(sg.stmt, 1, id);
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

bool SqliteStore::hasActiveUserWithEmail(std::string_view email) {
    email = util::trimView(email);
    if (email.empty()) return false;
    ReadLease lease(this);
    CachedStmt sg(
        *lease.conn,
        "SELECT 1 FROM " + tableName("Users") +
        " WHERE LOWER(\"email\") = LOWER(?) AND \"type\" != 'banned' AND \"type\" NOT LIKE 'verify:%' LIMIT 1"
    );
    bindText(sg.stmt, 1, email);
    bool found = (sqlite3_step(sg.stmt) == SQLITE_ROW);
    drainStmt(sg.stmt);
    return found;
}

std::optional<UserRow> SqliteStore::getUserByOAuth(std::string_view provider, std::string_view profileId) {
    if (!util::isValidOAuthProviderName(provider) || profileId.empty()) return std::nullopt;
    {
        std::lock_guard slock(mSchemaMutex);
        if (!mUserCols.contains(provider)) return std::nullopt;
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
    std::vector<int64_t> numIds;
    numIds.reserve(ids.size());
    bool allNum = true;
    for (const auto& s : ids) {
        if (util::isDigitsOnly(s)) {
            if (auto n = util::parseInt64(s)) {
                numIds.push_back(*n);
                continue;
            }
        }
        allNum = false;
        break;
    }
    CachedStmt sg(
        *lease.conn,
        "SELECT * FROM " + tableName("Users") +
        (allNum ? " WHERE \"id\" IN (" : " WHERE CAST(\"id\" AS TEXT) IN (") +
        makePlaceholders(ids.size()) + ")"
    );
    int idx = 1;
    if (allNum) {
        for (int64_t num : numIds) sqlite3_bind_int64(sg.stmt, idx++, num);
    } else {
        for (const auto& id : ids) bindText(sg.stmt, idx++, id);
    }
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
    int safeLimit = std::clamp(pageSize, 1, 100);
    int64_t offset = safePageOffset(page, safeLimit);
    StmtGuard sg;
    sg.stmt = prepareOrThrow(
        lease.conn->db,
        "SELECT * FROM " + t + " ORDER BY \"createdAt\" DESC, \"id\" DESC LIMIT ? OFFSET ?"
    );
    sqlite3_bind_int(sg.stmt, 1, safeLimit);
    sqlite3_bind_int64(sg.stmt, 2, offset);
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

    WriteTxnGuard txn(mWriteConn);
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
            txn.rollback();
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
        txn.commit();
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
    txn.commit();
    mCommentGen.fetch_add(1, std::memory_order_release);
    return out;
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

    WriteTxnGuard txn(mWriteConn);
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
        txn.rollback();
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
        txn.rollback();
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
            stepDoneOrThrow(updByUid.stmt, mWriteConn, "Failed to sync user comments by user_id");
        }

        // 2) For site administrator accounts only: sync unlinked/orphaned approved comments matching
        //    the administrator's previous non-empty email (e.g. pre-login or migrated legacy comments).
        //    Restricting unlinked-mail sync to administrators prevents a non-admin guest from hijacking
        //    another person's anonymous comments via a two-step email swap!
        std::string_view oldEmailTrimmed = util::trimView(oldUser->email);
        bool isAdminAccount = (oldUser->type == "administrator");
        bool profileChanged =
            (patch.email && oldUser->email != *patch.email) ||
            (patch.displayName && oldUser->displayName != *patch.displayName) ||
            (patch.url && oldUser->url != *patch.url);
        if (isAdminAccount && !oldEmailTrimmed.empty() && profileChanged) {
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
            stepDoneOrThrow(updByMail.stmt, mWriteConn, "Failed to sync legacy admin comments by mail");
        }
    }

    txn.commit();
    mCommentGen.fetch_add(1, std::memory_order_release);
    return updatedUser;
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
    stepDoneOrThrow(sg.stmt, mWriteConn, "Failed to upgrade password hash");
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
    stepDoneOrThrow(sg.stmt, mWriteConn, "Failed to delete user");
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

} // namespace xaline::db
