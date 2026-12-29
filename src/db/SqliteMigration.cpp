#include "db/SqliteStoreInternal.h"

#include <algorithm>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace xaline::db {

using namespace detail;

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

static std::string jsonValToIdStr(yyjson_val* v) {
    if (!v || yyjson_is_null(v)) return {};
    if (yyjson_is_str(v)) return std::string(yyjson_get_str(v), yyjson_get_len(v));
    if (yyjson_is_sint(v)) return std::to_string(yyjson_get_sint(v));
    if (yyjson_is_uint(v)) return std::to_string(yyjson_get_uint(v));
    return {};
}

static std::string extractObjectIdStr(yyjson_val* obj) {
    if (!obj || !yyjson_is_obj(obj)) return {};
    if (yyjson_val* v = yyjson_obj_get(obj, "objectId")) {
        std::string s = jsonValToIdStr(v);
        if (!s.empty()) return s;
    }
    if (yyjson_val* v = yyjson_obj_get(obj, "objectid")) {
        std::string s = jsonValToIdStr(v);
        if (!s.empty()) return s;
    }
    if (yyjson_val* v = yyjson_obj_get(obj, "id")) {
        std::string s = jsonValToIdStr(v);
        if (!s.empty()) return s;
    }
    return {};
}

static std::string extractFieldCI(yyjson_val* obj, std::string_view lowerKey) {
    if (!obj || !yyjson_is_obj(obj)) return {};
    if (yyjson_val* direct = yyjson_obj_getn(obj, lowerKey.data(), lowerKey.size())) {
        return jsonValToIdStr(direct);
    }
    std::size_t idx = 0, max = 0;
    yyjson_val *key = nullptr, *val = nullptr;
    yyjson_obj_foreach(obj, idx, max, key, val) {
        std::string_view k(yyjson_get_str(key), yyjson_get_len(key));
        if (util::iequals(k, lowerKey)) {
            return jsonValToIdStr(val);
        }
    }
    return {};
}

std::optional<std::string> SqliteStore::findUserIdByEmailLocked(std::string_view email) {
    email = util::trimView(email);
    if (email.empty()) return std::nullopt;
    CachedStmt sg(
        mWriteConn,
        "SELECT \"id\" FROM " + tableName("Users") + " WHERE LOWER(\"email\") = LOWER(?) LIMIT 1"
    );
    bindText(sg.stmt, 1, email);
    if (sqlite3_step(sg.stmt) == SQLITE_ROW) {
        std::string id = colText(sg.stmt, 0);
        drainStmt(sg.stmt);
        return id;
    }
    return std::nullopt;
}

std::string SqliteStore::importRowJsonLocked(
    std::string_view logicalTable,
    yyjson_val* obj,
    bool returnFullRow,
    const std::string& nowIso,
    const std::string* overrideUserId,
    bool skipRelFields
) {
    const std::string t = tableName(logicalTable);
    const auto* canonicalCols = &canonicalColsForTableLocked(logicalTable);

    struct ColBind {
        std::string col;
        yyjson_val* jsonVal = nullptr;
        std::string textVal;
        bool isJson = true;
    };

    std::vector<ColBind> entries;
    entries.reserve(20);
    std::unordered_set<std::string> seenLower;
    seenLower.reserve(24);
    bool hasCreated = false, hasUpdated = false, hasStatus = false;
    bool hasDisplayName = false, hasEmail = false, hasPassword = false, hasType = false;
    bool hasNonNullUrl = false;

    std::size_t idx = 0, max = 0;
    yyjson_val *key = nullptr, *val = nullptr;
    yyjson_obj_foreach(obj, idx, max, key, val) {
        std::string_view k(yyjson_get_str(key), yyjson_get_len(key));
        std::string low = util::toLower(k);
        if (low == "objectid" || low == "id") continue;
        if (skipRelFields && (low == "rid" || low == "pid" || low == "user_id")) continue;
        if (seenLower.contains(low)) continue;

        auto it = canonicalCols->find(low);
        if (it == canonicalCols->end()) {
            if (logicalTable == "Counter" && util::isValidCounterType(k)) {
                if (ensureCounterColumn(k)) {
                    canonicalCols = &canonicalColsForTableLocked(logicalTable);
                    it = canonicalCols->find(low);
                }
            } else if (logicalTable == "Users" &&
                       !isNonOAuthUserMetadataKey(low) &&
                       util::isValidOAuthProviderName(k)) {
                if (ensureUserOAuthColumn(k)) {
                    canonicalCols = &canonicalColsForTableLocked(logicalTable);
                    it = canonicalCols->find(low);
                }
            }
        }
        if (it == canonicalCols->end()) continue;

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

        entries.push_back({it->second, val, {}, true});
    }

    if (overrideUserId && !overrideUserId->empty()) {
        if (auto it = canonicalCols->find("user_id"); it != canonicalCols->end() && !seenLower.contains("user_id")) {
            entries.push_back({it->second, nullptr, *overrideUserId, false});
        }
    }

    auto addDefault = [&](const char* lowKey, const std::string& valStr) {
        if (auto it = canonicalCols->find(lowKey); it != canonicalCols->end()) {
            entries.push_back({it->second, nullptr, valStr, false});
        }
    };
    if (!hasCreated) addDefault("createdat", nowIso);
    if (!hasUpdated) addDefault("updatedat", nowIso);
    if (logicalTable == "Comment" && !hasStatus) addDefault("status", "approved");
    if (logicalTable == "Users") {
        if (!hasDisplayName) addDefault("display_name", "");
        if (!hasEmail) addDefault("email", "");
        if (!hasPassword) addDefault("password", "");
        if (!hasType) addDefault("type", "guest");
    }

    if (entries.empty()) {
        throw std::runtime_error("No importable columns provided");
    }

    // Sort columns deterministically so CachedStmt achieves ~100% hit rate regardless of JSON key ordering
    std::sort(entries.begin(), entries.end(), [](const ColBind& a, const ColBind& b) {
        return a.col < b.col;
    });

    std::string colSql;
    colSql.reserve(entries.size() * 14);
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) colSql.push_back(',');
        colSql.push_back('"');
        colSql += entries[i].col;
        colSql.push_back('"');
    }

    // Official Waline exports (LeanCloud/MySQL/PG/SQLite) may contain duplicate Counter rows
    // for the same URL; merge them atomically instead of failing UNIQUE constraint on wl_Counter.url.
    std::string conflictSql;
    if (logicalTable == "Counter" && mCounterUrlUnique && hasNonNullUrl) {
        std::string updates;
        updates.reserve(entries.size() * 64);
        for (const auto& e : entries) {
            if (!e.isJson) continue;
            std::string clow = util::toLower(e.col);
            if (clow == "url" || clow == "createdat" || clow == "updatedat") continue;
            if (!updates.empty()) updates.append(", ");
            updates.push_back('"');
            updates.append(e.col);
            updates.append("\" = COALESCE(CAST(").append(t).append(".\"").append(e.col)
                   .append("\" AS INTEGER), 0) + COALESCE(CAST(excluded.\"").append(e.col)
                   .append("\" AS INTEGER), 0)");
        }
        if (auto itUpd = canonicalCols->find("updatedat"); itUpd != canonicalCols->end()) {
            if (!updates.empty()) updates.append(", ");
            updates.push_back('"');
            updates.append(itUpd->second);
            updates.append("\" = excluded.\"").append(itUpd->second).push_back('"');
        }
        if (!updates.empty()) {
            if (auto itUrl = canonicalCols->find("url"); itUrl != canonicalCols->end()) {
                conflictSql.append(" ON CONFLICT(\"").append(itUrl->second)
                           .append("\") DO UPDATE SET ").append(updates);
            }
        }
    }

    std::string sql = "INSERT INTO " + t + " (" + colSql + ") VALUES (" +
                      makePlaceholders(entries.size()) + ")" + conflictSql +
                      (returnFullRow ? " RETURNING *" : "");

    CachedStmt sg(mWriteConn, sql);
    int bIdx = 1;
    for (const auto& e : entries) {
        if (e.isJson) bindJsonVal(sg.stmt, bIdx++, e.jsonVal);
        else bindText(sg.stmt, bIdx++, e.textVal);
    }

    if (returnFullRow) {
        if (sqlite3_step(sg.stmt) != SQLITE_ROW) {
            sqlite3_clear_bindings(sg.stmt);
            throw std::runtime_error(std::string("Import row failed: ") + sqlite3_errmsg(mWriteConn));
        }
        json::WriteDoc doc;
        doc.setRoot(stmtRowToJson(sg.stmt, doc));
        drainStmt(sg.stmt);
        sqlite3_clear_bindings(sg.stmt);
        return doc.dump();
    }

    int rc = sqlite3_step(sg.stmt);
    sqlite3_clear_bindings(sg.stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("Import row failed: ") + sqlite3_errmsg(mWriteConn));
    }
    return std::to_string(sqlite3_last_insert_rowid(mWriteConn));
}

std::string SqliteStore::updateRowJsonLocked(
    std::string_view logicalTable,
    std::string_view objectId,
    yyjson_val* obj,
    bool returnFullRow,
    const std::string& nowIso
) {
    const std::string t = tableName(logicalTable);
    const auto* canonicalCols = &canonicalColsForTableLocked(logicalTable);

    struct ColVal {
        std::string col;
        yyjson_val* val = nullptr;
    };
    std::vector<ColVal> entries;
    entries.reserve(16);
    std::unordered_set<std::string> seenLower;
    seenLower.reserve(24);

    std::size_t idx = 0, max = 0;
    yyjson_val *key = nullptr, *val = nullptr;
    yyjson_obj_foreach(obj, idx, max, key, val) {
        std::string_view k(yyjson_get_str(key), yyjson_get_len(key));
        std::string low = util::toLower(k);
        if (low == "objectid" || low == "id" || low == "createdat" || low == "updatedat") continue;
        if (seenLower.contains(low)) continue;

        auto it = canonicalCols->find(low);
        if (it == canonicalCols->end()) {
            if (logicalTable == "Counter" && util::isValidCounterType(k)) {
                if (ensureCounterColumn(k)) {
                    canonicalCols = &canonicalColsForTableLocked(logicalTable);
                    it = canonicalCols->find(low);
                }
            } else if (logicalTable == "Users" &&
                       !isNonOAuthUserMetadataKey(low) &&
                       util::isValidOAuthProviderName(k)) {
                if (ensureUserOAuthColumn(k)) {
                    canonicalCols = &canonicalColsForTableLocked(logicalTable);
                    it = canonicalCols->find(low);
                }
            }
        }
        if (it == canonicalCols->end()) continue;
        if (yyjson_is_null(val) && isNotNullColumn(logicalTable, low)) continue;

        seenLower.insert(low);
        entries.push_back({it->second, val});
    }

    std::sort(entries.begin(), entries.end(), [](const ColVal& a, const ColVal& b) {
        return a.col < b.col;
    });

    std::string setSql;
    setSql.reserve(entries.size() * 18 + 24);
    for (const auto& e : entries) {
        if (!setSql.empty()) setSql += ", ";
        setSql.push_back('"');
        setSql += e.col;
        setSql += "\" = ?";
    }
    auto itUpd = canonicalCols->find("updatedat");
    const bool hasUpdCol = (itUpd != canonicalCols->end());
    if (hasUpdCol) {
        if (!setSql.empty()) setSql += ", ";
        setSql += "\"" + itUpd->second + "\" = ?";
    }
    if (setSql.empty()) {
        return "[]";
    }

    // Use O(log N) INTEGER PRIMARY KEY lookup instead of O(N) full table scan on numeric IDs!
    const bool isNum = util::isDigitsOnly(objectId);
    const std::optional<int64_t> numId = isNum ? util::parseInt64(objectId) : std::nullopt;
    std::string sql = "UPDATE " + t + " SET " + setSql +
                      (numId ? " WHERE \"id\" = ?" : " WHERE CAST(\"id\" AS TEXT) = ?") +
                      (returnFullRow ? " RETURNING *" : "");

    CachedStmt sg(mWriteConn, sql);
    int bIdx = 1;
    for (const auto& e : entries) bindJsonVal(sg.stmt, bIdx++, e.val);
    if (hasUpdCol) bindText(sg.stmt, bIdx++, nowIso);
    if (numId) sqlite3_bind_int64(sg.stmt, bIdx++, *numId);
    else bindText(sg.stmt, bIdx++, objectId);

    if (!returnFullRow) {
        int rc = sqlite3_step(sg.stmt);
        sqlite3_clear_bindings(sg.stmt);
        if (rc != SQLITE_DONE) {
            throw std::runtime_error(std::string("Update row failed: ") + sqlite3_errmsg(mWriteConn));
        }
        return "[]";
    }

    json::WriteDoc doc;
    yyjson_mut_val* arr = doc.arr();
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(sg.stmt)) == SQLITE_ROW) {
        doc.appendVal(arr, stmtRowToJson(sg.stmt, doc));
    }
    sqlite3_clear_bindings(sg.stmt);
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("Update row failed: ") + sqlite3_errmsg(mWriteConn));
    }
    doc.setRoot(arr);
    return doc.dump();
}

std::string SqliteStore::importRowJson(std::string_view logicalTable, yyjson_val* obj) {
    std::lock_guard lock(mWriteMutex);
    std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
    std::string out = importRowJsonLocked(logicalTable, obj, true, nowIso);
    if (logicalTable == "Counter") mCounterGen.fetch_add(1, std::memory_order_release);
    else mCommentGen.fetch_add(1, std::memory_order_release);
    return out;
}

std::string SqliteStore::importRowsBatchJson(std::string_view logicalTable, yyjson_val* rowsArr) {
    if (!rowsArr || !yyjson_is_arr(rowsArr)) {
        throw std::invalid_argument("Expected JSON array for batch import");
    }
    std::lock_guard lock(mWriteMutex);
    std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());

    std::string out;
    out.reserve(yyjson_arr_size(rowsArr) * 160 + 4);
    out.push_back('[');

    try {
        WriteTxnGuard txn(mWriteConn);
        bool first = true;
        std::size_t idx = 0, max = 0;
        yyjson_val* row = nullptr;
        yyjson_arr_foreach(rowsArr, idx, max, row) {
            if (!yyjson_is_obj(row)) continue;
            if (!first) out.push_back(',');
            first = false;
            out += importRowJsonLocked(logicalTable, row, true, nowIso);
        }
        txn.commit();
    } catch (...) {
        mWriteConn.clearCache();
        refreshSchemaColumns();
        throw;
    }

    out.push_back(']');
    if (logicalTable == "Counter") mCounterGen.fetch_add(1, std::memory_order_release);
    else mCommentGen.fetch_add(1, std::memory_order_release);
    return out;
}

SqliteStore::BulkImportResult SqliteStore::importBackupJson(yyjson_val* backupRoot) {
    if (!backupRoot || !yyjson_is_obj(backupRoot)) {
        throw std::invalid_argument("Backup payload must be a JSON object");
    }
    auto typeOpt = json::asString(yyjson_obj_get(backupRoot, "type"));
    if (!typeOpt || *typeOpt != "waline") {
        throw std::invalid_argument("Unsupported backup format (expected type='waline')");
    }
    yyjson_val* tablesArr = yyjson_obj_get(backupRoot, "tables");
    yyjson_val* dataObj = yyjson_obj_get(backupRoot, "data");
    if (!tablesArr || !yyjson_is_arr(tablesArr) || !dataObj || !yyjson_is_obj(dataObj)) {
        throw std::invalid_argument("Backup payload missing 'tables' array or 'data' object");
    }

    bool hasComment = false;
    bool hasCounter = false;
    bool hasUsers = false;
    {
        std::size_t idx = 0, max = 0;
        yyjson_val* tv = nullptr;
        yyjson_arr_foreach(tablesArr, idx, max, tv) {
            auto tname = json::asString(tv);
            if (!tname) continue;
            if (*tname == "Comment") hasComment = true;
            else if (*tname == "Counter") hasCounter = true;
            else if (*tname == "Users") hasUsers = true;
        }
    }

    BulkImportResult res{};
    std::lock_guard lock(mWriteMutex);
    const std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());

    try {
        WriteTxnGuard txn(mWriteConn);
        // Clear non-Users tables included in the backup (exact match to @waline/admin)
        if (hasComment) execSql(mWriteConn, "DELETE FROM " + tableName("Comment") + ";");
        if (hasCounter) execSql(mWriteConn, "DELETE FROM " + tableName("Counter") + ";");

        std::unordered_map<std::string, std::string> userIdMap;
        std::unordered_map<std::string, std::string> commentIdMap;

        // 1. Import Users first so Comment Pass 1 can bind mapped user_id directly on INSERT!
        if (hasUsers) {
            yyjson_val* uArr = yyjson_obj_get(dataObj, "Users");
            if (uArr && yyjson_is_arr(uArr)) {
                userIdMap.reserve(yyjson_arr_size(uArr));
                std::size_t idx = 0, max = 0;
                yyjson_val* row = nullptr;
                yyjson_arr_foreach(uArr, idx, max, row) {
                    if (!yyjson_is_obj(row)) continue;
                    std::string oldId = extractObjectIdStr(row);
                    std::string email = extractFieldCI(row, "email");
                    std::optional<std::string> existingId;
                    if (!email.empty()) {
                        existingId = findUserIdByEmailLocked(email);
                    }
                    if (existingId && !existingId->empty()) {
                        updateRowJsonLocked("Users", *existingId, row, false, nowIso);
                        if (!oldId.empty()) userIdMap[oldId] = *existingId;
                    } else {
                        std::string newId = importRowJsonLocked("Users", row, false, nowIso);
                        if (!oldId.empty()) userIdMap[oldId] = std::move(newId);
                    }
                    ++res.users;
                }
            }
        }

        // 2. Import Counter rows (preserving ON CONFLICT(url) additive merge)
        if (hasCounter) {
            yyjson_val* cntArr = yyjson_obj_get(dataObj, "Counter");
            if (cntArr && yyjson_is_arr(cntArr)) {
                std::size_t idx = 0, max = 0;
                yyjson_val* row = nullptr;
                yyjson_arr_foreach(cntArr, idx, max, row) {
                    if (!yyjson_is_obj(row)) continue;
                    importRowJsonLocked("Counter", row, false, nowIso);
                    ++res.counters;
                }
            }
        }

        // 3. Import Comment rows: Pass 1 inserts with remapped user_id; Pass 2 restores pid/rid via PK index
        if (hasComment) {
            yyjson_val* cArr = yyjson_obj_get(dataObj, "Comment");
            if (cArr && yyjson_is_arr(cArr)) {
                const std::size_t n = yyjson_arr_size(cArr);
                commentIdMap.reserve(n);
                struct PendingRel {
                    int64_t newRowId = 0;
                    std::string oldPid;
                    std::string oldRid;
                };
                std::vector<PendingRel> rels;
                rels.reserve(n / 2);

                std::size_t idx = 0, max = 0;
                yyjson_val* row = nullptr;
                yyjson_arr_foreach(cArr, idx, max, row) {
                    if (!yyjson_is_obj(row)) continue;
                    std::string oldId = extractObjectIdStr(row);
                    std::string oldUid = extractFieldCI(row, "user_id");
                    std::string oldPid = extractFieldCI(row, "pid");
                    std::string oldRid = extractFieldCI(row, "rid");

                    const std::string* mappedUid = nullptr;
                    if (!oldUid.empty()) {
                        if (auto it = userIdMap.find(oldUid); it != userIdMap.end()) {
                            mappedUid = &it->second;
                        }
                    }

                    std::string newId = importRowJsonLocked("Comment", row, false, nowIso, mappedUid, true);
                    if (!oldId.empty()) commentIdMap[oldId] = newId;
                    if (!oldPid.empty() || !oldRid.empty()) {
                        if (auto num = util::parseInt64(newId)) {
                            rels.push_back({*num, std::move(oldPid), std::move(oldRid)});
                        }
                    }
                    ++res.comments;
                }

                // Pass 2: fast PK UPDATE for replies (pid/rid)
                const std::string tC = tableName("Comment");
                const std::string sqlBoth = "UPDATE " + tC + " SET \"pid\" = ?, \"rid\" = ? WHERE \"id\" = ?";
                const std::string sqlPid  = "UPDATE " + tC + " SET \"pid\" = ? WHERE \"id\" = ?";
                const std::string sqlRid  = "UPDATE " + tC + " SET \"rid\" = ? WHERE \"id\" = ?";
                for (const auto& rel : rels) {
                    const std::string* mPid = nullptr;
                    const std::string* mRid = nullptr;
                    if (!rel.oldPid.empty()) {
                        if (auto it = commentIdMap.find(rel.oldPid); it != commentIdMap.end()) mPid = &it->second;
                    }
                    if (!rel.oldRid.empty()) {
                        if (auto it = commentIdMap.find(rel.oldRid); it != commentIdMap.end()) mRid = &it->second;
                    }
                    if (!mPid && !mRid) continue;

                    if (mPid && mRid) {
                        CachedStmt sg(mWriteConn, sqlBoth);
                        bindText(sg.stmt, 1, *mPid);
                        bindText(sg.stmt, 2, *mRid);
                        sqlite3_bind_int64(sg.stmt, 3, rel.newRowId);
                        stepDoneOrThrow(sg.stmt, mWriteConn, "Failed to update comment pid/rid");
                        sqlite3_clear_bindings(sg.stmt);
                    } else if (mPid) {
                        CachedStmt sg(mWriteConn, sqlPid);
                        bindText(sg.stmt, 1, *mPid);
                        sqlite3_bind_int64(sg.stmt, 2, rel.newRowId);
                        stepDoneOrThrow(sg.stmt, mWriteConn, "Failed to update comment pid");
                        sqlite3_clear_bindings(sg.stmt);
                    } else {
                        CachedStmt sg(mWriteConn, sqlRid);
                        bindText(sg.stmt, 1, *mRid);
                        sqlite3_bind_int64(sg.stmt, 2, rel.newRowId);
                        stepDoneOrThrow(sg.stmt, mWriteConn, "Failed to update comment rid");
                        sqlite3_clear_bindings(sg.stmt);
                    }
                    ++res.relationships;
                }
            }
        }

        txn.commit();
    } catch (...) {
        mWriteConn.clearCache();
        refreshSchemaColumns();
        throw;
    }

    if (hasCounter) mCounterGen.fetch_add(1, std::memory_order_release);
    if (hasComment || hasUsers) mCommentGen.fetch_add(1, std::memory_order_release);
    return res;
}

std::string SqliteStore::updateRowJson(std::string_view logicalTable, std::string_view objectId, yyjson_val* obj) {
    std::lock_guard lock(mWriteMutex);
    std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
    std::string out = updateRowJsonLocked(logicalTable, objectId, obj, true, nowIso);
    if (logicalTable == "Counter") mCounterGen.fetch_add(1, std::memory_order_release);
    else mCommentGen.fetch_add(1, std::memory_order_release);
    return out;
}

void SqliteStore::clearTable(std::string_view logicalTable) {
    std::lock_guard lock(mWriteMutex);
    execSql(mWriteConn, "DELETE FROM " + tableName(logicalTable) + ";");
    if (logicalTable == "Counter") mCounterGen.fetch_add(1, std::memory_order_release);
    else mCommentGen.fetch_add(1, std::memory_order_release);
}

} // namespace xaline::db
