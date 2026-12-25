#include "waline/WalineService.h"

#include <chrono>

#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::waline {

namespace {

bool isSupportedTable(std::string_view table) noexcept {
    return table == "Comment" || table == "Counter" || table == "Users";
}

} // namespace

http::Response WalineService::handleDbGet(const RequestCtx& ctx) {
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
    if (!ctx.isAdmin()) return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);

    std::string exported = mStore.exportAllTablesJson(util::nowEpochMs());
    return okResponse(exported, false, ctx.deprecated);
}

http::Response WalineService::handleDbPost(const RequestCtx& ctx) {
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
    if (!ctx.isAdmin()) return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);

    std::string_view table = ctx.req.query.get("table").value_or("");
    std::string_view mode = ctx.req.query.get("mode").value_or("");

    // Parse raw JSON directly (stripping optional UTF-8 BOM) so both objects and arrays work
    std::string_view rawBody = ctx.req.body;
    if (rawBody.size() >= 3 && static_cast<unsigned char>(rawBody[0]) == 0xEF &&
        static_cast<unsigned char>(rawBody[1]) == 0xBB && static_cast<unsigned char>(rawBody[2]) == 0xBF) {
        rawBody.remove_prefix(3);
    }
    json::ReadDoc bodyDoc = json::ReadDoc::parse(rawBody);
    if (!bodyDoc || (!yyjson_is_obj(bodyDoc.root()) && !yyjson_is_arr(bodyDoc.root()))) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"data","rule":"object"})");
    }

    // Mode 1: Atomic single-transaction full Waline backup import (POST /api/db?mode=bulk or POST /api/db with type="waline")
    const bool isBulkBackup =
        (mode == "bulk") ||
        (table.empty() && yyjson_is_obj(bodyDoc.root()) &&
         json::asString(yyjson_obj_get(bodyDoc.root(), "type")).value_or("") == "waline");
    if (isBulkBackup) {
        try {
            auto t0 = std::chrono::steady_clock::now();
            auto res = mStore.importBackupJson(bodyDoc.root());
            auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0
            ).count();

            json::WriteDoc out;
            yyjson_mut_val* root = out.obj();
            yyjson_mut_val* imp = out.obj();
            out.addInt(imp, "Comment", res.comments);
            out.addInt(imp, "Counter", res.counters);
            out.addInt(imp, "Users", res.users);
            out.addVal(root, "imported", imp);
            out.addInt(root, "total", res.comments + res.counters + res.users);
            out.addInt(root, "relationships", res.relationships);
            out.addInt(root, "elapsedMs", elapsedMs);
            out.setRoot(root);
            return okResponse(out.dump(), false, ctx.deprecated);
        } catch (const std::invalid_argument& ex) {
            return failLocalized(ctx, "VALIDATION_ERROR", json::quoteString(ex.what()));
        } catch (const std::exception& ex) {
            log::error("DB bulk import (POST /api/db?mode=bulk) failed: {}", ex.what());
            return failResponse(500, 500, "Database operation failed", "", ctx.deprecated);
        }
    }

    if (!isSupportedTable(table)) {
        return failLocalized(ctx, "CAPABILITY_UNAVAILABLE", "", 200);
    }

    // Mode 2: Table-level JSON array batch import (POST /api/db?table=<T> with [{...}, ...])
    if (yyjson_is_arr(bodyDoc.root())) {
        try {
            std::string inserted = mStore.importRowsBatchJson(table, bodyDoc.root());
            return okResponse(inserted, false, ctx.deprecated);
        } catch (const std::exception& ex) {
            log::error("DB batch import (POST /api/db?table={}) failed: {}", table, ex.what());
            return failResponse(500, 500, "Database operation failed", "", ctx.deprecated);
        }
    }

    // Mode 3: Standard Waline single-row import (POST /api/db?table=<T> with {...})
    try {
        std::string inserted = mStore.importRowJson(table, bodyDoc.root());
        return okResponse(inserted, false, ctx.deprecated);
    } catch (const std::exception& ex) {
        log::error("DB import (POST /api/db?table={}) failed: {}", table, ex.what());
        return failResponse(500, 500, "Database operation failed", "", ctx.deprecated);
    }
}

http::Response WalineService::handleDbPut(const RequestCtx& ctx) {
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
    if (!ctx.isAdmin()) return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);

    std::string_view table = ctx.req.query.get("table").value_or("");
    std::string_view objectId = ctx.req.query.get("objectId").value_or("");
    if (!isSupportedTable(table)) {
        return failLocalized(ctx, "CAPABILITY_UNAVAILABLE", "", 200);
    }
    if (objectId.empty()) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"objectId","rule":"required"})");
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    if (!bodyDoc || !yyjson_is_obj(bodyDoc.root())) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"data","rule":"object"})");
    }

    try {
        std::string updated = mStore.updateRowJson(table, objectId, bodyDoc.root());
        return okResponse(updated, false, ctx.deprecated);
    } catch (const std::exception& ex) {
        log::error("DB update (PUT /api/db?table={}&objectId={}) failed: {}", table, objectId, ex.what());
        return failResponse(500, 500, "Database operation failed", "", ctx.deprecated);
    }
}

http::Response WalineService::handleDbDelete(const RequestCtx& ctx) {
    if (!ctx.isLoggedIn()) return failResponse(401, 401, "UNAUTHORIZED", "", ctx.deprecated);
    if (!ctx.isAdmin()) return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);

    std::string_view table = ctx.req.query.get("table").value_or("");
    if (!isSupportedTable(table)) {
        return failLocalized(ctx, "CAPABILITY_UNAVAILABLE", "", 200);
    }

    mStore.clearTable(table);
    return okEmptyResponse(ctx.deprecated);
}

} // namespace xaline::waline
