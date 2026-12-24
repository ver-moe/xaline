#include "waline/WalineService.h"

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
    if (!isSupportedTable(table)) {
        return failLocalized(ctx, "CAPABILITY_UNAVAILABLE", "", 200);
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    if (!bodyDoc || !yyjson_is_obj(bodyDoc.root())) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"data","rule":"object"})");
    }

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
