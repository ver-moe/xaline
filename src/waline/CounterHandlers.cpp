#include "waline/WalineService.h"

#include "util/Json.h"
#include "util/StringUtil.h"

namespace xaline::waline {

http::Response WalineService::handleArticleGet(const RequestCtx& ctx) {
    std::vector<std::string> paths;
    for (const auto& raw : ctx.req.query.getAll("path")) {
        if (raw.empty()) continue;
        for (auto& part : util::split(raw, ',', false, false)) {
            paths.push_back(std::move(part));
            if (paths.size() > 200) {
                return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"path","rule":"max200"})");
            }
        }
    }

    std::vector<std::string> types;
    for (const auto& raw : ctx.req.query.getAll("type")) {
        if (raw.empty()) continue;
        for (auto& part : util::split(raw, ',', false, false)) {
            types.push_back(std::move(part));
            if (types.size() > 32) {
                return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"type","rule":"max32"})");
            }
        }
    }
    if (types.empty()) types.push_back("time");

    for (const auto& ty : types) {
        if (!util::isValidCounterType(ty)) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"type"})");
        }
    }

    if (paths.empty()) {
        return okResponse("0", ctx.deprecated, ctx.deprecated);
    }

    auto counters = mStore.getCounters(paths, types);

    // Deprecated single-path & single-type returns scalar number
    if (ctx.deprecated && paths.size() == 1 && types.size() == 1) {
        int64_t v = 0;
        if (auto pit = counters.find(paths[0]); pit != counters.end()) {
            if (auto tit = pit->second.find(types[0]); tit != pit->second.end()) v = tit->second;
        }
        return okResponse(std::to_string(v), true, true);
    }

    json::WriteDoc doc;
    if (ctx.deprecated && paths.size() == 1) {
        // Single path with multiple types returns single object in deprecated mode
        auto* item = doc.obj();
        auto pit = counters.find(paths[0]);
        for (const auto& ty : types) {
            int64_t v = 0;
            if (pit != counters.end()) {
                if (auto tit = pit->second.find(ty); tit != pit->second.end()) v = tit->second;
            }
            doc.addIntKey(item, ty, v);
        }
        doc.setRoot(item);
        return okResponse(doc.dump(), true, true);
    }

    auto* arr = doc.arr();
    for (const auto& p : paths) {
        auto pit = counters.find(p);
        if (ctx.deprecated && types.size() == 1) {
            int64_t v = 0;
            if (pit != counters.end()) {
                if (auto tit = pit->second.find(types[0]); tit != pit->second.end()) v = tit->second;
            }
            doc.appendInt(arr, v);
        } else {
            auto* item = doc.obj();
            for (const auto& ty : types) {
                int64_t v = 0;
                if (pit != counters.end()) {
                    if (auto tit = pit->second.find(ty); tit != pit->second.end()) v = tit->second;
                }
                doc.addIntKey(item, ty, v);
            }
            doc.appendVal(arr, item);
        }
    }

    doc.setRoot(arr);
    return okResponse(doc.dump(), ctx.deprecated, ctx.deprecated);
}

http::Response WalineService::handleArticlePost(const RequestCtx& ctx) {
    if (isIpDisallowed(mCfg, ctx.req.clientIp)) {
        return failResponse(403, 403, "FORBIDDEN", "", ctx.deprecated);
    }

    json::ReadDoc bodyDoc;
    parseBodyAsJson(ctx.req, bodyDoc);
    yyjson_val* body = bodyDoc.root();

    auto pathOpt = json::asString(yyjson_obj_get(body, "path"));
    if (!pathOpt || pathOpt->empty() || pathOpt->size() > 2048) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"path","rule":"required"})");
    }

    std::string type = "time";
    if (yyjson_val* tv = yyjson_obj_get(body, "type")) {
        auto ts = json::asString(tv);
        if (!ts || ts->empty()) return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"type"})");
        type = std::string(*ts);
    }
    if (!util::isValidPublicCounterType(type) && !mStore.hasCounterColumn(type)) {
        return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"type"})");
    }

    std::string action = "inc";
    if (yyjson_val* av = yyjson_obj_get(body, "action")) {
        auto as = json::asString(av);
        if (!as || (*as != "inc" && *as != "desc")) {
            return failLocalized(ctx, "VALIDATION_ERROR", R"({"field":"action"})");
        }
        action = std::string(*as);
    }

    std::string nowIso = util::formatIso8601Utc(util::nowEpochMs());
    auto updated = mStore.changeCounter(*pathOpt, type, action == "inc", nowIso);

    if (!updated.has_value()) {
        return okResponse(ctx.deprecated ? "0" : "[0]", ctx.deprecated, ctx.deprecated);
    }

    if (ctx.deprecated) {
        return okResponse(std::to_string(*updated), true, true);
    }

    json::WriteDoc doc;
    auto* arr = doc.arr();
    auto* obj = doc.obj();
    doc.addIntKey(obj, type, *updated);
    doc.appendVal(arr, obj);
    doc.setRoot(arr);
    return okResponse(doc.dump(), false, false);
}

} // namespace xaline::waline
