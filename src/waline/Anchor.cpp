#include "waline/Anchor.h"

#include <cctype>

#include "util/StringUtil.h"

namespace xaline::waline {

namespace {

bool isImageSource(std::string_view src) {
    if (src.empty() || src.size() > 2048) return false;
    for (unsigned char c : src) {
        if (std::isspace(c) || c == '\\') return false;
    }
    if (src.front() == '/') {
        return src.size() == 1 || src[1] != '/';
    }
    auto parsed = util::parseHttpUrl(src);
    if (!parsed) return false;
    return parsed->userinfo.empty();
}

yyjson_mut_val* normalizeToMut(yyjson_val* val, json::WriteDoc& doc) {
    if (!val || !yyjson_is_obj(val)) return nullptr;

    auto version = json::asInt(yyjson_obj_get(val, "version"));
    if (!version || *version != 1) return nullptr;

    yyjson_val* image = yyjson_obj_get(val, "image");
    yyjson_val* quote = yyjson_obj_get(val, "quote");
    yyjson_val* position = yyjson_obj_get(val, "position");

    if (image != nullptr) {
        if (!yyjson_is_obj(image) || quote != nullptr || position != nullptr) return nullptr;
        auto src = json::asString(yyjson_obj_get(image, "src"));
        auto alt = json::asString(yyjson_obj_get(image, "alt"));
        if (!src || !alt || !isImageSource(*src) || util::utf16Length(*alt) > 200) return nullptr;

        yyjson_mut_val* root = doc.obj();
        doc.addInt(root, "version", 1);
        yyjson_mut_val* imgObj = doc.obj();
        doc.addStr(imgObj, "src", *src);
        doc.addStr(imgObj, "alt", *alt);
        doc.addVal(root, "image", imgObj);
        return root;
    }

    if (!quote || !yyjson_is_obj(quote) || !position || !yyjson_is_obj(position)) return nullptr;

    auto exact = json::asString(yyjson_obj_get(quote, "exact"));
    auto prefix = json::asString(yyjson_obj_get(quote, "prefix"));
    auto suffix = json::asString(yyjson_obj_get(quote, "suffix"));
    auto start = json::asInt(yyjson_obj_get(position, "start"));
    auto end = json::asInt(yyjson_obj_get(position, "end"));

    if (!exact || !prefix || !suffix || !start || !end) return nullptr;
    if (util::trimView(*exact).empty()) return nullptr;

    std::size_t exactLen16 = util::utf16Length(*exact);
    if (exactLen16 > 1000 || util::utf16Length(*prefix) > 32 || util::utf16Length(*suffix) > 32) {
        return nullptr;
    }
    if (*start < 0 || *end < *start || static_cast<uint64_t>(*end - *start) != exactLen16) {
        return nullptr;
    }

    yyjson_mut_val* root = doc.obj();
    doc.addInt(root, "version", 1);
    yyjson_mut_val* qObj = doc.obj();
    doc.addStr(qObj, "exact", *exact);
    doc.addStr(qObj, "prefix", *prefix);
    doc.addStr(qObj, "suffix", *suffix);
    doc.addVal(root, "quote", qObj);

    yyjson_mut_val* pObj = doc.obj();
    doc.addInt(pObj, "start", *start);
    doc.addInt(pObj, "end", *end);
    doc.addVal(root, "position", pObj);
    return root;
}

} // namespace

std::optional<std::string> normalizeAndSerializeAnchor(yyjson_val* val) {
    json::WriteDoc doc;
    yyjson_mut_val* norm = normalizeToMut(val, doc);
    if (!norm) return std::nullopt;
    doc.setRoot(norm);
    return doc.dump();
}

yyjson_mut_val* readNormalizedAnchor(std::string_view storedJson, json::WriteDoc& doc) {
    if (storedJson.empty()) return nullptr;
    auto parsed = json::ReadDoc::parse(storedJson);
    if (!parsed) return nullptr;
    return normalizeToMut(parsed.root(), doc);
}

} // namespace xaline::waline
