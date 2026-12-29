#pragma once

#include <cstdint>
#include <cstdlib>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <yyjson.h>

namespace xaline::json {

class ReadDoc {
    yyjson_doc* mDoc = nullptr;

public:
    ReadDoc() noexcept = default;
    explicit ReadDoc(yyjson_doc* doc) noexcept : mDoc(doc) {}
    ~ReadDoc() noexcept {
        if (mDoc) yyjson_doc_free(mDoc);
    }
    ReadDoc(const ReadDoc&) = delete;
    ReadDoc& operator=(const ReadDoc&) = delete;
    ReadDoc(ReadDoc&& o) noexcept : mDoc(o.mDoc) { o.mDoc = nullptr; }
    ReadDoc& operator=(ReadDoc&& o) noexcept {
        if (this != &o) {
            if (mDoc) yyjson_doc_free(mDoc);
            mDoc = o.mDoc;
            o.mDoc = nullptr;
        }
        return *this;
    }

    static ReadDoc parse(std::string_view input) noexcept {
        if (input.empty()) return ReadDoc{};
        return ReadDoc{yyjson_read(input.data(), input.size(), 0)};
    }

    explicit operator bool() const noexcept { return mDoc != nullptr; }
    yyjson_val* root() const noexcept { return mDoc ? yyjson_doc_get_root(mDoc) : nullptr; }
};

class WriteDoc {
    yyjson_mut_doc* mDoc = nullptr;

public:
    WriteDoc() noexcept : mDoc(yyjson_mut_doc_new(nullptr)) {}
    ~WriteDoc() noexcept {
        if (mDoc) yyjson_mut_doc_free(mDoc);
    }
    WriteDoc(const WriteDoc&) = delete;
    WriteDoc& operator=(const WriteDoc&) = delete;
    WriteDoc(WriteDoc&& o) noexcept : mDoc(o.mDoc) { o.mDoc = nullptr; }
    WriteDoc& operator=(WriteDoc&& o) noexcept {
        if (this != &o) {
            if (mDoc) yyjson_mut_doc_free(mDoc);
            mDoc = o.mDoc;
            o.mDoc = nullptr;
        }
        return *this;
    }

    yyjson_mut_doc* raw() const noexcept { return mDoc; }
    yyjson_mut_val* obj() const noexcept { return yyjson_mut_obj(mDoc); }
    yyjson_mut_val* arr() const noexcept { return yyjson_mut_arr(mDoc); }
    yyjson_mut_val* nullVal() const noexcept { return yyjson_mut_null(mDoc); }
    yyjson_mut_val* boolVal(bool v) const noexcept { return yyjson_mut_bool(mDoc, v); }
    yyjson_mut_val* intVal(int64_t v) const noexcept { return yyjson_mut_sint(mDoc, v); }
    yyjson_mut_val* uintVal(uint64_t v) const noexcept { return yyjson_mut_uint(mDoc, v); }
    yyjson_mut_val* realVal(double v) const noexcept { return yyjson_mut_real(mDoc, v); }
    yyjson_mut_val* strVal(std::string_view s) const noexcept {
        return yyjson_mut_strncpy(mDoc, s.data(), s.size());
    }
    yyjson_mut_val* strRef(std::string_view s) const noexcept {
        return yyjson_mut_strn(mDoc, s.data(), s.size());
    }
    yyjson_mut_val* copyVal(yyjson_val* v) const noexcept {
        return yyjson_val_mut_copy(mDoc, v);
    }

    void setRoot(yyjson_mut_val* v) noexcept { yyjson_mut_doc_set_root(mDoc, v); }

    void addStr(yyjson_mut_val* o, const char* k, std::string_view v) const noexcept {
        yyjson_mut_obj_add_val(mDoc, o, k, strVal(v));
    }
    void addStrKey(yyjson_mut_val* o, std::string_view k, std::string_view v) const noexcept {
        yyjson_mut_obj_add(o, strVal(k), strVal(v));
    }
    void addInt(yyjson_mut_val* o, const char* k, int64_t v) const noexcept {
        yyjson_mut_obj_add_sint(mDoc, o, k, v);
    }
    void addIntKey(yyjson_mut_val* o, std::string_view k, int64_t v) const noexcept {
        yyjson_mut_obj_add(o, strVal(k), intVal(v));
    }
    void addBool(yyjson_mut_val* o, const char* k, bool v) const noexcept {
        yyjson_mut_obj_add_bool(mDoc, o, k, v);
    }
    void addNull(yyjson_mut_val* o, const char* k) const noexcept {
        yyjson_mut_obj_add_null(mDoc, o, k);
    }
    void addVal(yyjson_mut_val* o, const char* k, yyjson_mut_val* v) const noexcept {
        yyjson_mut_obj_add_val(mDoc, o, k, v);
    }
    void addValKey(yyjson_mut_val* o, std::string_view k, yyjson_mut_val* v) const noexcept {
        yyjson_mut_obj_add(o, strVal(k), v);
    }

    void appendVal(yyjson_mut_val* a, yyjson_mut_val* v) const noexcept {
        yyjson_mut_arr_append(a, v);
    }
    void appendStr(yyjson_mut_val* a, std::string_view v) const noexcept {
        yyjson_mut_arr_append(a, strVal(v));
    }
    void appendInt(yyjson_mut_val* a, int64_t v) const noexcept {
        yyjson_mut_arr_append(a, intVal(v));
    }

    std::string dump() const {
        std::size_t len = 0;
        std::unique_ptr<char, decltype(&std::free)> rawStr(yyjson_mut_write(mDoc, 0, &len), &std::free);
        if (!rawStr) return "{}";
        return std::string(rawStr.get(), len);
    }
};

// Convenience getters for immutable yyjson_val
inline std::optional<std::string_view> asString(yyjson_val* v) noexcept {
    if (!v || !yyjson_is_str(v)) return std::nullopt;
    return std::string_view(yyjson_get_str(v), yyjson_get_len(v));
}

inline std::optional<int64_t> asInt(yyjson_val* v) noexcept {
    if (!v) return std::nullopt;
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) {
        uint64_t u = yyjson_get_uint(v);
        if (u <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
            return static_cast<int64_t>(u);
        }
    }
    return std::nullopt;
}

inline std::optional<bool> asBool(yyjson_val* v) noexcept {
    if (!v || !yyjson_is_bool(v)) return std::nullopt;
    return yyjson_get_bool(v);
}

inline std::string serializeVal(yyjson_val* v) {
    if (!v) return "null";
    std::size_t len = 0;
    std::unique_ptr<char, decltype(&std::free)> s(yyjson_val_write(v, 0, &len), &std::free);
    if (!s) return "null";
    return std::string(s.get(), len);
}

inline std::string quoteString(std::string_view s) {
    WriteDoc doc;
    doc.setRoot(doc.strVal(s));
    return doc.dump();
}

} // namespace xaline::json
