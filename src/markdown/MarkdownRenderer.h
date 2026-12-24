#pragma once

#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace xaline {

struct MarkdownOptions {
    bool enableEmoji = true;
    bool enableSub = true;
    bool enableSup = true;
    bool enableSpoiler = true;
    std::size_t cacheCapacity = 256;
};

class MarkdownRenderer {
    struct SvHash {
        using is_transparent = void;
        std::size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }
        std::size_t operator()(const std::string& s) const noexcept {
            return std::hash<std::string_view>{}(s);
        }
    };

    MarkdownOptions mOpts;

    // Contention-free shared-lock cache with heterogeneous string_view lookup (zero alloc on hit!)
    mutable std::shared_mutex mCacheMutex;
    mutable std::unordered_map<std::string, std::string, SvHash, std::equal_to<>> mCacheMap;
    mutable std::deque<std::string> mEvictQueue;

public:
    explicit MarkdownRenderer(MarkdownOptions opts = {}) : mOpts(opts) {}

    std::string render(std::string_view markdown) const;

    // Zero-copy cache hit helper: invokes fn(std::string_view html) while holding shared_lock
    template <typename Fn>
    void withRendered(std::string_view markdown, Fn&& fn) const {
        if (markdown.empty()) {
            fn(std::string_view{});
            return;
        }
        if (mOpts.cacheCapacity == 0 || markdown.size() > 8192) {
            std::string tmp = renderUncached(markdown);
            fn(std::string_view(tmp));
            return;
        }
        {
            std::shared_lock lock(mCacheMutex);
            if (auto it = mCacheMap.find(markdown); it != mCacheMap.end()) {
                fn(std::string_view(it->second));
                return;
            }
        }
        std::string rendered = render(markdown);
        fn(std::string_view(rendered));
    }

    static bool isSafeUrl(std::string_view url) noexcept;

private:
    std::string renderUncached(std::string_view markdown) const;
};

} // namespace xaline
