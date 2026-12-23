#pragma once

#include <cstddef>
#include <list>
#include <mutex>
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
    MarkdownOptions mOpts;

    // Bounded thread-safe LRU cache to avoid re-parsing hot comments
    mutable std::mutex mCacheMutex;
    using LruEntry = std::pair<std::string, std::string>;
    mutable std::list<LruEntry> mLruList;
    mutable std::unordered_map<std::string, std::list<LruEntry>::iterator> mLruMap;

public:
    explicit MarkdownRenderer(MarkdownOptions opts = {}) : mOpts(opts) {}

    std::string render(std::string_view markdown) const;

    static bool isSafeUrl(std::string_view url) noexcept;

private:
    std::string renderUncached(std::string_view markdown) const;
};

} // namespace xaline
