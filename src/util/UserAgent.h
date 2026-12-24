#pragma once

#include <string>
#include <string_view>

namespace xaline::util {

struct ParsedUserAgent {
    std::string browserName;
    std::string browserVersion;
    std::string osName;
    std::string osVersion;

    // Matches Waline format: `${browser.name}${browser.version.split('.').slice(0,2).join('.')}`
    std::string formatBrowser() const;
    // Matches Waline format: `[os.name, os.version].filter(Boolean).join(' ')`
    std::string formatOs() const;
};

struct FormattedUserAgent {
    std::string_view browser;
    std::string_view os;
};

ParsedUserAgent parseUserAgent(std::string_view ua);
// Fast thread-local cached UA formatter (zero alloc & zero substring scans on cache hit)
FormattedUserAgent parseUserAgentCached(std::string_view ua);

} // namespace xaline::util
