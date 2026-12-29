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

namespace detail {
FormattedUserAgent lookupUserAgentCachedUnsafe(std::string_view ua);
} // namespace detail

// Safe scoped thread-local cached UA formatter: borrows views strictly for the callback's duration
// so callers can never retain a dangling string_view across subsequent lookups.
template <typename Fn>
decltype(auto) withParsedUserAgent(std::string_view ua, Fn&& fn) {
    FormattedUserAgent res = detail::lookupUserAgentCachedUnsafe(ua);
    return fn(res.browser, res.os);
}

} // namespace xaline::util
