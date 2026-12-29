#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace xaline::util {

// Transparent string_view/string hash for zero-allocation std::unordered_map / unordered_set lookups
struct TransparentSvHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view sv) const noexcept {
        return std::hash<std::string_view>{}(sv);
    }
    std::size_t operator()(const std::string& s) const noexcept {
        return std::hash<std::string_view>{}(s);
    }
    std::size_t operator()(const char* s) const noexcept {
        return std::hash<std::string_view>{}(s ? std::string_view(s) : std::string_view{});
    }
};

std::string_view trimView(std::string_view s) noexcept;
std::string trim(std::string_view s);
std::string toLower(std::string_view s);
std::string toUpper(std::string_view s);
bool iequals(std::string_view a, std::string_view b) noexcept;
bool icontains(std::string_view hay, std::string_view needle) noexcept;
bool isFalseString(std::string_view s) noexcept;

std::vector<std::string> split(std::string_view s, char delim, bool trimItems = false, bool skipEmpty = false);

void urlDecodeInto(std::string_view s, std::string& out, bool plusAsSpace = true);
std::string urlDecode(std::string_view s, bool plusAsSpace = true);
std::string urlEncode(std::string_view s);

struct QueryParams {
    std::vector<std::pair<std::string, std::string>> pairs;

    std::optional<std::string_view> get(std::string_view key) const noexcept;
    std::vector<std::string> getAll(std::string_view key) const;
    bool has(std::string_view key) const noexcept;
};

void parseQueryStringInto(std::string_view query, QueryParams& out);
QueryParams parseQueryString(std::string_view query);
std::string buildUrlWithQuery(std::string_view baseUrl, const std::vector<std::pair<std::string, std::string>>& params);

std::string escapeHtml(std::string_view s);
std::string escapeXml(std::string_view s);
std::string escapeInlineScriptJson(std::string_view json);

// Validation helpers
bool isValidEmail(std::string_view email) noexcept;
constexpr bool isDigitsOnly(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}
bool isValidCounterType(std::string_view type) noexcept;
bool isValidPublicCounterType(std::string_view type) noexcept;
constexpr bool isValidOAuthProviderName(std::string_view name) noexcept {
    if (name.empty() || name.size() > 32) return false;
    if (!(name[0] >= 'a' && name[0] <= 'z')) return false;
    for (char c : name) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
    }
    return true;
}
constexpr bool isValidSqlIdentifier(std::string_view ident) noexcept {
    if (ident.empty() || ident.size() > 64) return false;
    for (char c : ident) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
    }
    return true;
}
// Zero-allocation noexcept HTTP(S) URL syntax validator
bool isValidHttpUrlNoAlloc(std::string_view url, bool httpsOnly = false, bool forbidUserinfo = false) noexcept;
bool isSafeExternalUrl(std::string_view url) noexcept;
bool isSafeAvatarUrl(std::string_view url) noexcept;
bool isValidIpAddress(std::string_view ip) noexcept;
bool isValidHostHeader(std::string_view host) noexcept;
bool isSafeHeaderValue(std::string_view value) noexcept;
std::string sanitizeHeaderValue(std::string_view value);
std::optional<int64_t> parseInt64(std::string_view s) noexcept;
std::optional<int64_t> parsePositiveInt(std::string_view s, int64_t maxVal) noexcept;

// UTF-8 -> UTF-16 code unit length (for JS string.length compatibility in Waline selection anchors)
std::size_t utf16Length(std::string_view utf8) noexcept;

// URL parsing helper
struct ParsedUrl {
    std::string scheme; // lowercase "http" or "https"
    std::string host;   // lowercase hostname (without brackets for ipv6)
    uint16_t port = 0;  // explicit port or default 80/443
    bool hasExplicitPort = false;
    std::string userinfo;
    std::string path;   // starts with '/'
    std::string query;  // without '?'
    std::string origin() const;
    std::string hostHeader() const;
};

std::optional<ParsedUrl> parseHttpUrl(std::string_view url);

// Timestamps (wall-clock UTC for persisted timestamps/JWTs; monotonic steady_clock for internal timers/rate-limits)
int64_t nowEpochMs() noexcept;
int64_t nowEpochSec() noexcept;
int64_t steadyNowMs() noexcept;
int64_t steadyNowSec() noexcept;
std::string formatIso8601Utc(int64_t epochMs);
std::string formatRfc1123Utc(int64_t epochMs);
// Parses ISO-8601 ("2026-01-02T03:04:05.678Z" / "2026-01-02 03:04:05") or numeric ms/sec into epoch ms
int64_t parseTimestampMs(std::string_view s) noexcept;

// Simple Waline template renderer: replaces {{key}}, {{scope.key}}, {{key | safe}}, etc.
std::string renderTemplate(
    std::string_view tpl,
    const std::unordered_map<std::string, std::string>& vars,
    bool escapeHtmlByDefault = false
);

// Strip HTML tags (used for plain-text IM notifications)
std::string stripHtmlTags(std::string_view html);

} // namespace xaline::util
