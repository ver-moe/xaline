#include "util/StringUtil.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <limits>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace xaline::util {

std::string_view trimView(std::string_view s) noexcept {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return s;
}

std::string trim(std::string_view s) {
    return std::string(trimView(s));
}

std::string toLower(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

std::string toUpper(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - ('a' - 'A'));
    }
    return out;
}

bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca += ('a' - 'A');
        if (cb >= 'A' && cb <= 'Z') cb += ('a' - 'A');
        if (ca != cb) return false;
    }
    return true;
}

bool icontains(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty()) return true;
    if (needle.size() > hay.size()) return false;
    const std::size_t limit = hay.size() - needle.size();
    unsigned char firstLo = static_cast<unsigned char>(needle[0]);
    if (firstLo >= 'A' && firstLo <= 'Z') firstLo += ('a' - 'A');
    for (std::size_t i = 0; i <= limit; ++i) {
        unsigned char c = static_cast<unsigned char>(hay[i]);
        if (c >= 'A' && c <= 'Z') c += ('a' - 'A');
        if (c == firstLo && iequals(hay.substr(i, needle.size()), needle)) {
            return true;
        }
    }
    return false;
}

bool isFalseString(std::string_view s) noexcept {
    auto t = trimView(s);
    return t == "0" || iequals(t, "false");
}

std::vector<std::string> split(std::string_view s, char delim, bool trimItems, bool skipEmpty) {
    std::vector<std::string> result;
    if (s.empty()) return result;
    std::size_t pos = 0;
    while (true) {
        std::size_t next = s.find(delim, pos);
        std::string_view item = (next == std::string_view::npos)
            ? s.substr(pos)
            : s.substr(pos, next - pos);
        if (trimItems) item = trimView(item);
        if (!skipEmpty || !item.empty()) {
            result.emplace_back(item);
        }
        if (next == std::string_view::npos) break;
        pos = next + 1;
    }
    return result;
}

static int hexVal(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void urlDecodeInto(std::string_view s, std::string& out, bool plusAsSpace) {
    bool hasSpecial = false;
    for (char c : s) {
        if (c == '%' || (plusAsSpace && c == '+')) {
            hasSpecial = true;
            break;
        }
    }
    if (!hasSpecial) {
        out.assign(s.data(), s.size());
        return;
    }
    out.clear();
    if (out.capacity() < s.size()) out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hexVal(s[i + 1]);
            int lo = hexVal(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        } else if (plusAsSpace && s[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(s[i]);
    }
}

std::string urlDecode(std::string_view s, bool plusAsSpace) {
    std::string out;
    urlDecodeInto(s, out, plusAsSpace);
    return out;
}

std::string urlEncode(std::string_view s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[c >> 4]);
            out.push_back(kHex[c & 0x0F]);
        }
    }
    return out;
}

std::optional<std::string_view> QueryParams::get(std::string_view key) const noexcept {
    for (const auto& [k, v] : pairs) {
        if (k == key) return v;
    }
    return std::nullopt;
}

std::vector<std::string> QueryParams::getAll(std::string_view key) const {
    std::vector<std::string> res;
    for (const auto& [k, v] : pairs) {
        if (k == key) res.push_back(v);
    }
    return res;
}

bool QueryParams::has(std::string_view key) const noexcept {
    return get(key).has_value();
}

void parseQueryStringInto(std::string_view query, QueryParams& qp) {
    if (!query.empty() && query.front() == '?') query.remove_prefix(1);
    std::size_t idx = 0;
    std::size_t pos = 0;
    while (pos < query.size()) {
        std::size_t amp = query.find('&', pos);
        std::string_view part = (amp == std::string_view::npos)
            ? query.substr(pos)
            : query.substr(pos, amp - pos);
        if (!part.empty()) {
            if (idx >= qp.pairs.size()) {
                qp.pairs.emplace_back();
            }
            auto& kv = qp.pairs[idx++];
            std::size_t eq = part.find('=');
            if (eq == std::string_view::npos) {
                urlDecodeInto(part, kv.first, true);
                kv.second.clear();
            } else {
                urlDecodeInto(part.substr(0, eq), kv.first, true);
                urlDecodeInto(part.substr(eq + 1), kv.second, true);
            }
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    qp.pairs.resize(idx);
}

QueryParams parseQueryString(std::string_view query) {
    QueryParams qp;
    parseQueryStringInto(query, qp);
    return qp;
}

std::string buildUrlWithQuery(std::string_view baseUrl, const std::vector<std::pair<std::string, std::string>>& params) {
    std::string q;
    for (const auto& [k, v] : params) {
        if (v.empty()) continue;
        if (!q.empty()) q.push_back('&');
        q += urlEncode(k);
        q.push_back('=');
        q += urlEncode(v);
    }
    std::string out(baseUrl);
    if (!q.empty()) {
        if (!out.empty()) {
            out.push_back(out.find('?') != std::string::npos ? '&' : '?');
        }
        out += q;
    }
    return out;
}

std::string escapeHtml(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&#39;"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

std::string escapeXml(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&apos;"; break;
        default: out.push_back(c); break;
        }
    }
    return out;
}

std::string escapeInlineScriptJson(std::string_view json) {
    std::string out;
    out.reserve(json.size() + 8);
    for (std::size_t i = 0; i < json.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(json[i]);
        if (c == '<') {
            out += "\\u003c";
        } else if (c == '>') {
            out += "\\u003e";
        } else if (c == '&') {
            out += "\\u0026";
        } else if (c == 0xE2 && i + 2 < json.size() &&
                   static_cast<unsigned char>(json[i + 1]) == 0x80 &&
                   (static_cast<unsigned char>(json[i + 2]) == 0xA8 ||
                    static_cast<unsigned char>(json[i + 2]) == 0xA9)) {
            out += (static_cast<unsigned char>(json[i + 2]) == 0xA8) ? "\\u2028" : "\\u2029";
            i += 2;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

bool isValidEmail(std::string_view email) noexcept {
    if (email.empty() || email.size() > 320) return false;
    std::size_t at = email.find('@');
    if (at == std::string_view::npos || at == 0 || at + 1 >= email.size()) return false;
    if (email.find('@', at + 1) != std::string_view::npos) return false;
    for (unsigned char c : email) {
        if (c <= 0x20 || c == 0x7F || c == '<' || c == '>' || c == '"' || c == '\'' ||
            c == '\\' || c == ',' || c == ';') {
            return false;
        }
    }
    std::string_view domain = email.substr(at + 1);
    if (domain.front() == '.' || domain.back() == '.') return false;
    std::size_t dot = domain.find('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= domain.size()) return false;
    if (domain.find("..") != std::string_view::npos) return false;
    return true;
}

// Compile-time UB & edge-case probes via constant evaluation
static_assert(isDigitsOnly("0123456789"));
static_assert(!isDigitsOnly(""));
static_assert(!isDigitsOnly("12a3"));
static_assert(isValidSqlIdentifier("wl_Comment_1"));
static_assert(!isValidSqlIdentifier(""));
static_assert(!isValidSqlIdentifier("drop;table"));
static_assert(isValidOAuthProviderName("github"));
static_assert(!isValidOAuthProviderName("GitHub"));
static_assert(!isValidOAuthProviderName("1bad"));

bool isValidCounterType(std::string_view type) noexcept {
    if (type.empty() || type.size() > 64) return false;
    unsigned char first = static_cast<unsigned char>(type[0]);
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z'))) return false;
    for (char c : type) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
    }
    static constexpr std::string_view kReserved[] = {
        "url", "objectid", "id", "createdat", "updatedat", "site_id",
        "__proto__", "constructor", "prototype"
    };
    for (auto r : kReserved) {
        if (iequals(type, r)) return false;
    }
    return true;
}

bool isValidPublicCounterType(std::string_view type) noexcept {
    if (type == "time") return true;
    if (type.starts_with("reaction") && type.size() > 8 && type.size() <= 10) {
        std::string_view suffix = type.substr(8);
        if (!isDigitsOnly(suffix)) return false;
        if (suffix.size() > 1 && suffix.front() == '0') return false;
        auto num = parseInt64(suffix);
        return num.has_value() && *num >= 0 && *num <= 31;
    }
    return false;
}

bool isValidHttpUrlNoAlloc(std::string_view url, bool httpsOnly, bool forbidUserinfo) noexcept {
    auto sep = url.find("://");
    if (sep == std::string_view::npos) return false;
    std::string_view scheme = url.substr(0, sep);
    if (httpsOnly) {
        if (!iequals(scheme, "https")) return false;
    } else {
        if (!iequals(scheme, "http") && !iequals(scheme, "https")) return false;
    }
    std::string_view rest = url.substr(sep + 3);
    if (auto hash = rest.find('#'); hash != std::string_view::npos) {
        rest = rest.substr(0, hash);
    }
    std::size_t pathStart = rest.find_first_of("/?");
    std::string_view authority = (pathStart == std::string_view::npos) ? rest : rest.substr(0, pathStart);
    if (authority.empty()) return false;

    if (auto at = authority.rfind('@'); at != std::string_view::npos) {
        if (forbidUserinfo) return false;
        authority.remove_prefix(at + 1);
    }
    if (authority.empty()) return false;

    std::string_view host;
    if (authority.front() == '[') {
        auto close = authority.find(']');
        if (close == std::string_view::npos) return false;
        host = authority.substr(1, close - 1);
        std::string_view tail = authority.substr(close + 1);
        if (!tail.empty()) {
            if (tail.front() != ':') return false;
            auto p = parsePositiveInt(tail.substr(1), 65535);
            if (!p) return false;
        }
    } else {
        auto colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            host = authority.substr(0, colon);
            auto p = parsePositiveInt(authority.substr(colon + 1), 65535);
            if (!p) return false;
        } else {
            host = authority;
        }
    }
    if (host.empty()) return false;
    for (unsigned char c : host) {
        if (std::isspace(c) || c == '\\' || c < 0x20 || c == 0x7F) return false;
    }
    return true;
}

bool isSafeExternalUrl(std::string_view url) noexcept {
    auto s = trimView(url);
    if (s.empty()) return true;
    if (s.size() > 2048) return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7F || c == '<' || c == '>' || c == '"' || c == '\'' || c == '\\') {
            return false;
        }
    }
    if (s.starts_with("//")) return false;
    auto colon = s.find(':');
    auto slash = s.find('/');
    if (colon != std::string_view::npos && (slash == std::string_view::npos || colon < slash)) {
        std::string_view scheme = s.substr(0, colon);
        if (iequals(scheme, "http") || iequals(scheme, "https")) {
            return s.size() > colon + 3 && s[colon + 1] == '/' && s[colon + 2] == '/';
        }
        // Allow host:port (no scheme) only when port is digits
        std::string_view afterColon = s.substr(colon + 1);
        auto portEnd = afterColon.find_first_of("/?#");
        std::string_view portPart = (portEnd == std::string_view::npos) ? afterColon : afterColon.substr(0, portEnd);
        if (!portPart.empty() && isDigitsOnly(portPart) && scheme.find('.') != std::string_view::npos) {
            return true;
        }
        return false;
    }
    // Reject embedded spaces in bare URLs
    for (unsigned char c : s) {
        if (std::isspace(c)) return false;
    }
    return true;
}

bool isSafeAvatarUrl(std::string_view url) noexcept {
    auto s = trimView(url);
    if (s.empty()) return true;
    if (s.size() > 2048) return false;
    for (unsigned char c : s) {
        if (c <= 0x20 || c == 0x7F || c == '<' || c == '>' || c == '"' || c == '\'' || c == '\\') {
            return false;
        }
    }
    if (s.front() == '/') {
        return s.size() == 1 || s[1] != '/';
    }
    return isValidHttpUrlNoAlloc(s, false, true);
}

bool isValidIpAddress(std::string_view ip) noexcept {
    if (ip.empty() || ip.size() > 45) return false;
    char buf[64];
    std::memcpy(buf, ip.data(), ip.size());
    buf[ip.size()] = '\0';
    in_addr v4{};
    if (inet_pton(AF_INET, buf, &v4) == 1) return true;
    in6_addr v6{};
    return inet_pton(AF_INET6, buf, &v6) == 1;
}

bool isValidHostHeader(std::string_view host) noexcept {
    if (host.empty() || host.size() > 255) return false;
    std::size_t pos = 0;
    if (host.front() == '[') {
        auto close = host.find(']');
        if (close == std::string_view::npos || close <= 1) return false;
        if (!isValidIpAddress(host.substr(1, close - 1))) return false;
        pos = close + 1;
    } else {
        auto colon = host.rfind(':');
        std::string_view hostPart = (colon == std::string_view::npos) ? host : host.substr(0, colon);
        if (hostPart.empty()) return false;
        for (unsigned char c : hostPart) {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '-')) {
                return false;
            }
        }
        pos = (colon == std::string_view::npos) ? host.size() : colon;
    }
    if (pos < host.size()) {
        if (host[pos] != ':') return false;
        auto port = parsePositiveInt(host.substr(pos + 1), 65535);
        if (!port) return false;
    }
    return true;
}

bool isSafeHeaderValue(std::string_view value) noexcept {
    for (unsigned char c : value) {
        if (c < 0x20 && c != '\t') return false;
        if (c == 0x7F) return false;
    }
    return true;
}

std::string sanitizeHeaderValue(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (unsigned char c : value) {
        if ((c >= 0x20 && c != 0x7F) || c == '\t') {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::optional<int64_t> parseInt64(std::string_view s) noexcept {
    if (s.empty()) return std::nullopt;
    int64_t val = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return std::nullopt;
    return val;
}

std::optional<int64_t> parsePositiveInt(std::string_view s, int64_t maxVal) noexcept {
    if (!isDigitsOnly(s)) return std::nullopt;
    auto val = parseInt64(s);
    if (!val || *val < 1 || *val > maxVal) return std::nullopt;
    return val;
}

std::size_t utf16Length(std::string_view utf8) noexcept {
    std::size_t units = 0;
    const std::size_t n = utf8.size();
    for (std::size_t i = 0; i < n; ) {
        unsigned char c = static_cast<unsigned char>(utf8[i]);
        if (c < 0x80) {
            units += 1;
            i += 1;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < n) {
            units += 1;
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < n) {
            units += 1;
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < n) {
            units += 2; // surrogate pair in UTF-16
            i += 4;
        } else {
            units += 1;
            i += 1;
        }
    }
    return units;
}

std::string ParsedUrl::origin() const {
    std::string out = scheme + "://";
    bool isIpv6 = host.find(':') != std::string::npos;
    if (isIpv6) out.push_back('[');
    out += host;
    if (isIpv6) out.push_back(']');
    bool defaultPort = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    if (hasExplicitPort && !defaultPort) {
        out.push_back(':');
        out += std::to_string(port);
    }
    return out;
}

std::string ParsedUrl::hostHeader() const {
    std::string out;
    bool isIpv6 = host.find(':') != std::string::npos;
    if (isIpv6) out.push_back('[');
    out += host;
    if (isIpv6) out.push_back(']');
    bool defaultPort = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    if (hasExplicitPort && !defaultPort) {
        out.push_back(':');
        out += std::to_string(port);
    }
    return out;
}

std::optional<ParsedUrl> parseHttpUrl(std::string_view url) {
    ParsedUrl out;
    auto sep = url.find("://");
    if (sep == std::string_view::npos) return std::nullopt;
    out.scheme = toLower(url.substr(0, sep));
    if (out.scheme != "http" && out.scheme != "https") return std::nullopt;

    std::string_view rest = url.substr(sep + 3);
    // Strip fragment
    if (auto hash = rest.find('#'); hash != std::string_view::npos) {
        rest = rest.substr(0, hash);
    }
    // Split authority and path/query
    std::size_t pathStart = rest.find_first_of("/?");
    std::string_view authority = (pathStart == std::string_view::npos) ? rest : rest.substr(0, pathStart);
    std::string_view pathAndQuery = (pathStart == std::string_view::npos) ? "" : rest.substr(pathStart);

    if (authority.empty()) return std::nullopt;
    // Check userinfo
    if (auto at = authority.rfind('@'); at != std::string_view::npos) {
        out.userinfo = std::string(authority.substr(0, at));
        authority.remove_prefix(at + 1);
    }
    if (authority.empty()) return std::nullopt;

    // Parse host & optional port
    if (authority.front() == '[') {
        auto close = authority.find(']');
        if (close == std::string_view::npos) return std::nullopt;
        out.host = toLower(authority.substr(1, close - 1));
        std::string_view tail = authority.substr(close + 1);
        if (!tail.empty()) {
            if (tail.front() != ':') return std::nullopt;
            auto p = parseInt64(tail.substr(1));
            if (!p || *p < 1 || *p > 65535) return std::nullopt;
            out.port = static_cast<uint16_t>(*p);
            out.hasExplicitPort = true;
        }
    } else {
        auto colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            out.host = toLower(authority.substr(0, colon));
            auto p = parseInt64(authority.substr(colon + 1));
            if (!p || *p < 1 || *p > 65535) return std::nullopt;
            out.port = static_cast<uint16_t>(*p);
            out.hasExplicitPort = true;
        } else {
            out.host = toLower(authority);
        }
    }
    if (out.host.empty()) return std::nullopt;
    for (char c : out.host) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == '\\') return std::nullopt;
    }
    if (!out.hasExplicitPort) {
        out.port = (out.scheme == "https") ? 443 : 80;
    }

    if (pathAndQuery.empty()) {
        out.path = "/";
    } else if (pathAndQuery.front() == '?') {
        out.path = "/";
        out.query = std::string(pathAndQuery.substr(1));
    } else {
        auto q = pathAndQuery.find('?');
        if (q == std::string_view::npos) {
            out.path = std::string(pathAndQuery);
        } else {
            out.path = std::string(pathAndQuery.substr(0, q));
            out.query = std::string(pathAndQuery.substr(q + 1));
        }
    }
    return out;
}

int64_t nowEpochMs() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}

int64_t nowEpochSec() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}

int64_t steadyNowMs() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()
    ).count();
}

int64_t steadyNowSec() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()
    ).count();
}

std::string formatIso8601Utc(int64_t epochMs) {
    int64_t sec = epochMs / 1000;
    int64_t ms = epochMs % 1000;
    if (ms < 0) {
        ms += 1000;
        sec -= 1;
    }
    std::time_t tt = static_cast<std::time_t>(sec);
    std::tm tmBuf{};
#ifdef _WIN32
    gmtime_s(&tmBuf, &tt);
#else
    gmtime_r(&tt, &tmBuf);
#endif
    char buf[80];
    std::snprintf(
        buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
        tmBuf.tm_year + 1900, tmBuf.tm_mon + 1, tmBuf.tm_mday,
        tmBuf.tm_hour, tmBuf.tm_min, tmBuf.tm_sec, static_cast<int>(ms)
    );
    return std::string(buf);
}

std::string formatRfc1123Utc(int64_t epochMs) {
    static constexpr const char* kDays[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr const char* kMonths[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    std::time_t tt = static_cast<std::time_t>(epochMs / 1000);
    std::tm tmBuf{};
#ifdef _WIN32
    gmtime_s(&tmBuf, &tt);
#else
    gmtime_r(&tt, &tmBuf);
#endif
    char buf[80];
    std::snprintf(
        buf, sizeof(buf), "%s, %02d %s %04d %02d:%02d:%02d GMT",
        kDays[tmBuf.tm_wday % 7], tmBuf.tm_mday, kMonths[tmBuf.tm_mon % 12],
        tmBuf.tm_year + 1900, tmBuf.tm_hour, tmBuf.tm_min, tmBuf.tm_sec
    );
    return std::string(buf);
}

// Howard Hinnant's days_from_civil (exact, zero-locale, fast)
static int64_t daysFromCivil(int64_t y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

int64_t parseTimestampMs(std::string_view s) noexcept {
    s = trimView(s);
    if (s.empty()) return 0;

    // Numeric timestamp
    if (auto num = parseInt64(s)) {
        // Heuristic: |num| > 10^11 is already ms; guard against signed overflow when scaling seconds -> ms
        if (*num > 100000000000LL || *num < -100000000000LL) return *num;
        return *num * 1000LL;
    }

    // ISO-8601: YYYY-MM-DD[T| ]HH:MM:SS[.sss][Z|+-HH:MM]
    if (s.size() >= 19 && s[4] == '-' && s[7] == '-' && (s[10] == 'T' || s[10] == 't' || s[10] == ' ')) {
        auto year = parseInt64(s.substr(0, 4));
        auto mon = parseInt64(s.substr(5, 2));
        auto day = parseInt64(s.substr(8, 2));
        auto hour = parseInt64(s.substr(11, 2));
        auto min = parseInt64(s.substr(14, 2));
        auto sec = parseInt64(s.substr(17, 2));
        if (!year || !mon || !day || !hour || !min || !sec) return 0;
        if (*year < 1970 || *year > 9999 || *mon < 1 || *mon > 12 || *day < 1 || *day > 31 ||
            *hour < 0 || *hour > 23 || *min < 0 || *min > 59 || *sec < 0 || *sec > 60) {
            return 0;
        }
        int64_t ms = 0;
        std::size_t idx = 19;
        if (idx < s.size() && s[idx] == '.') {
            ++idx;
            int scale = 100;
            while (idx < s.size() && s[idx] >= '0' && s[idx] <= '9') {
                if (scale > 0) {
                    ms += (s[idx] - '0') * scale;
                    scale /= 10;
                }
                ++idx;
            }
        }
        int64_t tzOffsetSec = 0;
        if (idx < s.size() && (s[idx] == '+' || s[idx] == '-')) {
            int sign = (s[idx] == '+') ? 1 : -1;
            ++idx;
            if (idx + 2 <= s.size()) {
                auto tzh = parseInt64(s.substr(idx, 2));
                idx += 2;
                if (idx < s.size() && s[idx] == ':') ++idx;
                int64_t tzm = 0;
                if (idx + 2 <= s.size()) {
                    if (auto m = parseInt64(s.substr(idx, 2))) tzm = *m;
                }
                if (tzh) tzOffsetSec = sign * (*tzh * 3600 + tzm * 60);
            }
        }
        int64_t days = daysFromCivil(*year, static_cast<unsigned>(*mon), static_cast<unsigned>(*day));
        int64_t totalSec = days * 86400LL + *hour * 3600LL + *min * 60LL + *sec - tzOffsetSec;
        return totalSec * 1000LL + ms;
    }
    return 0;
}

std::string renderTemplate(
    std::string_view tpl,
    const std::unordered_map<std::string, std::string>& vars,
    bool escapeHtmlByDefault
) {
    std::string out;
    out.reserve(tpl.size() + 32);
    std::string keyBuf;
    std::size_t pos = 0;
    while (pos < tpl.size()) {
        std::size_t open = tpl.find("{{", pos);
        if (open == std::string_view::npos) {
            out.append(tpl.substr(pos));
            break;
        }
        out.append(tpl.substr(pos, open - pos));
        std::size_t close = tpl.find("}}", open + 2);
        if (close == std::string_view::npos) {
            out.append(tpl.substr(open));
            break;
        }
        std::string_view expr = tpl.substr(open + 2, close - (open + 2));
        // Trim whitespace and optional Nunjucks '-' markers
        if (!expr.empty() && expr.front() == '-') expr.remove_prefix(1);
        if (!expr.empty() && expr.back() == '-') expr.remove_suffix(1);
        expr = trimView(expr);

        bool isSafe = false;
        if (auto pipe = expr.find('|'); pipe != std::string_view::npos) {
            std::string_view filter = trimView(expr.substr(pipe + 1));
            if (iequals(filter, "safe")) isSafe = true;
            expr = trimView(expr.substr(0, pipe));
        }

        keyBuf.assign(expr.data(), expr.size());
        auto it = vars.find(keyBuf);
        if (it != vars.end()) {
            if (escapeHtmlByDefault && !isSafe) {
                out += escapeHtml(it->second);
            } else {
                out += it->second;
            }
        }
        pos = close + 2;
    }
    return out;
}

std::string stripHtmlTags(std::string_view html) {
    std::string out;
    out.reserve(html.size());
    bool inTag = false;
    for (char c : html) {
        if (c == '<') {
            inTag = true;
        } else if (c == '>') {
            inTag = false;
        } else if (!inTag) {
            out.push_back(c);
        }
    }
    return out;
}

} // namespace xaline::util
