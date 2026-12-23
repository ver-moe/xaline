#include "util/UserAgent.h"

#include <cctype>

namespace xaline::util {

namespace {

std::string extractVersionAfter(std::string_view s, std::string_view token, char sep = '/') {
    auto pos = s.find(token);
    if (pos == std::string_view::npos) return {};
    pos += token.size();
    if (sep != '\0') {
        if (pos >= s.size() || (s[pos] != sep && s[pos] != ' ')) return {};
        ++pos;
    }
    while (pos < s.size() && s[pos] == ' ') ++pos;
    std::size_t start = pos;
    while (pos < s.size()) {
        char c = s[pos];
        if ((c >= '0' && c <= '9') || c == '.' || c == '_') {
            ++pos;
        } else {
            break;
        }
    }
    std::string ver(s.substr(start, pos - start));
    for (char& c : ver) {
        if (c == '_') c = '.';
    }
    return ver;
}

bool contains(std::string_view hay, std::string_view needle) noexcept {
    return hay.find(needle) != std::string_view::npos;
}

} // namespace

std::string ParsedUserAgent::formatBrowser() const {
    if (browserName.empty() && browserVersion.empty()) return {};
    // Take at most first 2 dot-separated version segments
    std::string shortVer = browserVersion;
    auto dot1 = shortVer.find('.');
    if (dot1 != std::string::npos) {
        auto dot2 = shortVer.find('.', dot1 + 1);
        if (dot2 != std::string::npos) {
            shortVer.resize(dot2);
        }
    }
    return browserName + shortVer;
}

std::string ParsedUserAgent::formatOs() const {
    if (osName.empty()) return osVersion;
    if (osVersion.empty()) return osName;
    return osName + " " + osVersion;
}

ParsedUserAgent parseUserAgent(std::string_view ua) {
    ParsedUserAgent res;
    if (ua.empty()) return res;

    // Browser detection (order matters — most specific tokens first)
    auto tryBrowser = [&](std::string_view token, const char* name) -> bool {
        if (auto ver = extractVersionAfter(ua, token); !ver.empty()) {
            res.browserName = name;
            res.browserVersion = std::move(ver);
            return true;
        }
        return false;
    };

    if (!tryBrowser("Edg", "Edge") &&
        !tryBrowser("EdgA", "Edge") &&
        !tryBrowser("EdgiOS", "Edge") &&
        !tryBrowser("Edge", "Edge") &&
        !tryBrowser("OPR", "Opera") &&
        !tryBrowser("Vivaldi", "Vivaldi") &&
        !tryBrowser("MicroMessenger", "WeChat") &&
        !tryBrowser("QQBrowser", "QQBrowser") &&
        !tryBrowser("UCBrowser", "UCBrowser") &&
        !tryBrowser("SamsungBrowser", "Samsung Internet") &&
        !tryBrowser("Firefox", "Firefox") &&
        !tryBrowser("FxiOS", "Firefox") &&
        !tryBrowser("CriOS", "Chrome") &&
        !tryBrowser("Chrome", "Chrome") &&
        !tryBrowser("Chromium", "Chromium")) {
        if (contains(ua, "Safari/") && !contains(ua, "Chrome")) {
            res.browserName = contains(ua, "Mobile") ? "Mobile Safari" : "Safari";
            res.browserVersion = extractVersionAfter(ua, "Version");
            if (res.browserVersion.empty()) res.browserVersion = extractVersionAfter(ua, "Safari");
        } else {
            tryBrowser("curl", "curl");
        }
    }

    // OS detection
    if (contains(ua, "Windows NT ")) {
        res.osName = "Windows";
        std::string nt = extractVersionAfter(ua, "Windows NT", ' ');
        if (nt == "10.0") res.osVersion = "10";
        else if (nt == "11.0") res.osVersion = "11";
        else if (nt == "6.3") res.osVersion = "8.1";
        else if (nt == "6.2") res.osVersion = "8";
        else if (nt == "6.1") res.osVersion = "7";
        else res.osVersion = std::move(nt);
    } else if (contains(ua, "HarmonyOS")) {
        res.osName = "HarmonyOS";
        res.osVersion = extractVersionAfter(ua, "HarmonyOS", ' ');
    } else if (contains(ua, "Android")) {
        res.osName = "Android";
        res.osVersion = extractVersionAfter(ua, "Android", ' ');
    } else if (contains(ua, "iPhone") || contains(ua, "iPad") || contains(ua, "iPod")) {
        res.osName = "iOS";
        res.osVersion = extractVersionAfter(ua, "OS", ' ');
    } else if (contains(ua, "Mac OS X")) {
        res.osName = "macOS";
        res.osVersion = extractVersionAfter(ua, "Mac OS X", ' ');
    } else if (contains(ua, "CrOS")) {
        res.osName = "Chromium OS";
    } else if (contains(ua, "Ubuntu")) {
        res.osName = "Ubuntu";
    } else if (contains(ua, "Linux")) {
        res.osName = "Linux";
    }

    return res;
}

} // namespace xaline::util
