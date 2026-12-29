#include "waline/Security.h"

#include <algorithm>
#include <cctype>
#include <regex>

#include "runtime/HttpClient.h"
#include "util/Json.h"
#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::waline {

namespace {

constexpr std::size_t kMaxRegexPatternLen = 256;
constexpr std::size_t kMaxRegexInputLen = 32768;

// Recognizes explicit JS-style regex literals: /pattern/ or /pattern/i (optional i/g/m/u/s flags)
bool parseExplicitRegexLiteral(std::string_view raw, std::string_view& patternOut) noexcept {
    if (raw.size() < 2 || raw.front() != '/') return false;
    auto lastSlash = raw.rfind('/');
    if (lastSlash == 0 || lastSlash == std::string_view::npos) return false;
    std::string_view flags = raw.substr(lastSlash + 1);
    for (char c : flags) {
        if (c != 'i' && c != 'g' && c != 'm' && c != 's' && c != 'u') return false;
    }
    patternOut = raw.substr(1, lastSlash - 1);
    return !patternOut.empty() && patternOut.size() <= kMaxRegexPatternLen;
}

} // namespace

struct CompiledSecurityRules::Impl {
    struct DomainRule {
        std::string raw;
        bool isRegex = false;
        std::optional<std::regex> re;
    };
    struct WordRule {
        std::string lowerLiteral;
        bool isRegex = false;
        std::optional<std::regex> re;
    };

    std::vector<DomainRule> secureDomains;
    std::vector<WordRule> forbiddenWords;
    bool hasRegexDomains = false;
    bool hasRegexWords = false;
};

CompiledSecurityRules::CompiledSecurityRules() : mImpl(std::make_unique<Impl>()) {}
CompiledSecurityRules::~CompiledSecurityRules() = default;
CompiledSecurityRules::CompiledSecurityRules(CompiledSecurityRules&&) noexcept = default;
CompiledSecurityRules& CompiledSecurityRules::operator=(CompiledSecurityRules&&) noexcept = default;

bool CompiledSecurityRules::hasRegexSecureDomains() const noexcept {
    return mImpl && mImpl->hasRegexDomains;
}

bool CompiledSecurityRules::hasRegexForbiddenWords() const noexcept {
    return mImpl && mImpl->hasRegexWords;
}

void CompiledSecurityRules::compile(const Config& cfg) {
    if (!mImpl) mImpl = std::make_unique<Impl>();
    mImpl->secureDomains.clear();
    mImpl->secureDomains.reserve(cfg.secureDomains.size());
    mImpl->hasRegexDomains = false;
    for (const auto& rule : cfg.secureDomains) {
        if (rule.empty()) continue;
        Impl::DomainRule dr;
        dr.raw = rule;
        std::string_view pat;
        if (parseExplicitRegexLiteral(rule, pat)) {
            dr.isRegex = true;
            try {
                // RFC 4343: DNS hostnames are case-insensitive (and parsed hosts are lowercased)
                dr.re.emplace(pat.data(), pat.size(), std::regex::ECMAScript | std::regex::icase);
                mImpl->hasRegexDomains = true;
            } catch (...) {
                dr.re.reset();
            }
        }
        mImpl->secureDomains.push_back(std::move(dr));
    }

    mImpl->forbiddenWords.clear();
    mImpl->forbiddenWords.reserve(cfg.forbiddenWords.size());
    mImpl->hasRegexWords = false;
    for (const auto& word : cfg.forbiddenWords) {
        if (word.empty()) continue;
        Impl::WordRule wr;
        wr.lowerLiteral = util::toLower(word);
        // Only compile explicit /pattern/ rules as ECMAScript regex; plain words (e.g. "spam.com", "c++")
        // are always matched as fast O(N) case-insensitive literals without regex backtracking risk.
        std::string_view pat;
        if (parseExplicitRegexLiteral(word, pat)) {
            try {
                wr.re.emplace(pat.data(), pat.size(), std::regex::ECMAScript | std::regex::icase);
                wr.isRegex = true;
                mImpl->hasRegexWords = true;
            } catch (...) {
                wr.isRegex = false;
            }
        }
        mImpl->forbiddenWords.push_back(std::move(wr));
    }
}

bool CompiledSecurityRules::matchesSecureDomainHost(std::string_view hostname) const {
    if (!mImpl || hostname.empty()) return false;
    if (hostname.size() > 255) return false;
    std::string hostStr;
    for (const auto& rule : mImpl->secureDomains) {
        if (rule.isRegex) {
            if (rule.re) {
                if (hostStr.empty()) hostStr.assign(hostname);
                try {
                    if (std::regex_search(hostStr, *rule.re)) return true;
                } catch (...) {
                }
            }
        } else if (util::iequals(rule.raw, hostname)) {
            return true;
        }
    }
    return false;
}

bool CompiledSecurityRules::containsForbiddenWord(std::string_view content) const {
    if (!mImpl || mImpl->forbiddenWords.empty() || content.empty()) return false;
    std::string lowContent;
    std::string_view bounded = (content.size() > kMaxRegexInputLen)
        ? content.substr(0, kMaxRegexInputLen)
        : content;
    for (const auto& rule : mImpl->forbiddenWords) {
        if (rule.isRegex && rule.re) {
            try {
                if (std::regex_search(bounded.begin(), bounded.end(), *rule.re)) return true;
            } catch (...) {
            }
        } else {
            if (lowContent.empty()) lowContent = util::toLower(content);
            if (lowContent.find(rule.lowerLiteral) != std::string::npos) return true;
        }
    }
    return false;
}

bool AuthRateLimiter::isLimited(std::string_view key, int maxHits, int64_t windowSec, int64_t nowSec) const {
    if (maxHits <= 0 || windowSec <= 0 || key.empty()) return false;
    if (nowSec < 0) nowSec = util::steadyNowSec();
    std::lock_guard lock(mMutex);
    auto it = mBuckets.find(key);
    if (it == mBuckets.end() || !it->second.initialized) return false;
    if (nowSec - it->second.windowStartSec >= windowSec) return false;
    return it->second.count >= maxHits;
}

bool AuthRateLimiter::allowAndRecord(std::string_view key, int maxHits, int64_t windowSec, int64_t nowSec) {
    if (maxHits <= 0 || windowSec <= 0 || key.empty()) return true;
    if (nowSec < 0) nowSec = util::steadyNowSec();
    std::lock_guard lock(mMutex);
    if (mBuckets.size() >= kMaxBuckets) {
        for (auto it = mBuckets.begin(); it != mBuckets.end(); ) {
            if (!it->second.initialized || nowSec - it->second.windowStartSec >= windowSec) {
                it = mBuckets.erase(it);
            } else {
                ++it;
            }
        }
        if (mBuckets.size() >= kMaxBuckets) mBuckets.clear();
    }
    auto it = mBuckets.find(key);
    if (it == mBuckets.end()) {
        it = mBuckets.emplace(std::string(key), Bucket{}).first;
    }
    auto& b = it->second;
    if (!b.initialized || (nowSec - b.windowStartSec) >= windowSec) {
        b.initialized = true;
        b.windowStartSec = nowSec;
        b.count = 1;
        return true;
    }
    if (b.count >= maxHits) return false;
    ++b.count;
    return true;
}

void AuthRateLimiter::recordFailure(std::string_view key, int64_t windowSec, int64_t nowSec) {
    if (windowSec <= 0 || key.empty()) return;
    if (nowSec < 0) nowSec = util::steadyNowSec();
    std::lock_guard lock(mMutex);
    if (mBuckets.size() >= kMaxBuckets) {
        for (auto it = mBuckets.begin(); it != mBuckets.end(); ) {
            if (!it->second.initialized || nowSec - it->second.windowStartSec >= windowSec) {
                it = mBuckets.erase(it);
            } else {
                ++it;
            }
        }
        if (mBuckets.size() >= kMaxBuckets) mBuckets.clear();
    }
    auto it = mBuckets.find(key);
    if (it == mBuckets.end()) {
        it = mBuckets.emplace(std::string(key), Bucket{}).first;
    }
    auto& b = it->second;
    if (!b.initialized || (nowSec - b.windowStartSec) >= windowSec) {
        b.initialized = true;
        b.windowStartSec = nowSec;
        b.count = 1;
    } else {
        ++b.count;
    }
}

void AuthRateLimiter::clear(std::string_view key) {
    if (key.empty()) return;
    std::lock_guard lock(mMutex);
    if (auto it = mBuckets.find(key); it != mBuckets.end()) {
        mBuckets.erase(it);
    }
}

bool TotpReplayGuard::consumeStep(std::string_view userId, int64_t timeStep) {
    if (userId.empty()) return false;
    std::lock_guard lock(mMutex);
    if (mLastStepByUser.size() >= kMaxEntries) {
        int64_t cutoff = timeStep - 10;
        for (auto it = mLastStepByUser.begin(); it != mLastStepByUser.end(); ) {
            if (it->second < cutoff) it = mLastStepByUser.erase(it);
            else ++it;
        }
        if (mLastStepByUser.size() >= kMaxEntries) mLastStepByUser.clear();
    }
    auto it = mLastStepByUser.find(userId);
    if (it != mLastStepByUser.end()) {
        if (timeStep <= it->second) {
            return false; // Replayed or older TOTP step rejected!
        }
        it->second = timeStep;
        return true;
    }
    mLastStepByUser.emplace(std::string(userId), timeStep);
    return true;
}

bool matchesSecureDomain(std::string_view rule, std::string_view hostname) {
    if (hostname.empty() || rule.empty() || hostname.size() > 255) return false;
    std::string_view pat;
    if (parseExplicitRegexLiteral(rule, pat)) {
        try {
            std::regex re(pat.data(), pat.size(), std::regex::ECMAScript | std::regex::icase);
            return std::regex_search(std::string(hostname), re);
        } catch (...) {
            return false;
        }
    }
    return util::iequals(rule, hostname);
}

bool checkReferrerSecureDomains(
    const Config& cfg,
    const std::vector<OAuthServiceInfo>& oauthServices,
    std::string_view path,
    bool hasOAuthCode,
    std::string_view refererHeader,
    std::string_view originHeader,
    const CompiledSecurityRules* compiled
) {
    if (cfg.secureDomains.empty()) return true;

    // Whitelisted paths matching Waline BaseLogic & Worker
    if (path == "/api/comment/rss" || path == "/comment/rss") return true;
    if ((path == "/api/oauth" || path == "/oauth") && hasOAuthCode) return true;

    std::string checkedHost;
    if (!refererHeader.empty()) {
        auto u = util::parseHttpUrl(refererHeader);
        if (!u) return false;
        checkedHost = u->host;
    } else if (!originHeader.empty()) {
        auto u = util::parseHttpUrl(originHeader);
        if (!u) return false;
        checkedHost = u->host;
    } else {
        return false;
    }

    if (checkedHost == "localhost" || checkedHost == "127.0.0.1") return true;
    for (const auto& svc : oauthServices) {
        if (!svc.origin.empty() && util::iequals(svc.origin, checkedHost)) return true;
    }
    if (compiled) {
        return compiled->matchesSecureDomainHost(checkedHost);
    }
    for (const auto& rule : cfg.secureDomains) {
        if (matchesSecureDomain(rule, checkedHost)) return true;
    }
    return false;
}

std::optional<std::string> validateOAuthRedirect(
    std::string_view value,
    std::string_view serverUrl,
    const std::vector<std::string>& secureDomains
) {
    if (value.empty()) return std::nullopt;
    for (unsigned char c : value) {
        if (std::isspace(c) || c == '\\') return std::nullopt;
    }
    if (value.front() == '/') {
        if (value.size() >= 2 && value[1] == '/') return std::nullopt;
        return std::string(value);
    }

    auto target = util::parseHttpUrl(value);
    if (!target || !target->userinfo.empty()) return std::nullopt;

    auto matchesTrusted = [&](std::string_view entry) -> bool {
        if (entry.empty()) return false;
        if (entry.find("://") != std::string_view::npos) {
            auto trustedUrl = util::parseHttpUrl(entry);
            return trustedUrl && trustedUrl->origin() == target->origin();
        }
        bool defaultPort = (target->scheme == "http" && target->port == 80) ||
                           (target->scheme == "https" && target->port == 443);
        return (!target->hasExplicitPort || defaultPort) && util::iequals(entry, target->host);
    };

    if (matchesTrusted(serverUrl)) return std::string(value);
    for (const auto& dom : secureDomains) {
        if (matchesTrusted(dom)) return std::string(value);
    }
    return std::nullopt;
}

bool isIpDisallowed(const Config& cfg, std::string_view ip) noexcept {
    if (ip.empty() || cfg.disallowIpList.empty()) return false;
    for (const auto& blocked : cfg.disallowIpList) {
        if (blocked == ip) return true;
    }
    return false;
}

bool containsForbiddenWord(const Config& cfg, std::string_view content) {
    if (cfg.forbiddenWords.empty() || content.empty()) return false;
    std::string lowContent;
    std::string_view bounded = (content.size() > kMaxRegexInputLen)
        ? content.substr(0, kMaxRegexInputLen)
        : content;
    for (const auto& word : cfg.forbiddenWords) {
        if (word.empty()) continue;
        std::string_view pat;
        if (parseExplicitRegexLiteral(word, pat)) {
            try {
                std::regex re(pat.data(), pat.size(), std::regex::ECMAScript | std::regex::icase);
                if (std::regex_search(bounded.begin(), bounded.end(), re)) return true;
            } catch (...) {
            }
        } else {
            if (lowContent.empty()) lowContent = util::toLower(content);
            if (lowContent.find(util::toLower(word)) != std::string::npos) return true;
        }
    }
    return false;
}

bool verifyCaptcha(
    const Config& cfg,
    std::string_view turnstileToken,
    std::string_view recaptchaToken,
    std::string_view remoteIp
) {
    const bool useTurnstile = !cfg.turnstileSecret.empty();
    const std::string& secret = useTurnstile ? cfg.turnstileSecret : cfg.recaptchaV3Secret;
    if (secret.empty()) return true;

    std::string_view token = useTurnstile ? turnstileToken : recaptchaToken;
    if (token.empty()) return false;

    std::string form = "secret=" + util::urlEncode(secret) +
                       "&response=" + util::urlEncode(token) +
                       "&remoteip=" + util::urlEncode(remoteIp);
    const char* endpoint = useTurnstile
        ? "https://challenges.cloudflare.com/turnstile/v0/siteverify"
        : "https://recaptcha.net/recaptcha/api/siteverify";

    auto resp = runtime::HttpClient::postForm(endpoint, form, {}, 5000);
    if (!resp.ok()) {
        log::warn("Captcha verify request failed (status={}, err={})", resp.status, resp.error);
        return false;
    }
    auto doc = json::ReadDoc::parse(resp.body);
    if (!doc || !yyjson_is_obj(doc.root())) return false;
    auto ok = json::asBool(yyjson_obj_get(doc.root(), "success"));
    return ok && *ok;
}

bool checkAkismetSpam(
    const Config& cfg,
    const db::CommentRow& comment,
    std::string_view serverUrl
) {
    if (cfg.akismetKey.empty() || comment.ip.empty()) return false;
    std::string_view blog = !cfg.siteUrl.empty() ? std::string_view(cfg.siteUrl) : serverUrl;
    if (blog.empty()) return false;

    std::string form =
        "api_key=" + util::urlEncode(cfg.akismetKey) +
        "&blog=" + util::urlEncode(blog) +
        "&user_ip=" + util::urlEncode(comment.ip) +
        "&user_agent=" + util::urlEncode(comment.ua) +
        "&comment_type=comment"
        "&comment_author=" + util::urlEncode(comment.nick) +
        "&comment_content=" + util::urlEncode(comment.comment);

    auto resp = runtime::HttpClient::postForm("https://rest.akismet.com/1.1/comment-check", form, {}, 3000);
    if (!resp.ok()) return false;
    return util::trimView(resp.body) == "true";
}

} // namespace xaline::waline
