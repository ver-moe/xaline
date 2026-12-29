#pragma once

#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "config/Config.h"
#include "db/Database.h"
#include "util/StringUtil.h"

namespace xaline::waline {

struct OAuthServiceInfo {
    std::string name;
    std::string origin;
};

// Precompiled security matchers (compiled once at startup; <regex> strictly Pimpl-isolated in Security.cpp!)
class CompiledSecurityRules {
    struct Impl;
    std::unique_ptr<Impl> mImpl;

public:
    CompiledSecurityRules();
    ~CompiledSecurityRules();
    CompiledSecurityRules(CompiledSecurityRules&&) noexcept;
    CompiledSecurityRules& operator=(CompiledSecurityRules&&) noexcept;
    CompiledSecurityRules(const CompiledSecurityRules&) = delete;
    CompiledSecurityRules& operator=(const CompiledSecurityRules&) = delete;

    void compile(const Config& cfg);
    bool matchesSecureDomainHost(std::string_view hostname) const;
    bool containsForbiddenWord(std::string_view content) const;
    bool hasRegexSecureDomains() const noexcept;
    bool hasRegexForbiddenWords() const noexcept;
};

// Bounded-memory per-key fixed-window rate limiter for auth / abuse protection (monotonic steady_clock)
class AuthRateLimiter {
    struct Bucket {
        int64_t windowStartSec = 0;
        int count = 0;
        bool initialized = false;
    };
    static constexpr std::size_t kMaxBuckets = 4096;

    mutable std::mutex mMutex;
    std::unordered_map<std::string, Bucket, util::TransparentSvHash, std::equal_to<>> mBuckets;

public:
    // Returns true if key is currently rate-limited (count >= maxHits within windowSec)
    bool isLimited(std::string_view key, int maxHits, int64_t windowSec, int64_t nowSec = -1) const;
    // Increments counter and returns true if allowed, false if limit exceeded
    bool allowAndRecord(std::string_view key, int maxHits, int64_t windowSec, int64_t nowSec = -1);
    // Records a failure hit without rejecting
    void recordFailure(std::string_view key, int64_t windowSec, int64_t nowSec = -1);
    // Clears key on successful authentication
    void clear(std::string_view key);
};

// Bounded-memory single-use TOTP login replay guard
class TotpReplayGuard {
    static constexpr std::size_t kMaxEntries = 2048;

    std::mutex mMutex;
    std::unordered_map<std::string, int64_t, util::TransparentSvHash, std::equal_to<>> mLastStepByUser;

public:
    // Returns true if this (userId, timeStep) has NOT been used yet and records it; false on replay
    bool consumeStep(std::string_view userId, int64_t timeStep);
};

bool matchesSecureDomain(std::string_view rule, std::string_view hostname);

bool checkReferrerSecureDomains(
    const Config& cfg,
    const std::vector<OAuthServiceInfo>& oauthServices,
    std::string_view path,
    bool hasOAuthCode,
    std::string_view refererHeader,
    std::string_view originHeader,
    const CompiledSecurityRules* compiled = nullptr
);

// Exact match with @waline/core validateOAuthRedirect
std::optional<std::string> validateOAuthRedirect(
    std::string_view value,
    std::string_view serverUrl,
    const std::vector<std::string>& secureDomains
);

bool isIpDisallowed(const Config& cfg, std::string_view ip) noexcept;
bool containsForbiddenWord(const Config& cfg, std::string_view content);

// External verification calls (invoke on worker thread!)
bool verifyCaptcha(
    const Config& cfg,
    std::string_view turnstileToken,
    std::string_view recaptchaToken,
    std::string_view remoteIp
);

bool checkAkismetSpam(
    const Config& cfg,
    const db::CommentRow& comment,
    std::string_view serverUrl
);

} // namespace xaline::waline
