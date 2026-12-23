#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "config/Config.h"
#include "db/Database.h"

namespace xaline::waline {

struct OAuthServiceInfo {
    std::string name;
    std::string origin;
};

bool matchesSecureDomain(std::string_view rule, std::string_view hostname);

bool checkReferrerSecureDomains(
    const Config& cfg,
    const std::vector<OAuthServiceInfo>& oauthServices,
    std::string_view path,
    bool hasOAuthCode,
    std::string_view refererHeader,
    std::string_view originHeader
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
