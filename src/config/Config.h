#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace xaline {

struct Config {
    // Server & Network
    std::string profile = "eco"; // eco (multi-service VPS default) | auto (cgroup) | max
    std::string host = "0.0.0.0";
    uint16_t port = 8360; // Official Waline default port
    std::string unixSocketPath; // Optional POSIX AF_UNIX path (UNIX_SOCKET or HOST=unix:/path)
    uint32_t unixSocketMode = 0660;
    std::string ioEngine = "auto"; // auto (io_uring -> epoll) | io_uring | epoll
    bool enableGzip = true; // Pre-compressed PublicReadCache + dynamic gzip for large responses
    bool enableSandbox = true; // Linux Landlock + PR_SET_NO_NEW_PRIVS self-sandbox
    int workerThreads = 1;
    int dbReaders = 1;
    int sqliteCacheKb = 512; // Default SQLite page cache per connection (eco: 512 KiB)
    std::size_t readCacheMaxBytes = 256 * 1024; // Bounded strongly-consistent public GET cache (0 = off)
    int httpIdleTimeoutSec = 30;
    int httpReadTimeoutSec = 15;
    std::size_t maxBodyBytes = 5 * 1024 * 1024; // 5 MiB (matches Waline payload limit)
    std::size_t maxConnections = 1024;
    bool trustProxy = true;
    std::string logLevel = "info";

    // Storage (SQLite)
    std::string sqlitePath = "./waline.sqlite";
    std::string tablePrefix = "wl_";

    // Auth & Security
    std::string jwtSecret;
    bool jwtSecretEphemeral = false;
    int64_t jwtTtlSec = 30 * 86400; // 30 days default session TTL (0 = no exp)
    bool authRateLimit = true;
    std::string serverUrl;
    std::string siteName = "Waline";
    std::string siteUrl;
    std::vector<std::string> secureDomains;
    std::vector<std::string> disallowIpList;
    std::vector<std::string> forbiddenWords;
    bool forceLogin = false;
    bool audit = false;
    int ipQps = 60;
    int likeIncMax = 1;

    // Proof of Work
    std::string powSecret;
    int powMax = 256;
    int powTtl = 120;

    // Captcha & Spam
    std::string turnstileKey;
    std::string turnstileSecret;
    std::string recaptchaV3Key;
    std::string recaptchaV3Secret;
    std::string akismetKey;

    // Comment presentation
    bool disableUserAgent = false;
    bool disableRegion = false;
    bool disableAuthorNotify = false;
    std::optional<std::vector<int>> levels; // nullopt if disabled
    std::string avatarProxy;
    std::string gravatarStr;
    bool exposeQqAvatarFromMail = false; // Privacy default: never leak plaintext QQ number from @qq.com mail
    std::string ip2regionDbV4;
    std::string ip2regionDbV6;
    std::string regionLookupUrl;
    std::string regionLookupToken;

    // Markdown toggles
    bool mdEmoji = true;
    bool mdSub = true;
    bool mdSup = true;
    bool mdSpoiler = true;
    bool mdHighlight = true;
    std::size_t mdCacheCapacity = 256;

    // OAuth & Admin UI
    std::string oauthUrl = "https://oauth.lithub.cc";
    bool disableOAuthDiscovery = false;
    std::string adminAssetUrl = "https://unpkg.com/@waline/admin";

    // Webhook & Notifications
    std::string webhookUrl;
    bool syncNotify = false; // async by default for sub-ms POST /api/comment
    std::string authorEmail;
    std::string senderEmail;
    std::string senderName;
    std::string resendApiKey;

    // SMTP
    std::string smtpHost;
    uint16_t smtpPort = 465;
    bool smtpSecure = true;
    std::string smtpUser;
    std::string smtpPass;

    // Custom notification templates
    std::string mailSubject;
    std::string mailTemplate;
    std::string mailSubjectAdmin;
    std::string mailTemplateAdmin;
    std::string discordWebhook;
    std::string discordTemplate;
    std::string tgBotToken;
    std::string tgChatId;
    std::string tgTemplate;
    std::string larkWebhook;
    std::string larkSecret;
    std::string larkTemplate;
    std::string scKey;
    std::string scTemplate;
    std::string pushPlusKey;
    std::string pushPlusTopic;
    std::string pushPlusTemplate;
    std::string pushPlusChannel;
    std::string pushPlusWebhook;
    std::string pushPlusCallbackUrl;
    std::string qmsgKey;
    std::string qmsgHost;
    std::string qqId;
    std::string qqTemplate;
    std::string qywxAm;
    std::string qywxProxy;
    std::string qywxProxyPort;
    std::string wxTemplate;

    bool hasMailService() const noexcept {
        return (!resendApiKey.empty() && !senderEmail.empty()) || !smtpHost.empty();
    }

    static Config loadFromEnvironment(
        const std::string& envFilePath = ".env",
        std::string_view profileOverride = ""
    );
};

} // namespace xaline
