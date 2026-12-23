#include "config/Config.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <thread>
#include <unordered_map>

#include "util/Crypto.h"
#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline {

namespace {

std::unordered_map<std::string, std::string> parseDotEnvFile(const std::string& path) {
    std::unordered_map<std::string, std::string> envMap;
    std::ifstream ifs(path);
    if (!ifs.is_open()) return envMap;

    std::string line;
    while (std::getline(ifs, line)) {
        auto view = util::trimView(line);
        if (view.empty() || view.front() == '#') continue;
        if (view.starts_with("export ")) {
            view.remove_prefix(7);
            view = util::trimView(view);
        }
        auto eq = view.find('=');
        if (eq == std::string_view::npos) continue;
        std::string key(util::trimView(view.substr(0, eq)));
        std::string_view val = util::trimView(view.substr(eq + 1));
        if (val.size() >= 2 && ((val.front() == '"' && val.back() == '"') ||
                                (val.front() == '\'' && val.back() == '\''))) {
            val = val.substr(1, val.size() - 2);
        }
        if (!key.empty()) {
            envMap[std::move(key)] = std::string(val);
        }
    }
    return envMap;
}

class EnvReader {
    std::unordered_map<std::string, std::string> mDotEnv;

public:
    explicit EnvReader(const std::string& envPath) : mDotEnv(parseDotEnvFile(envPath)) {}

    std::optional<std::string> get(const char* name) const {
        if (const char* v = std::getenv(name); v != nullptr && *v != '\0') {
            return std::string(v);
        }
        if (auto it = mDotEnv.find(name); it != mDotEnv.end() && !it->second.empty()) {
            return it->second;
        }
        return std::nullopt;
    }

    std::string getStr(const char* name, std::string fallback = "") const {
        if (auto v = get(name)) return *v;
        return fallback;
    }

    int getInt(const char* name, int fallback) const {
        if (auto v = get(name)) {
            if (auto parsed = util::parseInt64(util::trimView(*v))) {
                return static_cast<int>(*parsed);
            }
        }
        return fallback;
    }

    bool getBool(const char* name, bool fallback = false) const {
        if (auto v = get(name)) {
            return !util::isFalseString(*v);
        }
        return fallback;
    }
};

} // namespace

Config Config::loadFromEnvironment(const std::string& envFilePath) {
    EnvReader env(envFilePath);
    Config cfg;

    cfg.host = env.getStr("HOST", env.getStr("XALINE_HOST", "0.0.0.0"));
    cfg.port = static_cast<uint16_t>(env.getInt("PORT", env.getInt("LEAN_PORT", 8360)));

    unsigned hw = std::thread::hardware_concurrency();
    int defaultWorkers = hw >= 4 ? 4 : (hw >= 2 ? 2 : 1);
    cfg.workerThreads = std::max(1, env.getInt("XALINE_THREADS", defaultWorkers));
    cfg.dbReaders = std::max(1, env.getInt("XALINE_DB_READERS", std::min(defaultWorkers, 4)));
    cfg.sqliteCacheKb = std::max(512, env.getInt("XALINE_SQLITE_CACHE_KB", 4096));
    cfg.httpIdleTimeoutSec = std::max(5, env.getInt("XALINE_IDLE_TIMEOUT", 30));
    cfg.httpReadTimeoutSec = std::max(5, env.getInt("XALINE_READ_TIMEOUT", 15));
    cfg.trustProxy = env.getBool("TRUST_PROXY", true);
    cfg.logLevel = util::toLower(env.getStr("LOG_LEVEL", env.getStr("XALINE_LOG_LEVEL", "info")));

    // SQLite path: Waline SQLITE_PATH can be a directory or a file path
    std::string sqlitePathEnv = env.getStr("SQLITE_PATH", "");
    std::string sqliteDbName = env.getStr("SQLITE_DB", "waline");
    if (!sqlitePathEnv.empty()) {
        std::filesystem::path p(sqlitePathEnv);
        if (p.extension() == ".sqlite" || p.extension() == ".db" || p.extension() == ".sqlite3" ||
            sqlitePathEnv == ":memory:") {
            cfg.sqlitePath = sqlitePathEnv;
        } else {
            cfg.sqlitePath = (p / (sqliteDbName + ".sqlite")).string();
        }
    } else {
        cfg.sqlitePath = "./" + sqliteDbName + ".sqlite";
    }
    cfg.tablePrefix = env.getStr("SQLITE_PREFIX", "wl_");
    if (!util::isValidSqlIdentifier(cfg.tablePrefix)) {
        cfg.tablePrefix = "wl_";
    }

    cfg.jwtSecret = env.getStr("JWT_TOKEN", "");
    if (cfg.jwtSecret.empty()) {
        cfg.jwtSecret = crypto::randomHex(32);
        log::warn("JWT_TOKEN is not set; generated an ephemeral secret (tokens reset on restart).");
    }

    cfg.serverUrl = env.getStr("SERVER_URL", "");
    cfg.siteName = env.getStr("SITE_NAME", "Waline");
    cfg.siteUrl = env.getStr("SITE_URL", "");

    if (auto sd = env.get("SECURE_DOMAINS")) {
        cfg.secureDomains = util::split(*sd, ',', true, true);
    }
    if (auto dips = env.get("DISALLOW_IP_LIST")) {
        cfg.disallowIpList = util::split(*dips, ',', true, true);
    }
    if (auto fw = env.get("FORBIDDEN_WORDS")) {
        cfg.forbiddenWords = util::split(*fw, ',', true, true);
    }

    cfg.forceLogin = util::iequals(env.getStr("LOGIN", ""), "force");
    cfg.audit = env.getBool("COMMENT_AUDIT", false);
    cfg.ipQps = std::max(0, env.getInt("IPQPS", 60));
    cfg.likeIncMax = std::max(1, env.getInt("LIKE_INC_MAX", 1));

    cfg.powSecret = util::trim(env.getStr("POW_SECRET", ""));
    cfg.powMax = std::clamp(env.getInt("POW_MAX", 256), 1, 4096);
    cfg.powTtl = std::clamp(env.getInt("POW_TTL", 120), 1, 86400);

    cfg.turnstileKey = env.getStr("TURNSTILE_KEY", "");
    cfg.turnstileSecret = util::trim(env.getStr("TURNSTILE_SECRET", ""));
    cfg.recaptchaV3Key = env.getStr("RECAPTCHA_V3_KEY", "");
    cfg.recaptchaV3Secret = util::trim(env.getStr("RECAPTCHA_V3_SECRET", ""));
    std::string akismet = env.getStr("AKISMET_KEY", "");
    if (!akismet.empty() && !util::isFalseString(akismet)) {
        cfg.akismetKey = std::move(akismet);
    }

    cfg.disableUserAgent = env.getBool("DISABLE_USERAGENT", false);
    cfg.disableRegion = env.getBool("DISABLE_REGION", false);
    cfg.disableAuthorNotify = env.getBool("DISABLE_AUTHOR_NOTIFY", false);

    if (auto lv = env.get("LEVELS"); lv && !util::isFalseString(*lv)) {
        std::vector<int> parsedLevels;
        for (const auto& tok : util::split(*lv, ',', true, true)) {
            if (auto n = util::parseInt64(tok)) {
                parsedLevels.push_back(static_cast<int>(*n));
            }
        }
        if (!parsedLevels.empty()) {
            cfg.levels = std::move(parsedLevels);
        }
    }

    if (auto ap = env.get("AVATAR_PROXY"); ap && !util::isFalseString(*ap)) {
        cfg.avatarProxy = *ap;
    }
    cfg.gravatarStr = env.getStr("GRAVATAR_STR", "");
    cfg.ip2regionDbV4 = env.getStr("IP2REGION_DB_V4", env.getStr("IP2REGION_DB", ""));
    cfg.ip2regionDbV6 = env.getStr("IP2REGION_DB_V6", "");
    cfg.regionLookupUrl = env.getStr("REGION_LOOKUP_URL", "");
    cfg.regionLookupToken = env.getStr("REGION_LOOKUP_TOKEN", "");

    cfg.mdEmoji = env.getBool("MARKDOWN_EMOJI", true);
    cfg.mdSub = env.getBool("MARKDOWN_SUB", true);
    cfg.mdSup = env.getBool("MARKDOWN_SUP", true);
    cfg.mdSpoiler = env.getBool("MARKDOWN_SPOILER", true);
    cfg.mdHighlight = env.getBool("MARKDOWN_HIGHLIGHT", true);
    cfg.mdCacheCapacity = static_cast<std::size_t>(std::max(0, env.getInt("XALINE_MD_CACHE", 256)));

    cfg.oauthUrl = env.getStr("OAUTH_URL", "https://oauth.lithub.cc");
    while (!cfg.oauthUrl.empty() && cfg.oauthUrl.back() == '/') cfg.oauthUrl.pop_back();
    cfg.disableOAuthDiscovery = env.getBool("XALINE_DISABLE_OAUTH_DISCOVERY", false);
    cfg.adminAssetUrl = env.getStr("WALINE_ADMIN_MODULE_ASSET_URL", "https://unpkg.com/@waline/admin");

    cfg.webhookUrl = env.getStr("WEBHOOK", "");
    cfg.syncNotify = env.getBool("XALINE_SYNC_NOTIFY", false);
    cfg.authorEmail = env.getStr("AUTHOR_EMAIL", "");
    cfg.senderEmail = env.getStr("SENDER_EMAIL", "");
    cfg.senderName = env.getStr("SENDER_NAME", "");
    cfg.resendApiKey = env.getStr("RESEND_API_KEY", "");

    cfg.smtpHost = env.getStr("SMTP_HOST", "");
    cfg.smtpPort = static_cast<uint16_t>(env.getInt("SMTP_PORT", 465));
    cfg.smtpSecure = env.getBool("SMTP_SECURE", cfg.smtpPort == 465);
    cfg.smtpUser = env.getStr("SMTP_USER", "");
    cfg.smtpPass = env.getStr("SMTP_PASS", "");

    cfg.mailSubject = env.getStr("MAIL_SUBJECT", "");
    cfg.mailTemplate = env.getStr("MAIL_TEMPLATE", "");
    cfg.mailSubjectAdmin = env.getStr("MAIL_SUBJECT_ADMIN", "");
    cfg.mailTemplateAdmin = env.getStr("MAIL_TEMPLATE_ADMIN", "");
    cfg.discordWebhook = env.getStr("DISCORD_WEBHOOK", "");
    cfg.discordTemplate = env.getStr("DISCORD_TEMPLATE", "");
    cfg.tgBotToken = env.getStr("TG_BOT_TOKEN", "");
    cfg.tgChatId = env.getStr("TG_CHAT_ID", "");
    cfg.tgTemplate = env.getStr("TG_TEMPLATE", "");
    cfg.larkWebhook = env.getStr("LARK_WEBHOOK", "");
    cfg.larkSecret = env.getStr("LARK_SECRET", "");
    cfg.larkTemplate = env.getStr("LARK_TEMPLATE", "");
    cfg.scKey = util::trim(env.getStr("SC_KEY", ""));
    cfg.scTemplate = env.getStr("SC_TEMPLATE", "");
    cfg.pushPlusKey = env.getStr("PUSH_PLUS_KEY", "");
    cfg.pushPlusTopic = env.getStr("PUSH_PLUS_TOPIC", "");
    cfg.pushPlusTemplate = env.getStr("PUSH_PLUS_TEMPLATE", "");
    cfg.pushPlusChannel = env.getStr("PUSH_PLUS_CHANNEL", "");
    cfg.pushPlusWebhook = env.getStr("PUSH_PLUS_WEBHOOK", "");
    cfg.pushPlusCallbackUrl = env.getStr("PUSH_PLUS_CALLBACKURL", "");
    cfg.qmsgKey = env.getStr("QMSG_KEY", "");
    cfg.qmsgHost = env.getStr("QMSG_HOST", "");
    cfg.qqId = env.getStr("QQ_ID", "");
    cfg.qqTemplate = env.getStr("QQ_TEMPLATE", "");
    cfg.qywxAm = env.getStr("QYWX_AM", "");
    cfg.qywxProxy = env.getStr("QYWX_PROXY", "");
    cfg.qywxProxyPort = env.getStr("QYWX_PROXY_PORT", "");
    cfg.wxTemplate = env.getStr("WX_TEMPLATE", "");

    return cfg;
}

} // namespace xaline
