#include "config/Config.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>
#include <unordered_map>

#ifndef _WIN32
#include <sched.h>
#endif

#include "util/Crypto.h"
#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline {

namespace {

#ifndef _WIN32
std::string detectCgroupV2Path() {
    std::ifstream ifs("/proc/self/cgroup");
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.starts_with("0::")) {
            std::string rel = line.substr(3);
            if (!rel.empty() && rel.front() == '/') {
                return "/sys/fs/cgroup" + rel;
            }
            return "/sys/fs/cgroup/" + rel;
        }
    }
    return "/sys/fs/cgroup";
}

int detectEffectiveCpus() {
    int hw = static_cast<int>(std::thread::hardware_concurrency());
    if (hw < 1) hw = 1;

    int best = hw;
    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(0, sizeof(mask), &mask) == 0) {
        int aff = CPU_COUNT(&mask);
        if (aff >= 1 && aff < best) best = aff;
    }

    // Respect Linux cgroup v2 cpu.max quota (e.g. "100000 100000" -> 1 vCPU)
    std::string cgDir = detectCgroupV2Path();
    std::ifstream cpuMax(cgDir + "/cpu.max");
    if (!cpuMax.is_open()) cpuMax.open("/sys/fs/cgroup/cpu.max");
    if (cpuMax.is_open()) {
        std::string quotaStr;
        int64_t period = 0;
        if (cpuMax >> quotaStr >> period && quotaStr != "max" && period > 0) {
            if (auto quota = util::parseInt64(quotaStr); quota && *quota > 0) {
                int qCpus = static_cast<int>((*quota + period - 1) / period);
                if (qCpus >= 1 && qCpus < best) best = qCpus;
            }
        }
    }
    return std::max(1, best);
}

int64_t detectEffectiveMemoryMb() {
    int64_t bestMb = 0;
    {
        std::ifstream meminfo("/proc/meminfo");
        std::string line;
        while (std::getline(meminfo, line)) {
            if (line.starts_with("MemTotal:")) {
                std::istringstream iss(line.substr(9));
                int64_t kb = 0;
                if (iss >> kb && kb > 0) bestMb = kb / 1024;
                break;
            }
        }
    }
    std::string cgDir = detectCgroupV2Path();
    std::ifstream memMax(cgDir + "/memory.max");
    if (!memMax.is_open()) memMax.open("/sys/fs/cgroup/memory.max");
    if (memMax.is_open()) {
        std::string s;
        if (memMax >> s && s != "max") {
            if (auto bytes = util::parseInt64(s); bytes && *bytes > 0) {
                int64_t cgMb = std::max<int64_t>(1, *bytes / (1024 * 1024));
                if (bestMb == 0 || cgMb < bestMb) bestMb = cgMb;
            }
        }
    }
    return bestMb;
}
#else
int detectEffectiveCpus() {
    int hw = static_cast<int>(std::thread::hardware_concurrency());
    return hw > 0 ? hw : 1;
}

int64_t detectEffectiveMemoryMb() { return 0; }
#endif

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

Config Config::loadFromEnvironment(const std::string& envFilePath, std::string_view profileOverride) {
    EnvReader env(envFilePath);
    Config cfg;

    cfg.profile = !profileOverride.empty()
        ? util::toLower(profileOverride)
        : util::toLower(env.getStr("XALINE_PROFILE", "eco"));
    if (cfg.profile != "eco" && cfg.profile != "auto" && cfg.profile != "max") {
        cfg.profile = "eco";
    }

    cfg.host = env.getStr("HOST", env.getStr("XALINE_HOST", "0.0.0.0"));
    int rawPort = env.getInt("PORT", env.getInt("LEAN_PORT", 8360));
    cfg.port = static_cast<uint16_t>((rawPort >= 0 && rawPort <= 65535) ? rawPort : 8360);
    cfg.unixSocketPath = util::trim(env.getStr("UNIX_SOCKET", env.getStr("XALINE_UNIX_SOCKET", "")));
    if (cfg.unixSocketPath.empty() && cfg.host.starts_with("unix:")) {
        cfg.unixSocketPath = util::trim(cfg.host.substr(5));
    }
    if (auto um = env.get("UNIX_SOCKET_MODE"); um && !um->empty()) {
        char* endPtr = nullptr;
        unsigned long parsedMode = std::strtoul(um->c_str(), &endPtr, 8);
        if (endPtr && endPtr != um->c_str()) {
            cfg.unixSocketMode = static_cast<uint32_t>(parsedMode & 0777u);
        }
    } else if (auto xum = env.get("XALINE_UNIX_SOCKET_MODE"); xum && !xum->empty()) {
        char* endPtr = nullptr;
        unsigned long parsedMode = std::strtoul(xum->c_str(), &endPtr, 8);
        if (endPtr && endPtr != xum->c_str()) {
            cfg.unixSocketMode = static_cast<uint32_t>(parsedMode & 0777u);
        }
    }

    cfg.ioEngine = util::toLower(env.getStr("XALINE_IO_ENGINE", "auto"));
    if (cfg.ioEngine != "auto" && cfg.ioEngine != "io_uring" && cfg.ioEngine != "epoll") {
        cfg.ioEngine = "auto";
    }
    cfg.enableGzip = env.getBool("XALINE_GZIP", true);
    cfg.enableSandbox = env.getBool("XALINE_SANDBOX", true);

    int effectiveCpus = detectEffectiveCpus();
    int64_t effectiveMemMb = detectEffectiveMemoryMb();
    int defaultWorkers = 1;
    int defaultReaders = 1;
    int defaultCacheKb = 512;
    int defaultReadCacheKb = 256;
    int defaultMdCache = 96;
    int defaultMaxConns = 1024;

    if (cfg.profile == "max") {
        defaultWorkers = std::clamp(effectiveCpus, 2, 8);
        defaultReaders = std::clamp(effectiveCpus, 2, 8);
        defaultCacheKb = 8192;
        defaultReadCacheKb = 2048;
        defaultMdCache = 512;
        defaultMaxConns = 4096;
    } else if (cfg.profile == "auto") {
        defaultWorkers = effectiveCpus >= 4 ? 4 : (effectiveCpus >= 2 ? 2 : 1);
        defaultReaders = (effectiveCpus <= 1) ? 1 : std::min(defaultWorkers, 4);
        defaultCacheKb = (effectiveMemMb > 0 && effectiveMemMb <= 128)
                             ? 512
                             : ((effectiveMemMb > 0 && effectiveMemMb <= 256) ? 1024 : 2048);
        defaultReadCacheKb = (effectiveMemMb > 0 && effectiveMemMb <= 128) ? 256 : 512;
        defaultMdCache = (effectiveMemMb > 0 && effectiveMemMb <= 128) ? 128 : 256;
        defaultMaxConns = 2048;
    }

    cfg.workerThreads = std::max(1, env.getInt("XALINE_THREADS", defaultWorkers));
    cfg.dbReaders = std::max(1, env.getInt("XALINE_DB_READERS", defaultReaders));
    cfg.sqliteCacheKb = std::max(256, env.getInt("XALINE_SQLITE_CACHE_KB", defaultCacheKb));
    int readCacheKb = std::max(0, env.getInt("XALINE_READ_CACHE_KB", defaultReadCacheKb));
    cfg.readCacheMaxBytes = static_cast<std::size_t>(readCacheKb) * 1024u;
    cfg.httpIdleTimeoutSec = std::max(5, env.getInt("XALINE_IDLE_TIMEOUT", 30));
    cfg.httpReadTimeoutSec = std::max(5, env.getInt("XALINE_READ_TIMEOUT", 15));
    cfg.maxConnections = static_cast<std::size_t>(std::max(16, env.getInt("XALINE_MAX_CONNS", defaultMaxConns)));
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
        cfg.jwtSecretEphemeral = true;
        log::warn("JWT_TOKEN is not set; generated an ephemeral secret (tokens reset on restart).");
    }
    cfg.jwtTtlSec = std::max<int64_t>(0, env.getInt("XALINE_JWT_TTL", 30 * 86400));
    cfg.authRateLimit = env.getBool("XALINE_AUTH_RATE_LIMIT", true);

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
    cfg.exposeQqAvatarFromMail = env.getBool("XALINE_QQ_AVATAR_FROM_MAIL", false);
    cfg.ip2regionDbV4 = env.getStr("IP2REGION_DB_V4", env.getStr("IP2REGION_DB", ""));
    cfg.ip2regionDbV6 = env.getStr("IP2REGION_DB_V6", "");
    cfg.regionLookupUrl = env.getStr("REGION_LOOKUP_URL", "");
    cfg.regionLookupToken = env.getStr("REGION_LOOKUP_TOKEN", "");

    cfg.mdEmoji = env.getBool("MARKDOWN_EMOJI", true);
    cfg.mdSub = env.getBool("MARKDOWN_SUB", true);
    cfg.mdSup = env.getBool("MARKDOWN_SUP", true);
    cfg.mdSpoiler = env.getBool("MARKDOWN_SPOILER", true);
    cfg.mdHighlight = env.getBool("MARKDOWN_HIGHLIGHT", true);
    cfg.mdCacheCapacity = static_cast<std::size_t>(std::max(0, env.getInt("XALINE_MD_CACHE", defaultMdCache)));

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
    int rawSmtpPort = env.getInt("SMTP_PORT", 465);
    cfg.smtpPort = static_cast<uint16_t>((rawSmtpPort >= 1 && rawSmtpPort <= 65535) ? rawSmtpPort : 465);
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
