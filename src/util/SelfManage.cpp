#include "util/SelfManage.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__linux__) && __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#endif
#endif

#include "config/Config.h"
#include "db/SqliteStore.h"
#include "runtime/HttpClient.h"
#include "runtime/IoContext.h"
#include "util/Crypto.h"
#include "util/Gzip.h"
#include "util/Json.h"
#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::util {

namespace {

constexpr std::string_view kDefaultGitHubApiBase = "https://api.github.com/repos/ver-moe/xaline";

bool isAlphaNumOrHyphen(char c) noexcept {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '-';
}

bool isAllDigits(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

std::vector<std::string_view> splitDots(std::string_view s) {
    std::vector<std::string_view> parts;
    std::size_t start = 0;
    while (true) {
        auto pos = s.find('.', start);
        if (pos == std::string_view::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return parts;
}

std::string resolveDefaultEnvPath(const std::string& explicitEnv) {
    if (!explicitEnv.empty()) return explicitEnv;
    std::error_code ec;
    if (std::filesystem::exists(".env", ec)) return ".env";
#ifndef _WIN32
    if (std::filesystem::exists("/etc/xaline/xaline.env", ec)) return "/etc/xaline/xaline.env";
#endif
    return ".env";
}

std::string currentExecutablePath() {
#ifdef _WIN32
    char buf[MAX_PATH * 4]{};
    DWORD len = GetModuleFileNameA(nullptr, buf, static_cast<DWORD>(sizeof(buf) - 1));
    if (len > 0 && len < sizeof(buf)) {
        return std::string(buf, len);
    }
    return {};
#else
    char buf[4096]{};
    ssize_t len = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len > 0) {
        buf[len] = '\0';
        std::string p(buf, static_cast<std::size_t>(len));
        // Linux appends " (deleted)" if the binary was already replaced on disk
        constexpr std::string_view kDel = " (deleted)";
        if (p.size() > kDel.size() && p.ends_with(kDel)) {
            p.erase(p.size() - kDel.size());
        }
        return p;
    }
    return {};
#endif
}

#ifndef _WIN32
// Safe subprocess runner using fork() + execv() ONLY — zero shell interpolation!
int runExecvQuiet(const std::string& binPath, const std::vector<std::string>& args) {
    if (binPath.empty() || ::access(binPath.c_str(), X_OK) != 0) return -1;
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(binPath.c_str()));
    for (const auto& a : args) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devNull = ::open("/dev/null", O_RDWR);
        if (devNull >= 0) {
            ::dup2(devNull, STDIN_FILENO);
            ::dup2(devNull, STDOUT_FILENO);
            ::dup2(devNull, STDERR_FILENO);
            if (devNull > 2) ::close(devNull);
        }
        ::execv(binPath.c_str(), argv.data());
        ::_exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

std::string findSystemBinary(std::initializer_list<const char*> candidates) {
    for (const char* p : candidates) {
        if (::access(p, X_OK) == 0) return p;
    }
    return {};
}

// Helper: sync sibling parent directory metadata after atomic rename
void fsyncParentDir(const std::string& dstPath) noexcept {
    std::filesystem::path p(dstPath);
    std::string dir = p.has_parent_path() ? p.parent_path().string() : ".";
    int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
}

bool writeFileAtomicMode(const std::string& dstPath, std::string_view data, mode_t mode) {
    // Use unpredictable temp name + O_EXCL | O_NOFOLLOW to defeat symlink/race attacks in shared dirs
    std::string tmpPath = dstPath + ".tmp." + crypto::randomHex(8);
    int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return false;
    std::size_t off = 0;
    while (off < data.size()) {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(tmpPath.c_str());
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    if (::fchmod(fd, mode) != 0) {
        ::close(fd);
        ::unlink(tmpPath.c_str());
        return false;
    }
    ::fsync(fd);
    if (::close(fd) != 0) {
        ::unlink(tmpPath.c_str());
        return false;
    }
    if (::rename(tmpPath.c_str(), dstPath.c_str()) != 0) {
        ::unlink(tmpPath.c_str());
        return false;
    }
    fsyncParentDir(dstPath);
    return true;
}

enum class ServiceMgrKind { None, Systemd, OpenRc };

struct DetectedService {
    ServiceMgrKind kind = ServiceMgrKind::None;
    std::string binPath;
    bool active = false;
    bool enabled = false;
};

DetectedService detectXalineService() {
    DetectedService s{};
    std::string systemctlBin = findSystemBinary({"/usr/bin/systemctl", "/bin/systemctl"});
    if (!systemctlBin.empty()) {
        s.kind = ServiceMgrKind::Systemd;
        s.binPath = std::move(systemctlBin);
        s.active = (runExecvQuiet(s.binPath, {"is-active", "--quiet", "xaline"}) == 0);
        s.enabled = (runExecvQuiet(s.binPath, {"is-enabled", "--quiet", "xaline"}) == 0);
        return s;
    }
    std::string rcSvcBin = findSystemBinary({"/sbin/rc-service", "/usr/sbin/rc-service", "/bin/rc-service"});
    if (!rcSvcBin.empty() && ::access("/etc/init.d/xaline", X_OK) == 0) {
        s.kind = ServiceMgrKind::OpenRc;
        s.binPath = std::move(rcSvcBin);
        s.active = (runExecvQuiet(s.binPath, {"xaline", "status"}) == 0);
        s.enabled = (::access("/etc/runlevels/default/xaline", F_OK) == 0);
        return s;
    }
    return s;
}

bool restartXalineService(const DetectedService& svc) {
    if (svc.kind == ServiceMgrKind::Systemd) {
        return runExecvQuiet(svc.binPath, {"restart", "xaline"}) == 0;
    }
    if (svc.kind == ServiceMgrKind::OpenRc) {
        return runExecvQuiet(svc.binPath, {"xaline", "restart"}) == 0;
    }
    return false;
}

bool isXalineServiceActive(const DetectedService& svc) {
    if (svc.kind == ServiceMgrKind::Systemd) {
        return runExecvQuiet(svc.binPath, {"is-active", "--quiet", "xaline"}) == 0;
    }
    if (svc.kind == ServiceMgrKind::OpenRc) {
        return runExecvQuiet(svc.binPath, {"xaline", "status"}) == 0;
    }
    return false;
}

const char* serviceMgrLabel(const DetectedService& svc) noexcept {
    if (svc.kind == ServiceMgrKind::Systemd) return "systemd";
    if (svc.kind == ServiceMgrKind::OpenRc) return "openrc";
    return "none";
}

// Extract bundled shared libraries (lib/libmimalloc.so.*, lib/libyyjson.so.*) from Ubuntu portable tarballs
std::vector<std::pair<std::string, std::string>> extractBundledLibsFromTar(
    std::string_view tarData,
    std::size_t maxPerLibBytes = 16 * 1024 * 1024
) {
    std::vector<std::pair<std::string, std::string>> libs;
    auto parseOct = [](const unsigned char* p, std::size_t len, uint64_t& out) -> bool {
        out = 0;
        std::size_t i = 0;
        while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
        bool any = false;
        while (i < len && p[i] >= '0' && p[i] <= '7') {
            any = true;
            if (out > (UINT64_MAX >> 3u)) return false;
            out = (out << 3u) | static_cast<uint64_t>(p[i] - '0');
            ++i;
        }
        while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
        return any && i == len;
    };
    auto cstrLen = [](const unsigned char* p, std::size_t cap) {
        std::size_t n = 0;
        while (n < cap && p[n] != '\0') ++n;
        return n;
    };

    std::size_t off = 0;
    while (off + 512 <= tarData.size()) {
        const auto* hdr = reinterpret_cast<const unsigned char*>(tarData.data() + off);
        bool allZero = true;
        for (std::size_t i = 0; i < 512; ++i) {
            if (hdr[i] != 0) { allZero = false; break; }
        }
        if (allZero) break;

        uint64_t storedSum = 0;
        if (!parseOct(hdr + 148, 8, storedSum)) break;
        uint64_t uSum = 0;
        int64_t sSum = 0;
        for (std::size_t i = 0; i < 512; ++i) {
            unsigned char u = (i >= 148 && i < 156) ? static_cast<unsigned char>(' ') : hdr[i];
            uSum += u;
            sSum += static_cast<signed char>(u);
        }
        if (storedSum != uSum && static_cast<int64_t>(storedSum) != sSum) break;

        std::string_view name(reinterpret_cast<const char*>(hdr), cstrLen(hdr, 100));
        std::string_view prefix(reinterpret_cast<const char*>(hdr + 345), cstrLen(hdr + 345, 155));
        std::string fullPath = prefix.empty() ? std::string(name) : (std::string(prefix) + "/" + std::string(name));
        if (fullPath.starts_with("./")) fullPath.erase(0, 2);

        uint64_t fileSize = 0;
        if (!parseOct(hdr + 124, 12, fileSize)) break;
        char typeFlag = static_cast<char>(hdr[156]);
        off += 512;
        if (fileSize > maxPerLibBytes || off + fileSize > tarData.size()) break;

        if ((typeFlag == '0' || typeFlag == '\0') &&
            fullPath.find("..") == std::string::npos && fullPath.find('\\') == std::string::npos) {
            auto libPos = fullPath.find("/lib/");
            if (libPos != std::string::npos) {
                std::string_view base = std::string_view(fullPath).substr(libPos + 5);
                if (!base.empty() && base.find('/') == std::string_view::npos &&
                    (base.starts_with("libmimalloc.so") || base.starts_with("libyyjson.so"))) {
                    libs.emplace_back(std::string(base), std::string(tarData.data() + off, static_cast<std::size_t>(fileSize)));
                }
            }
        }
        uint64_t padded = (fileSize + 511ULL) & ~511ULL;
        if (padded > tarData.size() - off) break;
        off += static_cast<std::size_t>(padded);
    }
    return libs;
}

bool copyFileMode(const std::string& srcPath, const std::string& dstPath, mode_t mode) {
    std::ifstream ifs(srcPath, std::ios::binary);
    if (!ifs) return false;
    std::string bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (bytes.empty()) return false;
    return writeFileAtomicMode(dstPath, bytes, mode);
}

bool isManagedByDpkg(const std::string& exePath) {
    std::string dpkgBin = findSystemBinary({"/usr/bin/dpkg", "/bin/dpkg"});
    if (dpkgBin.empty()) return false;
    return runExecvQuiet(dpkgBin, {"-S", exePath}) == 0;
}

bool probeLocalHealthz(const Config& cfg) {
    if (!cfg.unixSocketPath.empty()) {
        auto r = runtime::HttpClient::getUnix(cfg.unixSocketPath, "/healthz", 2000);
        return r.status == 200 && r.body.find("\"ok\":true") != std::string::npos;
    }
    std::string host = (cfg.host.empty() || cfg.host == "0.0.0.0" || cfg.host == "*") ? "127.0.0.1" : cfg.host;
    auto r = runtime::HttpClient::get("http://" + host + ":" + std::to_string(cfg.port) + "/healthz", {}, 2000);
    return r.status == 200 && r.body.find("\"ok\":true") != std::string::npos;
}
#endif

std::string applyMirrorPrefix(const std::string& url, const std::string& mirrorPrefix) {
    if (mirrorPrefix.empty()) return url;
    std::string m = mirrorPrefix;
    while (!m.empty() && m.back() == '/') m.pop_back();
    if (url.starts_with("https://github.com/") || url.starts_with("https://objects.githubusercontent.com/")) {
        return m + "/" + url;
    }
    return url;
}

} // namespace

SemVer parseSemVer(std::string_view tag) {
    SemVer v{};
    tag = trimView(tag);
    if (tag.empty() || tag.size() > 64) return v;
    if (tag.front() == 'v' || tag.front() == 'V') tag.remove_prefix(1);
    if (tag.empty()) return v;

    std::string_view core = tag;
    std::string_view pre;
    if (auto dash = tag.find('-'); dash != std::string_view::npos) {
        core = tag.substr(0, dash);
        pre = tag.substr(dash + 1);
        if (pre.empty()) return v;
        auto preParts = splitDots(pre);
        for (auto p : preParts) {
            if (p.empty()) return v;
            for (char c : p) {
                if (!isAlphaNumOrHyphen(c)) return v;
            }
        }
    }

    auto coreParts = splitDots(core);
    if (coreParts.size() != 3) return v;
    for (auto p : coreParts) {
        if (!isAllDigits(p) || (p.size() > 1 && p.front() == '0')) return v;
    }

    auto maj = parseInt64(coreParts[0]);
    auto min = parseInt64(coreParts[1]);
    auto pat = parseInt64(coreParts[2]);
    if (!maj || !min || !pat || *maj < 0 || *min < 0 || *pat < 0 ||
        *maj > 999999 || *min > 999999 || *pat > 999999) {
        return v;
    }
    v.major = static_cast<int>(*maj);
    v.minor = static_cast<int>(*min);
    v.patch = static_cast<int>(*pat);
    v.prerelease = std::string(pre);
    v.valid = true;
    return v;
}

int compareSemVer(const SemVer& a, const SemVer& b) noexcept {
    if (a.major != b.major) return a.major < b.major ? -1 : 1;
    if (a.minor != b.minor) return a.minor < b.minor ? -1 : 1;
    if (a.patch != b.patch) return a.patch < b.patch ? -1 : 1;

    const bool aPre = !a.prerelease.empty();
    const bool bPre = !b.prerelease.empty();
    if (!aPre && !bPre) return 0;
    if (!aPre && bPre) return 1;  // stable > pre-release
    if (aPre && !bPre) return -1; // pre-release < stable

    // Zero-allocation dot-segment scanner (genuinely noexcept!)
    auto nextSeg = [](std::string_view& rem, std::string_view& out) noexcept -> bool {
        if (rem.empty()) return false;
        auto dot = rem.find('.');
        if (dot == std::string_view::npos) {
            out = rem;
            rem = {};
        } else {
            out = rem.substr(0, dot);
            rem.remove_prefix(dot + 1);
        }
        return true;
    };

    std::string_view remA = a.prerelease;
    std::string_view remB = b.prerelease;
    while (true) {
        std::string_view segA, segB;
        bool hasA = nextSeg(remA, segA);
        bool hasB = nextSeg(remB, segB);
        if (!hasA && !hasB) return 0;
        if (!hasA) return -1;
        if (!hasB) return 1;
        if (segA == segB) continue;
        bool aNum = isAllDigits(segA);
        bool bNum = isAllDigits(segB);
        if (aNum && bNum) {
            auto av = parseInt64(segA);
            auto bv = parseInt64(segB);
            if (av && bv && *av != *bv) return *av < *bv ? -1 : 1;
        } else if (aNum != bNum) {
            // SemVer 2.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric
            return aNum ? -1 : 1;
        }
        return segA < segB ? -1 : 1;
    }
}

bool isSafeHttpsMirrorUrl(std::string_view url) noexcept {
    if (url.empty() || url.size() > 256) return false;
    if (!url.starts_with("https://")) return false;
    for (char c : url) {
        unsigned char u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F || c == '\'' || c == '"' || c == '`' || c == '$' || c == ';' || c == '\\') {
            return false;
        }
    }
    return isValidHttpUrlNoAlloc(url, true, true);
}

std::optional<std::string> parseSha256SumsForFile(
    std::string_view sha256SumsTxt,
    std::string_view expectedFilename
) {
    if (expectedFilename.empty()) return std::nullopt;
    std::size_t pos = 0;
    while (pos < sha256SumsTxt.size()) {
        auto nl = sha256SumsTxt.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
            ? sha256SumsTxt.substr(pos)
            : sha256SumsTxt.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? sha256SumsTxt.size() : (nl + 1);

        line = trimView(line);
        if (line.size() < 66) continue;
        std::string_view hash = line.substr(0, 64);
        bool hexOk = true;
        for (char c : hash) {
            if (!std::isxdigit(static_cast<unsigned char>(c))) {
                hexOk = false;
                break;
            }
        }
        if (!hexOk) continue;
        if (line[64] != ' ' && line[64] != '\t') continue;

        std::string_view rest = trimView(line.substr(64));
        if (!rest.empty() && rest.front() == '*') rest.remove_prefix(1);
        if (rest.starts_with("./")) rest.remove_prefix(2);
        if (rest == expectedFilename) {
            return toLower(hash);
        }
    }
    return std::nullopt;
}

std::optional<std::string> extractSingleFileFromTar(
    std::string_view tarData,
    std::string_view targetBasename,
    std::size_t maxFileBytes
) {
    if (targetBasename.empty() || targetBasename.find('/') != std::string_view::npos ||
        targetBasename.find('\\') != std::string_view::npos) {
        return std::nullopt;
    }

    auto parseOctal = [](const unsigned char* p, std::size_t len, uint64_t& out) -> bool {
        out = 0;
        std::size_t i = 0;
        while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
        bool any = false;
        while (i < len && p[i] >= '0' && p[i] <= '7') {
            any = true;
            if (out > (UINT64_MAX >> 3u)) return false;
            out = (out << 3u) | static_cast<uint64_t>(p[i] - '0');
            ++i;
        }
        while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
        return any && i == len;
    };

    auto isSafeTarPath = [](std::string_view p) -> bool {
        if (p.empty() || p.front() == '/' || p.front() == '\\') return false;
        if (p.find('\\') != std::string_view::npos) return false;
        std::size_t start = 0;
        while (start < p.size()) {
            auto slash = p.find('/', start);
            std::string_view seg = (slash == std::string_view::npos) ? p.substr(start) : p.substr(start, slash - start);
            if (seg == "..") return false;
            for (char c : seg) {
                if (static_cast<unsigned char>(c) < 0x20) return false;
            }
            if (slash == std::string_view::npos) break;
            start = slash + 1;
        }
        return true;
    };

    std::size_t off = 0;
    while (off + 512 <= tarData.size()) {
        const auto* hdr = reinterpret_cast<const unsigned char*>(tarData.data() + off);

        // Two consecutive 512-byte zero blocks indicate end of tar archive
        bool allZero = true;
        for (std::size_t i = 0; i < 512; ++i) {
            if (hdr[i] != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) break;

        // Verify tar header checksum (accept both standard unsigned and legacy signed sums)
        uint64_t storedSum = 0;
        if (!parseOctal(hdr + 148, 8, storedSum)) return std::nullopt;
        uint64_t unsignedSum = 0;
        int64_t signedSum = 0;
        for (std::size_t i = 0; i < 512; ++i) {
            unsigned char u = (i >= 148 && i < 156) ? static_cast<unsigned char>(' ') : hdr[i];
            unsignedSum += u;
            signedSum += static_cast<signed char>(u);
        }
        if (storedSum != unsignedSum && static_cast<int64_t>(storedSum) != signedSum) {
            return std::nullopt;
        }

        auto cstrLen = [](const unsigned char* p, std::size_t cap) {
            std::size_t n = 0;
            while (n < cap && p[n] != '\0') ++n;
            return n;
        };
        std::string_view name(reinterpret_cast<const char*>(hdr), cstrLen(hdr, 100));
        std::string_view prefix(reinterpret_cast<const char*>(hdr + 345), cstrLen(hdr + 345, 155));
        std::string fullPath;
        if (!prefix.empty()) {
            fullPath.reserve(prefix.size() + 1 + name.size());
            fullPath += prefix;
            fullPath.push_back('/');
            fullPath += name;
        } else {
            fullPath.assign(name.data(), name.size());
        }
        if (fullPath.starts_with("./")) fullPath.erase(0, 2);

        uint64_t fileSize = 0;
        if (!parseOctal(hdr + 124, 12, fileSize)) return std::nullopt;
        if (fileSize > maxFileBytes) return std::nullopt;

        char typeFlag = static_cast<char>(hdr[156]);
        off += 512;
        if (off + fileSize > tarData.size()) return std::nullopt;

        // Tar Slip check on every non-PAX-metadata entry
        bool isMeta = (typeFlag == 'x' || typeFlag == 'g' || typeFlag == 'L');
        if (!isMeta && !fullPath.empty() && !isSafeTarPath(fullPath)) {
            return std::nullopt;
        }

        // Only accept regular files ('0' or '\0') — never symlinks ('2') or hardlinks ('1')!
        if (typeFlag == '0' || typeFlag == '\0') {
            auto slash = fullPath.rfind('/');
            std::string_view base = (slash == std::string_view::npos)
                ? std::string_view(fullPath)
                : std::string_view(fullPath).substr(slash + 1);
            // Expect at most 1 parent directory (e.g., "xaline-0.2.0-linux-amd64-musl/xaline")
            std::size_t slashCount = static_cast<std::size_t>(std::count(fullPath.begin(), fullPath.end(), '/'));
            if (base == targetBasename && slashCount <= 1) {
                return std::string(tarData.data() + off, static_cast<std::size_t>(fileSize));
            }
        }

        uint64_t padded = (fileSize + 511ULL) & ~511ULL;
        if (padded > tarData.size() - off) return std::nullopt;
        off += static_cast<std::size_t>(padded);
    }

    return std::nullopt;
}

std::string buildFlavorName() {
#if defined(XALINE_BUILD_FLAVOR)
    return XALINE_BUILD_FLAVOR;
#elif defined(_WIN32)
    return "windows";
#else
    return "ubuntu";
#endif
}

std::string buildArchName() {
#if defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#else
    return "amd64";
#endif
}

std::string releaseAssetFilename(std::string_view versionNoV, bool preferDeb) {
    const std::string flavor = buildFlavorName();
    const std::string arch = buildArchName();
    if (flavor == "windows") {
        return "xaline-" + std::string(versionNoV) + "-windows-x64.zip";
    }
    if (flavor == "linux-musl") {
        return "xaline-" + std::string(versionNoV) + "-linux-" + arch + "-musl.tar.gz";
    }
    if (preferDeb) {
        return "xaline_" + std::string(versionNoV) + "_" + arch + ".deb";
    }
    return "xaline-" + std::string(versionNoV) + "-ubuntu-" + arch + ".tar.gz";
}

int runUpgrade(const UpgradeOptions& opts) {
    const SemVer curVer = parseSemVer(XALINE_VERSION);
    if (!curVer.valid) {
        std::fprintf(stderr, "Error: current binary version '%s' is not valid SemVer.\n", XALINE_VERSION);
        return 1;
    }

    std::string mirror = opts.mirrorPrefix;
    if (mirror.empty()) {
        if (const char* envMirror = std::getenv("GITHUB_PROXY"); envMirror && *envMirror) {
            mirror = envMirror;
        }
    }
    if (!mirror.empty() && !opts.allowHttpForTest && !isSafeHttpsMirrorUrl(mirror)) {
        std::fprintf(stderr, "Error: --mirror / GITHUB_PROXY must be a valid https:// URL.\n");
        return 1;
    }

    std::string reqTag;
    if (!opts.targetVersion.empty()) {
        SemVer tv = parseSemVer(opts.targetVersion);
        if (!tv.valid) {
            std::fprintf(stderr, "Error: invalid --version '%s' (expected SemVer like v0.2.0 or 0.2.0-preview.2).\n",
                         opts.targetVersion.c_str());
            return 1;
        }
        reqTag = opts.targetVersion;
        if (reqTag.front() != 'v' && reqTag.front() != 'V') reqTag.insert(reqTag.begin(), 'v');
        else reqTag.front() = 'v';
    }

    // Channel policy: preview builds follow newer previews AND stable releases; stable builds follow stable only unless --pre
    const bool followPre = opts.includePre || !curVer.prerelease.empty();
    const std::string apiBase = opts.apiBaseOverride.empty() ? std::string(kDefaultGitHubApiBase) : opts.apiBaseOverride;

    std::string metaUrl;
    if (!reqTag.empty()) {
        metaUrl = apiBase + "/releases/tags/" + reqTag;
    } else if (followPre) {
        metaUrl = apiBase + "/releases?per_page=20";
    } else {
        metaUrl = apiBase + "/releases/latest";
    }

    std::printf("xaline %s (%s/%s) - checking for updates (%s channel)...\n",
                XALINE_VERSION, buildFlavorName().c_str(), buildArchName().c_str(),
                !reqTag.empty() ? "pinned" : (followPre ? "preview+stable" : "stable"));

    runtime::ClientRequest metaReq;
    metaReq.method = "GET";
    metaReq.url = metaUrl;
    metaReq.timeoutMs = 15000;
    metaReq.maxResponseBytes = 2 * 1024 * 1024;
    metaReq.maxRedirects = 5;
    metaReq.httpsOnlyRedirects = !opts.allowHttpForTest;
    metaReq.headers = {
        {"Accept", "application/vnd.github+json"},
        {"User-Agent", std::string("xaline/") + XALINE_VERSION}
    };

    auto metaResp = runtime::HttpClient::send(metaReq);
    if (!metaResp.ok()) {
        std::fprintf(stderr, "Error: failed to query release metadata (%d): %s\n",
                     metaResp.status, metaResp.error.empty() ? "HTTP error" : metaResp.error.c_str());
        return 1;
    }

    auto metaDoc = json::ReadDoc::parse(metaResp.body);
    if (!metaDoc) {
        std::fprintf(stderr, "Error: failed to parse release metadata JSON.\n");
        return 1;
    }

    struct ReleaseChoice {
        std::string tagName;
        std::string versionNoV;
        SemVer semver;
        bool prerelease = false;
        std::vector<std::pair<std::string, std::string>> assets;
    };

    auto parseReleaseObj = [](yyjson_val* obj) -> std::optional<ReleaseChoice> {
        if (!obj || !yyjson_is_obj(obj)) return std::nullopt;
        if (yyjson_get_bool(yyjson_obj_get(obj, "draft"))) return std::nullopt;
        auto tagOpt = json::asString(yyjson_obj_get(obj, "tag_name"));
        if (!tagOpt || tagOpt->empty()) return std::nullopt;
        SemVer sv = parseSemVer(*tagOpt);
        if (!sv.valid) return std::nullopt;

        ReleaseChoice rc;
        rc.tagName = std::string(*tagOpt);
        rc.versionNoV = (rc.tagName.front() == 'v' || rc.tagName.front() == 'V')
            ? rc.tagName.substr(1) : rc.tagName;
        rc.semver = std::move(sv);
        rc.prerelease = yyjson_get_bool(yyjson_obj_get(obj, "prerelease")) || !rc.semver.prerelease.empty();
        if (yyjson_val* arr = yyjson_obj_get(obj, "assets"); arr && yyjson_is_arr(arr)) {
            std::size_t idx = 0, max = 0;
            yyjson_val* item = nullptr;
            yyjson_arr_foreach(arr, idx, max, item) {
                auto name = json::asString(yyjson_obj_get(item, "name"));
                auto dlUrl = json::asString(yyjson_obj_get(item, "browser_download_url"));
                if (name && dlUrl && !name->empty() && !dlUrl->empty()) {
                    rc.assets.emplace_back(*name, *dlUrl);
                }
            }
        }
        return rc;
    };

    std::optional<ReleaseChoice> best;
    if (yyjson_is_arr(metaDoc.root())) {
        std::size_t idx = 0, max = 0;
        yyjson_val* item = nullptr;
        yyjson_arr_foreach(metaDoc.root(), idx, max, item) {
            auto cand = parseReleaseObj(item);
            if (!cand) continue;
            if (!followPre && cand->prerelease) continue;
            if (!best || compareSemVer(cand->semver, best->semver) > 0) {
                best = std::move(cand);
            }
        }
    } else if (yyjson_is_obj(metaDoc.root())) {
        best = parseReleaseObj(metaDoc.root());
    }

    if (!best) {
        std::fprintf(stderr, "Error: no matching release found.\n");
        return 1;
    }

    int cmp = compareSemVer(best->semver, curVer);
    if (reqTag.empty() && cmp <= 0) {
        std::printf("Already up to date (current: %s, latest: %s).\n", XALINE_VERSION, best->tagName.c_str());
        return 0;
    }

    std::printf("Target release: %s%s (current: %s)\n",
                best->tagName.c_str(), best->prerelease ? " [pre-release]" : "", XALINE_VERSION);

    if (opts.checkOnly) {
        std::printf("Update available: %s -> %s\n", XALINE_VERSION, best->tagName.c_str());
        return 0;
    }

#ifdef _WIN32
    std::string assetName = releaseAssetFilename(best->versionNoV, false);
    std::string assetUrl;
    for (const auto& [name, url] : best->assets) {
        if (name == assetName) assetUrl = applyMirrorPrefix(url, mirror);
    }
    std::printf("On Windows, please download and extract the latest zip archive:\n");
    if (!assetUrl.empty()) {
        std::printf("  %s\n", assetUrl.c_str());
    } else {
        std::printf("  https://github.com/ver-moe/xaline/releases/tag/%s\n", best->tagName.c_str());
    }
    return 0;
#else
    std::string exePath = opts.exePathOverride.empty() ? currentExecutablePath() : opts.exePathOverride;
    if (exePath.empty()) {
        std::fprintf(stderr, "Error: could not determine current executable path.\n");
        return 1;
    }

    const bool dpkgOwned = opts.exePathOverride.empty() && isManagedByDpkg(exePath);
    const std::string assetName = releaseAssetFilename(best->versionNoV, dpkgOwned);

    std::string assetUrl;
    std::string sumsUrl;
    for (const auto& [name, url] : best->assets) {
        if (name == assetName) assetUrl = applyMirrorPrefix(url, mirror);
        else if (name == "SHA256SUMS.txt") sumsUrl = applyMirrorPrefix(url, mirror);
    }
    if (assetUrl.empty() || sumsUrl.empty()) {
        std::fprintf(stderr, "Error: release %s is missing '%s' or 'SHA256SUMS.txt'.\n",
                     best->tagName.c_str(), assetName.c_str());
        return 1;
    }

    auto fetchBytes = [&](const std::string& url, std::size_t maxBytes) -> runtime::ClientResponse {
        runtime::ClientRequest r;
        r.method = "GET";
        r.url = url;
        r.timeoutMs = 60000;
        r.maxResponseBytes = maxBytes;
        r.maxRedirects = 5;
        r.httpsOnlyRedirects = !opts.allowHttpForTest;
        r.headers = {{"User-Agent", std::string("xaline/") + XALINE_VERSION}};
        return runtime::HttpClient::send(r);
    };

    std::printf("Downloading SHA256SUMS.txt...\n");
    auto sumsResp = fetchBytes(sumsUrl, 512 * 1024);
    if (!sumsResp.ok()) {
        std::fprintf(stderr, "Error: failed to download SHA256SUMS.txt (%d): %s\n",
                     sumsResp.status, sumsResp.error.c_str());
        return 1;
    }
    auto expectedSha = parseSha256SumsForFile(sumsResp.body, assetName);
    if (!expectedSha) {
        std::fprintf(stderr, "Error: SHA256SUMS.txt does not contain an entry for '%s'.\n", assetName.c_str());
        return 1;
    }

    std::printf("Downloading %s...\n", assetName.c_str());
    auto assetResp = fetchBytes(assetUrl, 32 * 1024 * 1024);
    if (!assetResp.ok()) {
        std::fprintf(stderr, "Error: failed to download %s (%d): %s\n",
                     assetName.c_str(), assetResp.status, assetResp.error.c_str());
        return 1;
    }

    std::string actualSha = crypto::sha256Hex(assetResp.body);
    if (!crypto::timingSafeEqual(actualSha, *expectedSha)) {
        std::fprintf(stderr, "SECURITY ERROR: SHA-256 checksum mismatch for %s!\n  expected: %s\n  actual:   %s\n",
                     assetName.c_str(), expectedSha->c_str(), actualSha.c_str());
        return 1;
    }
    std::printf("SHA-256 verified: %s\n", actualSha.c_str());

    // Branch A: dpkg-managed .deb installation
    if (dpkgOwned) {
        char tmpl[] = "/tmp/xaline-upgrade-XXXXXX";
        char* tmpDir = ::mkdtemp(tmpl);
        if (!tmpDir) {
            std::fprintf(stderr, "Error: mkdtemp failed.\n");
            return 1;
        }
        ::chmod(tmpDir, 0700);
        std::string debPath = std::string(tmpDir) + "/" + assetName;
        bool wrote = writeFileAtomicMode(debPath, assetResp.body, 0600);
        int dpkgRc = -1;
        if (wrote) {
            std::string dpkgBin = findSystemBinary({"/usr/bin/dpkg", "/bin/dpkg"});
            std::printf("Installing %s via dpkg...\n", assetName.c_str());
            dpkgRc = runExecvQuiet(dpkgBin, {"-i", debPath});
        }
        ::unlink(debPath.c_str());
        ::rmdir(tmpDir);
        if (!wrote || dpkgRc != 0) {
            std::fprintf(stderr, "Error: dpkg upgrade failed (are you running as root / sudo?).\n");
            return 1;
        }
        std::printf("Upgrade complete: %s -> %s (dpkg)\n", XALINE_VERSION, best->tagName.c_str());
        return 0;
    }

    // Branch B: Standalone musl/tarball binary -> decompress, verify ustar, smoke-test, atomic swap + rollback
    auto tarBytes = gzipDecompress(assetResp.body, 48 * 1024 * 1024);
    if (!tarBytes) {
        std::fprintf(stderr, "Error: failed to gunzip %s.\n", assetName.c_str());
        return 1;
    }
    auto newBin = extractSingleFileFromTar(*tarBytes, "xaline", 48 * 1024 * 1024);
    if (!newBin || newBin->empty()) {
        std::fprintf(stderr, "Error: failed to safely extract 'xaline' binary from %s.\n", assetName.c_str());
        return 1;
    }

    // If portable Ubuntu tarball bundles sibling lib/*.so.*, update sibling lib/ directory atomically
    auto bundledLibs = extractBundledLibsFromTar(*tarBytes);
    if (!bundledLibs.empty()) {
        std::filesystem::path libDir = std::filesystem::path(exePath).parent_path() / "lib";
        std::error_code lec;
        std::filesystem::create_directories(libDir, lec);
        for (const auto& [libName, libData] : bundledLibs) {
            if (!writeFileAtomicMode((libDir / libName).string(), libData, 0644)) {
                std::fprintf(stderr, "Error: failed updating bundled library '%s'.\n", (libDir / libName).string().c_str());
                return 1;
            }
        }
    }

    const std::string newPath = exePath + ".new";
    const std::string bakPath = exePath + ".bak";
    if (!writeFileAtomicMode(newPath, *newBin, 0755)) {
        std::fprintf(stderr, "Error: cannot write '%s' (permission denied? try sudo xaline upgrade).\n",
                     newPath.c_str());
        return 1;
    }

    if (!opts.skipSmokeTestForTest) {
        if (runExecvQuiet(newPath, {"--version"}) != 0) {
            ::unlink(newPath.c_str());
            std::fprintf(stderr, "Error: new binary failed '--version' smoke test; upgrade aborted safely.\n");
            return 1;
        }
    }

    if (!copyFileMode(exePath, bakPath, 0755)) {
        ::unlink(newPath.c_str());
        std::fprintf(stderr, "Error: failed to back up current binary to '%s'; upgrade aborted.\n", bakPath.c_str());
        return 1;
    }

    if (::rename(newPath.c_str(), exePath.c_str()) != 0) {
        ::unlink(newPath.c_str());
        std::fprintf(stderr, "Error: atomic rename '%s' -> '%s' failed (%s).\n",
                     newPath.c_str(), exePath.c_str(), std::strerror(errno));
        return 1;
    }
    fsyncParentDir(exePath);
    std::printf("Installed %s atomically (backup saved at %s).\n", best->tagName.c_str(), bakPath.c_str());

    // Service-aware restart (systemd + Alpine OpenRC) + /healthz auto-rollback
    if (!opts.noRestart && opts.exePathOverride.empty()) {
        auto svc = detectXalineService();
        if (svc.kind != ServiceMgrKind::None && svc.active) {
            std::printf("Restarting xaline service (%s)...\n", serviceMgrLabel(svc));
            bool restartOk = restartXalineService(svc);
            bool healthy = false;
            if (restartOk) {
                std::string envFile = resolveDefaultEnvPath(opts.envPath);
                Config cfg = Config::loadFromEnvironment(envFile);
                for (int attempt = 0; attempt < 10; ++attempt) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(500));
                    if (isXalineServiceActive(svc) && probeLocalHealthz(cfg)) {
                        healthy = true;
                        break;
                    }
                }
            }
            if (!healthy) {
                std::fprintf(stderr, "ERROR: upgraded xaline service failed health check! Rolling back...\n");
                if (copyFileMode(bakPath, newPath, 0755) && ::rename(newPath.c_str(), exePath.c_str()) == 0) {
                    fsyncParentDir(exePath);
                    restartXalineService(svc);
                    std::fprintf(stderr, "Rollback complete: restored previous binary from %s.\n", bakPath.c_str());
                } else {
                    std::fprintf(stderr, "CRITICAL: automatic rollback failed; manually restore %s.\n", bakPath.c_str());
                }
                return 1;
            }
            std::printf("xaline service (%s) restarted and passed /healthz check.\n", serviceMgrLabel(svc));
        }
    }

    std::printf("Upgrade complete: %s -> %s\n", XALINE_VERSION, best->tagName.c_str());
    return 0;
#endif
}

int runRollback(const std::string& exePathOverride, bool noRestart) {
#ifdef _WIN32
    (void)exePathOverride;
    (void)noRestart;
    std::fprintf(stderr, "Rollback is only supported on Linux installations; on Windows replace xaline.exe from your zip archive.\n");
    return 1;
#else
    std::string exePath = exePathOverride.empty() ? currentExecutablePath() : exePathOverride;
    if (exePath.empty()) {
        std::fprintf(stderr, "Error: could not determine current executable path.\n");
        return 1;
    }
    const std::string bakPath = exePath + ".bak";
    const std::string tmpPath = exePath + ".rollback.tmp";
    if (::access(bakPath.c_str(), R_OK) != 0) {
        std::fprintf(stderr, "Error: backup binary '%s' not found.\n", bakPath.c_str());
        return 1;
    }
    if (exePathOverride.empty() && runExecvQuiet(bakPath, {"--version"}) != 0) {
        std::fprintf(stderr, "Error: backup binary '%s' failed '--version' verification.\n", bakPath.c_str());
        return 1;
    }
    if (!copyFileMode(bakPath, tmpPath, 0755)) {
        std::fprintf(stderr, "Error: failed staging rollback binary '%s'.\n", tmpPath.c_str());
        return 1;
    }
    if (::rename(tmpPath.c_str(), exePath.c_str()) != 0) {
        ::unlink(tmpPath.c_str());
        std::fprintf(stderr, "Error: failed atomic swap '%s' -> '%s' (try sudo xaline rollback).\n",
                     tmpPath.c_str(), exePath.c_str());
        return 1;
    }
    std::printf("Restored previous binary from %s.\n", bakPath.c_str());

    if (!noRestart && exePathOverride.empty()) {
        auto svc = detectXalineService();
        if (svc.kind != ServiceMgrKind::None && svc.active) {
            if (restartXalineService(svc)) {
                std::printf("Restarted xaline service (%s) successfully.\n", serviceMgrLabel(svc));
            } else {
                std::fprintf(stderr, "Warning: failed to restart xaline service (%s).\n", serviceMgrLabel(svc));
                return 1;
            }
        }
    }
    return 0;
#endif
}

int runDoctor(const std::string& envPathArg, const std::string& dbPathOverride) {
    std::string envFile = resolveDefaultEnvPath(envPathArg);
    Config cfg = Config::loadFromEnvironment(envFile);
    if (!dbPathOverride.empty()) cfg.sqlitePath = dbPathOverride;

    std::printf("xaline doctor\n");
    std::printf("------------------------------------------------------------\n");
    std::printf("[INFO] Version    : %s (protocol v1.45.0)\n", XALINE_VERSION);
    std::printf("[INFO] Build      : %s / %s\n", buildFlavorName().c_str(), buildArchName().c_str());
    std::string exePath = currentExecutablePath();
    if (!exePath.empty()) std::printf("[INFO] Executable : %s\n", exePath.c_str());

    std::error_code ec;
    bool envExists = std::filesystem::exists(envFile, ec);
    std::printf("[%s] Config env : %s%s\n", envExists ? "PASS" : "WARN", envFile.c_str(),
                envExists ? "" : " (not found; using environment defaults)");
    std::printf("[INFO] Profile    : %s (workers=%d, readers=%d, cache=%dKiB, readCache=%zuKiB, gzip=%s)\n",
                cfg.profile.c_str(), cfg.workerThreads, cfg.dbReaders, cfg.sqliteCacheKb,
                cfg.readCacheMaxBytes / 1024, cfg.enableGzip ? "on" : "off");

    if (cfg.jwtSecretEphemeral || cfg.jwtSecret.empty() || cfg.jwtSecret == "CHANGE_ME_ON_FIRST_INSTALL") {
        std::printf("[WARN] JWT_TOKEN  : not configured (tokens reset on restart! Set JWT_TOKEN in %s)\n", envFile.c_str());
    } else if (cfg.jwtSecret.size() < 16) {
        std::printf("[WARN] JWT_TOKEN  : short secret (<16 chars); recommend >=32 hex chars\n");
    } else {
        std::printf("[PASS] JWT_TOKEN  : configured (%zu chars)\n", cfg.jwtSecret.size());
    }

    if (!cfg.unixSocketPath.empty()) {
        std::printf("[INFO] Listen     : unix:%s (mode %04o)\n", cfg.unixSocketPath.c_str(), cfg.unixSocketMode);
    } else {
        std::printf("[INFO] Listen     : %s:%u\n", cfg.host.c_str(), cfg.port);
    }

#ifdef __linux__
    runtime::IoContext probeIo(runtime::IoEngine::Auto);
    std::printf("[PASS] I/O engine : %s\n", probeIo.valid() ? probeIo.engineName() : "unavailable");
#if defined(__NR_landlock_create_ruleset) && defined(LANDLOCK_CREATE_RULESET_VERSION)
    long llAbi = ::syscall(__NR_landlock_create_ruleset, nullptr, static_cast<std::size_t>(0),
                           static_cast<uint32_t>(LANDLOCK_CREATE_RULESET_VERSION));
    if (llAbi >= 1) std::printf("[PASS] Landlock   : ABI v%ld supported\n", llAbi);
    else std::printf("[WARN] Landlock   : kernel unsupported (degrades gracefully)\n");
#else
    std::printf("[INFO] Landlock   : not compiled in headers\n");
#endif
#endif

    int exitCode = 0;
    try {
        db::SqliteStore store(cfg.sqlitePath, cfg.tablePrefix, 1, 512);
        auto health = store.inspectHealth();
        uintmax_t dbBytes = std::filesystem::exists(cfg.sqlitePath, ec) ? std::filesystem::file_size(cfg.sqlitePath, ec) : 0;
        uintmax_t walBytes = std::filesystem::exists(cfg.sqlitePath + "-wal", ec) ? std::filesystem::file_size(cfg.sqlitePath + "-wal", ec) : 0;
        std::printf("[%s] SQLite DB  : %s (%.1f KiB, WAL %.1f KiB, quick_check=%s)\n",
                    health.quickCheckOk ? "PASS" : "FAIL",
                    cfg.sqlitePath.c_str(),
                    static_cast<double>(dbBytes) / 1024.0,
                    static_cast<double>(walBytes) / 1024.0,
                    health.quickCheckMsg.c_str());
        std::printf("[INFO] DB rows    : Comment=%lld | Counter=%lld | Users=%lld\n",
                    static_cast<long long>(health.comments),
                    static_cast<long long>(health.counters),
                    static_cast<long long>(health.users));
        auto mem = store.memoryStats();
        std::printf("[INFO] Mem budget : SQLite cache=%dKiB/conn (live %.1f KiB, stmts=%.1f KiB/%lld) | ReadCache=%zuKiB | MdCache=%zu entries\n",
                    cfg.sqliteCacheKb,
                    static_cast<double>(mem.cacheUsedBytes) / 1024.0,
                    static_cast<double>(mem.stmtUsedBytes) / 1024.0,
                    static_cast<long long>(mem.cachedStmtCount),
                    cfg.readCacheMaxBytes / 1024,
                    cfg.mdCacheCapacity);
        if (!health.quickCheckOk) exitCode = 1;
    } catch (const std::exception& ex) {
        std::printf("[FAIL] SQLite DB  : %s (%s)\n", cfg.sqlitePath.c_str(), ex.what());
        exitCode = 1;
    }

#ifndef _WIN32
    auto svc = detectXalineService();
    if (svc.kind != ServiceMgrKind::None) {
        std::printf("[INFO] Service    : %s (%s, %s)\n",
                    serviceMgrLabel(svc),
                    svc.active ? "active" : "inactive",
                    svc.enabled ? "enabled" : "disabled");
        if (svc.active) {
            bool ok = probeLocalHealthz(cfg);
            std::printf("[%s] /healthz   : %s\n", ok ? "PASS" : "WARN",
                        ok ? "healthy (200 OK)" : "not reachable on configured address");
        }
    }
#endif
    return exitCode;
}

int runBackupCli(const std::string& outFile, const std::string& envPathArg, const std::string& dbPathOverride) {
    if (outFile.empty()) {
        std::fprintf(stderr, "Usage: xaline backup <output.json> [--env <file>] [--db <path>]\n");
        return 1;
    }
    std::string envFile = resolveDefaultEnvPath(envPathArg);
    Config cfg = Config::loadFromEnvironment(envFile);
    if (!dbPathOverride.empty()) cfg.sqlitePath = dbPathOverride;

    try {
        auto t0 = std::chrono::steady_clock::now();
        db::SqliteStore store(cfg.sqlitePath, cfg.tablePrefix, 1, 512);
        std::string jsonOut = store.exportAllTablesJson(nowEpochMs());
#ifndef _WIN32
        if (!writeFileAtomicMode(outFile, jsonOut, 0600)) {
            std::fprintf(stderr, "Error: failed to write backup file '%s'.\n", outFile.c_str());
            return 1;
        }
#else
        std::string tmpPath = outFile + ".tmp";
        {
            std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
            if (!ofs) {
                std::fprintf(stderr, "Error: failed to open '%s' for writing.\n", tmpPath.c_str());
                return 1;
            }
            ofs.write(jsonOut.data(), static_cast<std::streamsize>(jsonOut.size()));
            if (!ofs.good()) {
                std::fprintf(stderr, "Error: failed writing backup file.\n");
                return 1;
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmpPath, outFile, ec);
        if (ec) {
            std::filesystem::remove(outFile, ec);
            ec.clear();
            std::filesystem::rename(tmpPath, outFile, ec);
            if (ec) {
                std::fprintf(stderr, "Error: failed renaming '%s' -> '%s'.\n", tmpPath.c_str(), outFile.c_str());
                return 1;
            }
        }
#endif
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0
        ).count();
        std::printf("Backup saved to %s (%.1f KiB in %lld ms).\n",
                    outFile.c_str(), static_cast<double>(jsonOut.size()) / 1024.0, static_cast<long long>(ms));
        return 0;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "Backup failed: %s\n", ex.what());
        return 1;
    }
}

int runImportCli(const std::string& inFile, const std::string& envPathArg, const std::string& dbPathOverride) {
    if (inFile.empty()) {
        std::fprintf(stderr, "Usage: xaline import <backup.json> [--env <file>] [--db <path>]\n");
        return 1;
    }
    std::string envFile = resolveDefaultEnvPath(envPathArg);
    Config cfg = Config::loadFromEnvironment(envFile);
    if (!dbPathOverride.empty()) cfg.sqlitePath = dbPathOverride;

    try {
        constexpr uintmax_t kMaxImportFileBytes = 128ULL * 1024ULL * 1024ULL;
        std::error_code szEc;
        uintmax_t fileSize = std::filesystem::file_size(inFile, szEc);
        if (szEc) {
            std::fprintf(stderr, "Error: cannot stat '%s': %s\n", inFile.c_str(), szEc.message().c_str());
            return 1;
        }
        if (fileSize == 0 || fileSize > kMaxImportFileBytes) {
            std::fprintf(stderr, "Error: backup file size (%llu bytes) out of allowed bounds (1..128 MiB).\n",
                         static_cast<unsigned long long>(fileSize));
            return 1;
        }
        std::ifstream ifs(inFile, std::ios::binary);
        if (!ifs) {
            std::fprintf(stderr, "Error: cannot open '%s'.\n", inFile.c_str());
            return 1;
        }
        std::string raw(static_cast<std::size_t>(fileSize), '\0');
        if (!ifs.read(raw.data(), static_cast<std::streamsize>(fileSize))) {
            std::fprintf(stderr, "Error: failed reading '%s'.\n", inFile.c_str());
            return 1;
        }
        std::string_view view = raw;
        if (view.size() >= 3 && static_cast<unsigned char>(view[0]) == 0xEF &&
            static_cast<unsigned char>(view[1]) == 0xBB && static_cast<unsigned char>(view[2]) == 0xBF) {
            view.remove_prefix(3);
        }
        auto doc = json::ReadDoc::parse(view);
        if (!doc) {
            std::fprintf(stderr, "Error: '%s' is not valid JSON.\n", inFile.c_str());
            return 1;
        }

        auto t0 = std::chrono::steady_clock::now();
        db::SqliteStore store(cfg.sqlitePath, cfg.tablePrefix, 1, 1024);
        auto res = store.importBackupJson(doc.root());
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0
        ).count();
        std::printf("Imported %lld rows atomically into %s in %lld ms (Comment=%lld, Counter=%lld, Users=%lld, Relationships=%lld).\n",
                    static_cast<long long>(res.comments + res.counters + res.users),
                    cfg.sqlitePath.c_str(),
                    static_cast<long long>(ms),
                    static_cast<long long>(res.comments),
                    static_cast<long long>(res.counters),
                    static_cast<long long>(res.users),
                    static_cast<long long>(res.relationships));
        return 0;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "Import failed (database rolled back safely): %s\n", ex.what());
        return 1;
    }
}

std::optional<int> tryRunCliSubcommand(int argc, char** argv) {
    if (argc < 2) return std::nullopt;
    std::string_view cmd(argv[1]);

    if (cmd == "upgrade") {
        UpgradeOptions opts;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "-h" || a == "--help") {
                std::printf(
                    "Usage: xaline upgrade [options]\n"
                    "  --check                 Check for updates without installing\n"
                    "  --pre                   Include pre-release (preview) versions\n"
                    "  --version <tag>         Upgrade/pin to a specific SemVer tag (e.g. v0.2.0)\n"
                    "  --mirror <https://...>  HTTPS mirror prefix for GitHub downloads (or env GITHUB_PROXY)\n"
                    "  --no-restart            Do not restart systemd service after upgrade\n"
                    "  --env <file>            Path to .env file for post-upgrade /healthz check\n"
                    "  -y, --yes               Non-interactive mode\n"
                );
                return 0;
            }
            if (a == "--check") opts.checkOnly = true;
            else if (a == "--pre") opts.includePre = true;
            else if (a == "--no-restart") opts.noRestart = true;
            else if (a == "-y" || a == "--yes") opts.assumeYes = true;
            else if (a == "--version" && i + 1 < argc) opts.targetVersion = argv[++i];
            else if (a == "--mirror" && i + 1 < argc) opts.mirrorPrefix = argv[++i];
            else if (a == "--env" && i + 1 < argc) opts.envPath = argv[++i];
            else {
                std::fprintf(stderr, "Unknown option for 'upgrade': %s\n", argv[i]);
                return 1;
            }
        }
        return runUpgrade(opts);
    }

    if (cmd == "rollback") {
        bool noRestart = false;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "-h" || a == "--help") {
                std::printf("Usage: xaline rollback [--no-restart]\n");
                return 0;
            }
            if (a == "--no-restart") noRestart = true;
        }
        return runRollback("", noRestart);
    }

    if (cmd == "doctor") {
        std::string envPath, dbPath;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "-h" || a == "--help") {
                std::printf("Usage: xaline doctor [--env <file>] [--db <path>]\n");
                return 0;
            }
            if (a == "--env" && i + 1 < argc) envPath = argv[++i];
            else if (a == "--db" && i + 1 < argc) dbPath = argv[++i];
        }
        return runDoctor(envPath, dbPath);
    }

    if (cmd == "backup") {
        std::string outFile, envPath, dbPath;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "-h" || a == "--help") {
                std::printf("Usage: xaline backup <output.json> [--env <file>] [--db <path>]\n");
                return 0;
            }
            if (a == "--env" && i + 1 < argc) envPath = argv[++i];
            else if (a == "--db" && i + 1 < argc) dbPath = argv[++i];
            else if (!a.starts_with('-') && outFile.empty()) outFile = std::string(a);
        }
        return runBackupCli(outFile, envPath, dbPath);
    }

    if (cmd == "import") {
        std::string inFile, envPath, dbPath;
        for (int i = 2; i < argc; ++i) {
            std::string_view a(argv[i]);
            if (a == "-h" || a == "--help") {
                std::printf("Usage: xaline import <backup.json> [--env <file>] [--db <path>]\n");
                return 0;
            }
            if (a == "--env" && i + 1 < argc) envPath = argv[++i];
            else if (a == "--db" && i + 1 < argc) dbPath = argv[++i];
            else if (!a.starts_with('-') && inFile.empty()) inFile = std::string(a);
        }
        return runImportCli(inFile, envPath, dbPath);
    }

    return std::nullopt;
}

} // namespace xaline::util
