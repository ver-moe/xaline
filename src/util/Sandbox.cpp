#include "util/Sandbox.h"

#ifdef __linux__
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <filesystem>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#if defined(__NR_landlock_create_ruleset) && defined(__NR_landlock_add_rule) && defined(__NR_landlock_restrict_self)
#define XALINE_HAS_LANDLOCK 1
#endif
#endif
#endif

namespace xaline::util {

SandboxResult applyProcessSandbox(
    const std::string& sqlitePath,
    const std::string& unixSocketPath,
    const std::string& ip2regionV4,
    const std::string& ip2regionV6
) {
    SandboxResult res{};
#ifndef __linux__
    (void)sqlitePath;
    (void)unixSocketPath;
    (void)ip2regionV4;
    (void)ip2regionV6;
    res.detail = "non-linux";
    return res;
#else
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) {
        res.noNewPrivs = true;
    } else {
        res.detail = "prctl-no-new-privs-failed";
        return res;
    }

#ifdef XALINE_HAS_LANDLOCK
    long abi = ::syscall(
        __NR_landlock_create_ruleset,
        nullptr,
        static_cast<std::size_t>(0),
        static_cast<uint32_t>(LANDLOCK_CREATE_RULESET_VERSION)
    );
    if (abi < 1) {
        res.detail = "landlock-unsupported-kernel";
        return res;
    }
    res.landlockAbi = static_cast<int>(abi);

    uint64_t fsReadOnly =
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR;

    uint64_t fsReadWrite =
        fsReadOnly |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_DIR;

    uint64_t handledAccess =
        fsReadWrite |
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;

#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        handledAccess |= LANDLOCK_ACCESS_FS_REFER;
        fsReadWrite |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        handledAccess |= LANDLOCK_ACCESS_FS_TRUNCATE;
        fsReadWrite |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif

    struct landlock_ruleset_attr attr{};
    attr.handled_access_fs = handledAccess;

    int rulesetFd = static_cast<int>(::syscall(
        __NR_landlock_create_ruleset, &attr, sizeof(attr), static_cast<uint32_t>(0)
    ));
    if (rulesetFd < 0) {
        res.detail = "landlock-create-failed";
        return res;
    }

    auto addPathRule = [&](const std::string& pathStr, uint64_t allowedAccess) {
        if (pathStr.empty()) return;
        int pathFd = ::open(pathStr.c_str(), O_PATH | O_CLOEXEC);
        if (pathFd < 0) return;

        struct stat st{};
        uint64_t effectiveAccess = allowedAccess;
        if (::fstat(pathFd, &st) == 0 && !S_ISDIR(st.st_mode)) {
            // Landlock rejects directory-only access flags on regular file / device targets
            uint64_t fileMask = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
            if (abi >= 3) fileMask |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
            effectiveAccess &= fileMask;
        }
        if (effectiveAccess != 0) {
            struct landlock_path_beneath_attr pathAttr{};
            pathAttr.allowed_access = effectiveAccess;
            pathAttr.parent_fd = pathFd;
            ::syscall(
                __NR_landlock_add_rule, rulesetFd,
                static_cast<unsigned int>(LANDLOCK_RULE_PATH_BENEATH),
                &pathAttr, static_cast<uint32_t>(0)
            );
        }
        ::close(pathFd);
    };

    auto parentDirOf = [](const std::string& p) -> std::string {
        if (p.empty() || p == ":memory:") return {};
        std::error_code ec;
        std::filesystem::path abs = std::filesystem::absolute(p, ec);
        if (ec) abs = std::filesystem::path(p);
        if (abs.has_parent_path()) return abs.parent_path().string();
        return ".";
    };

    // Read-write: strictly limited to SQLite DB directory and optional UNIX socket directory
    addPathRule(parentDirOf(sqlitePath), fsReadWrite);
    addPathRule(parentDirOf(unixSocketPath), fsReadWrite);

    // Read-only: minimal system CA certs, DNS/hosts, timezone, RNG, and optional ip2region files
    static constexpr const char* kReadOnlyPaths[] = {
        "/etc/ssl",
        "/etc/pki",
        "/etc/ca-certificates",
        "/usr/share/ca-certificates",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/usr/share/zoneinfo",
        "/proc/self",
        "/dev/urandom",
        "/dev/null"
    };
    for (const char* p : kReadOnlyPaths) {
        addPathRule(p, fsReadOnly);
    }
    if (!ip2regionV4.empty()) addPathRule(ip2regionV4, fsReadOnly);
    if (!ip2regionV6.empty()) addPathRule(ip2regionV6, fsReadOnly);

    long restrictRc = ::syscall(__NR_landlock_restrict_self, rulesetFd, static_cast<uint32_t>(0));
    ::close(rulesetFd);
    if (restrictRc == 0) {
        res.landlockApplied = true;
        res.detail = "landlock-v" + std::to_string(res.landlockAbi);
    } else {
        res.detail = "landlock-restrict-failed";
    }
    return res;
#else
    (void)sqlitePath;
    (void)unixSocketPath;
    (void)ip2regionV4;
    (void)ip2regionV6;
    res.detail = "no-new-privs-only";
    return res;
#endif
#endif
}

} // namespace xaline::util
