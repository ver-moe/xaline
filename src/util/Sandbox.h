#pragma once

#include <string>

namespace xaline::util {

struct SandboxResult {
    bool noNewPrivs = false;
    bool landlockApplied = false;
    int landlockAbi = 0;
    std::string detail;
};

// Zero-cost Linux kernel self-sandbox (PR_SET_NO_NEW_PRIVS + Landlock ABI v1..v3).
// Restricts filesystem access to the SQLite data directory, optional UNIX socket directory,
// and read-only system CA/DNS/timezone paths. Gracefully degrades on older kernels or non-Linux OSes.
SandboxResult applyProcessSandbox(
    const std::string& sqlitePath,
    const std::string& unixSocketPath,
    const std::string& ip2regionV4 = "",
    const std::string& ip2regionV6 = ""
);

} // namespace xaline::util
