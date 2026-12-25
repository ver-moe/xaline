#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

namespace xaline::util {

struct SemVer {
    int major = 0;
    int minor = 0;
    int patch = 0;
    std::string prerelease;
    bool valid = false;
};

SemVer parseSemVer(std::string_view tag);
int compareSemVer(const SemVer& a, const SemVer& b) noexcept;

bool isSafeHttpsMirrorUrl(std::string_view url) noexcept;

// Parse SHA256SUMS.txt and return lowercase 64-hex digest for exact filename match
std::optional<std::string> parseSha256SumsForFile(
    std::string_view sha256SumsTxt,
    std::string_view expectedFilename
);

// Pure C++ POSIX ustar tar extractor with strict Tar Slip & symlink defenses
std::optional<std::string> extractSingleFileFromTar(
    std::string_view tarData,
    std::string_view targetBasename,
    std::size_t maxFileBytes = 48 * 1024 * 1024
);

std::string buildFlavorName();
std::string buildArchName();
std::string releaseAssetFilename(std::string_view versionNoV, bool preferDeb = false);

struct UpgradeOptions {
    bool checkOnly = false;
    bool includePre = false;
    bool noRestart = false;
    bool assumeYes = false;
    std::string targetVersion;
    std::string mirrorPrefix;
    std::string envPath;
    // Internal test hooks (not exposed as CLI flags)
    std::string apiBaseOverride;
    std::string exePathOverride;
    bool allowHttpForTest = false;
    bool skipSmokeTestForTest = false;
};

int runUpgrade(const UpgradeOptions& opts);
int runRollback(const std::string& exePathOverride = "", bool noRestart = false);
int runDoctor(const std::string& envPath, const std::string& dbPathOverride);
int runBackupCli(const std::string& outFile, const std::string& envPath, const std::string& dbPathOverride);
int runImportCli(const std::string& inFile, const std::string& envPath, const std::string& dbPathOverride);

// Returns empty optional if argv[1] is not a management subcommand; otherwise returns process exit code.
std::optional<int> tryRunCliSubcommand(int argc, char** argv);

} // namespace xaline::util
