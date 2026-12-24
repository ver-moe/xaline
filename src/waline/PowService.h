#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

#include "util/Json.h"

namespace xaline::waline {

struct PowChallenge {
    std::string salt;
    std::string challenge;
    int max = 256;
    int64_t expires = 0;
    std::string signature;
};

class PowService {
    std::string mSecret;
    int mMax = 256;
    int mTtl = 120;
    static constexpr std::size_t kCapacity = 10000;

    std::mutex mMutex;
    std::unordered_set<std::string> mUsedSalts;
    std::deque<std::pair<int64_t, std::string>> mExpiryQueue; // (expiresSec, salt) in insertion order

public:
    PowService(std::string secret, int maxVal = 256, int ttlSec = 120);

    bool enabled() const noexcept { return !mSecret.empty(); }
    PowChallenge issue() const;
    bool consume(yyjson_val* proofObj);

private:
    static bool isValidB64UrlToken(std::string_view s, std::size_t expectedLen) noexcept;
    int64_t computeDeadline() const noexcept;
};

} // namespace xaline::waline
