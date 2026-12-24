#include "waline/PowService.h"

#include <algorithm>
#include <cmath>

#include "util/Crypto.h"
#include "util/StringUtil.h"

namespace xaline::waline {

PowService::PowService(std::string secret, int maxVal, int ttlSec)
    : mSecret(std::move(secret)),
      mMax(std::clamp(maxVal, 1, 4096)),
      mTtl(std::clamp(ttlSec, 1, 86400)) {}

bool PowService::isValidB64UrlToken(std::string_view s, std::size_t expectedLen) noexcept {
    if (s.size() != expectedLen) return false;
    for (char c : s) {
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

int64_t PowService::computeDeadline() const noexcept {
    // Round up to next whole second to preserve full TTL (matches @waline/core)
    int64_t nowMs = util::nowEpochMs();
    int64_t ceilSec = (nowMs + 999) / 1000;
    return ceilSec + mTtl;
}

PowChallenge PowService::issue() const {
    auto saltBytes = crypto::randomBytes(16);
    std::string salt = crypto::base64UrlEncode(saltBytes.data(), saltBytes.size());
    int answer = static_cast<int>(crypto::randomUniform(static_cast<uint32_t>(mMax)));
    int64_t expires = computeDeadline();

    auto digest = crypto::sha256Raw(salt + ":" + std::to_string(answer));
    std::string msg = "v1:" + salt + ":" + std::to_string(answer) + ":" + std::to_string(expires);
    auto sig = crypto::hmacSha256Raw(mSecret, msg);

    return PowChallenge{
        std::move(salt),
        crypto::base64UrlEncode(digest.data(), digest.size()),
        mMax,
        expires,
        crypto::base64UrlEncode(sig.data(), sig.size()),
    };
}

bool PowService::consume(yyjson_val* proofObj) {
    if (!enabled() || !proofObj || !yyjson_is_obj(proofObj)) return false;

    auto salt = json::asString(yyjson_obj_get(proofObj, "salt"));
    auto answer = json::asInt(yyjson_obj_get(proofObj, "answer"));
    auto expires = json::asInt(yyjson_obj_get(proofObj, "expires"));
    auto signature = json::asString(yyjson_obj_get(proofObj, "signature"));

    if (!salt || !isValidB64UrlToken(*salt, 22)) return false;
    if (!answer || *answer < 0 || *answer >= mMax) return false;
    if (!expires || *expires > computeDeadline()) return false;
    if (!signature || !isValidB64UrlToken(*signature, 43)) return false;

    auto sigBytes = crypto::base64UrlDecode(*signature);
    if (!sigBytes || sigBytes->size() != 32) return false;

    std::string msg = "v1:" + std::string(*salt) + ":" + std::to_string(*answer) + ":" + std::to_string(*expires);
    auto expectedSig = crypto::hmacSha256Raw(mSecret, msg);
    if (!crypto::timingSafeEqual(expectedSig.data(), expectedSig.size(), sigBytes->data(), sigBytes->size())) {
        return false;
    }

    int64_t nowMs = util::nowEpochMs();
    if ((*expires) * 1000LL <= nowMs) return false;

    std::lock_guard lock(mMutex);
    // O(1) amortized expiry sweep from front (all issued proofs share constant mTtl)
    int64_t nowSec = nowMs / 1000LL;
    while (!mExpiryQueue.empty() && mExpiryQueue.front().first <= nowSec) {
        mUsedSalts.erase(mExpiryQueue.front().second);
        mExpiryQueue.pop_front();
    }
    std::string saltKey(*salt);
    if (mUsedSalts.contains(saltKey) || mUsedSalts.size() >= kCapacity) {
        return false;
    }
    mExpiryQueue.emplace_back(*expires, saltKey);
    mUsedSalts.insert(std::move(saltKey));
    return true;
}

} // namespace xaline::waline
