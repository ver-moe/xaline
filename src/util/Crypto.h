#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace xaline::crypto {

// Random bytes (CSPRNG via OpenSSL RAND_bytes)
std::vector<uint8_t> randomBytes(std::size_t n);
std::string randomHex(std::size_t numBytes);
uint32_t randomUniform(uint32_t upperExclusive);

// Digests & MACs
std::vector<uint8_t> md5Raw(std::string_view data);
std::string md5Hex(std::string_view data);
void md5HexTo(std::string_view data, char out32[32]);
std::vector<uint8_t> sha1Raw(std::string_view data);
std::vector<uint8_t> sha256Raw(std::string_view data);
std::string sha256Hex(std::string_view data);
std::vector<uint8_t> hmacSha1Raw(std::string_view key, std::string_view data);
std::vector<uint8_t> hmacSha256Raw(std::string_view key, std::string_view data);
std::vector<uint8_t> pbkdf2Sha256Raw(
    std::string_view password,
    const uint8_t* salt,
    std::size_t saltLen,
    int iterations,
    std::size_t outLen
);

bool timingSafeEqual(const uint8_t* a, std::size_t aLen, const uint8_t* b, std::size_t bLen) noexcept;
bool timingSafeEqual(std::string_view a, std::string_view b) noexcept;
inline bool timingSafeEqual(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    return timingSafeEqual(a.data(), a.size(), b.data(), b.size());
}

// Encodings
std::string base64Encode(const uint8_t* data, std::size_t len);
std::string base64Encode(std::string_view data);
inline std::string base64Encode(std::span<const uint8_t> data) {
    return base64Encode(data.data(), data.size());
}
std::optional<std::vector<uint8_t>> base64Decode(std::string_view encoded);

std::string base64UrlEncode(const uint8_t* data, std::size_t len);
std::string base64UrlEncode(std::string_view data);
inline std::string base64UrlEncode(std::span<const uint8_t> data) {
    return base64UrlEncode(data.data(), data.size());
}
std::optional<std::vector<uint8_t>> base64UrlDecode(std::string_view encoded);

inline std::string sha256Hex(std::span<const uint8_t> data) {
    return sha256Hex(std::string_view(reinterpret_cast<const char*>(data.data()), data.size()));
}
inline std::string md5Hex(std::span<const uint8_t> data) {
    return md5Hex(std::string_view(reinterpret_cast<const char*>(data.data()), data.size()));
}

std::string base32Encode(const uint8_t* data, std::size_t len);
std::optional<std::vector<uint8_t>> base32Decode(std::string_view encoded);

// TOTP (RFC 6238, SHA-1, 6 digits, 30s period)
struct TotpSecret {
    std::string secret;      // 32-char Base32
    std::string otpauthUrl;
};

TotpSecret generateTotpSecret(std::string_view label);
std::string computeTotp(std::string_view base32Secret, int64_t timeStep);
std::optional<int64_t> verifyTotpStep(std::string_view base32Secret, std::string_view code, int window = 1, int64_t nowSec = -1);
bool verifyTotp(std::string_view base32Secret, std::string_view code, int window = 2, int64_t nowSec = -1);

// JWT HS256 (100% compatible with Waline jsonwebtoken & @waline/worker + exp/purpose/pv claims)
struct JwtClaims {
    std::string subject;
    std::string purpose;
    std::string passwordVersion;
    int64_t iat = 0;
    int64_t exp = 0;
    bool isLegacy = false;
};

std::string computePasswordVersion(std::string_view passwordHash, std::string_view secret);
std::string jwtSignHs256(std::string_view subject, std::string_view secret);
std::string jwtSignClaimsHs256(
    std::string_view subject,
    std::string_view secret,
    int64_t ttlSec,
    std::string_view purpose = "",
    std::string_view passwordVersion = "",
    int64_t nowSec = -1
);
std::optional<std::string> jwtVerifyHs256(std::string_view token, std::string_view secret, int64_t nowSec = -1);
std::optional<JwtClaims> jwtVerifyDetailedHs256(std::string_view token, std::string_view secret, int64_t nowSec = -1);

// Passwords: supports bcrypt ($2a$/$2b$/$2y$), phpass ($P$/$H$), and legacy $waline$ PBKDF2-SHA256
std::string hashBcrypt(std::string_view password, int cost = 10);
bool verifyBcrypt(std::string_view password, std::string_view encoded);
bool verifyPhpass(std::string_view password, std::string_view encoded);
bool verifyWalinePbkdf2(std::string_view password, std::string_view encoded);

std::string hashPassword(std::string_view password);
bool verifyPassword(std::string_view password, std::string_view storedHash);
void dummyVerifyPassword(std::string_view password);
std::optional<std::string> maybeUpgradePasswordHash(std::string_view password, std::string_view storedHash);

} // namespace xaline::crypto
