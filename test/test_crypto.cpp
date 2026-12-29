#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

#include "util/Crypto.h"
#include "util/Gzip.h"
#include "util/Json.h"
#include "util/SelfManage.h"
#include "util/StringUtil.h"
#include "waline/PowService.h"

#define CHECK(cond)                                                                              \
    do {                                                                                         \
        if (!(cond)) {                                                                           \
            std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond << "\n";       \
            std::exit(1);                                                                        \
        }                                                                                        \
    } while (0)

int main() {
    using namespace xaline;

    // 1. Digests
    CHECK(crypto::md5Hex("hello@example.com") == "cb8419c1d471d55fbca0d63d1fb2b6ac");
    CHECK(crypto::sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 2. Base64 / Base64Url / Base32
    {
        std::string orig = "Waline C++20 \x00\xff\xfe test!";
        std::string b64 = crypto::base64Encode(orig);
        auto dec = crypto::base64Decode(b64);
        CHECK(dec.has_value());
        CHECK(std::string(dec->begin(), dec->end()) == orig);

        std::string b64u = crypto::base64UrlEncode(orig);
        CHECK(b64u.find('+') == std::string::npos);
        CHECK(b64u.find('/') == std::string::npos);
        CHECK(b64u.find('=') == std::string::npos);
        auto decu = crypto::base64UrlDecode(b64u);
        CHECK(decu.has_value());
        CHECK(std::string(decu->begin(), decu->end()) == orig);

        std::string b32 = crypto::base32Encode(reinterpret_cast<const uint8_t*>("12345678901234567890"), 20);
        CHECK(b32 == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        auto dec32 = crypto::base32Decode(b32);
        CHECK(dec32.has_value() && dec32->size() == 20);
        CHECK(std::string(dec32->begin(), dec32->end()) == "12345678901234567890");
    }

    // 3. TOTP RFC 6238 vector (secret = "12345678901234567890", T=1 -> time=59 -> 287082)
    {
        std::string secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        CHECK(crypto::computeTotp(secret, 59 / 30) == "287082");
        CHECK(crypto::verifyTotp(secret, "287082", 0, 59));
        CHECK(!crypto::verifyTotp(secret, "000000", 0, 59));

        auto gen = crypto::generateTotpSecret("42");
        CHECK(gen.secret.size() == 32);
        CHECK(gen.otpauthUrl.find("otpauth://totp/waline_42?secret=") == 0);
        int64_t nowSec = util::nowEpochSec();
        std::string curCode = crypto::computeTotp(gen.secret, nowSec / 30);
        CHECK(crypto::verifyTotp(gen.secret, curCode, 2, nowSec));
    }

    // 4. JWT HS256 (Waline raw subject + JSON claims)
    {
        std::string secret = "super-secret-waline-key";
        std::string tok = crypto::jwtSignHs256("12345", secret);
        auto sub = crypto::jwtVerifyHs256(tok, secret);
        CHECK(sub.has_value() && *sub == "12345");
        CHECK(!crypto::jwtVerifyHs256(tok, "wrong-secret").has_value());
        std::string tampered = tok;
        tampered.back() = (tampered.back() == 'a') ? 'b' : 'a';
        CHECK(!crypto::jwtVerifyHs256(tampered, secret).has_value());

        // Standard JSON JWT with exp/nbf
        std::string hdr = crypto::base64UrlEncode(R"({"alg":"HS256","typ":"JWT"})");
        std::string pl = crypto::base64UrlEncode(R"({"sub":"99","exp":2000000000,"nbf":1000})");
        auto sig = crypto::hmacSha256Raw(secret, hdr + "." + pl);
        std::string stdJwt = hdr + "." + pl + "." + crypto::base64UrlEncode(sig.data(), sig.size());
        auto sub2 = crypto::jwtVerifyHs256(stdJwt, secret, 1700000000);
        CHECK(sub2.has_value() && *sub2 == "99");
        CHECK(!crypto::jwtVerifyHs256(stdJwt, secret, 2000000001).has_value()); // expired
        CHECK(!crypto::jwtVerifyHs256(stdJwt, secret, 500).has_value());        // not yet valid
    }

    // 5. Passwords: bcrypt ($2a$/$2b$/$2y$), phpass ($P$), PBKDF2 ($waline$)
    {
        // Known OpenBSD bcrypt vector: password="" cost=6 -> $2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.
        CHECK(crypto::verifyBcrypt("", "$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s."));
        // Known vector: password="a" cost=6 -> $2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe
        CHECK(crypto::verifyBcrypt("a", "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"));
        CHECK(!crypto::verifyBcrypt("b", "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"));
        // Known vector: password="abc" cost=6 -> $2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i
        CHECK(crypto::verifyBcrypt("abc", "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i"));

        // Fresh bcrypt hash & verify
        std::string hashed = crypto::hashPassword("P@ssw0rd!2026");
        CHECK(hashed.starts_with("$2b$10$"));
        CHECK(crypto::verifyPassword("P@ssw0rd!2026", hashed));
        CHECK(!crypto::verifyPassword("wrong", hashed));
        CHECK(!crypto::maybeUpgradePasswordHash("P@ssw0rd!2026", hashed).has_value());

        // Known WordPress/phpass vector: password="test" -> $P$B12345678 (compute known vector check)
        // Standard phpass vector: "test12345" -> "$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0"
        CHECK(crypto::verifyPassword("test12345", "$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0"));
        CHECK(!crypto::verifyPassword("wrong", "$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0"));
        auto upgraded = crypto::maybeUpgradePasswordHash("test12345", "$P$9IQRaTwmfeRo7ud9Fh4E2PdI0S3r.L0");
        CHECK(upgraded.has_value() && crypto::verifyPassword("test12345", *upgraded));

        // > 72 byte password uses $waline$ PBKDF2-SHA256
        std::string longPw(100, 'X');
        std::string longHash = crypto::hashPassword(longPw);
        CHECK(longHash.starts_with("$waline$"));
        CHECK(crypto::verifyPassword(longPw, longHash));
        CHECK(!crypto::verifyPassword(longPw + "Y", longHash));
    }

    // 6. Proof-of-Work issue -> solve -> consume -> replay blocked
    {
        waline::PowService pow("pow-secret-key", 64, 60);
        CHECK(pow.enabled());
        auto ch = pow.issue();
        CHECK(ch.salt.size() == 22);
        CHECK(ch.challenge.size() == 43);
        CHECK(ch.signature.size() == 43);
        CHECK(ch.max == 64);

        int found = -1;
        for (int ans = 0; ans < ch.max; ++ans) {
            auto d = crypto::sha256Raw(ch.salt + ":" + std::to_string(ans));
            if (crypto::base64UrlEncode(d.data(), d.size()) == ch.challenge) {
                found = ans;
                break;
            }
        }
        CHECK(found >= 0);

        json::WriteDoc wd;
        auto* obj = wd.obj();
        wd.addStr(obj, "salt", ch.salt);
        wd.addInt(obj, "answer", found);
        wd.addInt(obj, "expires", ch.expires);
        wd.addStr(obj, "signature", ch.signature);
        wd.setRoot(obj);
        auto proofDoc = json::ReadDoc::parse(wd.dump());

        CHECK(pow.consume(proofDoc.root()));  // first consume passes
        CHECK(!pow.consume(proofDoc.root())); // replay fails
    }

    // 7. Zero-dependency RFC 1951/1952 Gzip compressor/decompressor & ETag / Accept-Encoding helpers
    {
        // Repetitive JSON payload (typical Waline comment thread)
        std::string jsonPayload = "{\"errno\":0,\"errmsg\":\"\",\"data\":{\"count\":20,\"data\":[";
        for (int i = 0; i < 20; ++i) {
            if (i > 0) jsonPayload += ",";
            jsonPayload += "{\"objectId\":\"" + std::to_string(i + 1) +
                           "\",\"status\":\"approved\",\"nick\":\"Visitor" + std::to_string(i) +
                           "\",\"avatar\":\"https://seccdn.libravatar.org/avatar/cb8419c1d471d55fbca0d63d1fb2b6ac\","
                           "\"comment\":\"<p>Hello world from xaline C++20 ultra-fast comment engine!</p>\","
                           "\"browser\":\"Chrome 131.0\",\"os\":\"Linux\",\"like\":0,\"children\":[]}";
        }
        jsonPayload += "]}}";

        auto gz = util::gzipCompress(jsonPayload, true);
        CHECK(gz.has_value());
        CHECK(gz->size() < jsonPayload.size() / 3); // Must compress repetitive JSON by > 66%!
        CHECK(static_cast<unsigned char>((*gz)[0]) == 0x1f && static_cast<unsigned char>((*gz)[1]) == 0x8b);

        auto inflated = util::gzipDecompress(*gz);
        CHECK(inflated.has_value());
        CHECK(*inflated == jsonPayload);

        // Large payload (> 48 KiB, spans > 32 KiB LZ77 sliding window boundary)
        std::string largePayload;
        largePayload.reserve(50000);
        for (int i = 0; i < 500; ++i) {
            largePayload += "Line " + std::to_string(i) + ": xaline-physical-limit-test-payload-abcdef0123456789\n";
        }
        auto gzLarge = util::gzipCompress(largePayload, true);
        CHECK(gzLarge.has_value());
        auto decLarge = util::gzipDecompress(*gzLarge);
        CHECK(decLarge.has_value() && *decLarge == largePayload);

        // Empty payload roundtrip when onlyIfSmaller=false
        auto gzEmpty = util::gzipCompress("", false);
        CHECK(gzEmpty.has_value());
        auto decEmpty = util::gzipDecompress(*gzEmpty);
        CHECK(decEmpty.has_value() && decEmpty->empty());

        // Corrupted CRC-32 rejected
        std::string badGz = *gz;
        badGz[badGz.size() - 6] ^= 0x55;
        CHECK(!util::gzipDecompress(badGz).has_value());

        // Accept-Encoding & If-None-Match helpers
        CHECK(util::acceptsGzipEncoding("gzip, deflate, br"));
        CHECK(util::acceptsGzipEncoding("br, GZIP;q=0.8"));
        CHECK(!util::acceptsGzipEncoding("br, deflate"));
        CHECK(!util::acceptsGzipEncoding("gzip;q=0, br"));
        CHECK(!util::acceptsGzipEncoding("gzip; q=0.000"));

        char etagBuf[32]{};
        std::size_t etagLen = util::formatWeakEtag(etagBuf, 42, jsonPayload);
        std::string_view etag(etagBuf, etagLen);
        CHECK(etag.starts_with("W/\"2a-") && etag.ends_with("\""));
        CHECK(util::ifNoneMatchMatches(etag, etag));
        CHECK(util::ifNoneMatchMatches(etag.substr(2), etag)); // Strong tag matches weak ETag
        CHECK(util::ifNoneMatchMatches("\"other\", " + std::string(etag), etag));
        CHECK(util::ifNoneMatchMatches("*", etag));
        CHECK(!util::ifNoneMatchMatches("W/\"2b-000000000000\"", etag));
    }

    // 7. SelfManage SemVer 2.0, HTTPS mirror validator, SHA256SUMS parser & Tar Slip-safe ustar extractor
    {
        auto v010 = util::parseSemVer("v0.1.0");
        auto vp1 = util::parseSemVer("v0.2.0-preview.1");
        auto vp2 = util::parseSemVer("0.2.0-preview.2");
        auto vp10 = util::parseSemVer("0.2.0-preview.10");
        auto v020 = util::parseSemVer("0.2.0");
        auto v021 = util::parseSemVer("v0.2.1");
        CHECK(v010.valid && vp1.valid && vp2.valid && vp10.valid && v020.valid && v021.valid);
        CHECK(util::compareSemVer(v010, vp1) < 0);
        CHECK(util::compareSemVer(vp1, vp2) < 0);
        CHECK(util::compareSemVer(vp2, vp10) < 0);
        CHECK(util::compareSemVer(vp10, v020) < 0);
        CHECK(util::compareSemVer(v020, v021) < 0);
        CHECK(util::compareSemVer(vp2, util::parseSemVer("v0.2.0-preview.2")) == 0);

        // Reject malformed / injection SemVer strings
        CHECK(!util::parseSemVer("").valid);
        CHECK(!util::parseSemVer("0.2").valid);
        CHECK(!util::parseSemVer("01.2.0").valid);
        CHECK(!util::parseSemVer("v0.2.0-").valid);
        CHECK(!util::parseSemVer("v0.2.0;id").valid);
        CHECK(!util::parseSemVer("../0.2.0").valid);
        CHECK(!util::parseSemVer("v0.2.0-preview..1").valid);

        // HTTPS mirror validation
        CHECK(util::isSafeHttpsMirrorUrl("https://gh-proxy.example.com"));
        CHECK(util::isSafeHttpsMirrorUrl("https://mirror.example.com:8443/prefix"));
        CHECK(!util::isSafeHttpsMirrorUrl("http://insecure.example.com"));
        CHECK(!util::isSafeHttpsMirrorUrl("https://evil.com;id"));
        CHECK(!util::isSafeHttpsMirrorUrl("https://user:pass@evil.com"));
        CHECK(!util::isSafeHttpsMirrorUrl("https://evil.com/$(id)"));

        // SHA256SUMS.txt exact filename parsing
        std::string hA(64, 'a');
        std::string hB = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        std::string sums = hA + "  xaline-0.2.0-linux-amd64-musl.tar.gz\n" +
                           hB + " *./xaline_0.2.0_amd64.deb\n";
        auto mA = util::parseSha256SumsForFile(sums, "xaline-0.2.0-linux-amd64-musl.tar.gz");
        auto mB = util::parseSha256SumsForFile(sums, "xaline_0.2.0_amd64.deb");
        CHECK(mA.has_value() && *mA == hA);
        CHECK(mB.has_value() && *mB == util::toLower(hB));
        CHECK(!util::parseSha256SumsForFile(sums, "musl.tar.gz").has_value());
        CHECK(!util::parseSha256SumsForFile("not-a-hash  xaline.tar.gz\n", "xaline.tar.gz").has_value());

        // Helper to craft a valid POSIX ustar archive entry in memory
        auto makeTarEntry = [](std::string_view name, std::string_view content, char typeFlag = '0') {
            std::string blk(512, '\0');
            std::memcpy(blk.data(), name.data(), std::min<std::size_t>(name.size(), 99));
            std::snprintf(blk.data() + 100, 8, "%07o", 0755u);
            std::snprintf(blk.data() + 108, 8, "%07o", 0u);
            std::snprintf(blk.data() + 116, 8, "%07o", 0u);
            std::snprintf(blk.data() + 124, 12, "%011llo", static_cast<unsigned long long>(content.size()));
            std::snprintf(blk.data() + 136, 12, "%011llo", 0ULL);
            std::memset(blk.data() + 148, ' ', 8);
            blk[156] = typeFlag;
            std::memcpy(blk.data() + 257, "ustar", 6);
            blk[263] = '0'; blk[264] = '0';
            unsigned sum = 0;
            for (unsigned char c : blk) sum += c;
            std::snprintf(blk.data() + 148, 8, "%06o", sum);
            blk[154] = '\0';
            blk[155] = ' ';

            std::string out = blk;
            out.append(content.data(), content.size());
            std::size_t rem = content.size() % 512;
            if (rem != 0) out.append(512 - rem, '\0');
            return out;
        };

        std::string payload = "ELF_FAKE_BINARY_CONTENT_1234567890";
        std::string goodTar = makeTarEntry("xaline-0.2.0-linux-amd64-musl/xaline", payload) + std::string(1024, '\0');
        auto extGood = util::extractSingleFileFromTar(goodTar, "xaline");
        CHECK(extGood.has_value() && *extGood == payload);

        // Tar Slip (..), absolute path, symlink, and corrupted checksum MUST ALL be rejected!
        std::string slipTar = makeTarEntry("../xaline", payload) + std::string(1024, '\0');
        CHECK(!util::extractSingleFileFromTar(slipTar, "xaline").has_value());

        std::string absTar = makeTarEntry("/usr/local/bin/xaline", payload) + std::string(1024, '\0');
        CHECK(!util::extractSingleFileFromTar(absTar, "xaline").has_value());

        std::string symTar = makeTarEntry("xaline-0.2.0/xaline", payload, '2') + std::string(1024, '\0');
        CHECK(!util::extractSingleFileFromTar(symTar, "xaline").has_value());

        std::string badSumTar = goodTar;
        badSumTar[10] ^= 0x01;
        CHECK(!util::extractSingleFileFromTar(badSumTar, "xaline").has_value());

        // Multi-member RFC 1952 gzip decompression + strict trailing-garbage rejection + std::span overloads
        auto gz1 = util::gzipCompress("Part One ", false);
        auto gz2 = util::gzipCompress("Part Two!", false);
        CHECK(gz1.has_value() && gz2.has_value());
        std::string multiGz = *gz1 + *gz2;
        auto multiDec = util::gzipDecompress(multiGz);
        CHECK(multiDec.has_value() && *multiDec == "Part One Part Two!");

        std::string garbageGz = *gz1 + std::string("JUNK_TRAILING_BYTES");
        CHECK(!util::gzipDecompress(garbageGz).has_value());

        std::vector<uint8_t> spanBytes{'x', 'a', 'l', 'i', 'n', 'e'};
        CHECK(crypto::sha256Hex(std::span<const uint8_t>(spanBytes)) == crypto::sha256Hex("xaline"));
        CHECK(util::crc32(std::span<const uint8_t>(spanBytes)) == util::crc32("xaline", 6));

        // Json::asInt rejects uint64 > INT64_MAX instead of silently wrapping negative
        auto bigDoc = json::ReadDoc::parse(R"({"big":18446744073709551615,"ok":9223372036854775807})");
        CHECK(bigDoc && !json::asInt(yyjson_obj_get(bigDoc.root(), "big")).has_value());
        CHECK(json::asInt(yyjson_obj_get(bigDoc.root(), "ok")) == 9223372036854775807LL);
    }

    std::cout << "test_crypto: ALL PASSED\n";
    return 0;
}
