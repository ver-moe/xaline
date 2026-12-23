#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

#include "util/Crypto.h"
#include "util/Json.h"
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

    std::cout << "test_crypto: ALL PASSED\n";
    return 0;
}
