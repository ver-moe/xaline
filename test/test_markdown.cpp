#include <cstdlib>
#include <iostream>
#include <string>

#include "config/Config.h"
#include "markdown/MarkdownRenderer.h"
#include "util/Crypto.h"
#include "util/Json.h"
#include "util/Locale.h"
#include "util/StringUtil.h"
#include "util/UserAgent.h"
#include "waline/Anchor.h"
#include "waline/Avatar.h"
#include "waline/Security.h"

#define CHECK(cond)                                                                              \
    do {                                                                                         \
        if (!(cond)) {                                                                           \
            std::cerr << "FAIL at " << __FILE__ << ":" << __LINE__ << ": " #cond << "\n";       \
            std::exit(1);                                                                        \
        }                                                                                        \
    } while (0)

int main() {
    using namespace xaline;

    // 1. Markdown rendering + Waline extensions + XSS defense
    {
        MarkdownRenderer md;
        std::string h1 = md.render("**bold** ~~strike~~ H~2~O x^2^ !!secret!! :rocket:");
        CHECK(h1.find("<strong>bold</strong>") != std::string::npos);
        CHECK(h1.find("<del>strike</del>") != std::string::npos);
        CHECK(h1.find("H<sub>2</sub>O") != std::string::npos);
        CHECK(h1.find("x<sup>2</sup>") != std::string::npos);
        CHECK(h1.find("class=\"wl-spoiler\"") != std::string::npos);
        CHECK(h1.find("🚀") != std::string::npos);

        // Code spans must NOT interpret spoiler/emoji/html
        std::string code = md.render("`!!not-spoiler!! <script>x</script>`");
        CHECK(code.find("wl-spoiler") == std::string::npos);
        CHECK(code.find("&lt;script&gt;") != std::string::npos);

        // XSS vectors must be neutralized
        std::string xss1 = md.render("<script>alert(1)</script><img src=x onerror=alert(1)>");
        CHECK(xss1.find("<script>") == std::string::npos);
        CHECK(xss1.find("onerror") == std::string::npos || xss1.find("&lt;img") != std::string::npos);

        std::string xss2 = md.render("[evil](javascript:alert(1)) [ok](https://waline.js.org)");
        CHECK(xss2.find("javascript:") == std::string::npos);
        CHECK(xss2.find("href=\"https://waline.js.org\"") != std::string::npos);
        CHECK(xss2.find("rel=\"ugc nofollow noreferrer noopener\"") != std::string::npos);
        CHECK(xss2.find("target=\"_blank\"") != std::string::npos);

        std::string img = md.render("![cat](https://example.com/cat.png)");
        CHECK(img.find("loading=\"lazy\"") != std::string::npos);
        CHECK(img.find("alt=\"cat\"") != std::string::npos);

        // Waline emoji <img> allowlist + strict XSS rejection on tampered emoji tags (#4189)
        std::string emojiOk = md.render(
            "Hi <img class=\"wl-emoji\" src=\"//unpkg.com/@waline/emojis@1.1.0/weibo/weibo_laugh.png\" alt=\"laugh\">"
        );
        CHECK(emojiOk.find("<img class=\"wl-emoji\" src=\"//unpkg.com/@waline/emojis@1.1.0/weibo/weibo_laugh.png\"") != std::string::npos);
        std::string emojiXss1 = md.render(
            "<img class=\"wl-emoji\" src=\"//unpkg.com/a.png\" onerror=\"alert(1)\">"
        );
        CHECK(emojiXss1.find("<img") == std::string::npos && emojiXss1.find("&lt;img") != std::string::npos);
        std::string emojiXss2 = md.render(
            "<img class=\"wl-emoji\" src=\"javascript:alert(1)\" alt=\"x\">"
        );
        CHECK(emojiXss2.find("<img") == std::string::npos && emojiXss2.find("&lt;img") != std::string::npos);

        // Tilde fenced code block and URLs with ~ must NOT be mangled by subscript pre-pass
        std::string fenceSub = md.render("~~~\n~not_sub~\n~~~");
        CHECK(fenceSub.find("<pre><code>~not_sub~") != std::string::npos);
        CHECK(fenceSub.find("\xEE\x80\x80") == std::string::npos);
        std::string urlTilde = md.render("Check https://example.com/~alice/~bob ok");
        CHECK(urlTilde.find("https://example.com/~alice/~bob") != std::string::npos);
        CHECK(urlTilde.find("<sub>") == std::string::npos);

        // CommonMark §4.5 & §6.1: unmatched single backtick, inline triple-backtick on line start,
        // and non-closing ```python inside a fenced block must not desync subscript/URL protection
        std::string strayTick = md.render("don`t break H~2~O or https://example.com/~a/~b");
        CHECK(strayTick.find("H<sub>2</sub>O") != std::string::npos);
        CHECK(strayTick.find("https://example.com/~a/~b") != std::string::npos);
        std::string inlineTri = md.render("```inline```\nH~2~O");
        CHECK(inlineTri.find("H<sub>2</sub>O") != std::string::npos);
        std::string innerFence = md.render("````\n```python\n~stay_raw~\n````\nH~2~O");
        CHECK(innerFence.find("~stay_raw~") != std::string::npos);
        CHECK(innerFence.find("H<sub>2</sub>O") != std::string::npos);

        // SECURE_DOMAINS regex with uppercase pattern & /i flag must match lowercased hostnames (RFC 4343)
        Config domCfg;
        domCfg.secureDomains = {"/^(.+\\.)?MyBlog\\.com$/i"};
        waline::CompiledSecurityRules domRules;
        domRules.compile(domCfg);
        CHECK(domRules.matchesSecureDomainHost("myblog.com"));
        CHECK(domRules.matchesSecureDomainHost("sub.myblog.com"));
        CHECK(!domRules.matchesSecureDomainHost("evil-myblog.com"));
        CHECK(waline::matchesSecureDomain("/^MyBlog\\.com$/i", "myblog.com"));

        // LRU cache hit produces identical output
        CHECK(md.render("**bold** ~~strike~~ H~2~O x^2^ !!secret!! :rocket:") == h1);
    }

    // 2. Selection & Image Anchors (including UTF-16 surrogate pair length for emoji!)
    {
        // "hi🚀" = 'h'(1) + 'i'(1) + U+1F680(2 UTF-16 code units) = 4 UTF-16 code units!
        CHECK(util::utf16Length("hi🚀") == 4);
        CHECK(util::utf16Length("中文测试") == 4);

        auto goodQuote = json::ReadDoc::parse(
            R"({"version":1,"quote":{"exact":"hi🚀","prefix":"pre","suffix":"suf"},"position":{"start":10,"end":14},"extra":"stripme"})"
        );
        auto ser = waline::normalizeAndSerializeAnchor(goodQuote.root());
        CHECK(ser.has_value());
        CHECK(ser->find("extra") == std::string::npos); // untrusted extra field stripped

        // Wrong UTF-16 end offset (byte length 6 instead of UTF-16 length 4) must be rejected
        auto badQuote = json::ReadDoc::parse(
            R"({"version":1,"quote":{"exact":"hi🚀","prefix":"","suffix":""},"position":{"start":10,"end":16}})"
        );
        CHECK(!waline::normalizeAndSerializeAnchor(badQuote.root()).has_value());

        // Image anchors
        auto goodImg = json::ReadDoc::parse(R"({"version":1,"image":{"src":"/assets/a.png","alt":"diagram"}})");
        CHECK(waline::normalizeAndSerializeAnchor(goodImg.root()).has_value());

        auto badImg1 = json::ReadDoc::parse(R"({"version":1,"image":{"src":"//evil.com/a.png","alt":""}})");
        CHECK(!waline::normalizeAndSerializeAnchor(badImg1.root()).has_value());

        auto badImg2 = json::ReadDoc::parse(R"({"version":1,"image":{"src":"https://user:pass@example.com/a.png","alt":""}})");
        CHECK(!waline::normalizeAndSerializeAnchor(badImg2.root()).has_value());
    }

    // 3. User-Agent parser
    {
        auto ua1 = util::parseUserAgent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36 Edg/131.0.2903.51"
        );
        CHECK(ua1.formatBrowser() == "Edge131.0");
        CHECK(ua1.formatOs() == "Windows 10");

        auto ua2 = util::parseUserAgent(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
        );
        CHECK(ua2.formatBrowser() == "Safari17.5");
        CHECK(ua2.formatOs() == "macOS 14.5.0");
    }

    // 4. Avatar resolver (privacy default: never leak plaintext QQ number from private @qq.com mail)
    {
        Config cfg;
        CHECK(waline::resolveAvatar(cfg, "", "123456@qq.com", "Alice") ==
              "https://seccdn.libravatar.org/avatar/" + crypto::md5Hex("123456@qq.com"));
        CHECK(waline::resolveAvatar(cfg, "", "123456@qq.com", "Alice").find("123456") == std::string::npos);
        CHECK(waline::resolveAvatar(cfg, "", "a@b.com", "987654") == "https://q1.qlogo.cn/g?b=qq&nk=987654&s=100");
        CHECK(waline::resolveAvatar(cfg, "", " Hello@Example.com ", "Bob") ==
              "https://seccdn.libravatar.org/avatar/cb8419c1d471d55fbca0d63d1fb2b6ac");
        // Unsafe explicit avatar URL must be stripped and fall back to hashed avatar
        CHECK(waline::resolveAvatar(cfg, "javascript:alert(1)", "hello@example.com", "Bob") ==
              "https://seccdn.libravatar.org/avatar/cb8419c1d471d55fbca0d63d1fb2b6ac");
        // Explicit opt-in for legacy QQ mail avatar still works
        cfg.exposeQqAvatarFromMail = true;
        CHECK(waline::resolveAvatar(cfg, "", "123456@qq.com", "Alice") == "https://q1.qlogo.cn/g?b=qq&nk=123456&s=100");
        cfg.exposeQqAvatarFromMail = false;
        cfg.avatarProxy = "https://proxy.example.com/avatar";
        CHECK(waline::resolveAvatar(cfg, "https://cdn.site/me.png", "", "").starts_with("https://proxy.example.com/avatar?url="));
    }

    // 5. Security & Redirects & Locales
    {
        Config cfg;
        cfg.secureDomains = {"blog.example.com", "/^.*\\.trusted\\.org$/"};
        CHECK(waline::checkReferrerSecureDomains(cfg, {}, "/api/comment", false, "https://blog.example.com/post", ""));
        CHECK(waline::checkReferrerSecureDomains(cfg, {}, "/api/comment", false, "", "https://sub.trusted.org"));
        CHECK(waline::checkReferrerSecureDomains(cfg, {}, "/api/comment", false, "http://localhost:3000/a", ""));
        CHECK(!waline::checkReferrerSecureDomains(cfg, {}, "/api/comment", false, "https://evil.com/x", ""));
        CHECK(waline::checkReferrerSecureDomains(cfg, {}, "/api/comment/rss", false, "https://evil.com", ""));

        CHECK(waline::validateOAuthRedirect("/ui/profile", "https://api.site.com", cfg.secureDomains).has_value());
        CHECK(!waline::validateOAuthRedirect("//evil.com/steal", "https://api.site.com", cfg.secureDomains).has_value());
        CHECK(waline::validateOAuthRedirect("https://api.site.com/done", "https://api.site.com", cfg.secureDomains).has_value());
        CHECK(!waline::validateOAuthRedirect("https://evil.com/done", "https://api.site.com", cfg.secureDomains).has_value());

        CHECK(util::localize("USER_EXIST", "zh-CN") == "用户已存在");
        CHECK(util::localize("Duplicate Content", "zh-cn") == "发送的内容之前已经发过");
        CHECK(util::localize("USER_EXIST", "en-US") == "USER_EXIST");
    }

    std::cout << "test_markdown: ALL PASSED\n";
    return 0;
}
