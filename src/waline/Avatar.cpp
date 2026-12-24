#include "waline/Avatar.h"

#include "util/Crypto.h"
#include "util/StringUtil.h"

namespace xaline::waline {

namespace {

std::string renderCustomGravatar(std::string_view tpl, std::string_view mail, std::string_view nick) {
    std::string normMail = util::toLower(util::trimView(mail));
    std::string mailMd5 = crypto::md5Hex(normMail);
    std::string mailSha256 = crypto::sha256Hex(normMail);

    std::string out;
    out.reserve(tpl.size() + 32);
    std::size_t pos = 0;
    while (pos < tpl.size()) {
        auto open = tpl.find("{{", pos);
        if (open == std::string_view::npos) {
            out.append(tpl.substr(pos));
            break;
        }
        out.append(tpl.substr(pos, open - pos));
        auto close = tpl.find("}}", open + 2);
        if (close == std::string_view::npos) {
            out.append(tpl.substr(open));
            break;
        }
        auto expr = util::trimView(tpl.substr(open + 2, close - (open + 2)));
        auto low = util::toLower(expr);
        if (low.find("md5") != std::string::npos) {
            out += mailMd5;
        } else if (low.find("sha256") != std::string::npos) {
            out += mailSha256;
        } else if (low == "nick") {
            out += nick;
        } else if (low == "mail" || low == "email") {
            out += normMail;
        }
        pos = close + 2;
    }
    return out;
}

} // namespace

std::string resolveAvatar(
    const Config& cfg,
    std::string_view explicitAvatar,
    std::string_view mail,
    std::string_view nick
) {
    std::string url;
    auto trimmedExplicit = util::trimView(explicitAvatar);
    if (!trimmedExplicit.empty() && util::isSafeAvatarUrl(trimmedExplicit)) {
        url = std::string(trimmedExplicit);
    } else if (!cfg.gravatarStr.empty()) {
        url = renderCustomGravatar(cfg.gravatarStr, mail, nick);
    } else {
        auto trimmedNick = util::trimView(nick);
        auto trimmedMail = util::trimView(mail);
        if (!trimmedNick.empty() && util::isDigitsOnly(trimmedNick)) {
            // Nick is already public; safe to derive QQ avatar when commenter chose a numeric nick
            url = "https://q1.qlogo.cn/g?b=qq&nk=" + util::urlEncode(trimmedNick) + "&s=100";
        } else {
            // Fast zero-alloc stack lowercase for typical emails (<= 256 bytes)
            char lowBuf[256];
            std::string lowHeap;
            std::string_view lowMail;
            if (trimmedMail.size() <= sizeof(lowBuf)) {
                for (std::size_t i = 0; i < trimmedMail.size(); ++i) {
                    char c = trimmedMail[i];
                    lowBuf[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
                }
                lowMail = std::string_view(lowBuf, trimmedMail.size());
            } else {
                lowHeap = util::toLower(trimmedMail);
                lowMail = lowHeap;
            }
            constexpr std::string_view kQqSuffix = "@qq.com";
            // Privacy by default: do NOT leak plaintext QQ number from private @qq.com mail
            // unless explicitly opted-in via XALINE_QQ_AVATAR_FROM_MAIL=true.
            if (cfg.exposeQqAvatarFromMail &&
                lowMail.size() > kQqSuffix.size() && lowMail.ends_with(kQqSuffix) &&
                util::isDigitsOnly(lowMail.substr(0, lowMail.size() - kQqSuffix.size()))) {
                std::string_view qqNum = lowMail.substr(0, lowMail.size() - kQqSuffix.size());
                url.reserve(32 + qqNum.size());
                url += "https://q1.qlogo.cn/g?b=qq&nk=";
                url += qqNum; // already digits-only, no urlEncode needed
                url += "&s=100";
            } else {
                constexpr std::string_view kLibravatarPrefix = "https://seccdn.libravatar.org/avatar/";
                char hex32[32];
                crypto::md5HexTo(lowMail, hex32);
                url.reserve(kLibravatarPrefix.size() + 32);
                url.append(kLibravatarPrefix.data(), kLibravatarPrefix.size());
                url.append(hex32, 32);
            }
        }
    }

    if (!cfg.avatarProxy.empty() && !url.empty() && url.find(cfg.avatarProxy) == std::string::npos) {
        return cfg.avatarProxy + "?url=" + util::urlEncode(url);
    }
    return url;
}

} // namespace xaline::waline
