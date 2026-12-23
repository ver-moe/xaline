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
    if (!explicitAvatar.empty()) {
        url = std::string(explicitAvatar);
    } else if (!cfg.gravatarStr.empty()) {
        url = renderCustomGravatar(cfg.gravatarStr, mail, nick);
    } else {
        auto trimmedNick = util::trimView(nick);
        auto trimmedMail = util::trimView(mail);
        if (!trimmedNick.empty() && util::isDigitsOnly(trimmedNick)) {
            url = "https://q1.qlogo.cn/g?b=qq&nk=" + util::urlEncode(trimmedNick) + "&s=100";
        } else {
            auto lowMail = util::toLower(trimmedMail);
            constexpr std::string_view kQqSuffix = "@qq.com";
            if (lowMail.size() > kQqSuffix.size() && lowMail.ends_with(kQqSuffix) &&
                util::isDigitsOnly(std::string_view(lowMail).substr(0, lowMail.size() - kQqSuffix.size()))) {
                std::string qqNum = lowMail.substr(0, lowMail.size() - kQqSuffix.size());
                url = "https://q1.qlogo.cn/g?b=qq&nk=" + util::urlEncode(qqNum) + "&s=100";
            } else {
                url = "https://seccdn.libravatar.org/avatar/" + crypto::md5Hex(lowMail);
            }
        }
    }

    if (!cfg.avatarProxy.empty() && !url.empty() && url.find(cfg.avatarProxy) == std::string::npos) {
        return cfg.avatarProxy + "?url=" + util::urlEncode(url);
    }
    return url;
}

} // namespace xaline::waline
