#include "waline/Notify.h"

#include <algorithm>
#include <unordered_map>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
#else
#include <cerrno>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "runtime/HttpClient.h"
#include "runtime/TcpSocket.h"
#include "util/Crypto.h"
#include "util/Json.h"
#include "util/Locale.h"
#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::waline {

namespace {

std::string resolveServerChanUrl(std::string_view rawKey) {
    std::string key = util::trim(rawKey);
    if (key.empty()) return {};
    if (key.starts_with("scx-")) {
        auto dash = key.find('-', 4);
        if (dash == std::string::npos) return {};
        std::string uid = key.substr(4, dash - 4);
        if (uid.empty() || !util::isDigitsOnly(uid)) return {};
        return "https://" + uid + ".max.ft07.com/" + util::urlEncode(key) + ".send";
    }
    if (key.starts_with("sctp")) {
        auto tpos = key.find('t', 4);
        if (tpos == std::string::npos) return {};
        std::string uid = key.substr(4, tpos - 4);
        if (uid.empty() || !util::isDigitsOnly(uid)) return {};
        return "https://" + uid + ".push.ft07.com/send/" + util::urlEncode(key) + ".send";
    }
    return "https://sctapi.ftqq.com/" + util::urlEncode(key) + ".send";
}

std::string sanitizeHeaderValue(std::string_view v) {
    std::string out;
    out.reserve(v.size());
    for (char c : v) {
        if (c != '\r' && c != '\n') out.push_back(c);
    }
    return out;
}

} // namespace

void NotifyService::emitWebhook(std::string_view type, std::string_view dataJson) const {
    if (mCfg.webhookUrl.empty()) return;
    std::string payload = "{\"type\":" + json::quoteString(type) + ",\"data\":" + std::string(dataJson) + "}";
    auto resp = runtime::HttpClient::postJson(mCfg.webhookUrl, payload, {}, 5000);
    if (!resp.ok()) {
        log::warn("Webhook delivery failed (status={}, err={})", resp.status, resp.error);
    }
}

bool NotifyService::sendViaResend(std::string_view to, std::string_view subject, std::string_view htmlBody) const {
    if (mCfg.resendApiKey.empty() || mCfg.senderEmail.empty()) return false;
    std::string from = !mCfg.senderName.empty()
        ? (mCfg.senderName + " <" + mCfg.senderEmail + ">")
        : mCfg.senderEmail;

    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "from", from);
    auto* toArr = doc.arr();
    doc.appendStr(toArr, to);
    doc.addVal(root, "to", toArr);
    doc.addStr(root, "subject", subject);
    doc.addStr(root, "html", htmlBody);
    doc.setRoot(root);

    auto resp = runtime::HttpClient::postJson(
        "https://api.resend.com/emails",
        doc.dump(),
        {{"Authorization", "Bearer " + mCfg.resendApiKey}},
        5000
    );
    if (!resp.ok()) {
        log::warn("Resend email delivery failed (status={}, err={})", resp.status, resp.error);
        return false;
    }
    return true;
}

bool NotifyService::sendViaSmtp(std::string_view to, std::string_view subject, std::string_view htmlBody) const {
    if (mCfg.smtpHost.empty() || !util::isValidEmail(util::trimView(to))) return false;
    runtime::WinsockGuard::ensureInit();

#ifdef _WIN32
    using SockT = SOCKET;
    constexpr SockT kBadSock = INVALID_SOCKET;
    auto closeSock = [](SockT s) { closesocket(s); };
#else
    using SockT = int;
    constexpr SockT kBadSock = -1;
    auto closeSock = [](SockT s) { ::close(s); };
#endif

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string portStr = std::to_string(mCfg.smtpPort);
    if (getaddrinfo(mCfg.smtpHost.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
        log::warn("SMTP DNS failed for {}", mCfg.smtpHost);
        return false;
    }

    SockT sock = kBadSock;
    for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        sock = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == kBadSock) continue;
#ifdef _WIN32
        DWORD tv = 8000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        if (::connect(sock, rp->ai_addr, static_cast<int>(rp->ai_addrlen)) == 0) break;
#else
        timeval tv{8, 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int connRc = -1;
        do {
            connRc = ::connect(sock, rp->ai_addr, rp->ai_addrlen);
        } while (connRc < 0 && errno == EINTR);
        if (connRc == 0) break;
#endif
        closeSock(sock);
        sock = kBadSock;
    }
    freeaddrinfo(res);
    if (sock == kBadSock) {
        log::warn("SMTP connect failed for {}:{}", mCfg.smtpHost, mCfg.smtpPort);
        return false;
    }

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (ctx) {
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
#ifdef _WIN32
        if (HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT")) {
            X509_STORE* store = SSL_CTX_get_cert_store(ctx);
            PCCERT_CONTEXT pContext = nullptr;
            while ((pContext = CertEnumCertificatesInStore(hStore, pContext)) != nullptr) {
                const unsigned char* certBytes = pContext->pbCertEncoded;
                if (X509* x509 = d2i_X509(nullptr, &certBytes, static_cast<long>(pContext->cbCertEncoded))) {
                    X509_STORE_add_cert(store, x509);
                    X509_free(x509);
                }
            }
            CertCloseStore(hStore, 0);
        }
#endif
    }
    SSL* ssl = nullptr;
    auto cleanup = [&]() {
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
        if (ctx) SSL_CTX_free(ctx);
        if (sock != kBadSock) closeSock(sock);
    };

    auto attachTls = [&]() -> bool {
        if (!ctx) return false;
        ssl = SSL_new(ctx);
        if (!ssl) return false;
        SSL_set_fd(ssl, static_cast<int>(sock));
        SSL_set_tlsext_host_name(ssl, mCfg.smtpHost.c_str());
        SSL_set1_host(ssl, mCfg.smtpHost.c_str());
        return SSL_connect(ssl) == 1;
    };

    auto sendStr = [&](std::string_view s) -> bool {
        std::size_t off = 0;
        while (off < s.size()) {
#ifdef _WIN32
            int n = ssl
                ? SSL_write(ssl, s.data() + off, static_cast<int>(s.size() - off))
                : ::send(sock, s.data() + off, static_cast<int>(s.size() - off), 0);
            if (n <= 0) return false;
#else
            int n = 0;
            if (ssl) {
                n = SSL_write(ssl, s.data() + off, static_cast<int>(s.size() - off));
                if (n <= 0) return false;
            } else {
                do {
                    n = static_cast<int>(::send(sock, s.data() + off, s.size() - off, MSG_NOSIGNAL));
                } while (n < 0 && errno == EINTR);
                if (n <= 0) return false;
            }
#endif
            off += static_cast<std::size_t>(n);
        }
        return true;
    };

    auto readReplyCode = [&]() -> int {
        std::string line;
        char c = 0;
        int code = 0;
        while (true) {
            line.clear();
            while (true) {
                int n = 0;
                if (ssl) {
                    n = SSL_read(ssl, &c, 1);
                } else {
#ifdef _WIN32
                    n = ::recv(sock, &c, 1, 0);
#else
                    do {
                        n = static_cast<int>(::recv(sock, &c, 1, 0));
                    } while (n < 0 && errno == EINTR);
#endif
                }
                if (n <= 0) return -1;
                line.push_back(c);
                if (c == '\n' || line.size() > 2048) break;
            }
            if (line.size() >= 4 && std::isdigit(static_cast<unsigned char>(line[0]))) {
                code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
                if (line[3] == ' ') return code;
            } else {
                return code;
            }
        }
    };

    if (mCfg.smtpSecure && !attachTls()) {
        cleanup();
        return false;
    }

    if (readReplyCode() != 220) { cleanup(); return false; }
    if (!sendStr("EHLO xaline\r\n") || readReplyCode() != 250) { cleanup(); return false; }

    if (!mCfg.smtpSecure && mCfg.smtpPort == 587) {
        if (sendStr("STARTTLS\r\n") && readReplyCode() == 220) {
            if (!attachTls()) { cleanup(); return false; }
            if (!sendStr("EHLO xaline\r\n") || readReplyCode() != 250) { cleanup(); return false; }
        }
    }

    if (!mCfg.smtpUser.empty()) {
        if (!sendStr("AUTH LOGIN\r\n") || readReplyCode() != 334) { cleanup(); return false; }
        if (!sendStr(crypto::base64Encode(mCfg.smtpUser) + "\r\n") || readReplyCode() != 334) { cleanup(); return false; }
        if (!sendStr(crypto::base64Encode(mCfg.smtpPass) + "\r\n") || readReplyCode() != 235) { cleanup(); return false; }
    }

    std::string fromEmail = !mCfg.senderEmail.empty() ? mCfg.senderEmail : mCfg.smtpUser;
    std::string fromHeader = !mCfg.senderName.empty()
        ? ("\"" + sanitizeHeaderValue(mCfg.senderName) + "\" <" + sanitizeHeaderValue(fromEmail) + ">")
        : sanitizeHeaderValue(fromEmail);

    if (!sendStr("MAIL FROM:<" + sanitizeHeaderValue(fromEmail) + ">\r\n") || readReplyCode() != 250) { cleanup(); return false; }
    if (!sendStr("RCPT TO:<" + sanitizeHeaderValue(to) + ">\r\n") || readReplyCode() != 250) { cleanup(); return false; }
    if (!sendStr("DATA\r\n") || readReplyCode() != 354) { cleanup(); return false; }

    std::string encodedSubject = "=?UTF-8?B?" + crypto::base64Encode(sanitizeHeaderValue(subject)) + "?=";
    std::string mime =
        "From: " + fromHeader + "\r\n"
        "To: " + sanitizeHeaderValue(to) + "\r\n"
        "Subject: " + encodedSubject + "\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/html; charset=UTF-8\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n" +
        crypto::base64Encode(htmlBody) + "\r\n.\r\n";

    bool ok = sendStr(mime) && (readReplyCode() == 250);
    sendStr("QUIT\r\n");
    cleanup();
    return ok;
}

bool NotifyService::sendEmail(std::string_view to, std::string_view subject, std::string_view htmlBody) const {
    if (to.empty()) return false;
    if (!mCfg.resendApiKey.empty() && !mCfg.senderEmail.empty()) {
        return sendViaResend(to, subject, htmlBody);
    }
    if (!mCfg.smtpHost.empty()) {
        return sendViaSmtp(to, subject, htmlBody);
    }
    return false;
}

bool NotifyService::sendDiscord(std::string_view text) const {
    if (mCfg.discordWebhook.empty()) return false;
    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "content", text.substr(0, std::min<std::size_t>(text.size(), 2000)));
    auto* allow = doc.obj();
    doc.addVal(allow, "parse", doc.arr());
    doc.addVal(root, "allowed_mentions", allow);
    doc.setRoot(root);
    return runtime::HttpClient::postJson(mCfg.discordWebhook, doc.dump(), {}, 5000).ok();
}

bool NotifyService::sendTelegram(std::string_view text) const {
    if (mCfg.tgBotToken.empty() || mCfg.tgChatId.empty()) return false;
    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "chat_id", mCfg.tgChatId);
    doc.addStr(root, "text", text.substr(0, std::min<std::size_t>(text.size(), 4096)));
    doc.setRoot(root);
    std::string url = "https://api.telegram.org/bot" + mCfg.tgBotToken + "/sendMessage";
    return runtime::HttpClient::postJson(url, doc.dump(), {}, 5000).ok();
}

bool NotifyService::sendLark(std::string_view title, std::string_view text) const {
    if (mCfg.larkWebhook.empty()) return false;
    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "msg_type", "post");
    auto* content = doc.obj();
    auto* post = doc.obj();
    auto* en = doc.obj();
    doc.addStr(en, "title", title);
    auto* rows = doc.arr();
    auto* row = doc.arr();
    auto* node = doc.obj();
    doc.addStr(node, "tag", "text");
    doc.addStr(node, "text", text);
    doc.appendVal(row, node);
    doc.appendVal(rows, row);
    doc.addVal(en, "content", rows);
    doc.addVal(post, "en_us", en);
    doc.addVal(content, "post", post);
    doc.addVal(root, "content", content);

    if (!mCfg.larkSecret.empty()) {
        std::string ts = std::to_string(util::nowEpochSec());
        auto sig = crypto::hmacSha256Raw(ts + "\n" + mCfg.larkSecret, "");
        doc.addStr(root, "timestamp", ts);
        doc.addStr(root, "sign", crypto::base64Encode(sig.data(), sig.size()));
    }
    doc.setRoot(root);
    return runtime::HttpClient::postJson(mCfg.larkWebhook, doc.dump(), {}, 5000).ok();
}

bool NotifyService::sendServerChan(std::string_view title, std::string_view desp) const {
    if (mCfg.scKey.empty()) return false;
    std::string url = resolveServerChanUrl(mCfg.scKey);
    if (url.empty()) return false;
    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "title", sanitizeHeaderValue(title));
    doc.addStr(root, "desp", desp);
    doc.setRoot(root);
    return runtime::HttpClient::postJson(url, doc.dump(), {}, 5000).ok();
}

bool NotifyService::sendPushPlus(std::string_view title, std::string_view content) const {
    if (mCfg.pushPlusKey.empty()) return false;
    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "token", mCfg.pushPlusKey);
    doc.addStr(root, "title", title);
    doc.addStr(root, "content", content);
    if (!mCfg.pushPlusTopic.empty()) doc.addStr(root, "topic", mCfg.pushPlusTopic);
    if (!mCfg.pushPlusTemplate.empty()) doc.addStr(root, "template", mCfg.pushPlusTemplate);
    if (!mCfg.pushPlusChannel.empty()) doc.addStr(root, "channel", mCfg.pushPlusChannel);
    if (!mCfg.pushPlusWebhook.empty()) doc.addStr(root, "option", mCfg.pushPlusWebhook);
    if (!mCfg.pushPlusCallbackUrl.empty()) doc.addStr(root, "callbackUrl", mCfg.pushPlusCallbackUrl);
    doc.setRoot(root);
    return runtime::HttpClient::postJson("https://www.pushplus.plus/send", doc.dump(), {}, 5000).ok();
}

bool NotifyService::sendQmsg(std::string_view message) const {
    if (mCfg.qmsgKey.empty()) return false;
    std::string host = !mCfg.qmsgHost.empty() ? mCfg.qmsgHost : "https://qmsg.zendee.cn";
    while (!host.empty() && host.back() == '/') host.pop_back();
    bool legacy = !mCfg.qmsgHost.empty() || !mCfg.qqId.empty();
    std::string endpoint = legacy ? "send" : "v3/send";
    std::string form = "msg=" + util::urlEncode(message.substr(0, std::min<std::size_t>(message.size(), 1800)));
    if (!mCfg.qqId.empty()) form += "&qq=" + util::urlEncode(mCfg.qqId);
    return runtime::HttpClient::postForm(host + "/" + endpoint + "/" + util::urlEncode(mCfg.qmsgKey), form, {}, 5000).ok();
}

bool NotifyService::sendWeCom(std::string_view title, std::string_view message, std::string_view link) const {
    if (mCfg.qywxAm.empty()) return false;
    auto parts = util::split(mCfg.qywxAm, ',', true, false);
    if (parts.size() < 5) return false;

    std::string base = "https://qyapi.weixin.qq.com";
    if (!mCfg.qywxProxy.empty()) {
        base = mCfg.qywxProxy.find("://") != std::string::npos ? mCfg.qywxProxy : ("http://" + mCfg.qywxProxy);
        if (!mCfg.qywxProxyPort.empty()) base += ":" + mCfg.qywxProxyPort;
    }

    auto tokenResp = runtime::HttpClient::get(
        base + "/cgi-bin/gettoken?corpid=" + util::urlEncode(parts[0]) +
        "&corpsecret=" + util::urlEncode(parts[1]),
        {}, 5000
    );
    if (!tokenResp.ok()) return false;
    auto tdoc = json::ReadDoc::parse(tokenResp.body);
    if (!tdoc || !yyjson_is_obj(tdoc.root())) return false;
    auto accessToken = json::asString(yyjson_obj_get(tdoc.root(), "access_token"));
    if (!accessToken || accessToken->empty()) return false;

    json::WriteDoc doc;
    auto* root = doc.obj();
    doc.addStr(root, "touser", parts[2]);
    doc.addStr(root, "agentid", parts[3]);
    doc.addStr(root, "msgtype", "mpnews");
    auto* mpnews = doc.obj();
    auto* articles = doc.arr();
    auto* art = doc.obj();
    doc.addStr(art, "title", title);
    doc.addStr(art, "thumb_media_id", parts[4]);
    doc.addStr(art, "author", "Waline Comment");
    doc.addStr(art, "content_source_url", link);
    doc.addStr(art, "content", util::escapeHtml(message));
    doc.addStr(art, "digest", message);
    doc.appendVal(articles, art);
    doc.addVal(mpnews, "articles", articles);
    doc.addVal(root, "mpnews", mpnews);
    doc.setRoot(root);

    return runtime::HttpClient::postJson(
        base + "/cgi-bin/message/send?access_token=" + util::urlEncode(*accessToken),
        doc.dump(), {}, 5000
    ).ok();
}

void NotifyService::notifyNewComment(
    const NotifyCommentPayload& self,
    const std::optional<NotifyCommentPayload>& parent,
    bool approvedNotification,
    std::string_view lang
) const {
    std::string postUrl;
    if (self.url.starts_with("http://") || self.url.starts_with("https://")) {
        postUrl = self.url + "#" + self.objectId;
    } else if (!mCfg.siteUrl.empty()) {
        std::string base = mCfg.siteUrl;
        while (!base.empty() && base.back() == '/') base.pop_back();
        if (!self.url.empty() && self.url.front() != '/') {
            postUrl = base + "/" + self.url + "#" + self.objectId;
        } else {
            postUrl = base + self.url + "#" + self.objectId;
        }
    }

    std::unordered_map<std::string, std::string> vars = {
        {"self.nick", self.nick.empty() ? "Anonymous" : self.nick},
        {"self.mail", self.mail},
        {"self.comment", self.commentHtml},
        {"self.rawComment", self.rawComment},
        {"self.url", self.url},
        {"self.status", self.status},
        {"site.name", mCfg.siteName},
        {"site.url", mCfg.siteUrl},
        {"site.postUrl", postUrl},
    };
    if (parent) {
        vars["parent.nick"] = parent->nick;
        vars["parent.mail"] = parent->mail;
        vars["parent.comment"] = parent->commentHtml;
        vars["parent.rawComment"] = parent->rawComment;
    }

    std::string plainText = "[" + mCfg.siteName + "] Comment from " + vars["self.nick"] +
                            ":\n\n" + self.rawComment + (postUrl.empty() ? "" : ("\n\n" + postUrl));

    std::string adminTitle = !mCfg.mailSubjectAdmin.empty()
        ? util::renderTemplate(mCfg.mailSubjectAdmin, vars, false)
        : util::localizeAndRender("MAIL_SUBJECT_ADMIN", lang, vars, false);

    // 1. Author notification
    if (!mCfg.disableAuthorNotify && !approvedNotification && self.userType != "administrator") {
        bool anyChannelSent = false;
        if (!mCfg.discordWebhook.empty()) {
            std::string msg = !mCfg.discordTemplate.empty() ? util::renderTemplate(mCfg.discordTemplate, vars) : plainText;
            anyChannelSent |= sendDiscord(msg);
        }
        if (!mCfg.tgBotToken.empty() && !mCfg.tgChatId.empty()) {
            std::string msg = !mCfg.tgTemplate.empty() ? util::renderTemplate(mCfg.tgTemplate, vars) : plainText;
            anyChannelSent |= sendTelegram(msg);
        }
        if (!mCfg.larkWebhook.empty()) {
            std::string msg = !mCfg.larkTemplate.empty() ? util::renderTemplate(mCfg.larkTemplate, vars) : plainText;
            anyChannelSent |= sendLark(adminTitle, msg);
        }
        if (!mCfg.scKey.empty()) {
            std::string msg = !mCfg.scTemplate.empty() ? util::renderTemplate(mCfg.scTemplate, vars) : plainText;
            anyChannelSent |= sendServerChan(adminTitle, msg);
        }
        if (!mCfg.pushPlusKey.empty()) {
            std::string html = !mCfg.mailTemplateAdmin.empty()
                ? util::renderTemplate(mCfg.mailTemplateAdmin, vars, true)
                : util::localizeAndRender("MAIL_TEMPLATE_ADMIN", lang, vars, true);
            anyChannelSent |= sendPushPlus(adminTitle, html);
        }
        if (!mCfg.qmsgKey.empty()) {
            std::string msg = !mCfg.qqTemplate.empty() ? util::renderTemplate(mCfg.qqTemplate, vars) : plainText;
            anyChannelSent |= sendQmsg(msg);
        }
        if (!mCfg.qywxAm.empty()) {
            std::string msg = !mCfg.wxTemplate.empty() ? util::renderTemplate(mCfg.wxTemplate, vars) : plainText;
            anyChannelSent |= sendWeCom(adminTitle, msg, postUrl);
        }

        if (!anyChannelSent && hasMailTransport() && !mCfg.authorEmail.empty()) {
            std::string html = !mCfg.mailTemplateAdmin.empty()
                ? util::renderTemplate(mCfg.mailTemplateAdmin, vars, true)
                : util::localizeAndRender("MAIL_TEMPLATE_ADMIN", lang, vars, true);
            sendEmail(mCfg.authorEmail, adminTitle, html);
        }
    }

    // 2. Reply notification to parent commenter
    if (parent && hasMailTransport() && !parent->mail.empty() &&
        self.status != "waiting" && parent->userType != "administrator") {
        bool isSelfReply = (!self.userId.empty() && !parent->userId.empty())
            ? (self.userId == parent->userId)
            : util::iequals(self.mail, parent->mail);
        auto lowParentMail = util::toLower(parent->mail);
        bool isFakeOAuthMail = lowParentMail.find("@mail.") != std::string::npos;

        if (!isSelfReply && !isFakeOAuthMail) {
            std::string replyTitle = !mCfg.mailSubject.empty()
                ? util::renderTemplate(mCfg.mailSubject, vars, false)
                : util::localizeAndRender("MAIL_SUBJECT", lang, vars, false);
            std::string replyHtml = !mCfg.mailTemplate.empty()
                ? util::renderTemplate(mCfg.mailTemplate, vars, true)
                : util::localizeAndRender("MAIL_TEMPLATE", lang, vars, true);
            sendEmail(parent->mail, replyTitle, replyHtml);
        }
    }
}

bool NotifyService::sendVerificationEmail(
    const db::UserRow& user,
    std::string_view serverUrl,
    std::string_view lang
) const {
    if (!hasMailTransport() || serverUrl.empty()) return false;
    auto parts = util::split(user.type, ':', false, false);
    if (parts.size() < 2) return false;
    std::string base(serverUrl);
    while (!base.empty() && base.back() == '/') base.pop_back();
    std::string url = util::buildUrlWithQuery(
        base + "/api/verification",
        {{"token", parts[1]}, {"email", user.email}}
    );
    std::unordered_map<std::string, std::string> vars = {
        {"name", mCfg.siteName},
        {"url", url},
    };
    std::string subj = util::localizeAndRender("[{{name | safe}}] Registration Confirm Mail", lang, vars, false);
    std::string html = util::localizeAndRender(
        "Please click <a href=\"{{url}}\">{{url}}<a/> to confirm registration, the link is valid for 1 hour. If you are not registering, please ignore this email.",
        lang, vars, false
    );
    return sendEmail(user.email, subj, html);
}

bool NotifyService::sendPasswordResetEmail(
    const db::UserRow& user,
    std::string_view profileUrl,
    std::string_view lang
) const {
    if (!hasMailTransport()) return false;
    std::unordered_map<std::string, std::string> vars = {
        {"name", mCfg.siteName},
        {"url", std::string(profileUrl)},
    };
    std::string subj = util::localizeAndRender("[{{name | safe}}] Reset Password", lang, vars, false);
    std::string html = util::localizeAndRender(
        "Please click <a href=\"{{url}}\">{{url}}</a> to login and change your password as soon as possible!",
        lang, vars, false
    );
    return sendEmail(user.email, subj, html);
}

} // namespace xaline::waline
