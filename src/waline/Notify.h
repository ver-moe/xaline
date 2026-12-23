#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "config/Config.h"
#include "db/Database.h"

namespace xaline::waline {

struct NotifyCommentPayload {
    std::string objectId;
    std::string nick;
    std::string mail;
    std::string link;
    std::string url;
    std::string commentHtml;
    std::string rawComment;
    std::string status;
    std::string userId;
    std::string userType;
};

class NotifyService {
    const Config& mCfg;

public:
    explicit NotifyService(const Config& cfg) : mCfg(cfg) {}

    bool hasMailTransport() const noexcept { return mCfg.hasMailService(); }

    void emitWebhook(std::string_view type, std::string_view dataJson) const;

    void notifyNewComment(
        const NotifyCommentPayload& self,
        const std::optional<NotifyCommentPayload>& parent,
        bool approvedNotification,
        std::string_view lang
    ) const;

    bool sendVerificationEmail(
        const db::UserRow& user,
        std::string_view serverUrl,
        std::string_view lang
    ) const;

    bool sendPasswordResetEmail(
        const db::UserRow& user,
        std::string_view profileUrl,
        std::string_view lang
    ) const;

private:
    bool sendEmail(std::string_view to, std::string_view subject, std::string_view htmlBody) const;
    bool sendViaResend(std::string_view to, std::string_view subject, std::string_view htmlBody) const;
    bool sendViaSmtp(std::string_view to, std::string_view subject, std::string_view htmlBody) const;

    bool sendDiscord(std::string_view text) const;
    bool sendTelegram(std::string_view text) const;
    bool sendLark(std::string_view title, std::string_view text) const;
    bool sendServerChan(std::string_view title, std::string_view desp) const;
    bool sendPushPlus(std::string_view title, std::string_view content) const;
    bool sendQmsg(std::string_view message) const;
    bool sendWeCom(std::string_view title, std::string_view message, std::string_view link) const;
};

} // namespace xaline::waline
