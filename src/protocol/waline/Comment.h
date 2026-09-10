#pragma once

#include "Basic.h"
#include "support/EnumString.h"

namespace xaline::protocol::waline {

    using WalineCommentStatus = EnumString<char, "approved", "waiting", "spam">;
    using WalineUserType = EnumString<char, "administrator", "guest">;

    // GET /api/comment
    struct GetCommentOptions {
        using type_t = EnumString<char, "list", "recent", "count">;
        Optional<type_t> type;
        String           path;
        Int              page;
        Int              pageSize;
        String           sortBy;
        Array<String>    url;
        Int              count;
    };

    struct GetCommentStandardResponse {
        String data;
        Int    count;
        Int    page;
        Int    pageSize;
        Int    totalPages;
    };

    struct BaseWalineResponseComment {
        Int                           objectId;
        Int                           time;
        String                        comment;
        String                        orig;
        Int                           like;
        String                        nick;
        String                        link;
        String                        avatar;
        Optional<WalineUserType>      type;
        Optional<Int>                 user_id;
        Optional<String>              addr;
        Optional<String>              browser;
        Optional<String>              os;
        Optional<Int>                 level;
        Optional<String>              label;
        Optional<WalineCommentStatus> status;
    };

    struct WalineChildComment : BaseWalineResponseComment {
        Int                   pid;
        Int                   rid;
        Optional<std::string> at;
        struct reply_user_t {
            std::string nick;
            std::string link;
            std::string avatar;
        };
        Optional<reply_user_t> reply_user;
    };

    struct WalineRootComment : BaseWalineResponseComment {
        bool                      sticky;
        Array<WalineChildComment> children;
    };
    using WalineComment = Variant<WalineRootComment, WalineChildComment>;

    using GetCommentRecentResponse = Array<WalineComment>;
    using GetCommentCountResponse = Variant<Int, Array<Int>>;

    // POST /api/comment

    struct WalineCommentData {
        String           nick;
        Optional<String> mail;
        Optional<String> link;
        String           comment;
        String           ua;
        String           url;
        Optional<Int>    pi;
        Optional<Int>    ri;
        Optional<String> at;
        Optional<String> recaptchaV3;
        Optional<String> turnstile;
    };

    // PUT /api/comment/

} // namespace xaline::protocol::waline