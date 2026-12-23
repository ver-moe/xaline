#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "util/Json.h"

namespace xaline::db {

struct CommentRow {
    std::string objectId;
    std::string userId;
    std::string comment;
    std::string anchor; // serialized JSON anchor (or empty)
    std::string insertedAt;
    std::string ip;
    std::string link;
    std::string mail;
    std::string nick;
    std::string rid;
    std::string pid;
    bool sticky = false;
    std::string status = "approved";
    int64_t like = 0;
    std::string ua;
    std::string url;
    std::string createdAt;
    std::string updatedAt;
};

struct UserRow {
    std::string objectId;
    std::string displayName;
    std::string email;
    std::string password;
    std::string type = "guest";
    std::string label;
    std::string avatar;
    std::string url;
    std::string twoFa;
    std::string createdAt;
    std::string updatedAt;
    // OAuth provider links: github, twitter, facebook, google, weibo, qq, oidc, huawei, etc.
    std::unordered_map<std::string, std::string> oauthIds;
};

struct CommentPageResult {
    std::vector<CommentRow> roots;
    int64_t rootCount = 0;
    int64_t totalCount = 0;
};

struct AdminCommentPageResult {
    std::vector<CommentRow> rows;
    int64_t total = 0;
    int64_t spamCount = 0;
    int64_t waitingCount = 0;
};

struct AnchorItemRow {
    std::string objectId;
    std::string anchorJson;
    int64_t replyCount = 0;
};

struct AnchorPageResult {
    std::vector<AnchorItemRow> anchors;
    int64_t total = 0;
};

struct AuthorCount {
    std::string userId;
    std::string mail;
    int64_t count = 0;
};

struct UserPageResult {
    std::vector<UserRow> rows;
    int64_t total = 0;
};

struct CommentPatch {
    std::optional<std::string> comment;
    std::optional<std::string> anchor;
    std::optional<std::string> status;
    std::optional<bool> sticky;
    std::optional<int64_t> like;
    std::optional<std::string> nick;
    std::optional<std::string> mail;
    std::optional<std::string> link;
    std::optional<std::string> url;
    std::optional<std::string> pid;
    std::optional<std::string> rid;
};

struct UserPatch {
    std::optional<std::string> displayName;
    std::optional<std::string> email;
    std::optional<std::string> password;
    std::optional<std::string> type;
    std::optional<std::string> label;
    std::optional<std::string> avatar;
    std::optional<std::string> url;
    std::optional<std::string> twoFa;
    std::unordered_map<std::string, std::string> oauthUpdates;
};

enum class CommentSort {
    InsertedAtDesc,
    InsertedAtAsc,
    PopularityDesc,
};

} // namespace xaline::db
