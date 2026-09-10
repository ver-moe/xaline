#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "support/EnumString.h"

namespace xaline::protocol::waline {

    template <typename T>
    using Array = std::vector<T>;

    using Int = int32_t;
    using UInt = uint32_t;
    using String = std::string;

    // field?: T
    template <typename T>
    using Optional = std::optional<T>;

    struct Null_t {};

    inline constexpr Null_t null{};

    // field: T | null
    template <typename T>
    class Nullable {
        std::optional<T> mValue;

    public:
        constexpr Nullable() noexcept = default;
        constexpr Nullable(Null_t) noexcept : Nullable() {}

        template <typename U>
            requires std::is_constructible_v<T, U>
        constexpr explicit(std::is_convertible_v<U, T>) Nullable(
            U &&u
        ) noexcept(std::is_nothrow_constructible_v<T, U>) :
            mValue{std::forward<U>(u)} {}

        template <typename... Args>
        constexpr Nullable(Args &&...args) noexcept(std::is_nothrow_constructible_v<T, Args...>) :
            mValue{std::in_place, std::forward<Args>(args)...} {}

        constexpr Nullable &operator=(Null_t) noexcept {
            mValue = std::nullopt;
            return *this;
        }

        template <typename U>
            requires std::is_constructible_v<T, U>
        constexpr Nullable &operator=(U &&u) noexcept(std::is_nothrow_constructible_v<T, U>) {
            mValue = std::forward<U>(u);
            return *this;
        }

        constexpr bool isNull() const noexcept { return !mValue.has_value(); }
        constexpr bool hasValue() const noexcept { return mValue.has_value(); }
        constexpr void reset() noexcept { return mValue.reset(); }

        constexpr T       &value() noexcept { return mValue.value(); }
        constexpr const T &value() const noexcept { return mValue.value(); }

        constexpr operator bool() const noexcept { return hasValue(); }
        T        *operator->() noexcept { return mValue.operator->(); }
        const T  *operator->() const noexcept { return mValue.operator->(); }
    };

    // field?: T | null
    template <typename T>
    class Tristate {
        std::variant<std::nullopt_t, Null_t, T> mValue;

    public:
        constexpr Tristate() noexcept : mValue(std::nullopt) {}
        constexpr Tristate(std::nullopt_t) noexcept : Tristate() {}
        constexpr Tristate(Null_t) noexcept : mValue(null) {}

        template <typename U>
            requires std::is_constructible_v<T, U>
        constexpr explicit(std::is_convertible_v<U, T>) Tristate(
            U &&u
        ) noexcept(std::is_nothrow_constructible_v<T, U>) :
            mValue{std::forward<U>(u)} {}

        template <typename... Args>
        constexpr Tristate(Args &&...args) noexcept(std::is_nothrow_constructible_v<T, Args...>) :
            mValue{std::in_place, std::forward<Args>(args)...} {}

        constexpr Tristate &operator=(std::nullopt_t) noexcept {
            mValue = std::nullopt;
            return *this;
        }
        constexpr Tristate &operator=(Null_t) noexcept {
            mValue = null;
            return *this;
        }

        template <typename U>
            requires std::is_constructible_v<T, U>
        constexpr Tristate &operator=(U &&u) noexcept(std::is_nothrow_constructible_v<T, U>) {
            mValue = std::forward<U>(u);
            return *this;
        }

        constexpr bool isOptional() const noexcept { return mValue.index() == 0; }
        constexpr bool isNull() const noexcept { return mValue.index() == 1; }
        constexpr bool hasValue() const noexcept { return mValue.index() == 2; }
        constexpr bool has_value() const noexcept { return hasValue(); }

        constexpr T       &value() noexcept { return std::get<T>(mValue); }
        constexpr const T &value() const noexcept { return std::get<T>(mValue); }

        constexpr operator bool() const noexcept { return hasValue(); }
        T        *operator->() noexcept { return std::addressof(std::get<T>(mValue)); }
        const T  *operator->() const noexcept { return std::addressof(std::get<T>(mValue)); }
    };

    template <typename... T>
    using Variant = std::variant<T...>;

//     struct BaseAPIOptions {
//         /**
//          * Waline 服务端地址
//          */
//         std::string serverURL;
//         /**
//          * 错误信息所使用的语言
//          */
//         std::string lang;
//     };

//     struct ErrorStatusResponse {
// #pragma push_macro("errno")
// #undef errno
//         /**
//          * 错误代码
//          */
//         Int errno;
// #pragma pop_macro("errno")
//         /**
//          * 错误消息
//          */
//         std::string errmsg;
//     };

//     struct GetArticleCounterOptions {
//         // struct BaseAPIOptions {
//         std::string serverURL;
//         std::string lang;
//         // };

//         /**
//          * 待获取计数器的 path
//          */
//         Array<std::string> paths;
//         /**
//          * 待获取计数器的类型
//          */
//         Array<std::string> type;
//         /**
//          * 取消请求的信号
//          */
//         // Optional<AbortSignal> signal;
//     };

//     struct CounterFields {
//         Optional<Int> time;
//         Optional<Int> reaction0;
//         Optional<Int> reaction1;
//         Optional<Int> reaction2;
//         Optional<Int> reaction3;
//         Optional<Int> reaction4;
//         Optional<Int> reaction5;
//         Optional<Int> reaction6;
//         Optional<Int> reaction7;
//         Optional<Int> reaction8;
//     };

//     // type GetArticleCounterResponseItem = Record<string, Int> & CounterFields;
//     // type GetArticleCounterResponse = GetArticleCounterResponseItem[];
//     // declare const getArticleCounter: ({ serverURL, lang, paths, type, signal, }: GetArticleCounterOptions) =>
//     // Promise<GetArticleCounterResponse>;
//     //
//     struct UpdateArticleCounterOptions {
//         // struct BaseAPIOptions {
//         std::string serverURL;
//         std::string lang;
//         // };

//         /**
//          * 待更新计数器的 path
//          */
//         std::string path;
//         /**
//          * 待更新计数器的类型
//          */
//         std::string type;
//         /**
//          * 更新操作
//          *
//          * @default 'inc'
//          */
//         Optional<EnumString<char, "inc", "desc">> action;
//     };
//     // declare const updateArticleCounter: ({ serverURL, lang, path, type, action, }: UpdateArticleCounterOptions) =>
//     // Promise<GetArticleCounterResponse>;

//     using WalineCommentStatus = EnumString<char, "approved", "waiting", "spam">;
//     using WalineUserType = EnumString<char, "administrator", "guest">;
//     struct WalineCommentData {
//         /**
//          * User Nickname
//          */
//         std::string nick;
//         /**
//          * User email
//          */
//         Optional<std::string> mail;
//         /**
//          * User link
//          */
//         Optional<std::string> link;
//         /**
//          * Content of comment
//          */
//         std::string comment;
//         /**
//          * User Agent
//          */
//         std::string ua;
//         /**
//          * Comment page path
//          */
//         std::string url;
//         /**
//          * Parent comment id
//          *
//          * @description Only available when replying comment
//          */
//         Optional<Int> pi;
//         /**
//          * Root comment id
//          *
//          * @description Only available when replying comment
//          */
//         Optional<Int> ri;
//         /**
//          * User id being at
//          *
//          * @description Only available when replying comment
//          */
//         Optional<std::string> at;
//         /**
//          * Recaptcha Token
//          */
//         Optional<std::string> recaptchaV3;
//         /**
//          * Turnstile Token
//          */
//         Optional<std::string> turnstile;
//     };
//     struct BaseWalineResponseComment {
//         /**
//          * Comment object ID
//          */
//         Int objectId;
//         /**
//          * Timestamp of the comment
//          */
//         Int time;
//         /**
//          * Content of comment
//          */
//         std::string comment;
//         /**
//          * Original comment content
//          *
//          * 原始评论内容
//          */
//         std::string orig;
//         /**
//          * 评论喜欢数
//          */
//         Int like;
//         /**
//          * User Nickname
//          */
//         std::string nick;
//         /**
//          * User link
//          */
//         std::string link;
//         /**
//          * User avatar
//          */
//         std::string avatar;
//         /**
//          * 用户类型
//          *
//          * @description 仅在登录用户时可用
//          */
//         Optional<WalineUserType> type;
//         /**
//          * 用户 ID
//          *
//          * @description 仅在登录用户时可用
//          */
//         Optional<Int> user_i;
//         /**
//          * 用户位置
//          *
//          * @description `DISABLE_REGION=true` 时不可用
//          */
//         Optional<std::string> addr;
//         /**
//          * 用户浏览器
//          *
//          * @description `DISABLE_USERAGENT=true` 时不可用
//          */
//         Optional<std::string> browser;
//         /**
//          * 用户位置
//          *
//          * @description `DISABLE_USERAGENT=true` 时不可用
//          */
//         Optional<std::string> os;
//         /**
//          * 用户等级
//          *
//          * @description 仅在 `LEVELS` 设置时可用
//          */
//         Optional<Int> leve;
//         /**
//          * 用户标签
//          */
//         Optional<std::string> label;
//         /**
//          * 评论状态
//          *
//          * @description 管理员可获得 `approved`、`spam` 和 `waiting`，其他用户只能获得 `approved`
//          */
//         Optional<WalineCommentStatus> status;
//     };

//     struct WalineChildComment : BaseWalineResponseComment {
//         /**
//          * Parent comment id
//          */
//         Int pid;
//         /**
//          * Root comment id
//          */
//         Int rid;
//         /**
//          * User id being at
//          */
//         Optional<std::string> at;
//         /**
//          * Reply user information
//          */
//         struct reply_user_t {
//             std::string nick;
//             std::string link;
//             std::string avatar;
//         };
//         Optional<reply_user_t> reply_user;
//     };

//     struct WalineRootComment : BaseWalineResponseComment {
//         /**
//          * 是否置顶
//          */
//         bool sticky;
//         /**
//          * 子评论
//          */
//         Array<WalineChildComment> children;
//     };
//     using WalineComment = Variant<WalineRootComment, WalineChildComment>;

//     struct GetCommentOptions : BaseAPIOptions {
//         /**
//          * 待获取评论列表的 path
//          */
//         std::string path;
//         /**
//          * 评论分页数
//          */
//         Int page;
//         /**
//          * 每页评论个数
//          */
//         Int pageSize;
//         /**
//          * 排序方式
//          */
//         std::string sortBy;
//         /**
//          * 用户令牌
//          */
//         Optional<std::string> token;
//         /**
//          * 取消请求的信号
//          */
//         // signal?: AbortSignal;
//     };
//     struct GetCommentResponse {
//         /**
//          * 评论数量
//          */
//         Int count;
//         /**
//          * 评论分页数
//          */
//         Int page;
//         /**
//          * 每页评论个数
//          */
//         Int pageSize;
//         /**
//          * 评论数据
//          */
//         Array<WalineRootComment> data;
//         /**
//          * 页面总数
//          */
//         Int totalPages;
//     };
//     // declare const getComment: ({ serverURL, lang, path, page, pageSize, sortBy, signal, token, }: GetCommentOptions)
//     // => Promise<GetCommentResponse>;

//     struct AddCommentOptions : BaseAPIOptions {
//         /**
//          * 用户令牌
//          */
//         Optional<std::string> token;
//         /**
//          * 用户待提交的评论数据
//          */
//         WalineCommentData comment;
//     };

//     struct AddCommentResponse : ErrorStatusResponse {
//         /**
//          * 渲染好的评论数据
//          */
//         Optional<WalineComment> data;
//     };
//     // declare const addComment: ({ serverURL, lang, token, comment, }: AddCommentOptions) =>
//     // Promise<AddCommentResponse>;
//     struct DeleteCommentOptions : BaseAPIOptions {
//         /**
//          * Auth token
//          */
//         std::string token;
//         /**
//          * Comment objectId to be deleted
//          */
//         Int objectId;
//     };

//     struct DeleteCommentResponse : ErrorStatusResponse {
//         EnumString<char, ""> data;
//     };

//     // declare const deleteComment: ({ serverURL, lang, token, objectId, }: DeleteCommentOptions) =>
//     // Promise<DeleteCommentResponse>;

//     // struct UpdateWalineCommentData : Partial<WalineCommentData> {
//     //     /**
//     //      * 点赞还是取消点赞
//     //      */
//     //     Optional<bool> like;
//     //     /**
//     //      * 评论的状态
//     //      */
//     //     Optional<WalineCommentStatus> status;
//     //     /**
//     //      * 评论指定状态
//     //      *
//     //      * @description 0 means not sticky and 1 means sticky
//     //      */
//     //     enum class sticky_t {
//     //         NOT_STICKY = 0,
//     //         STICKY = 1,
//     //     };
//     //     Optional<sticky_t> sticky;
//     // };

//     struct UpdateCommentOptions : BaseAPIOptions {
//         /**
//          * 用户令牌
//          *
//          * User token
//          */
//         std::string token;
//         /**
//          * 评论的 ID
//          *
//          * Comment ID
//          */
//         Int objectId;
//         /**
//          * 评论数据
//          *
//          * Comment data
//          */
//         // Optional<UpdateWalineCommentData> comment;
//     };
//     struct UpdateCommentResponse : ErrorStatusResponse {
//         /**
//          * 更新后的评论数据
//          *
//          * Comment data rendered
//          */
//         WalineComment data;
//     };
//     // declare const updateComment: ({ serverURL, lang, token, objectId, comment, }: UpdateCommentOptions) =>
//     // Promise<UpdateCommentResponse>;

//     struct GetCommentCountOptions : BaseAPIOptions {
//         /**
//          * 待获取评论数的 path
//          */
//         Array<std::string> paths;
//         /**
//          * 取消请求的信号
//          */
//         // signal?: AbortSignal;
//     };
//     // declare const fetchCommentCount: ({ serverURL, lang, paths, signal, }: GetCommentCountOptions) =>
//     // Promise<number[]>;

//     struct UserInfo {
//         /**
//          * 显示姓名
//          */
//         std::string display_name;
//         /**
//          * 用户电子邮件地址
//          */
//         std::string email;
//         /**
//          * 用户网站地址
//          */
//         std::string url;
//         /**
//          * 用户令牌
//          */
//         std::string token;
//         /**
//          * 用户头像
//          */
//         std::string avatar;
//         /**
//          * 用户对象 ID
//          */
//         Int objectId;
//         /**
//          * 用户身份
//          */
//         EnumString<char, "administrator", "guest"> type;
//     };
//     // declare const login: ({ lang, serverURL, }: BaseAPIOptions) => Promise<UserInfo & {
//     //     remember: boolean;
//     // }>;

//     struct GetPageviewOptions : BaseAPIOptions {
//         /**
//          * 待获取页面的 path
//          */
//         Array<std::string> paths;
//         /**
//          * 取消请求的信号
//          */
//         // signal ?: AbortSignal;
//     };
//     // declare const getPageview: ({ serverURL, lang, paths, signal, }: GetPageviewOptions) =>
//     // Promise<GetArticleCounterResponse>; struct UpdatePageviewOptions : BaseAPIOptions {
//     //     /**
//     //      * 待更新页面的 path
//     //      *
//     //      * Path of pages
//     //      */
//     //     std::string path;
//     // }
//     // declare const updatePageview: (options: UpdatePageviewOptions) => Promise<GetArticleCounterResponse>;

//     struct GetRecentCommentOptions : BaseAPIOptions {
//         /**
//          * 获取评论的数量
//          */
//         Int count;
//         /**
//          * 取消请求的信号
//          */
//         // signal?: AbortSignal;
//         /**
//          * 用户令牌
//          */
//         Optional<std::string> token;
//     };
//     struct RecentCommentData : BaseWalineResponseComment {
//         /**
//          * Page url where comment locales
//          */
//         std::string url;
//     };
//     // declare const getRecentComment: ({ serverURL, lang, count, signal, token, }: GetRecentCommentOptions) =>
//     // Promise<RecentCommentData[]>;

//     struct GetUserListOptions : BaseAPIOptions {
//         /**
//          * 每页个数
//          */
//         Int pageSize;
//         /**
//          * 取消请求的信号
//          */
//         // signal?: AbortSignal;
//     };
//     // struct WalineUser : Pick<WalineComment, 'nick' | 'link' | 'avatar' | 'label' | 'level'> {
//     //     Int count;
//     // };
//     // struct GetUserListResponse : ErrorStatusResponse {
//     //     data: WalineUser[];
//     // };

//     // declare const getUserList: ({ serverURL, signal, pageSize, lang, }: GetUserListOptions) => Promise<WalineUser[]>;

//     // export { addComment, deleteComment, fetchCommentCount, getArticleCounter, getComment, getPageview,
//     // getRecentComment, getUserList, login, updateArticleCounter, updateComment, updatePageview };

//     // export type {
//     // AddCommentOptions, AddCommentResponse, BaseWalineResponseComment, CounterFields, DeleteCommentOptions,
//     // DeleteCommentResponse, GetArticleCounterOptions, GetArticleCounterResponse, GetArticleCounterResponseItem,
//     // GetCommentCountOptions, GetCommentOptions, GetCommentResponse, GetRecentCommentOptions, GetUserListOptions,
//     // GetUserListResponse, RecentCommentData, UpdateArticleCounterOptions, UpdateCommentOptions, UpdateCommentResponse,
//     // UpdatePageviewOptions, UserInfo, WalineChildComment, WalineComment, WalineCommentData, WalineCommentStatus,
//     // WalineRootComment, WalineUser, WalineUserType };

} // namespace xaline::protocol::waline