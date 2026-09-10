#pragma once

#include <functional>
#include <scn/fwd.h>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <scn/scan.h>
#include "coroutine/Task.h"
#include "protocol/http/Basic.h"

namespace xaline {

    class HttpRouter {
        std::unordered_map<
            std::string,
            std::function<coro::Task<protocol::http::Response>(const protocol::http::Request &)>>
            mCallbacks;

        template <typename... Args>
        struct DropFirst;

        template <typename First, typename... Args>
        struct DropFirst<First, Args...> {
            using Type = std::tuple<Args...>;
        };

        template <typename T>
        struct CallbackTraits : CallbackTraits<decltype(&T::operator())> {};

        template <typename Ret, typename... Args>
        struct CallbackTraits<Ret(Args...)> {
            using RetType = Ret;

            static constexpr std::size_t arity = sizeof...(Args);

            using ArgsTuple = std::tuple<Args...>;

            template <std::size_t I>
            using ArgType = typename std::tuple_element<I, ArgsTuple>::type;

            static constexpr bool IsValidCallback = std::same_as<RetType, coro::Task<protocol::http::Response>>
                                                 && std::convertible_to<const protocol::http::Request &, ArgType<0>>;
        };

        template <typename Ret, typename... Args>
        struct CallbackTraits<Ret (*)(Args...)> : CallbackTraits<Ret(Args...)> {};

        template <typename Ret, typename Class, typename... Args>
        struct CallbackTraits<Ret (Class::*)(Args...)> : CallbackTraits<Ret(Args...)> {};

        template <typename Ret, typename Class, typename... Args>
        struct CallbackTraits<Ret (Class::*)(Args...) const> : CallbackTraits<Ret(Args...)> {};

    public:
        HttpRouter() = default;
        virtual ~HttpRouter() = default;

        template <typename Callback>
            requires std::
                is_invocable_r_v<coro::Task<protocol::http::Response>, Callback, const protocol::http::Request &>
            bool bind(std::string_view url, Callback &&cb) {
            return mCallbacks.try_emplace(std::string{url}, std::forward<Callback>(cb)).second;
        }

        template <auto Callback, typename Class>
            requires std::is_invocable_r_v<
                coro::Task<protocol::http::Response>,
                decltype(Callback),
                Class *,
                const protocol::http::Request &>
        bool bind(std::string_view url, Class *obj) {
            return mCallbacks
                .try_emplace(
                    std::string{url}, [obj](const protocol::http::Request &req) { return (obj->*Callback)(req); }
                )
                .second;
        }

        template <typename Callback>
            requires CallbackTraits<Callback>::IsValidCallback
        bool bindf(std::string_view url, Callback &&cb) {
            return mCallbacks.try_emplace(
                std::string{url}, [url, cb = std::forward<Callback>(cb)](const protocol::http::Request &req) {
                    auto res = scn::scan(req.path, scn::scan_format_string<std::string_view, int>{"{}"});
                    return cb(req);
                }
            );
        }

        coro::Task<protocol::http::Response> dispatch(const protocol::http::Request &request) const {
            std::string_view path = request.path;
            auto             iter = mCallbacks.find(std::string{path});
            if (iter != mCallbacks.end()) co_return co_await iter->second(request);
            auto pos = path.rfind('/');
            if (pos == std::string_view::npos) co_return {{}, 404, {"not found"}};
            path = path.substr(0, pos);
            if (!path.empty()) iter = mCallbacks.find(std::string{path});
            if (iter != mCallbacks.end()) co_return co_await iter->second(request);
            co_return {{}, 404, {"not found"}};
        }
    };

} // namespace xaline