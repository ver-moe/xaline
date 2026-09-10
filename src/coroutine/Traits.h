
#pragma once

#include <coroutine>
#include <span>
#include <utility>

namespace xaline::coro {

    namespace detail {

        template <typename T>
        constexpr decltype(auto) getAwaiter(T &&value) {
            if constexpr (requires { std::forward<T>(value).operator co_await(); }) {
                return std::forward<T>(value).operator co_await();
            } else if constexpr (requires { operator co_await(std::forward<T>(value)); }) {
                return operator co_await(std::forward<T>(value));
            } else {
                return std::forward<T>(value);
            }
        }

        template <typename TAwaitable>
        using AwaiterType =
            std::remove_cvref_t<decltype(getAwaiter(std::forward<TAwaitable>(std::declval<TAwaitable>())))>;

    } // namespace detail

    template <typename T>
    concept IsCoroutineHandle = requires {
        requires std::default_initializable<T>;
        requires std::convertible_to<T, std::coroutine_handle<>>;
    };

    template <typename Awaiter, typename Promise = void>
    concept IsAwaiter = requires(Awaiter awaiter, std::coroutine_handle<Promise> handle) {
        { awaiter.await_ready() } -> std::convertible_to<bool>;
        { std::forward<Awaiter>(awaiter).await_resume() };
        requires(
            requires {
                { awaiter.await_suspend(handle) } -> std::same_as<void>;
            } ||
            requires {
                { awaiter.await_suspend(handle) } -> std::same_as<bool>;
            } ||
            requires {
                { awaiter.await_suspend(handle) } -> IsCoroutineHandle;
            }
        );
    };

    template <typename Awaitable, typename Promise = void>
    concept IsAwaitable = IsAwaiter<detail::AwaiterType<Awaitable>, Promise>;

    template <typename Awaitable, typename Promise = void>
        requires IsAwaitable<Awaitable, Promise>
    struct AwaitableTraits {
        using AwaiterType = detail::AwaiterType<Awaitable>;
        using ResultType = decltype(std::declval<AwaiterType>().await_resume());
    };

    template <typename T, bool Const = false>
    constexpr bool isConvertibleToCharSpan =
        std::is_constructible_v<std::span<char>, T> || std::is_constructible_v<std::span<unsigned char>, T>
        || std::is_constructible_v<std::span<signed char>, T>;

    template <typename T>
    constexpr bool isConvertibleToCharSpan<T, true> =
        std::is_constructible_v<std::span<const char>, T> || std::is_constructible_v<std::span<const unsigned char>, T>
        || std::is_constructible_v<std::span<const signed char>, T>;

} // namespace xaline::coro