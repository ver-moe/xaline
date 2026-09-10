#pragma once

#include <coroutine>
#include <exception>
#include <initializer_list>
#include <optional>
#include <tuple>
#include <type_traits>
#include <utility>

namespace xaline::coro {

    namespace detail {

        struct TaskFinalAwaiter {
            constexpr bool await_ready() const noexcept { return false; }
            template <typename Promise>
            auto await_suspend(std::coroutine_handle<Promise> h) const noexcept {
                return h.promise().mContinuation;
            }
            constexpr void await_resume() const noexcept {}
        };

    } // namespace detail

    template <typename Result>
    class [[nodiscard]] Task {
    public:
        struct promise_type {
            std::coroutine_handle<> mContinuation = nullptr;
            std::optional<Result>   mResult;

            auto                               get_return_object() noexcept { return CoroHandle::from_promise(*this); }
            constexpr std::suspend_always      initial_suspend() const noexcept { return {}; }
            constexpr detail::TaskFinalAwaiter final_suspend() const noexcept { return {}; }
            template <typename U>
                requires std::is_constructible_v<Result, U>
            constexpr void return_value(U &&value) noexcept {
                mResult.emplace(std::forward<U>(value));
            }
            constexpr void    return_value(Result &&value) noexcept { mResult.emplace(std::move(value)); }
            [[noreturn]] void unhandled_exception() const noexcept { std::terminate(); }
        };
        using CoroHandle = std::coroutine_handle<promise_type>;

        constexpr Task(CoroHandle handle) noexcept : mCoroHandle(handle) {}
        constexpr Task(Task &&other) noexcept : mCoroHandle(std::exchange(other.mCoroHandle, {})) {}
        Task(const Task &) = delete;
        Task &operator=(const Task &) = delete;
        Task &operator=(Task &&other) noexcept {
            if (std::addressof(other) != this) {
                if (mCoroHandle) mCoroHandle.destroy();
                mCoroHandle = std::exchange(other.mCoroHandle, {});
            }
            return *this;
        }
        ~Task() noexcept {
            if (mCoroHandle) mCoroHandle.destroy();
        }

        constexpr auto operator co_await() const & noexcept {
            struct Awaiter {
                CoroHandle mThisHandle;
                constexpr Awaiter(CoroHandle handle) noexcept : mThisHandle(handle) {}
                bool await_ready() const noexcept { return !mThisHandle || mThisHandle.done(); }
                auto await_suspend(std::coroutine_handle<> callerHandle) noexcept {
                    mThisHandle.promise().mContinuation = callerHandle;
                    return mThisHandle;
                }
                auto &await_resume() { return mThisHandle.promise().mResult.value(); }
            };

            return Awaiter{mCoroHandle};
        }

        constexpr auto operator co_await() const && noexcept {
            struct Awaiter {
                CoroHandle mThisHandle;
                constexpr Awaiter(CoroHandle handle) noexcept : mThisHandle(handle) {}
                bool await_ready() const noexcept { return !mThisHandle || mThisHandle.done(); }
                auto await_suspend(std::coroutine_handle<> callerHandle) noexcept {
                    mThisHandle.promise().mContinuation = callerHandle;
                    return mThisHandle;
                }
                auto &&await_resume() { return std::move(mThisHandle.promise().mResult.value()); }
            };

            return Awaiter{mCoroHandle};
        }

        Result  &value()  &noexcept { return mCoroHandle.promise().mResult.value(); }
        Result &&value() && noexcept { return std::move(mCoroHandle.promise().mResult.value()); }

    private:
        CoroHandle mCoroHandle;
    };

    template <>
    class [[nodiscard]] Task<void> {
    public:
        struct promise_type {
            auto                               get_return_object() noexcept { return CoroHandle::from_promise(*this); }
            constexpr std::suspend_always      initial_suspend() const noexcept { return {}; }
            constexpr detail::TaskFinalAwaiter final_suspend() const noexcept { return {}; }
            constexpr void                     return_void() const noexcept {}
            [[noreturn]] void                  unhandled_exception() const noexcept { std::terminate(); }
            std::coroutine_handle<>            mContinuation = nullptr;
        };
        using CoroHandle = std::coroutine_handle<promise_type>;

        constexpr Task(CoroHandle handle) noexcept : mCoroHandle(handle) {}
        constexpr Task(Task &&other) noexcept : mCoroHandle(std::exchange(other.mCoroHandle, {})) {}
        Task(const Task &) = delete;
        Task &operator=(const Task &) = delete;
        Task &operator=(Task &&other) noexcept {
            if (std::addressof(other) != this) {
                if (mCoroHandle) mCoroHandle.destroy();
                mCoroHandle = std::exchange(other.mCoroHandle, {});
            }
            return *this;
        }
        ~Task() noexcept {
            if (mCoroHandle) mCoroHandle.destroy();
        }

        constexpr auto operator co_await() const noexcept {
            struct Awaiter {
                CoroHandle mThisHandle;
                constexpr Awaiter(CoroHandle handle) noexcept : mThisHandle(handle) {}
                bool await_ready() const noexcept { return !mThisHandle || mThisHandle.done(); }
                auto await_suspend(std::coroutine_handle<> callerHandle) noexcept {
                    mThisHandle.promise().mContinuation = callerHandle;
                    return mThisHandle;
                }
                constexpr void await_resume() const noexcept {}
            };
            return Awaiter{mCoroHandle};
        }

    private:
        CoroHandle mCoroHandle;
    };

    template <typename TResult>
    class Task<TResult &> {
    public:
        struct promise_type {
            std::coroutine_handle<> mContinuation = nullptr;
            TResult                *mResult = nullptr;

            auto                               get_return_object() noexcept { return CoroHandle::from_promise(*this); }
            constexpr std::suspend_always      initial_suspend() const noexcept { return {}; }
            constexpr detail::TaskFinalAwaiter final_suspend() const noexcept { return {}; }
            constexpr void    return_value(TResult &value) noexcept { mResult = std::addressof(value); }
            [[noreturn]] void unhandled_exception() const noexcept { std::terminate(); }
        };
        using CoroHandle = std::coroutine_handle<promise_type>;

        constexpr Task(CoroHandle handle) noexcept : mCoroHandle(handle) {}
        constexpr Task(Task &&other) noexcept : mCoroHandle(std::exchange(other.mCoroHandle, {})) {}
        Task(const Task &) = delete;
        Task &operator=(const Task &) = delete;
        Task &operator=(Task &&other) noexcept {
            if (std::addressof(other) != this) {
                if (mCoroHandle) mCoroHandle.destroy();
                mCoroHandle = std::exchange(other.mCoroHandle, {});
            }
            return *this;
        }
        ~Task() noexcept {
            if (mCoroHandle) mCoroHandle.destroy();
        }

        constexpr auto operator co_await() const & noexcept {
            struct Awaiter {
                CoroHandle mThisHandle;
                constexpr Awaiter(CoroHandle handle) noexcept : mThisHandle(handle) {}
                bool await_ready() const noexcept { return !mThisHandle || mThisHandle.done(); }
                auto await_suspend(std::coroutine_handle<> callerHandle) noexcept {
                    mThisHandle.promise().mContinuation = callerHandle;
                    return mThisHandle;
                }
                auto &await_resume() { return mThisHandle.promise().mResult.value(); }
            };

            return Awaiter{mCoroHandle};
        }

        constexpr auto operator co_await() const && noexcept {
            struct Awaiter {
                CoroHandle mThisHandle;
                constexpr Awaiter(CoroHandle handle) noexcept : mThisHandle(handle) {}
                bool await_ready() const noexcept { return !mThisHandle || mThisHandle.done(); }
                auto await_suspend(std::coroutine_handle<> callerHandle) noexcept {
                    mThisHandle.promise().mContinuation = callerHandle;
                    return mThisHandle;
                }
                auto &&await_resume() { return std::move(mThisHandle.promise().mResult.value()); }
            };

            return Awaiter{mCoroHandle};
        }

        TResult &value() noexcept { return *mCoroHandle.promise().mResult; }

    private:
        CoroHandle mCoroHandle;
    };

    template <typename TResult>
    class Task<TResult &&> {
        static_assert(false, "Rvalue reference is invalid. PLEASE use Task<TResult>.");
    };

} // namespace xaline::coro