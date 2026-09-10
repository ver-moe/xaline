#pragma once

#include <atomic>
#include <exception>
#include <utility>
#include <vector>

#include "Traits.h"

namespace xaline::coro {

    namespace detail {

        class WhenAllCounter {
            std::atomic<std::size_t> mCount;
            std::coroutine_handle<>  mContinuation = nullptr;

        public:
            constexpr WhenAllCounter(std::size_t count) noexcept : mCount(count + 1) {}
            constexpr bool isReady() const noexcept { return bool{mContinuation}; }
            bool           awaitSuspend(std::coroutine_handle<> callerHandle) noexcept {
                mContinuation = callerHandle;
                return mCount.fetch_sub(1, std::memory_order_acq_rel) > 1;
            }
            void onCompleted() noexcept {
                if (mCount.fetch_sub(1, std::memory_order_acq_rel) == 1) { mContinuation.resume(); }
            }
        };

        struct WhenAllTaskFinalAwaiter {
            constexpr bool await_ready() const noexcept { return false; }
            void           await_suspend(auto handle) const noexcept { handle.promise().mCounter->onCompleted(); }
            constexpr void await_resume() const noexcept {}
        };

        template <typename TResult>
        struct WhenAllTaskPromise {
            WhenAllCounter                   *mCounter = nullptr;
            std::remove_reference_t<TResult> *mResult = nullptr;

            auto get_return_object() noexcept { return std::coroutine_handle<WhenAllTaskPromise>::from_promise(*this); }
            constexpr auto           initial_suspend() const noexcept { return std::suspend_always{}; }
            constexpr auto           final_suspend() const noexcept { return WhenAllTaskFinalAwaiter{}; }
            [[noreturn]] void        unhandled_exception() const noexcept { std::terminate(); }
            void                     return_value(TResult &&value) noexcept { mResult = std::addressof(value); }
            constexpr decltype(auto) result() const noexcept { return static_cast<TResult &&>(*mResult); }
        };

        template <>
        struct WhenAllTaskPromise<void> {
            WhenAllCounter *mCounter = nullptr;

            auto get_return_object() noexcept {
                return std::coroutine_handle<WhenAllTaskPromise<void>>::from_promise(*this);
            }
            constexpr auto    initial_suspend() const noexcept { return std::suspend_always{}; }
            constexpr auto    final_suspend() const noexcept { return WhenAllTaskFinalAwaiter{}; }
            [[noreturn]] void unhandled_exception() const noexcept { std::terminate(); }
            constexpr void    return_void() const noexcept {}
            constexpr void    result() const noexcept {}
        };

        template <IsAwaitable Awaitable>
        struct WhenAllTask {
            using promise_type = WhenAllTaskPromise<typename AwaitableTraits<Awaitable>::ResultType>;
            using CoroHandle = std::coroutine_handle<promise_type>;
            CoroHandle mHandle;

            constexpr WhenAllTask(CoroHandle h) noexcept : mHandle(h) {}
            constexpr WhenAllTask(WhenAllTask &&other) noexcept : mHandle(std::exchange(other.mHandle, {})) {}
            WhenAllTask &operator=(WhenAllTask &&other) noexcept {
                if (std::addressof(other) != this) {
                    if (mHandle) mHandle.destroy();
                    mHandle = std::exchange(other.mHandle, {});
                }
                return *this;
            }

            ~WhenAllTask() noexcept {
                if (mHandle) mHandle.destroy();
            }

            decltype(auto) result() const noexcept { return mHandle.promise().result(); }

            void start(WhenAllCounter &counter) const noexcept {
                mHandle.promise().mCounter = &counter;
                mHandle.resume();
            }
        };

        template <typename...>
        class WhenAllAwaitable;

        template <IsAwaitable... Awaitable>
        class WhenAllAwaitable<Awaitable...> {
            std::tuple<WhenAllTask<Awaitable>...> mTasks;
            WhenAllCounter                        mCounter;

        public:
            WhenAllAwaitable(
                Awaitable &&...tasks
            ) noexcept(std::is_nothrow_move_constructible_v<std::tuple<Awaitable...>>) :
                mTasks([](Awaitable task) -> WhenAllTask<Awaitable> {
                    co_return co_await std::move(task);
                }(std::move(tasks))...),
                mCounter(sizeof...(Awaitable)) {}

            WhenAllAwaitable(
                WhenAllAwaitable &&other
            ) noexcept(std::is_nothrow_move_constructible_v<std::tuple<WhenAllTask<Awaitable>...>>) :
                mTasks(other.mTasks), mCounter(sizeof...(Awaitable)) {}

            constexpr auto operator co_await() & noexcept {
                struct WhenAllAwaiter {
                    WhenAllAwaitable &mAwaitable;
                    constexpr bool    await_ready() const noexcept { return mAwaitable.mCounter.isReady(); }
                    bool              await_suspend(std::coroutine_handle<> h) noexcept {
                        [&]<std::size_t... I>(std::index_sequence<I...>) {
                            (std::get<I>(mAwaitable.mTasks).start(mAwaitable.mCounter), ...);
                        }(std::make_index_sequence<sizeof...(Awaitable)>{});
                        return mAwaitable.mCounter.awaitSuspend(h);
                    }
                    constexpr std::tuple<WhenAllTask<Awaitable>...> &await_resume() noexcept {
                        return this->mAwaitable.mTasks;
                    }
                };
                return WhenAllAwaiter{*this};
            }

            constexpr auto operator co_await() && noexcept {
                struct WhenAllAwaiter {
                    WhenAllAwaitable &mAwaitable;
                    constexpr bool    await_ready() const noexcept { return mAwaitable.mCounter.isReady(); }
                    bool              await_suspend(std::coroutine_handle<> h) noexcept {
                        [&]<std::size_t... I>(std::index_sequence<I...>) {
                            (std::get<I>(mAwaitable.mTasks).start(mAwaitable.mCounter), ...);
                        }(std::make_index_sequence<sizeof...(Awaitable)>{});
                        return mAwaitable.mCounter.awaitSuspend(h);
                    }
                    constexpr std::tuple<WhenAllTask<Awaitable>...> &&await_resume() noexcept {
                        return std::move(this->mAwaitable.mTasks);
                    }
                };
                return WhenAllAwaiter{*this};
            }
        };

        template <IsAwaitable Awaitable>
        class WhenAllAwaitable<std::vector<Awaitable>> {
            std::vector<WhenAllTask<Awaitable>> mTasks;
            WhenAllCounter                      mCounter;

        public:
            WhenAllAwaitable(std::vector<Awaitable> &&tasks) : mCounter(tasks.size()) {
                mTasks.reserve(tasks.size());
                for (auto &&t : tasks) {
                    mTasks.emplace_back([](Awaitable task) -> WhenAllTask<Awaitable> {
                        co_return co_await std::move(task);
                    }(std::move(t)));
                }
            }

            WhenAllAwaitable(const WhenAllAwaitable &) = delete;
            WhenAllAwaitable(WhenAllAwaitable &&other) noexcept(std::is_nothrow_move_constructible_v<Awaitable>) :
                mTasks(std::move(other.mTasks)), mCounter(mTasks.size()) {}

            constexpr auto operator co_await() & noexcept {
                struct WhenAllAwaiter {
                    WhenAllAwaitable &mAwaitable;
                    constexpr bool    await_ready() const noexcept { return mAwaitable.mCounter.isReady(); }
                    bool              await_suspend(std::coroutine_handle<> h) noexcept {
                        for (auto &&t : mAwaitable.mTasks) { t.start(mAwaitable.mCounter); }
                        return mAwaitable.mCounter.awaitSuspend(h);
                    }
                    constexpr std::vector<WhenAllTask<Awaitable>> &await_resume() noexcept {
                        return this->mAwaitable.mTasks;
                    }
                };
                return WhenAllAwaiter{*this};
            }

            constexpr auto operator co_await() && noexcept {
                struct WhenAllAwaiter {
                    WhenAllAwaitable &mAwaitable;
                    constexpr bool    await_ready() const noexcept { return mAwaitable.mCounter.isReady(); }
                    bool              await_suspend(std::coroutine_handle<> h) noexcept {
                        for (auto &&t : mAwaitable.mTasks) { t.start(mAwaitable.mCounter); }
                        return mAwaitable.mCounter.awaitSuspend(h);
                    }
                    constexpr std::vector<WhenAllTask<Awaitable>> &&await_resume() noexcept {
                        return std::move(this->mAwaitable.mTasks);
                    }
                };
                return WhenAllAwaiter{*this};
            }
        };

    } // namespace detail

    template <IsAwaitable Awaitable>
    [[nodiscard]] auto whenAll(std::vector<Awaitable> &&tasks) {
        return detail::WhenAllAwaitable<std::vector<Awaitable>>(std::move(tasks));
    }

    template <IsAwaitable... Awaitables>
        requires(sizeof...(Awaitables) > 0)
    [[nodiscard]] auto whenAll(Awaitables &&...tasks) {
        return detail::WhenAllAwaitable<Awaitables...>(std::forward<Awaitables>(tasks)...);
    }

} // namespace xaline::coro