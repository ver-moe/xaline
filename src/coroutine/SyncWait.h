#pragma once

#include <exception>
#include <semaphore>

#include "Traits.h"

namespace xaline::coro {

    namespace detail {

        class SyncWaitEvent {
            std::binary_semaphore mSignal{0};

        public:
            constexpr SyncWaitEvent() = default;
            SyncWaitEvent &operator=(SyncWaitEvent &&) = delete;
            void           set() noexcept { mSignal.release(); }
            void           wait() noexcept { mSignal.acquire(); }
        };

        template <typename Result>
        struct SyncWaitTask {
            struct promise_type {
                SyncWaitEvent                   *mEvent = nullptr;
                std::remove_reference_t<Result> *mResult = nullptr;

                SyncWaitTask                  get_return_object() noexcept;
                constexpr std::suspend_always initial_suspend() const noexcept { return {}; }
                constexpr auto                final_suspend() const noexcept {
                    struct Awaiter {
                        constexpr bool await_ready() const noexcept { return false; }
                        constexpr void await_resume() const noexcept {}
                        void           await_suspend(std::coroutine_handle<promise_type> handle) const noexcept {
                            handle.promise().mEvent->set();
                        }
                    };
                    return Awaiter{};
                }
                void              return_value(Result &&value) noexcept { mResult = std::addressof(value); }
                [[noreturn]] void unhandled_exception() const noexcept { std::terminate(); }
                Result          &&result() { return static_cast<Result &&>(*mResult); }
            };
            using CoroHandle = std::coroutine_handle<promise_type>;
            CoroHandle mCoroHandle;

            explicit SyncWaitTask(CoroHandle handle) noexcept : mCoroHandle(handle) {}
            SyncWaitTask(SyncWaitTask &&other) noexcept : mCoroHandle(std::exchange(other.mCoroHandle, {})) {}
            ~SyncWaitTask() noexcept {
                if (mCoroHandle) mCoroHandle.destroy();
            }

            void start(SyncWaitEvent &event) {
                mCoroHandle.promise().mEvent = &event;
                mCoroHandle.resume();
            }

            decltype(auto) result() { return mCoroHandle.promise().result(); }
        };

        template <>
        struct SyncWaitTask<void> {
            struct promise_type {
                SyncWaitTask                  get_return_object() noexcept;
                constexpr std::suspend_always initial_suspend() const noexcept { return {}; }
                constexpr auto                final_suspend() const noexcept {
                    struct Awaiter {
                        constexpr bool await_ready() const noexcept { return false; }
                        constexpr void await_resume() const noexcept {}
                        void           await_suspend(std::coroutine_handle<promise_type> handle) const noexcept {
                            handle.promise().mEvent->set();
                        }
                    };
                    return Awaiter{};
                }
                constexpr void    return_void() const noexcept {}
                [[noreturn]] void unhandled_exception() const noexcept { std::terminate(); }

                SyncWaitEvent *mEvent = nullptr;
            };
            using CoroHandle = std::coroutine_handle<promise_type>;
            CoroHandle mCoroHandle;

            explicit SyncWaitTask(CoroHandle handle) noexcept : mCoroHandle(handle) {}
            SyncWaitTask(SyncWaitTask &&other) noexcept : mCoroHandle(std::exchange(other.mCoroHandle, {})) {}
            ~SyncWaitTask() noexcept {
                if (mCoroHandle) mCoroHandle.destroy();
            }

            void start(SyncWaitEvent &event) {
                mCoroHandle.promise().mEvent = &event;
                mCoroHandle.resume();
            }

            void result() {}
        };

        template <typename Result>
        detail::SyncWaitTask<Result> detail::SyncWaitTask<Result>::promise_type::get_return_object() noexcept {
            return detail::SyncWaitTask<Result>{CoroHandle::from_promise(*this)};
        }

        inline detail::SyncWaitTask<void> detail::SyncWaitTask<void>::promise_type::get_return_object() noexcept {
            return detail::SyncWaitTask<void>{CoroHandle::from_promise(*this)};
        }

    } // namespace detail

    template <IsAwaitable Awaitable, typename Result = AwaitableTraits<Awaitable>::ResultType>
    decltype(auto) syncWait(Awaitable &&awaitable) {
        auto task = [](Awaitable &&awaitable) -> detail::SyncWaitTask<Result> {
            co_return co_await std::forward<Awaitable>(awaitable);
        }(std::forward<Awaitable>(awaitable));
        detail::SyncWaitEvent event;
        task.start(event);
        event.wait();
        return task.result();
    }

} // namespace xaline::coro