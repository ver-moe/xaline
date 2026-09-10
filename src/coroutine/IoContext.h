#pragma once

#include <atomic>
#include <chrono>
#include <coroutine>
#include <functional>
#include <limits>
#include <mutex>
#include <optional>
#include <queue>
#include <stop_token>

#include "Handle.h"
#include "IoOperation.h"

namespace xaline::coro {

    namespace detail {

        struct TimerEntry {
            std::chrono::steady_clock::time_point expireTime;
            std::coroutine_handle<>               continuation;

            bool operator>(const TimerEntry &other) const noexcept { return expireTime > other.expireTime; }
        };

        using TimerQueue = std::priority_queue<TimerEntry, std::vector<TimerEntry>, std::greater<>>;

    } // namespace detail


    template <typename BaseOperation>
    struct [[nodiscard]] CancelableOperation : BaseOperation {
        std::stop_token                                          mCancelToken;
        std::optional<std::stop_callback<std::function<void()>>> mCancelCallback;
        template <typename... Args>
        CancelableOperation(std::stop_token &&cancelToken, Args &&...args) noexcept :
            BaseOperation(std::forward<Args>(args)...), mCancelToken(std::move(cancelToken)) {}
        bool await_suspend(std::coroutine_handle<> h) noexcept {
            if (mCancelToken.stop_requested()) {
                this->mErrorCode = ERROR_OPERATION_ABORTED;
                return false;
            }
            mCancelCallback.emplace(mCancelToken, [this]() {
                CancelIoEx((HANDLE)BaseOperation::getCancelableHandle(), this);
            });
            return BaseOperation::await_suspend(h);
        }
        decltype(auto) await_resume() {
            mCancelCallback.reset();
            return BaseOperation::await_resume();
        }
    };

    class alignas(64) IoContext {
        using Clock = std::chrono::steady_clock;
        using TimePoint = Clock::time_point;

        win32::Handle      mIocp;
        std::mutex         mTimerMutex;
        detail::TimerQueue mTimers;
        std::atomic<bool>  mStopRequested = false;

        IoContext(HANDLE h) noexcept : mIocp(h) {}

        static constexpr ULONG_PTR WAKEUP_KEY = std::numeric_limits<ULONG_PTR>::max();

    public:
        IoContext(IoContext &&other) noexcept : mIocp(std::move(other.mIocp)) {}

        static std::optional<IoContext> create(int concurrentThread = 0) {
            HANDLE h = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, concurrentThread);
            if (!h) return std::nullopt;
            return IoContext{h};
        }

        bool attach(HANDLE hFile) const {
            if (!mIocp.isValid()) return false;

            if (!CreateIoCompletionPort(hFile, mIocp.get(), 0, 0)) return false;
            return true;
        }

        struct [[nodiscard]] Awaiter {
            IoContext &mIO;
            Awaiter(IoContext &io) noexcept : mIO(io) {}
            constexpr bool await_ready() const noexcept { return false; }
            void           await_suspend(std::coroutine_handle<> h) noexcept {
                BOOL ok =
                    PostQueuedCompletionStatus(mIO.mIocp.get(), 0, reinterpret_cast<ULONG_PTR>(h.address()), nullptr);
                if (!ok) {
                    // FIXME: need re-schedule?
                }
            }
            constexpr void await_resume() const noexcept {}
        };

        Awaiter schedule() noexcept { return Awaiter{*this}; }

        struct [[nodiscard]] AfterAwaiter {
            IoContext     &mIO;
            TimePoint      mDeadline;
            constexpr bool await_ready() const noexcept { return false; }
            void           await_suspend(std::coroutine_handle<> h) noexcept { mIO.addTimer(mDeadline, h); }
            constexpr void await_resume() const noexcept {}
        };

        template <typename Rep, typename Period>
        auto scheduleAfter(const std::chrono::duration<Rep, Period> &delay) noexcept {
            return AfterAwaiter{*this, Clock::now() + delay};
        }

        Awaiter yield() noexcept { return schedule(); }

        bool run() {
            if (stopRequested()) return false;

            DWORD        bytes = 0;
            ULONG_PTR    key = 0;
            LPOVERLAPPED overlapped = nullptr;

            std::array<OVERLAPPED_ENTRY, 4> entries;

            while (true) {
                DWORD timeoutMs = INFINITE;
                {
                    std::lock_guard lock(mTimerMutex);
                    if (!mTimers.empty()) {
                        auto now = std::chrono::steady_clock::now();
                        auto expire = mTimers.top().expireTime;

                        if (expire <= now) {
                            timeoutMs = 0;
                        } else {
                            timeoutMs = static_cast<DWORD>(
                                std::chrono::duration_cast<std::chrono::milliseconds>(expire - now).count()
                            );
                        }
                    }
                }
                ULONG count;
                BOOL  ok =
                    GetQueuedCompletionStatusEx(mIocp.get(), entries.data(), entries.size(), &count, timeoutMs, FALSE);

                for (size_t idx = 0; idx < count; ++idx) {
                    OVERLAPPED_ENTRY &entry = entries[idx];
                    overlapped = entry.lpOverlapped;
                    bytes = entry.dwNumberOfBytesTransferred;
                    key = entry.lpCompletionKey;
                    if (overlapped) {
                        auto *op = static_cast<IoOperation *>(overlapped);
                        op->mBytesTransferred = bytes;
                        op->mErrorCode = ok ? ERROR_SUCCESS : GetLastError();

                        op->mContinuation.resume();
                    }
                    if (key == WAKEUP_KEY) {
                        std::vector<std::coroutine_handle<>> expiredTimers;
                        {
                            std::lock_guard lock(mTimerMutex);
                            auto            now = std::chrono::steady_clock::now();

                            while (!mTimers.empty() && mTimers.top().expireTime <= now) {
                                expiredTimers.push_back(mTimers.top().continuation);
                                mTimers.pop();
                            }
                        }
                        for (auto handle : expiredTimers) { handle.resume(); }
                    } else if (key) {
                        std::coroutine_handle<>::from_address(reinterpret_cast<void *>(key)).resume();
                    } else if (ok && stopRequested()) {
                        return false;
                    }
                }

                // BOOL ok = GetQueuedCompletionStatus(mIocp.get(), &bytes, &key, &overlapped, timeoutMs);
                // if (overlapped) {
                //     auto *op = static_cast<IoOperation *>(overlapped);
                //     op->mBytesTransferred = bytes;
                //     op->mErrorCode = ok ? ERROR_SUCCESS : GetLastError();

                //     op->mContinuation.resume();
                // }
                // if (key == WAKEUP_KEY) {
                //     // handle timers
                // } else if (key) {
                //     std::coroutine_handle<>::from_address(reinterpret_cast<void *>(key)).resume();
                // } else if (ok && stopRequested()) {
                //     return false;
                // }

                // std::vector<std::coroutine_handle<>> expiredTimers;
                // {
                //     std::lock_guard lock(mTimerMutex);
                //     auto            now = std::chrono::steady_clock::now();

                //     while (!mTimers.empty() && mTimers.top().expireTime <= now) {
                //         expiredTimers.push_back(mTimers.top().continuation);
                //         mTimers.pop();
                //     }
                // }

                // for (auto handle : expiredTimers) { handle.resume(); }
            }
            return false;
        }

        void stop() {
            bool alreadyRequested = mStopRequested.exchange(true, std::memory_order_release);
            if (!alreadyRequested) PostQueuedCompletionStatus(mIocp.get(), 0, 0, nullptr);
        }

        bool stopRequested() const { return mStopRequested.load(std::memory_order_acquire); }

        const win32::Handle &getNativeHandle() const { return mIocp; }

    private:
        void addTimer(TimePoint deadline, std::coroutine_handle<> h) {
            bool needWake = false;
            {
                std::lock_guard lock(mTimerMutex);
                if (mTimers.empty() || deadline < mTimers.top().expireTime) { needWake = true; }
                mTimers.push({deadline, h});
            }
            if (needWake) PostQueuedCompletionStatus(mIocp.get(), 0, WAKEUP_KEY, nullptr);
        }
    };

} // namespace xaline::coro