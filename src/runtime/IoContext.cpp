#include "runtime/IoContext.h"

#include <algorithm>
#include <array>

#ifdef _WIN32
extern "C" unsigned long __stdcall RtlNtStatusToDosError(long Status);
#endif

namespace xaline::runtime {

IoContext::IoContext() {
#ifdef _WIN32
    mIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);
#endif
}

IoContext::~IoContext() {
#ifdef _WIN32
    if (mIocp) {
        CloseHandle(mIocp);
        mIocp = nullptr;
    }
#endif
}

bool IoContext::valid() const noexcept {
#ifdef _WIN32
    return mIocp != nullptr;
#else
    return false;
#endif
}

#ifdef _WIN32
bool IoContext::attach(HANDLE handle) const noexcept {
    if (!mIocp || !handle || handle == INVALID_HANDLE_VALUE) return false;
    return CreateIoCompletionPort(handle, mIocp, 0, 0) != nullptr;
}
#endif

void IoContext::post(std::coroutine_handle<> h) noexcept {
    if (!h) return;
#ifdef _WIN32
    if (mIocp) {
        // Store handle pointer in lpOverlapped when key == kKeyResumeCoro so key never collides
        PostQueuedCompletionStatus(
            mIocp, 0, kKeyResumeCoro, reinterpret_cast<LPOVERLAPPED>(h.address())
        );
    }
#endif
}

TimerHandle IoContext::addTimer(std::chrono::milliseconds delay, std::function<void()> cb) {
    auto state = std::make_shared<TimerHandle::State>();
    state->deadline = Clock::now() + delay;
    state->callback = std::move(cb);

    bool needWake = false;
    {
        std::lock_guard lock(mTimerMutex);
        // Clean cancelled entries at the top so wake check stays accurate
        while (!mTimers.empty() && mTimers.top()->cancelled.load(std::memory_order_acquire)) {
            mTimers.pop();
        }
        needWake = mTimers.empty() || state->deadline < mTimers.top()->deadline;
        mTimers.push(state);
    }

#ifdef _WIN32
    if (needWake && mIocp) {
        PostQueuedCompletionStatus(mIocp, 0, kKeyWakeTimer, nullptr);
    }
#endif
    return TimerHandle{std::move(state)};
}

void IoContext::stop() noexcept {
    bool wasStopping = mStopRequested.exchange(true, std::memory_order_acq_rel);
#ifdef _WIN32
    if (!wasStopping && mIocp) {
        PostQueuedCompletionStatus(mIocp, 0, kKeyStop, nullptr);
    }
#endif
}

uint32_t IoContext::nextTimeoutMs() {
    std::lock_guard lock(mTimerMutex);
    while (!mTimers.empty() && mTimers.top()->cancelled.load(std::memory_order_acquire)) {
        mTimers.pop();
    }
    if (mTimers.empty()) {
        return 250; // periodic responsiveness cap for stop flag
    }
    auto now = Clock::now();
    auto expire = mTimers.top()->deadline;
    if (expire <= now) return 0;
    auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(expire - now).count();
    if (diff < 1) return 1;
    return static_cast<uint32_t>(std::min<int64_t>(diff, 1000));
}

void IoContext::processExpiredTimers() {
    std::vector<std::shared_ptr<TimerHandle::State>> expired;
    {
        std::lock_guard lock(mTimerMutex);
        auto now = Clock::now();
        while (!mTimers.empty()) {
            const auto& top = mTimers.top();
            if (top->cancelled.load(std::memory_order_acquire)) {
                mTimers.pop();
                continue;
            }
            if (top->deadline <= now) {
                expired.push_back(top);
                mTimers.pop();
            } else {
                break;
            }
        }
    }
    for (auto& t : expired) {
        if (!t->cancelled.exchange(true, std::memory_order_acq_rel) && t->callback) {
            t->callback();
        }
    }
}

void IoContext::run() {
#ifdef _WIN32
    if (!mIocp) return;

    std::array<OVERLAPPED_ENTRY, 64> entries{};

    while (!mStopRequested.load(std::memory_order_acquire)) {
        DWORD timeoutMs = nextTimeoutMs();
        ULONG count = 0;
        BOOL ok = GetQueuedCompletionStatusEx(
            mIocp, entries.data(), static_cast<ULONG>(entries.size()), &count, timeoutMs, FALSE
        );

        if (ok) {
            for (ULONG i = 0; i < count; ++i) {
                const OVERLAPPED_ENTRY& e = entries[i];
                if (e.lpCompletionKey == kKeyStop) {
                    mStopRequested.store(true, std::memory_order_release);
                    continue;
                }
                if (e.lpCompletionKey == kKeyWakeTimer) {
                    continue;
                }
                if (e.lpCompletionKey == kKeyResumeCoro) {
                    auto h = std::coroutine_handle<>::from_address(e.lpOverlapped);
                    if (h) h.resume();
                    continue;
                }
                if (e.lpOverlapped) {
                    auto* op = static_cast<IoOperation*>(e.lpOverlapped);
                    op->bytesTransferred = e.dwNumberOfBytesTransferred;
                    // NTSTATUS >= 0 means STATUS_SUCCESS (or informational/warning success)
                    long ntStatus = static_cast<long>(e.Internal);
                    op->errorCode = (ntStatus >= 0) ? ERROR_SUCCESS : RtlNtStatusToDosError(ntStatus);
                    auto cont = op->continuation;
                    op->continuation = {};
                    if (cont) cont.resume();
                }
            }
        }

        processExpiredTimers();
    }
#endif
}

} // namespace xaline::runtime
