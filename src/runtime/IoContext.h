#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <coroutine>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <stdexcept>
#include <type_traits>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

#include "runtime/Task.h"
#include "runtime/ThreadPool.h"

namespace xaline::runtime {

enum class IoEngine {
    Auto,    // Linux: try io_uring, automatically fall back to epoll if blocked/unsupported
    IoUring, // Linux: prefer io_uring (still falls back to epoll if kernel blocks io_uring_setup)
    Epoll    // Linux: force epoll
};

#ifdef _WIN32
struct IoOperation : public OVERLAPPED {
    std::coroutine_handle<> continuation{};
    DWORD bytesTransferred = 0;
    DWORD errorCode = 0;

    IoOperation() noexcept { resetOverlapped(); }

    void resetOverlapped() noexcept {
        Internal = 0;
        InternalHigh = 0;
        Offset = 0;
        OffsetHigh = 0;
        hEvent = nullptr;
        continuation = {};
        bytesTransferred = 0;
        errorCode = 0;
    }
};
#endif

struct IoTimerNode {
    static constexpr std::size_t kNotInHeap = static_cast<std::size_t>(-1);
    std::chrono::steady_clock::time_point deadline{};
    void (*callback)(void*) noexcept = nullptr;
    void* user = nullptr;
    std::size_t heapIndex = kNotInHeap;
};

struct TimerHandle {
    struct State {
        std::chrono::steady_clock::time_point deadline;
        std::atomic<bool> cancelled{false};
        std::function<void()> callback;
    };

    std::shared_ptr<State> state;

    void cancel() noexcept {
        if (state) {
            state->cancelled.store(true, std::memory_order_release);
        }
    }
};

class IoContext {
    using Clock = std::chrono::steady_clock;
    static constexpr uint32_t kInfiniteTimeout = std::numeric_limits<uint32_t>::max();

    struct TimerPred {
        bool operator()(const std::shared_ptr<TimerHandle::State>& a,
                        const std::shared_ptr<TimerHandle::State>& b) const noexcept {
            return a->deadline > b->deadline;
        }
    };

#ifdef _WIN32
    HANDLE mIocp = nullptr;
    static constexpr ULONG_PTR kKeyStop = 1;
    static constexpr ULONG_PTR kKeyWakeTimer = 2;
    static constexpr ULONG_PTR kKeyResumeCoro = 3;
    static constexpr ULONG_PTR kKeyRunCallbacks = 4;
    static constexpr ULONG_PTR kKeyGracefulStop = 5;
#else
    struct FdWatch {
        std::coroutine_handle<> readWaiter{};
        std::coroutine_handle<> writeWaiter{};
        uint32_t readGen = 0;
        uint32_t writeGen = 0;
        bool registered = false;
    };

    struct PendingUringSqe {
        uint8_t opcode = 0;
        int fd = -1;
        uint32_t events = 0;
        uint64_t userData = 0;
    };

    int mEpollFd = -1;
    int mWakeFd = -1;
    bool mUseIoUring = false;
    struct UringRing {
        int fd = -1;
        void* sqRingPtr = nullptr;
        std::size_t sqRingSize = 0;
        void* cqRingPtr = nullptr;
        std::size_t cqRingSize = 0;
        bool singleMmap = false;
        void* sqesPtr = nullptr;
        std::size_t sqesSize = 0;
        uint32_t* sqHead = nullptr;
        uint32_t* sqTail = nullptr;
        uint32_t* sqMask = nullptr;
        uint32_t* sqArray = nullptr;
        uint32_t sqEntries = 0;
        uint32_t* cqHead = nullptr;
        uint32_t* cqTail = nullptr;
        uint32_t* cqMask = nullptr;
        void* cqesPtr = nullptr;
        bool wakeArmed = false;
        std::mutex sqMutex;
        std::deque<PendingUringSqe> pendingSqes;
    };
    UringRing mUring;

    std::mutex mPostMutex;
    std::vector<std::coroutine_handle<>> mPosted;
    std::mutex mWatchMutex;
    std::vector<FdWatch> mWatches;

    bool initIoUring() noexcept;
    void destroyIoUring() noexcept;
    bool uringPushSqeLocked(const PendingUringSqe& req) noexcept;
    void uringDrainPendingLocked() noexcept;
    void uringQueuePollAdd(int fd, uint32_t events, uint64_t userData);
    void uringQueuePollRemove(uint64_t targetUserData);
    void runIoUring();
    void wakeLoop() noexcept;
    void ensureRegisteredLocked(int fd, FdWatch& w) noexcept;
    FdWatch& getWatchLocked(int fd);
#endif

    std::mutex mCallbackMutex;
    std::vector<std::function<void()>> mCallbacks;
    std::mutex mTimerMutex;
    std::condition_variable mTimerDoneCv;
    IoTimerNode* mFiringTimer = nullptr;
    std::vector<IoTimerNode*> mFastHeap;
    std::priority_queue<
        std::shared_ptr<TimerHandle::State>,
        std::vector<std::shared_ptr<TimerHandle::State>>,
        TimerPred>
        mTimers;
    std::atomic<bool> mRunning{false};
    std::atomic<bool> mStopRequested{false};
    std::atomic<bool> mGracefulStopRequested{false};
    std::function<void()> mGracefulStopHandler;

    static_assert(std::atomic<bool>::is_always_lock_free, "atomic<bool> must be lock-free for signal safety");

    void drainCallbacks();
    void fastHeapSiftUpLocked(std::size_t idx) noexcept;
    void fastHeapSiftDownLocked(std::size_t idx) noexcept;
    void fastHeapRemoveLocked(std::size_t idx) noexcept;

public:
    explicit IoContext(IoEngine engine = IoEngine::Auto);
    ~IoContext();

    IoContext(const IoContext&) = delete;
    IoContext& operator=(const IoContext&) = delete;

    bool valid() const noexcept;
    const char* engineName() const noexcept;
#ifdef _WIN32
    bool attach(HANDLE handle) const noexcept;
#else
    void watchRead(int fd, std::coroutine_handle<> h);
    void watchWrite(int fd, std::coroutine_handle<> h);
    std::coroutine_handle<> takeReadWaiter(int fd);
    std::coroutine_handle<> takeWriteWaiter(int fd);
    void cancelFd(int fd);
    void removeFd(int fd);
#endif

    void post(std::coroutine_handle<> h) noexcept;
    void postCallback(std::function<void()> cb);
    TimerHandle addTimer(std::chrono::milliseconds delay, std::function<void()> cb);
    void armIoTimer(IoTimerNode& node, std::chrono::milliseconds delay, void (*cb)(void*) noexcept, void* user);
    void cancelIoTimer(IoTimerNode& node) noexcept;

    void setGracefulStopHandler(std::function<void()> cb) { mGracefulStopHandler = std::move(cb); }
    // Async-signal-safe on POSIX (lock-free atomic + eventfd write)
    void requestGracefulStop() noexcept;

    void run();
    void stop() noexcept;
    bool isRunning() const noexcept { return mRunning.load(std::memory_order_acquire); }
    bool isOnIoThread() const noexcept;
    bool isStopping() const noexcept { return mStopRequested.load(std::memory_order_acquire); }

private:
    uint32_t processTimersAndNextTimeoutMs();
};

// Offload blocking/CPU work onto ThreadPool and resume coroutine back on IoContext.
template <typename Fn>
auto offload(ThreadPool& pool, IoContext& io, Fn&& fn) {
    using Ret = std::invoke_result_t<Fn>;

    struct OffloadAwaiter {
        ThreadPool& pool;
        IoContext& io;
        std::decay_t<Fn> fn;
        std::exception_ptr ex;
        std::conditional_t<std::is_void_v<Ret>, int, std::optional<Ret>> result;

        bool await_ready() const noexcept { return false; }

        void await_suspend(std::coroutine_handle<> h) {
            bool queued = pool.post([this, h]() {
                try {
                    if constexpr (std::is_void_v<Ret>) {
                        fn();
                    } else {
                        result.emplace(fn());
                    }
                } catch (...) {
                    ex = std::current_exception();
                }
                io.post(h);
            });
            if (!queued) {
                ex = std::make_exception_ptr(std::runtime_error("ThreadPool is shutting down"));
                io.post(h);
            }
        }

        Ret await_resume() {
            if (ex) std::rethrow_exception(ex);
            if constexpr (!std::is_void_v<Ret>) {
                if (!result) throw std::logic_error("offload completed without result");
                return std::move(*result);
            }
        }
    };

    return OffloadAwaiter{pool, io, std::forward<Fn>(fn), nullptr, {}};
}

} // namespace xaline::runtime
