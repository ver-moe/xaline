#include "runtime/IoContext.h"

#include <algorithm>
#include <array>
#include <cstring>

#ifdef _WIN32
extern "C" unsigned long __stdcall RtlNtStatusToDosError(long Status);
#else
#include <cerrno>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#if defined(__linux__) && __has_include(<linux/io_uring.h>)
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#if defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter) && \
    defined(IORING_ENTER_EXT_ARG) && defined(IORING_FEAT_EXT_ARG)
#define XALINE_HAS_IO_URING 1
#endif
#endif
#endif

namespace xaline::runtime {

namespace {
thread_local IoContext* tCurrentIo = nullptr;

struct CurrentIoGuard {
    IoContext* prev;
    explicit CurrentIoGuard(IoContext* cur) noexcept : prev(tCurrentIo) { tCurrentIo = cur; }
    ~CurrentIoGuard() noexcept { tCurrentIo = prev; }
};

#ifndef _WIN32
constexpr uint64_t kUringTagWake = 1ULL;
constexpr uint64_t kUringTagCancel = 2ULL;

inline uint32_t nextGen(uint32_t& g) noexcept {
    ++g;
    if (g == 0) g = 1;
    return g;
}

inline uint64_t makeUringPollTag(int fd, bool isWrite, uint32_t gen) noexcept {
    return (static_cast<uint64_t>(gen) << 32) |
           (static_cast<uint64_t>(static_cast<uint32_t>(fd) & 0x7FFFFFFFu) << 1) |
           (isWrite ? 1ULL : 0ULL);
}
#endif
} // namespace

IoContext::IoContext(IoEngine engine) {
    mFastHeap.reserve(64);
#ifdef _WIN32
    (void)engine;
    mIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);
#else
    mWakeFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (mWakeFd < 0) return;

    if (engine != IoEngine::Epoll && initIoUring()) {
        mUseIoUring = true;
        return;
    }

    mEpollFd = epoll_create1(EPOLL_CLOEXEC);
    if (mEpollFd >= 0) {
        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = mWakeFd;
        epoll_ctl(mEpollFd, EPOLL_CTL_ADD, mWakeFd, &ev);
    }
#endif
}

IoContext::~IoContext() {
#ifdef _WIN32
    if (mIocp) {
        CloseHandle(mIocp);
        mIocp = nullptr;
    }
#else
    if (mUseIoUring) {
        destroyIoUring();
        mUseIoUring = false;
    }
    if (mWakeFd >= 0) {
        ::close(mWakeFd);
        mWakeFd = -1;
    }
    if (mEpollFd >= 0) {
        ::close(mEpollFd);
        mEpollFd = -1;
    }
#endif
}

bool IoContext::valid() const noexcept {
#ifdef _WIN32
    return mIocp != nullptr;
#else
    return mWakeFd >= 0 && (mUseIoUring || mEpollFd >= 0);
#endif
}

const char* IoContext::engineName() const noexcept {
#ifdef _WIN32
    return "IOCP";
#else
    return mUseIoUring ? "io_uring" : "epoll";
#endif
}

#ifdef _WIN32
bool IoContext::attach(HANDLE handle) const noexcept {
    if (!mIocp || !handle || handle == INVALID_HANDLE_VALUE) return false;
    return CreateIoCompletionPort(handle, mIocp, 0, 0) != nullptr;
}
#else
bool IoContext::initIoUring() noexcept {
#ifdef XALINE_HAS_IO_URING
    struct io_uring_params params{};
    long rfd = -1;
#ifdef IORING_SETUP_CQSIZE
    // Request larger CQ (1024) than SQ (256) so burst POLL_REMOVE completions never overflow CQ (-EBUSY)
    params.flags = IORING_SETUP_CQSIZE;
    params.cq_entries = 1024u;
    rfd = ::syscall(__NR_io_uring_setup, 256u, &params);
    if (rfd < 0) {
        std::memset(&params, 0, sizeof(params));
        rfd = ::syscall(__NR_io_uring_setup, 256u, &params);
    }
#else
    rfd = ::syscall(__NR_io_uring_setup, 256u, &params);
#endif
    if (rfd < 0) return false;
    if ((params.features & IORING_FEAT_EXT_ARG) == 0) {
        ::close(static_cast<int>(rfd));
        return false;
    }

    mUring.fd = static_cast<int>(rfd);
    mUring.sqEntries = params.sq_entries;
    mUring.sqRingSize = params.sq_off.array + params.sq_entries * sizeof(uint32_t);
    mUring.cqRingSize = params.cq_off.cqes + params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        if (mUring.cqRingSize > mUring.sqRingSize) mUring.sqRingSize = mUring.cqRingSize;
        mUring.cqRingSize = mUring.sqRingSize;
        mUring.singleMmap = true;
    }

    mUring.sqRingPtr = ::mmap(
        nullptr, mUring.sqRingSize, PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_POPULATE, mUring.fd, IORING_OFF_SQ_RING
    );
    if (mUring.sqRingPtr == MAP_FAILED) {
        mUring.sqRingPtr = nullptr;
        destroyIoUring();
        return false;
    }

    if (mUring.singleMmap) {
        mUring.cqRingPtr = mUring.sqRingPtr;
    } else {
        mUring.cqRingPtr = ::mmap(
            nullptr, mUring.cqRingSize, PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_POPULATE, mUring.fd, IORING_OFF_CQ_RING
        );
        if (mUring.cqRingPtr == MAP_FAILED) {
            mUring.cqRingPtr = nullptr;
            destroyIoUring();
            return false;
        }
    }

    mUring.sqesSize = params.sq_entries * sizeof(struct io_uring_sqe);
    mUring.sqesPtr = ::mmap(
        nullptr, mUring.sqesSize, PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_POPULATE, mUring.fd, IORING_OFF_SQES
    );
    if (mUring.sqesPtr == MAP_FAILED) {
        mUring.sqesPtr = nullptr;
        destroyIoUring();
        return false;
    }

    auto* sqBase = static_cast<uint8_t*>(mUring.sqRingPtr);
    auto* cqBase = static_cast<uint8_t*>(mUring.cqRingPtr);
    mUring.sqHead = reinterpret_cast<uint32_t*>(sqBase + params.sq_off.head);
    mUring.sqTail = reinterpret_cast<uint32_t*>(sqBase + params.sq_off.tail);
    mUring.sqMask = reinterpret_cast<uint32_t*>(sqBase + params.sq_off.ring_mask);
    mUring.sqArray = reinterpret_cast<uint32_t*>(sqBase + params.sq_off.array);
    mUring.cqHead = reinterpret_cast<uint32_t*>(cqBase + params.cq_off.head);
    mUring.cqTail = reinterpret_cast<uint32_t*>(cqBase + params.cq_off.tail);
    mUring.cqMask = reinterpret_cast<uint32_t*>(cqBase + params.cq_off.ring_mask);
    mUring.cqesPtr = cqBase + params.cq_off.cqes;

    // Probe io_uring_enter with IORING_ENTER_EXT_ARG once so restricted kernels/seccomp fall back to epoll cleanly
    struct __kernel_timespec probeTs{};
    struct io_uring_getevents_arg probeArg{};
    probeArg.ts = reinterpret_cast<uint64_t>(&probeTs);
    long probeRc = ::syscall(
        __NR_io_uring_enter, mUring.fd, 0u, 0u,
        IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &probeArg, sizeof(probeArg)
    );
    if (probeRc < 0 && errno != ETIME && errno != EINTR) {
        destroyIoUring();
        return false;
    }
    return true;
#else
    return false;
#endif
}

void IoContext::destroyIoUring() noexcept {
#ifdef XALINE_HAS_IO_URING
    if (mUring.sqesPtr) {
        ::munmap(mUring.sqesPtr, mUring.sqesSize);
        mUring.sqesPtr = nullptr;
    }
    if (mUring.cqRingPtr && !mUring.singleMmap) {
        ::munmap(mUring.cqRingPtr, mUring.cqRingSize);
    }
    mUring.cqRingPtr = nullptr;
    if (mUring.sqRingPtr) {
        ::munmap(mUring.sqRingPtr, mUring.sqRingSize);
        mUring.sqRingPtr = nullptr;
    }
    if (mUring.fd >= 0) {
        ::close(mUring.fd);
        mUring.fd = -1;
    }
    mUring.wakeArmed = false;
    mUring.pendingSqes.clear();
#endif
}

bool IoContext::uringPushSqeLocked(const PendingUringSqe& req) noexcept {
#ifdef XALINE_HAS_IO_URING
    if (mUring.fd < 0) return false;
    uint32_t tail = *mUring.sqTail;
    uint32_t head = __atomic_load_n(mUring.sqHead, __ATOMIC_ACQUIRE);
    if (tail - head >= mUring.sqEntries) {
        return false;
    }
    uint32_t idx = tail & *mUring.sqMask;
    auto* sqe = static_cast<struct io_uring_sqe*>(mUring.sqesPtr) + idx;
    std::memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = req.opcode;
    if (req.opcode == IORING_OP_POLL_ADD) {
        sqe->fd = req.fd;
        sqe->poll_events = static_cast<uint16_t>(req.events);
        sqe->user_data = req.userData;
    } else {
        sqe->addr = req.userData;
        sqe->user_data = kUringTagCancel;
    }
    mUring.sqArray[idx] = idx;
    __atomic_store_n(mUring.sqTail, tail + 1u, __ATOMIC_RELEASE);
    return true;
#else
    (void)req;
    return false;
#endif
}

void IoContext::uringDrainPendingLocked() noexcept {
#ifdef XALINE_HAS_IO_URING
    while (!mUring.pendingSqes.empty()) {
        if (!uringPushSqeLocked(mUring.pendingSqes.front())) break;
        mUring.pendingSqes.pop_front();
    }
#endif
}

void IoContext::uringQueuePollAdd(int fd, uint32_t events, uint64_t userData) {
#ifdef XALINE_HAS_IO_URING
    PendingUringSqe req{};
    req.opcode = IORING_OP_POLL_ADD;
    req.fd = fd;
    req.events = events;
    req.userData = userData;
    bool needWake = false;
    {
        std::lock_guard lock(mUring.sqMutex);
        if (mUring.fd < 0) return;
        // Single-writer SQ submission: only push directly to SQ ring on the I/O thread when overflow queue is empty.
        // Never invoke io_uring_enter outside runIoUring(), and never silently drop SQEs when the ring is full!
        if (tCurrentIo == this && mUring.pendingSqes.empty() && uringPushSqeLocked(req)) {
            return;
        }
        mUring.pendingSqes.push_back(req);
        needWake = (tCurrentIo != this);
    }
    if (needWake) wakeLoop();
#else
    (void)fd;
    (void)events;
    (void)userData;
#endif
}

void IoContext::uringQueuePollRemove(uint64_t targetUserData) {
#ifdef XALINE_HAS_IO_URING
    PendingUringSqe req{};
    req.opcode = IORING_OP_POLL_REMOVE;
    req.userData = targetUserData;
    bool needWake = false;
    {
        std::lock_guard lock(mUring.sqMutex);
        if (mUring.fd < 0) return;
        if (tCurrentIo == this && mUring.pendingSqes.empty() && uringPushSqeLocked(req)) {
            return;
        }
        mUring.pendingSqes.push_back(req);
        needWake = (tCurrentIo != this);
    }
    if (needWake) wakeLoop();
#else
    (void)targetUserData;
#endif
}

void IoContext::wakeLoop() noexcept {
    if (mWakeFd >= 0) {
        uint64_t one = 1;
        ssize_t ignored = ::write(mWakeFd, &one, sizeof(one));
        (void)ignored;
    }
}

void IoContext::ensureRegisteredLocked(int fd, FdWatch& w) noexcept {
    if (mUseIoUring || w.registered || mEpollFd < 0 || fd < 0) return;
    epoll_event ev{};
    ev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
    ev.data.fd = fd;
    if (epoll_ctl(mEpollFd, EPOLL_CTL_ADD, fd, &ev) == 0) {
        w.registered = true;
    }
}

IoContext::FdWatch& IoContext::getWatchLocked(int fd) {
    auto idx = static_cast<std::size_t>(fd);
    if (idx >= mWatches.size()) {
        mWatches.resize(idx + 64);
    }
    return mWatches[idx];
}

void IoContext::watchRead(int fd, std::coroutine_handle<> h) {
    if (fd < 0) return;
    uint64_t uringTag = 0;
    {
        std::lock_guard lock(mWatchMutex);
        auto& w = getWatchLocked(fd);
        w.readWaiter = h;
        if (mUseIoUring) {
            uringTag = makeUringPollTag(fd, false, nextGen(w.readGen));
        } else {
            ensureRegisteredLocked(fd, w);
        }
    }
    if (mUseIoUring) {
        uint32_t pollMask = POLLIN | POLLERR | POLLHUP;
#ifdef POLLRDHUP
        pollMask |= POLLRDHUP;
#endif
        uringQueuePollAdd(fd, pollMask, uringTag);
    }
}

void IoContext::watchWrite(int fd, std::coroutine_handle<> h) {
    if (fd < 0) return;
    uint64_t uringTag = 0;
    {
        std::lock_guard lock(mWatchMutex);
        auto& w = getWatchLocked(fd);
        w.writeWaiter = h;
        if (mUseIoUring) {
            uringTag = makeUringPollTag(fd, true, nextGen(w.writeGen));
        } else {
            ensureRegisteredLocked(fd, w);
        }
    }
    if (mUseIoUring) {
        uringQueuePollAdd(fd, POLLOUT | POLLERR | POLLHUP, uringTag);
    }
}

std::coroutine_handle<> IoContext::takeReadWaiter(int fd) {
    if (fd < 0) return {};
    std::coroutine_handle<> h{};
    uint64_t cancelTag = 0;
    {
        std::lock_guard lock(mWatchMutex);
        auto idx = static_cast<std::size_t>(fd);
        if (idx >= mWatches.size()) return {};
        auto& w = mWatches[idx];
        h = w.readWaiter;
        w.readWaiter = {};
        if (mUseIoUring && h && w.readGen != 0) {
            cancelTag = makeUringPollTag(fd, false, w.readGen);
            nextGen(w.readGen);
        }
    }
    if (cancelTag != 0) uringQueuePollRemove(cancelTag);
    return h;
}

std::coroutine_handle<> IoContext::takeWriteWaiter(int fd) {
    if (fd < 0) return {};
    std::coroutine_handle<> h{};
    uint64_t cancelTag = 0;
    {
        std::lock_guard lock(mWatchMutex);
        auto idx = static_cast<std::size_t>(fd);
        if (idx >= mWatches.size()) return {};
        auto& w = mWatches[idx];
        h = w.writeWaiter;
        w.writeWaiter = {};
        if (mUseIoUring && h && w.writeGen != 0) {
            cancelTag = makeUringPollTag(fd, true, w.writeGen);
            nextGen(w.writeGen);
        }
    }
    if (cancelTag != 0) uringQueuePollRemove(cancelTag);
    return h;
}

void IoContext::cancelFd(int fd) {
    if (fd < 0) return;
    std::coroutine_handle<> rh{};
    std::coroutine_handle<> wh{};
    uint64_t cancelRead = 0;
    uint64_t cancelWrite = 0;
    {
        std::lock_guard lock(mWatchMutex);
        auto idx = static_cast<std::size_t>(fd);
        if (idx < mWatches.size()) {
            auto& w = mWatches[idx];
            rh = w.readWaiter;
            wh = w.writeWaiter;
            w.readWaiter = {};
            w.writeWaiter = {};
            if (mUseIoUring) {
                if (rh && w.readGen != 0) {
                    cancelRead = makeUringPollTag(fd, false, w.readGen);
                    nextGen(w.readGen);
                }
                if (wh && w.writeGen != 0) {
                    cancelWrite = makeUringPollTag(fd, true, w.writeGen);
                    nextGen(w.writeGen);
                }
            }
        }
    }
    if (cancelRead != 0) uringQueuePollRemove(cancelRead);
    if (cancelWrite != 0) uringQueuePollRemove(cancelWrite);
    if (rh) post(rh);
    if (wh && wh != rh) post(wh);
}

void IoContext::removeFd(int fd) {
    if (fd < 0) return;
    uint64_t cancelRead = 0;
    uint64_t cancelWrite = 0;
    {
        std::lock_guard lock(mWatchMutex);
        auto idx = static_cast<std::size_t>(fd);
        if (idx < mWatches.size()) {
            auto& w = mWatches[idx];
            if (mUseIoUring) {
                if (w.readWaiter && w.readGen != 0) cancelRead = makeUringPollTag(fd, false, w.readGen);
                if (w.writeWaiter && w.writeGen != 0) cancelWrite = makeUringPollTag(fd, true, w.writeGen);
                w.readWaiter = {};
                w.writeWaiter = {};
                nextGen(w.readGen);
                nextGen(w.writeGen);
            } else {
                if (w.registered && mEpollFd >= 0) {
                    epoll_ctl(mEpollFd, EPOLL_CTL_DEL, fd, nullptr);
                }
                w = FdWatch{};
            }
        }
    }
    if (cancelRead != 0) uringQueuePollRemove(cancelRead);
    if (cancelWrite != 0) uringQueuePollRemove(cancelWrite);
}
#endif

void IoContext::post(std::coroutine_handle<> h) noexcept {
    if (!h) return;
#ifdef _WIN32
    if (mIocp) {
        PostQueuedCompletionStatus(
            mIocp, 0, kKeyResumeCoro, reinterpret_cast<LPOVERLAPPED>(h.address())
        );
    }
#else
    {
        std::lock_guard lock(mPostMutex);
        mPosted.push_back(h);
    }
    if (tCurrentIo != this) {
        wakeLoop();
    }
#endif
}

void IoContext::postCallback(std::function<void()> cb) {
    if (!cb) return;
    {
        std::lock_guard lock(mCallbackMutex);
        mCallbacks.push_back(std::move(cb));
    }
    if (tCurrentIo != this) {
#ifdef _WIN32
        if (mIocp) PostQueuedCompletionStatus(mIocp, 0, kKeyRunCallbacks, nullptr);
#else
        wakeLoop();
#endif
    }
}

void IoContext::drainCallbacks() {
    std::vector<std::function<void()>> cbs;
    {
        std::lock_guard lock(mCallbackMutex);
        if (mCallbacks.empty()) return;
        cbs.swap(mCallbacks);
    }
    for (auto& cb : cbs) {
        if (cb) cb();
    }
}

bool IoContext::isOnIoThread() const noexcept {
    return tCurrentIo == this;
}

void IoContext::requestGracefulStop() noexcept {
    if (!mGracefulStopRequested.exchange(true, std::memory_order_acq_rel)) {
#ifdef _WIN32
        if (mIocp) PostQueuedCompletionStatus(mIocp, 0, kKeyGracefulStop, nullptr);
#else
        wakeLoop();
#endif
    }
}

void IoContext::fastHeapSiftUpLocked(std::size_t idx) noexcept {
    IoTimerNode* node = mFastHeap[idx];
    while (idx > 0) {
        std::size_t parent = (idx - 1) >> 1;
        if (mFastHeap[parent]->deadline <= node->deadline) break;
        mFastHeap[idx] = mFastHeap[parent];
        mFastHeap[idx]->heapIndex = idx;
        idx = parent;
    }
    mFastHeap[idx] = node;
    node->heapIndex = idx;
}

void IoContext::fastHeapSiftDownLocked(std::size_t idx) noexcept {
    const std::size_t n = mFastHeap.size();
    IoTimerNode* node = mFastHeap[idx];
    while (true) {
        std::size_t left = (idx << 1) + 1;
        if (left >= n) break;
        std::size_t smallest = left;
        std::size_t right = left + 1;
        if (right < n && mFastHeap[right]->deadline < mFastHeap[left]->deadline) {
            smallest = right;
        }
        if (node->deadline <= mFastHeap[smallest]->deadline) break;
        mFastHeap[idx] = mFastHeap[smallest];
        mFastHeap[idx]->heapIndex = idx;
        idx = smallest;
    }
    mFastHeap[idx] = node;
    node->heapIndex = idx;
}

void IoContext::fastHeapRemoveLocked(std::size_t idx) noexcept {
    const std::size_t last = mFastHeap.size() - 1;
    IoTimerNode* removed = mFastHeap[idx];
    removed->heapIndex = IoTimerNode::kNotInHeap;
    if (idx == last) {
        mFastHeap.pop_back();
        return;
    }
    IoTimerNode* moved = mFastHeap[last];
    mFastHeap.pop_back();
    mFastHeap[idx] = moved;
    moved->heapIndex = idx;
    if (idx > 0 && moved->deadline < mFastHeap[(idx - 1) >> 1]->deadline) {
        fastHeapSiftUpLocked(idx);
    } else {
        fastHeapSiftDownLocked(idx);
    }
}

void IoContext::armIoTimer(
    IoTimerNode& node,
    std::chrono::milliseconds delay,
    void (*cb)(void*) noexcept,
    void* user
) {
    auto deadline = Clock::now() + delay;
    bool needWake = false;
    {
        std::lock_guard lock(mTimerMutex);
        if (node.heapIndex != IoTimerNode::kNotInHeap) {
            fastHeapRemoveLocked(node.heapIndex);
        }
        node.deadline = deadline;
        node.callback = cb;
        node.user = user;
        needWake = (mFastHeap.empty() || deadline < mFastHeap.front()->deadline) &&
                   (mTimers.empty() || deadline < mTimers.top()->deadline);
        std::size_t idx = mFastHeap.size();
        mFastHeap.push_back(&node);
        node.heapIndex = idx;
        fastHeapSiftUpLocked(idx);
    }
    if (needWake && tCurrentIo != this) {
#ifdef _WIN32
        if (mIocp) PostQueuedCompletionStatus(mIocp, 0, kKeyWakeTimer, nullptr);
#else
        wakeLoop();
#endif
    }
}

void IoContext::cancelIoTimer(IoTimerNode& node) noexcept {
    std::unique_lock lock(mTimerMutex);
    if (node.heapIndex != IoTimerNode::kNotInHeap) {
        fastHeapRemoveLocked(node.heapIndex);
        return;
    }
    // Wait for an in-flight callback of this node on the I/O thread when cancelled cross-thread
    if (mFiringTimer == &node && tCurrentIo != this) {
        mTimerDoneCv.wait(lock, [this, &node] { return mFiringTimer != &node; });
    }
}

TimerHandle IoContext::addTimer(std::chrono::milliseconds delay, std::function<void()> cb) {
    auto state = std::make_shared<TimerHandle::State>();
    state->deadline = Clock::now() + delay;
    state->callback = std::move(cb);

    bool needWake = false;
    {
        std::lock_guard lock(mTimerMutex);
        while (!mTimers.empty() && mTimers.top()->cancelled.load(std::memory_order_acquire)) {
            mTimers.pop();
        }
        if (mTimers.size() > 4096) {
            std::vector<std::shared_ptr<TimerHandle::State>> live;
            live.reserve(256);
            while (!mTimers.empty()) {
                auto t = mTimers.top();
                mTimers.pop();
                if (!t->cancelled.load(std::memory_order_acquire)) {
                    live.push_back(std::move(t));
                }
            }
            for (auto& t : live) mTimers.push(std::move(t));
        }
        needWake = (mTimers.empty() || state->deadline < mTimers.top()->deadline) &&
                   (mFastHeap.empty() || state->deadline < mFastHeap.front()->deadline);
        mTimers.push(state);
    }

    if (needWake && tCurrentIo != this) {
#ifdef _WIN32
        if (mIocp) PostQueuedCompletionStatus(mIocp, 0, kKeyWakeTimer, nullptr);
#else
        wakeLoop();
#endif
    }
    return TimerHandle{std::move(state)};
}

void IoContext::stop() noexcept {
    bool wasStopping = mStopRequested.exchange(true, std::memory_order_acq_rel);
    if (!wasStopping) {
#ifdef _WIN32
        if (mIocp) PostQueuedCompletionStatus(mIocp, 0, kKeyStop, nullptr);
#else
        wakeLoop();
#endif
    }
}

uint32_t IoContext::processTimersAndNextTimeoutMs() {
    bool anyFired = false;
    std::unique_lock lock(mTimerMutex);

    // Purge cancelled legacy timers first so truly idle loops sleep ticklessly (0 Hz)
    while (!mTimers.empty() && mTimers.top()->cancelled.load(std::memory_order_acquire)) {
        mTimers.pop();
    }
    if (mFastHeap.empty() && mTimers.empty()) {
        return kInfiniteTimeout;
    }

    auto now = Clock::now();
    // 1. Fire expired intrusive socket/idle timers one-by-one
    while (!mFastHeap.empty() && mFastHeap.front()->deadline <= now) {
        IoTimerNode* top = mFastHeap.front();
        auto cb = top->callback;
        void* user = top->user;
        fastHeapRemoveLocked(0);
        mFiringTimer = top;
        anyFired = true;
        if (cb) {
            lock.unlock();
            cb(user);
            lock.lock();
        }
        mFiringTimer = nullptr;
        mTimerDoneCv.notify_all();
    }

    // 2. Collect expired legacy timers
    std::vector<std::shared_ptr<TimerHandle::State>> expired;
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

    if (!expired.empty()) {
        anyFired = true;
        lock.unlock();
        for (auto& t : expired) {
            if (!t->cancelled.exchange(true, std::memory_order_acq_rel) && t->callback) {
                t->callback();
            }
        }
        return 0;
    }

    if (anyFired) {
        return 0;
    }

    bool hasNext = false;
    Clock::time_point earliest{};
    if (!mFastHeap.empty()) {
        earliest = mFastHeap.front()->deadline;
        hasNext = true;
    }
    if (!mTimers.empty()) {
        if (!hasNext || mTimers.top()->deadline < earliest) {
            earliest = mTimers.top()->deadline;
            hasNext = true;
        }
    }
    if (!hasNext) {
        return kInfiniteTimeout;
    }
    auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(earliest - now).count();
    return (diff < 1) ? 1u : static_cast<uint32_t>(std::min<int64_t>(diff, 60000));
}

#ifndef _WIN32
void IoContext::runIoUring() {
#ifdef XALINE_HAS_IO_URING
    std::vector<std::coroutine_handle<>> batch;
    batch.reserve(64);
    std::vector<std::coroutine_handle<>> readyCoros;
    readyCoros.reserve(64);

    while (!mStopRequested.load(std::memory_order_acquire)) {
        if (mGracefulStopRequested.exchange(false, std::memory_order_acq_rel)) {
            if (mGracefulStopHandler) mGracefulStopHandler();
            else stop();
            if (mStopRequested.load(std::memory_order_acquire)) break;
        }

        // 1. Drain posted callbacks and coroutine resumes
        drainCallbacks();
        if (mStopRequested.load(std::memory_order_acquire)) break;

        batch.clear();
        {
            std::lock_guard lock(mPostMutex);
            batch.swap(mPosted);
        }
        for (auto h : batch) {
            if (h) h.resume();
        }
        if (mStopRequested.load(std::memory_order_acquire)) break;

        // 2. Process expired timers and compute next timeout (kInfiniteTimeout when idle -> 0 Hz)
        uint32_t timerTimeoutMs = processTimersAndNextTimeoutMs();
        if (mStopRequested.load(std::memory_order_acquire)) break;

        bool hasMorePosted = false;
        {
            std::lock_guard lock(mPostMutex);
            hasMorePosted = !mPosted.empty();
        }
        if (!hasMorePosted) {
            std::lock_guard lock(mCallbackMutex);
            hasMorePosted = !mCallbacks.empty();
        }

        // 3. Ensure eventfd wake poll is armed
        if (!mUring.wakeArmed) {
            mUring.wakeArmed = true;
            uringQueuePollAdd(mWakeFd, POLLIN, kUringTagWake);
        }

        // 4. Drain userspace overflow SQEs into SQ ring, batch-submit and wait for CQEs in ONE syscall
        uint32_t toSubmit = 0;
        bool hasPendingOverflow = false;
        {
            std::lock_guard lock(mUring.sqMutex);
            uringDrainPendingLocked();
            uint32_t tail = *mUring.sqTail;
            uint32_t head = __atomic_load_n(mUring.sqHead, __ATOMIC_ACQUIRE);
            toSubmit = tail - head;
            hasPendingOverflow = !mUring.pendingSqes.empty();
        }

        uint32_t timeoutMs = (hasMorePosted || hasPendingOverflow) ? 0u : timerTimeoutMs;

        long enterRc = 0;
        if (timeoutMs == 0u) {
            enterRc = ::syscall(
                __NR_io_uring_enter, mUring.fd, toSubmit, 0u,
                IORING_ENTER_GETEVENTS, nullptr, 0u
            );
        } else if (timeoutMs == kInfiniteTimeout) {
            enterRc = ::syscall(
                __NR_io_uring_enter, mUring.fd, toSubmit, 1u,
                IORING_ENTER_GETEVENTS, nullptr, 0u
            );
        } else {
            struct __kernel_timespec kts{};
            kts.tv_sec = static_cast<long long>(timeoutMs / 1000u);
            kts.tv_nsec = static_cast<long long>((timeoutMs % 1000u) * 1000000ULL);
            struct io_uring_getevents_arg extArg{};
            extArg.ts = reinterpret_cast<uint64_t>(&kts);
            enterRc = ::syscall(
                __NR_io_uring_enter, mUring.fd, toSubmit, 1u,
                IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &extArg, sizeof(extArg)
            );
        }

        if (enterRc < 0) {
            int err = errno;
            // EBUSY indicates CQ overflow pressure; always reap CQEs below instead of exiting the event loop!
            if (err != EINTR && err != ETIME && err != EAGAIN && err != EBUSY) {
                break;
            }
        }

        // 5. Reap all completed CQEs from shared ring without any syscalls
        readyCoros.clear();
        uint32_t cqHead = *mUring.cqHead;
        uint32_t cqTail = __atomic_load_n(mUring.cqTail, __ATOMIC_ACQUIRE);
        auto* cqes = static_cast<struct io_uring_cqe*>(mUring.cqesPtr);
        const uint32_t mask = *mUring.cqMask;

        while (cqHead != cqTail) {
            const struct io_uring_cqe& cqe = cqes[cqHead & mask];
            uint64_t ud = cqe.user_data;
            ++cqHead;

            if (ud == kUringTagCancel) continue;
            if (ud == kUringTagWake) {
                uint64_t val = 0;
                ssize_t ignored = ::read(mWakeFd, &val, sizeof(val));
                (void)ignored;
                mUring.wakeArmed = false;
                continue;
            }

            bool isWrite = (ud & 1ULL) != 0;
            int fd = static_cast<int>((ud >> 1) & 0x7FFFFFFFu);
            uint32_t gen = static_cast<uint32_t>(ud >> 32);

            std::coroutine_handle<> h{};
            if (fd >= 0) {
                std::lock_guard lock(mWatchMutex);
                auto idx = static_cast<std::size_t>(fd);
                if (idx < mWatches.size()) {
                    auto& w = mWatches[idx];
                    if (isWrite) {
                        if (w.writeGen == gen && w.writeWaiter) {
                            h = w.writeWaiter;
                            w.writeWaiter = {};
                        }
                    } else {
                        if (w.readGen == gen && w.readWaiter) {
                            h = w.readWaiter;
                            w.readWaiter = {};
                        }
                    }
                }
            }
            if (h) readyCoros.push_back(h);
        }
        __atomic_store_n(mUring.cqHead, cqHead, __ATOMIC_RELEASE);

        for (auto h : readyCoros) {
            h.resume();
        }
    }
#endif
}
#endif

void IoContext::run() {
    struct RunStateGuard {
        IoContext* self;
        CurrentIoGuard current;
        explicit RunStateGuard(IoContext* s) noexcept : self(s), current(s) {
            self->mRunning.store(true, std::memory_order_release);
        }
        ~RunStateGuard() noexcept {
            self->mRunning.store(false, std::memory_order_release);
        }
    } runGuard(this);
#ifdef _WIN32
    if (!mIocp) return;

    std::array<OVERLAPPED_ENTRY, 64> entries{};

    while (!mStopRequested.load(std::memory_order_acquire)) {
        if (mGracefulStopRequested.exchange(false, std::memory_order_acq_rel)) {
            if (mGracefulStopHandler) mGracefulStopHandler();
            else stop();
            if (mStopRequested.load(std::memory_order_acquire)) break;
        }
        drainCallbacks();
        if (mStopRequested.load(std::memory_order_acquire)) break;

        uint32_t nextMs = processTimersAndNextTimeoutMs();
        if (mStopRequested.load(std::memory_order_acquire)) break;

        bool hasMoreCallbacks = false;
        {
            std::lock_guard lock(mCallbackMutex);
            hasMoreCallbacks = !mCallbacks.empty();
        }
        DWORD timeoutMs = hasMoreCallbacks
            ? 0u
            : ((nextMs == kInfiniteTimeout) ? INFINITE : static_cast<DWORD>(nextMs));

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
                if (e.lpCompletionKey == kKeyGracefulStop) {
                    if (mGracefulStopRequested.exchange(false, std::memory_order_acq_rel)) {
                        if (mGracefulStopHandler) mGracefulStopHandler();
                        else stop();
                    }
                    continue;
                }
                if (e.lpCompletionKey == kKeyRunCallbacks) {
                    drainCallbacks();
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
                    long ntStatus = static_cast<long>(e.Internal);
                    op->errorCode = (ntStatus >= 0) ? ERROR_SUCCESS : RtlNtStatusToDosError(ntStatus);
                    auto cont = op->continuation;
                    op->continuation = {};
                    if (cont) cont.resume();
                }
            }
        } else {
            DWORD err = GetLastError();
            if (err != WAIT_TIMEOUT) {
                break;
            }
        }
    }
#else
    if (mWakeFd < 0) return;
    if (mUseIoUring) {
        runIoUring();
        return;
    }
    if (mEpollFd < 0) return;

    std::array<epoll_event, 64> events{};
    std::vector<std::coroutine_handle<>> batch;
    batch.reserve(64);

    while (!mStopRequested.load(std::memory_order_acquire)) {
        if (mGracefulStopRequested.exchange(false, std::memory_order_acq_rel)) {
            if (mGracefulStopHandler) mGracefulStopHandler();
            else stop();
            if (mStopRequested.load(std::memory_order_acquire)) break;
        }

        // 1. Drain posted callbacks and coroutine resumes
        drainCallbacks();
        if (mStopRequested.load(std::memory_order_acquire)) break;

        batch.clear();
        {
            std::lock_guard lock(mPostMutex);
            batch.swap(mPosted);
        }
        for (auto h : batch) {
            if (h) h.resume();
        }
        if (mStopRequested.load(std::memory_order_acquire)) break;

        // 2. Process expired timers and compute next timeout (-1 = 0-Hz tickless sleep when idle!)
        uint32_t timerTimeoutMs = processTimersAndNextTimeoutMs();
        if (mStopRequested.load(std::memory_order_acquire)) break;

        bool hasMorePosted = false;
        {
            std::lock_guard lock(mPostMutex);
            hasMorePosted = !mPosted.empty();
        }
        if (!hasMorePosted) {
            std::lock_guard lock(mCallbackMutex);
            hasMorePosted = !mCallbacks.empty();
        }
        int timeoutMs = hasMorePosted
            ? 0
            : ((timerTimeoutMs == kInfiniteTimeout) ? -1 : static_cast<int>(timerTimeoutMs));

        int n = epoll_wait(mEpollFd, events.data(), static_cast<int>(events.size()), timeoutMs);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (int i = 0; i < n; ++i) {
            int fd = events[static_cast<std::size_t>(i)].data.fd;
            uint32_t evMask = events[static_cast<std::size_t>(i)].events;

            if (fd == mWakeFd) {
                uint64_t val = 0;
                ssize_t ignored = ::read(mWakeFd, &val, sizeof(val));
                (void)ignored;
                continue;
            }

            std::coroutine_handle<> readH{};
            std::coroutine_handle<> writeH{};
            if (fd >= 0) {
                std::lock_guard lock(mWatchMutex);
                auto idx = static_cast<std::size_t>(fd);
                if (idx < mWatches.size()) {
                    bool errOrHup = (evMask & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0;
                    if ((evMask & EPOLLIN) || errOrHup) {
                        readH = mWatches[idx].readWaiter;
                        mWatches[idx].readWaiter = {};
                    }
                    if ((evMask & EPOLLOUT) || errOrHup) {
                        writeH = mWatches[idx].writeWaiter;
                        mWatches[idx].writeWaiter = {};
                    }
                }
            }

            if (readH) readH.resume();
            if (writeH && writeH != readH) writeH.resume();
        }
    }
#endif
}

} // namespace xaline::runtime
