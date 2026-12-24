#include "runtime/IoContext.h"

#include <algorithm>
#include <array>

#ifdef _WIN32
extern "C" unsigned long __stdcall RtlNtStatusToDosError(long Status);
#else
#include <cerrno>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#endif

namespace xaline::runtime {

namespace {
thread_local IoContext* tCurrentIo = nullptr;

struct CurrentIoGuard {
    IoContext* prev;
    explicit CurrentIoGuard(IoContext* cur) noexcept : prev(tCurrentIo) { tCurrentIo = cur; }
    ~CurrentIoGuard() noexcept { tCurrentIo = prev; }
};
} // namespace

IoContext::IoContext() {
    mFastHeap.reserve(64);
#ifdef _WIN32
    mIocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 0);
#else
    mEpollFd = epoll_create1(EPOLL_CLOEXEC);
    mWakeFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (mEpollFd >= 0 && mWakeFd >= 0) {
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
    return mEpollFd >= 0 && mWakeFd >= 0;
#endif
}

#ifdef _WIN32
bool IoContext::attach(HANDLE handle) const noexcept {
    if (!mIocp || !handle || handle == INVALID_HANDLE_VALUE) return false;
    return CreateIoCompletionPort(handle, mIocp, 0, 0) != nullptr;
}
#else
void IoContext::wakeLoop() noexcept {
    if (mWakeFd >= 0 && !mWakePending.exchange(true, std::memory_order_seq_cst)) {
        uint64_t one = 1;
        ssize_t ignored = ::write(mWakeFd, &one, sizeof(one));
        (void)ignored;
    }
}

void IoContext::ensureRegisteredLocked(int fd, FdWatch& w) noexcept {
    if (w.registered || mEpollFd < 0 || fd < 0) return;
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
    std::lock_guard lock(mWatchMutex);
    auto& w = getWatchLocked(fd);
    w.readWaiter = h;
    ensureRegisteredLocked(fd, w);
}

void IoContext::watchWrite(int fd, std::coroutine_handle<> h) {
    if (fd < 0) return;
    std::lock_guard lock(mWatchMutex);
    auto& w = getWatchLocked(fd);
    w.writeWaiter = h;
    ensureRegisteredLocked(fd, w);
}

std::coroutine_handle<> IoContext::takeReadWaiter(int fd) {
    if (fd < 0) return {};
    std::lock_guard lock(mWatchMutex);
    auto idx = static_cast<std::size_t>(fd);
    if (idx >= mWatches.size()) return {};
    auto h = mWatches[idx].readWaiter;
    mWatches[idx].readWaiter = {};
    return h;
}

std::coroutine_handle<> IoContext::takeWriteWaiter(int fd) {
    if (fd < 0) return {};
    std::lock_guard lock(mWatchMutex);
    auto idx = static_cast<std::size_t>(fd);
    if (idx >= mWatches.size()) return {};
    auto h = mWatches[idx].writeWaiter;
    mWatches[idx].writeWaiter = {};
    return h;
}

void IoContext::cancelFd(int fd) {
    if (fd < 0) return;
    std::coroutine_handle<> rh{};
    std::coroutine_handle<> wh{};
    {
        std::lock_guard lock(mWatchMutex);
        auto idx = static_cast<std::size_t>(fd);
        if (idx < mWatches.size()) {
            rh = mWatches[idx].readWaiter;
            wh = mWatches[idx].writeWaiter;
            mWatches[idx].readWaiter = {};
            mWatches[idx].writeWaiter = {};
        }
    }
    if (rh) post(rh);
    if (wh && wh != rh) post(wh);
}

void IoContext::removeFd(int fd) {
    if (fd < 0) return;
    std::lock_guard lock(mWatchMutex);
    auto idx = static_cast<std::size_t>(fd);
    if (idx < mWatches.size()) {
        auto& w = mWatches[idx];
        if (w.registered && mEpollFd >= 0) {
            epoll_ctl(mEpollFd, EPOLL_CTL_DEL, fd, nullptr);
        }
        w = FdWatch{};
    }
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
    std::lock_guard lock(mTimerMutex);
    if (node.heapIndex != IoTimerNode::kNotInHeap) {
        fastHeapRemoveLocked(node.heapIndex);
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
    uint32_t nextMs = 250;
    std::unique_lock lock(mTimerMutex);
    if (mFastHeap.empty() && mTimers.empty()) {
        return 250;
    }

    auto now = Clock::now();
    // 1. Fire expired intrusive socket timers one-by-one (safe even if callback destroys/cancels others)
    while (!mFastHeap.empty() && mFastHeap.front()->deadline <= now) {
        IoTimerNode* top = mFastHeap.front();
        auto cb = top->callback;
        void* user = top->user;
        fastHeapRemoveLocked(0);
        anyFired = true;
        if (cb) {
            lock.unlock();
            cb(user);
            lock.lock();
        }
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
    if (hasNext) {
        auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(earliest - now).count();
        nextMs = (diff < 1) ? 1u : static_cast<uint32_t>(std::min<int64_t>(diff, 1000));
    }
    return nextMs;
}

void IoContext::run() {
    CurrentIoGuard guard(this);
#ifdef _WIN32
    if (!mIocp) return;

    std::array<OVERLAPPED_ENTRY, 64> entries{};

    while (!mStopRequested.load(std::memory_order_acquire)) {
        DWORD timeoutMs = processTimersAndNextTimeoutMs();
        if (mStopRequested.load(std::memory_order_acquire)) break;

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
                    long ntStatus = static_cast<long>(e.Internal);
                    op->errorCode = (ntStatus >= 0) ? ERROR_SUCCESS : RtlNtStatusToDosError(ntStatus);
                    auto cont = op->continuation;
                    op->continuation = {};
                    if (cont) cont.resume();
                }
            }
        }
    }
#else
    if (mEpollFd < 0 || mWakeFd < 0) return;

    std::array<epoll_event, 64> events{};
    std::vector<std::coroutine_handle<>> batch;
    batch.reserve(64);

    while (!mStopRequested.load(std::memory_order_acquire)) {
        // 1. Drain posted coroutine resumes
        batch.clear();
        {
            std::lock_guard lock(mPostMutex);
            batch.swap(mPosted);
        }
        for (auto h : batch) {
            if (h) h.resume();
        }
        if (mStopRequested.load(std::memory_order_acquire)) break;

        // 2. Process expired timers and compute next timeout in one lock
        uint32_t timerTimeoutMs = processTimersAndNextTimeoutMs();
        if (mStopRequested.load(std::memory_order_acquire)) break;

        bool hasMorePosted = false;
        {
            std::lock_guard lock(mPostMutex);
            hasMorePosted = !mPosted.empty();
        }
        int timeoutMs = hasMorePosted ? 0 : static_cast<int>(timerTimeoutMs);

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
                mWakePending.store(false, std::memory_order_seq_cst);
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
