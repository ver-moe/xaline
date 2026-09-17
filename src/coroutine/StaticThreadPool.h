#pragma once

#include <array>
#include <atomic>
#include <cassert>
#include <coroutine>
#include <cstddef>
#include <cstring>
#include <format>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "SpinUtil.h"

#if defined(_MSC_VER)
#    define NOINLINE __declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
#    define NOINLINE __attribute__((noinline))
#else
#    define NOINLINE
#endif

typedef struct _RTL_SRWLOCK RTL_SRWLOCK;
typedef RTL_SRWLOCK         SRWLOCK, *PSRWLOCK;

extern "C" {
__declspec(dllimport) void __stdcall WakeByAddressSingle(void *Address);
__declspec(dllimport) void __stdcall WakeByAddressAll(void *Address);
__declspec(dllimport) int __stdcall  WaitOnAddress(
     volatile void *Address, void *CompareAddress, unsigned long long AddressSize, unsigned long dwMilliseconds
 );
__declspec(dllimport) void __stdcall          AcquireSRWLockExclusive(PSRWLOCK SRWLock);
__declspec(dllimport) unsigned char __stdcall TryAcquireSRWLockExclusive(PSRWLOCK SRWLock);
__declspec(dllimport) void __stdcall          ReleaseSRWLockExclusive(PSRWLOCK SRWLock);
__declspec(dllimport) void *__stdcall         GetCurrentThread();
__declspec(dllimport) unsigned __int64 __stdcall
                           SetThreadAffinityMask(void *hThread, unsigned __int64 dwThreadAffinityMask);
__declspec(dllimport) long SetThreadDescription(void *hThread, const wchar_t *lpThreadDescription);
}

namespace mystd {

    class mutex {
    public:
        using native_handle_type = void *;

        constexpr mutex() noexcept : mLock(nullptr) {}

        ~mutex() = default;

        mutex(const mutex &) = delete;
        mutex &operator=(const mutex &) = delete;

        void lock() noexcept { AcquireSRWLockExclusive((PSRWLOCK)&mLock); }

        bool try_lock() noexcept { return TryAcquireSRWLockExclusive((PSRWLOCK)&mLock) != 0; }

        void unlock() noexcept { ReleaseSRWLockExclusive((PSRWLOCK)&mLock); }

        native_handle_type native_handle() noexcept { return &mLock; }

    private:
        void *mLock;
    };

} // namespace mystd

namespace xaline::coro {

    template <typename T>
    class WindowsFutexAtomic : protected std::atomic<T> {
        static_assert(
            sizeof(T) == 1 || sizeof(T) == 2 || sizeof(T) == 4 || sizeof(T) == 8,
            "WaitOnAddress only supports 1, 2, 4, or 8 byte types"
        );

        using Base = std::atomic<T>;

    public:
        explicit WindowsFutexAtomic(T init = T{}) noexcept : Base(init) {}

        using Base::load;
        using Base::store;
        using Base::exchange;
        // using Base::fetch_add;

        // 对应 MSVC: _Atomic_storage::wait
        void wait(T expected, std::memory_order order = std::memory_order_seq_cst) noexcept {
#if defined(_WIN32)
            if (Base::load(order) == expected) {
                // 对应 MSVC: _Atomic_wait_direct
                while (Base::load(std::memory_order_relaxed) == expected) {
                    WaitOnAddress(static_cast<volatile void *>(this), &expected, sizeof(T), 0xffffffff);
                }
            }
#else
            val_.wait(expected, order);
#endif
        }

        // 对应 MSVC: __std_atomic_notify_one_direct
        void notify_one() noexcept {
#if defined(_WIN32)
            WakeByAddressSingle(static_cast<void *>(this));
#else
            val_.notify_one();
#endif
        }

        // 对应 MSVC: __std_atomic_notify_all_direct
        void notify_all() noexcept {
#if defined(_WIN32)
            WakeByAddressAll(static_cast<void *>(this));
#else
            val_.notify_all();
#endif
        }
    };

    class alignas(64) SegmentedLaneBase {
    public:
        static constexpr size_t BLOCK_CAPACITY = (2 << 5) - 1;

        struct alignas(64) Block {
            std::coroutine_handle<> data[BLOCK_CAPACITY];
            Block                  *next{nullptr};
        };

    protected:
        alignas(64) mystd::mutex mMutex;

        Block *mHeadBlock{nullptr};
        Block *mTailBlock{nullptr};
        Block *mFreeTail{nullptr};

        size_t mHeadOffset{0};
        size_t mTailOffset{0};
        size_t mFreeBlockCount{0};

        alignas(64) std::coroutine_handle<> mRunNext{};

        alignas(64) std::atomic<size_t> mSizeApprox{0};
    };

    template <
        typename Allocator = std::allocator<std::coroutine_handle<>>,
        typename BlockAllocator = std::allocator_traits<Allocator>::template rebind_alloc<SegmentedLaneBase::Block>>
    class SegmentedLane : protected BlockAllocator, public SegmentedLaneBase {
    public:
        static constexpr size_t MAX_FREE_BLOCK_COUNT = 8;

        using BlockTraits = std::allocator_traits<BlockAllocator>;

        explicit SegmentedLane(const Allocator &alloc = Allocator()) : BlockAllocator(alloc) {
            Block *newBlock = BlockTraits::allocate(allocator(), 1);
            BlockTraits::construct(allocator(), newBlock);

            newBlock->next = nullptr;
            mHeadBlock = mTailBlock = mFreeTail = newBlock;
        }

        ~SegmentedLane() noexcept {
            Block *curr = mHeadBlock;
            while (curr != nullptr) {
                Block *nxt = curr->next;
                destroyBlock(curr);
                curr = nxt;
            }
        }

        SegmentedLane &operator=(const SegmentedLane &) = delete;

        bool pushRunNext(std::coroutine_handle<> h) {
            if (!mRunNext) [[likely]] {
                mRunNext = h;
                return true;
            }
            push(h);
            return false;
        }

        std::coroutine_handle<> popRunNext() noexcept { return std::exchange(mRunNext, nullptr); }

        void push(std::coroutine_handle<> h) {
            std::lock_guard lock(mMutex);

            if (mTailOffset < BLOCK_CAPACITY) [[likely]] {
                mTailBlock->data[mTailOffset++] = h;
                mSizeApprox.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if (mTailBlock->next != nullptr) [[likely]] {
                mTailBlock = mTailBlock->next;
                mTailBlock->data[0] = h;
                mTailOffset = 1;
                mSizeApprox.fetch_add(1, std::memory_order_relaxed);
                return;
            }

            allocBlockAndPush(h);
        }

        std::coroutine_handle<> pop() noexcept {
            std::lock_guard lock(mMutex);

            if (mHeadBlock == mTailBlock && mHeadOffset == mTailOffset) return nullptr;

            auto h = mHeadBlock->data[mHeadOffset++];
            mSizeApprox.fetch_sub(1, std::memory_order_relaxed);

            if (mHeadOffset < BLOCK_CAPACITY) [[likely]]
                return h;

            stepToNextBlockAndTryShrink();
            return h;
        }

        size_t stealBatch(std::coroutine_handle<> *destBuf, size_t maxSteal) noexcept {
            if (mSizeApprox.load(std::memory_order_relaxed) == 0) { return 0; }

            std::unique_lock lock(mMutex, std::try_to_lock);
            if (!lock.owns_lock()) return 0;

            if (mHeadBlock == mTailBlock && mHeadOffset == mTailOffset) {
                mHeadOffset = 0;
                mTailOffset = 0;
                return 0;
            }

            size_t approx = mSizeApprox.load(std::memory_order_relaxed);
            if (approx == 0) return 0;

            size_t toSteal = std::min((approx + 1) / 2, maxSteal);
            size_t stolen = 0;

            while (stolen < toSteal) {
                size_t inCurr =
                    (mHeadBlock == mTailBlock) ? (mTailOffset - mHeadOffset) : (BLOCK_CAPACITY - mHeadOffset);
                size_t take = std::min(inCurr, toSteal - stolen);

                std::memcpy(&destBuf[stolen], &mHeadBlock->data[mHeadOffset], take * sizeof(std::coroutine_handle<>));

                mHeadOffset += take;
                stolen += take;

                if (mHeadOffset == BLOCK_CAPACITY) {
                    stepToNextBlockAndTryShrink();
                } else {
                    break;
                }
            }

            mSizeApprox.fetch_sub(stolen, std::memory_order_relaxed);
            return stolen;
        }

        [[nodiscard]] size_t approxSize() const noexcept { return mSizeApprox.load(std::memory_order_relaxed); }

    private:
        const BlockAllocator &allocator() const noexcept { return *this; }
        BlockAllocator       &allocator() noexcept { return *this; }

        NOINLINE void allocBlockAndPush(std::coroutine_handle<> h) {
            Block *newBlock = BlockTraits::allocate(allocator(), 1);
            BlockTraits::construct(allocator(), newBlock);

            newBlock->next = nullptr;
            mTailBlock->next = newBlock;
            mTailBlock = newBlock;
            mFreeTail = newBlock;

            mTailBlock->data[0] = h;
            mTailOffset = 1;
            mSizeApprox.fetch_add(1, std::memory_order_relaxed);
        }

        NOINLINE void stepToNextBlockAndTryShrink() noexcept {
            if (mHeadBlock != mTailBlock) {
                Block *finishedBlock = mHeadBlock;
                mHeadBlock = mHeadBlock->next;
                mHeadOffset = 0;

                if (mFreeBlockCount < MAX_FREE_BLOCK_COUNT) [[likely]] {
                    finishedBlock->next = nullptr;
                    mFreeTail->next = finishedBlock;
                    mFreeTail = finishedBlock;
                    ++mFreeBlockCount;
                } else [[unlikely]] {
                    destroyBlock(finishedBlock);
                }
            } else {
                mHeadOffset = 0;
                mTailOffset = 0;
            }
        }

        void destroyBlock(Block *b) noexcept {
            BlockTraits::destroy(allocator(), b);
            BlockTraits::deallocate(allocator(), b, 1);
        }
    };

    class MultiLaneThreadPool {
        static constexpr size_t CACHE_LINE = 64;

        class FastRand {
            inline static std::atomic<uint64_t> sSeedSeq{0};

            uint64_t mState;

            static uint64_t mix(uint64_t x) noexcept {
                x ^= x >> 30;
                x *= 0xbf58476d1ce4e5b9ULL;
                x ^= x >> 27;
                x *= 0x94d049bb133111ebULL;
                x ^= x >> 31;
                return x;
            }

        public:
            explicit FastRand() noexcept {
                uint64_t rawSeed = sSeedSeq.fetch_add(1, std::memory_order_relaxed);
                rawSeed ^= static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                mState = mix(rawSeed ^ reinterpret_cast<uintptr_t>(&rawSeed));
                if (mState == 0) mState = 0x85ebca6bULL;
            }

            constexpr uint32_t operator()() noexcept { return nextU32(); }

            constexpr uint32_t nextU32() noexcept {
                mState += 0x9e3779b97f4a7c15ULL;
                uint64_t z = mState;
                z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
                z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
                return static_cast<uint32_t>(z ^ (z >> 31));
            }

            constexpr uint32_t nextBounded(uint32_t n) noexcept {
                return static_cast<uint32_t>((static_cast<uint64_t>(nextU32()) * n) >> 32);
            }
        };

        enum class WorkerWaitState : char { Running = 0, PendingWait, Waiting };

        struct alignas(CACHE_LINE) WorkerContext {
            FastRand                            mPRNG;
            WindowsFutexAtomic<WorkerWaitState> mWorkerWaitState{};

            size_t                                  mLocalBatchEndIdx = 0;
            std::array<std::coroutine_handle<>, 16> mLocalBatch;

            WorkerContext() = default;
        };

        inline static std::atomic<size_t> sWorkerThreadUniqueId{0};

    public:
        explicit MultiLaneThreadPool(
            size_t threadCount = std::thread::hardware_concurrency(), bool useThreadAffinity = false
        ) :
            mNumLanes(std::max<size_t>(1, threadCount)), mLanes(mNumLanes), mWorkers(mNumLanes) {
            mThreads.reserve(mNumLanes);
            for (size_t i = 0; i < mNumLanes; ++i) {
                size_t uniqueId = sWorkerThreadUniqueId.fetch_add(1, std::memory_order_relaxed);
                mThreads.emplace_back([this, i, uniqueId, threadCount, useThreadAffinity] {
                    unsigned __int64 mask = 1 << ((uniqueId % threadCount) % 64);
                    auto             hThread = GetCurrentThread();
                    if (useThreadAffinity) SetThreadAffinityMask(hThread, mask);
                    SetThreadDescription(hThread, std::format(L"MultiLaneThreadPool - {} - {}", uniqueId, i).c_str());
                    workerLoop(i);
                });
            }
        }

        ~MultiLaneThreadPool() {
            mDone.store(true, std::memory_order_release);
            for (auto &workerCtx : mWorkers) {
                workerCtx.mWorkerWaitState.store(WorkerWaitState::Running, std::memory_order_relaxed);
                workerCtx.mWorkerWaitState.notify_one();
            }
            for (auto &t : mThreads) {
                if (t.joinable()) t.join();
            }
        }

        inline static thread_local FastRand tFastRand{};

        inline static thread_local SegmentedLane<> *tLocalLane = nullptr;

        void submit(std::coroutine_handle<> handle) {
            if (tLocalLane) [[unlikely]] {
                /*
                    有时一个异步 io 接口会直接成功返回，这意味着此次调用没有把协程调度到io线程上
                    ```cpp
                    co_await tp.schedule();
                    // ...
                    co_await socket.send(...);
                    co_await tp.schedule();
                    ```
                    也就意味着当前线程还是原来的线程，那么schedule实际上不需要真正入队
                    只需要一个单独的run-next变量专门保存就能降低队列压力
                */
                if (!tLocalLane->pushRunNext(handle)) {
                    uint32_t pick = tFastRand.nextBounded(mNumLanes);
                    auto    &state = mWorkers[pick].mWorkerWaitState;
                    if (state.exchange(WorkerWaitState::Running, std::memory_order_seq_cst)
                        == WorkerWaitState::Waiting) {
                        state.notify_one();
                    }
                }
                return;
            }
            uint32_t pick = tFastRand.nextBounded(mNumLanes);
            mLanes[pick].push(handle);

            auto &state = mWorkers[pick].mWorkerWaitState;
            if (state.exchange(WorkerWaitState::Running, std::memory_order_seq_cst) == WorkerWaitState::Waiting) {
                state.notify_one();
            }
        }

        struct [[nodiscard]] ScheduleAwaiter {
            MultiLaneThreadPool &pool;

            constexpr bool await_ready() const noexcept { return false; }
            void           await_suspend(std::coroutine_handle<> h) const { pool.submit(h); }
            constexpr void await_resume() const noexcept {}
        };

        ScheduleAwaiter schedule() noexcept { return ScheduleAwaiter{*this}; }

    private:
        // Power of Two Choices (双选优)
        bool stealWork(size_t selfId, WorkerContext &ctx) {
            const size_t n = mNumLanes;
            if (n <= 1) return false;
            if (ctx.mLocalBatchEndIdx) return true;

            uint32_t victimA = ctx.mPRNG.nextBounded(n);
            if (victimA == selfId) victimA = (victimA + 1 == n) ? 0 : victimA + 1;

            uint32_t victimB = ctx.mPRNG.nextBounded(n);
            if (victimB == selfId || victimB == victimA) {
                victimB = (victimA + 1 == n) ? 0 : victimA + 1;
                if (victimB == selfId) victimB = (victimB + 1 == n) ? 0 : victimB + 1;
            }

            // 挑估算长度更大的那个去偷
            const size_t pick = (mLanes[victimA].approxSize() >= mLanes[victimB].approxSize()) ? victimA : victimB;

            if ((ctx.mLocalBatchEndIdx = mLanes[pick].stealBatch(ctx.mLocalBatch.data(), ctx.mLocalBatch.size()))) {
                return true;
            }
            return false;
        }

        void workerLoop(size_t workerId) {
            WorkerContext   &ctx = mWorkers[workerId];
            SegmentedLane<> &myLane = mLanes[workerId];
            tLocalLane = &myLane;

            std::coroutine_handle<> handle{};

            while (!mDone.load(std::memory_order_acquire)) {
                handle = myLane.popRunNext();
                if (handle) {
                    handle.resume();
                    continue;
                }

                handle = myLane.pop();
                if (handle) {
                    handle.resume();
                    continue;
                }

                if (stealWork(workerId, ctx)) {
                    for (; ctx.mLocalBatchEndIdx;) {
                        auto h = ctx.mLocalBatch[--ctx.mLocalBatchEndIdx];
                        h.resume();
                    }
                    continue;
                }

                bool               found = false;
                constexpr uint32_t SPIN_LIMITS = 48;
                for (uint32_t spin = 0; spin < SPIN_LIMITS; ++spin) {
                    for (uint32_t i = 0; i < 4 * ((spin >> 2) + 1); ++i) { CPU_PAUSE(); }
                    if (myLane.approxSize() > 0) {
                        found = true;
                        break;
                    }
                }
                if (found) continue;

                if (stealWork(workerId, ctx)) continue;

                auto &state = ctx.mWorkerWaitState;
                state.store(WorkerWaitState::PendingWait, std::memory_order_seq_cst);
                if (myLane.approxSize() > 0 || stealWork(workerId, ctx) || mDone.load(std::memory_order_seq_cst)) {
                    state.store(WorkerWaitState::Running, std::memory_order_relaxed);
                    continue;
                }
                state.store(WorkerWaitState::Waiting, std::memory_order_seq_cst);
                if (myLane.approxSize() > 0 || stealWork(workerId, ctx) || mDone.load(std::memory_order_seq_cst)) {
                    state.store(WorkerWaitState::Running, std::memory_order_relaxed);
                    continue;
                }
                state.wait(WorkerWaitState::Waiting, std::memory_order_relaxed);
                state.store(WorkerWaitState::Running, std::memory_order_relaxed);
            }
        }

        const size_t                 mNumLanes;
        std::vector<SegmentedLane<>> mLanes;
        std::vector<WorkerContext>   mWorkers;
        std::vector<std::jthread>    mThreads;

        alignas(CACHE_LINE) std::atomic<bool> mDone{false};
    };

} // namespace xaline::coro