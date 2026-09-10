#pragma once

#include <array>
#include <atomic>
#include <cassert>
#include <coroutine>
#include <cstddef>
#include <deque>
#include <memory>
#include <mutex>
#include <semaphore>
#include <thread>
#include <vector>

#if defined(_MSC_VER)
#    include <intrin.h>
#    define CPU_PAUSE() _mm_pause()
#elif defined(__GNUC__) || defined(__clang__)
#    define CPU_PAUSE() __builtin_ia32_pause()
#else
#    define CPU_PAUSE() std::this_thread::yield()
#endif

namespace xaline::coro {

    template <std::size_t Capacity = 4096>
        requires((Capacity != 0) && ((Capacity & (Capacity - 1)) == 0))
    class SPMCRingBuffer {
        static constexpr size_t MASK = Capacity - 1;

        struct Slot {
            std::atomic<size_t>     index;
            std::coroutine_handle<> data;
        };

        alignas(64) std::atomic<size_t> mTail;
        Slot *mBufferPtrP;
        alignas(64) std::atomic<size_t> mHead;
        Slot *mBufferPtrC;

        std::atomic<size_t>                 mOverflowCount{0};
        std::deque<std::coroutine_handle<>> mOverflowQueue;
        std::mutex                          mOverflowMutex;
        std::unique_ptr<Slot[]>             mBuffer;

    public:
        SPMCRingBuffer() : mBuffer(std::make_unique<Slot[]>(Capacity)) {
            mBufferPtrC = mBufferPtrP = mBuffer.get();
            for (std::size_t i = 0; i < Capacity; ++i) { mBuffer[i].index.store(i, std::memory_order_relaxed); }

            mHead.store(0, std::memory_order_relaxed);
            mTail.store(0, std::memory_order_relaxed);
        }

        SPMCRingBuffer(const SPMCRingBuffer &) = delete;
        SPMCRingBuffer(SPMCRingBuffer &&) = delete;

        void push(std::coroutine_handle<> task) {
            const std::size_t tail = mTail.load(std::memory_order_relaxed);
            const std::size_t idx = tail & MASK;

            Slot             &slot = mBufferPtrP[idx];
            const std::size_t seq = slot.index.load(std::memory_order_acquire);

            if (seq != tail) [[unlikely]] {
                {
                    std::lock_guard<std::mutex> lock(mOverflowMutex);
                    mOverflowQueue.push_back(task);
                }
                mOverflowCount.fetch_add(1, std::memory_order_release);
                return;
            }

            slot.data = task;
            slot.index.store(tail + 1, std::memory_order_release);

            mTail.store(tail + 1, std::memory_order_relaxed);
        }

        std::coroutine_handle<> tryPop() noexcept {
            if (mOverflowCount.load(std::memory_order_acquire) > 0) [[unlikely]] {
                std::lock_guard<std::mutex> lock(mOverflowMutex);
                if (!mOverflowQueue.empty()) {
                    std::coroutine_handle<> task = mOverflowQueue.front();
                    mOverflowQueue.pop_front();
                    mOverflowCount.fetch_sub(1, std::memory_order_relaxed);
                    return task;
                }
            }

            std::size_t head = mHead.load(std::memory_order_relaxed);

            while (true) {
                Slot             &slot = mBufferPtrC[head & MASK];
                const std::size_t seq = slot.index.load(std::memory_order_acquire);

                intptr_t diff = static_cast<intptr_t>(seq) - static_cast<intptr_t>(head + 1);

                if (diff == 0) {
                    if (mHead.compare_exchange_weak(
                            head, head + 1, std::memory_order_relaxed, std::memory_order_relaxed
                        )) {
                        std::coroutine_handle<> res = slot.data;
                        slot.index.store(head + MASK + 1, std::memory_order_release);
                        return res;
                    }
                } else if (diff < 0) {
                    return nullptr;
                } else {
                    head = mHead.load(std::memory_order_relaxed);
                }
            }
        }
    };

    enum class TaskPriority : int {
        Urgent = 0,
        High = 1,
        Normal = 2,
        Low = 3,
        Count = 4,
    };

    class StaticThreadPool {
    public:
        StaticThreadPool(std::size_t threadNum = std::thread::hardware_concurrency()) {
            assert(threadNum > 0 && "invalid threadNum");
            mThreads.reserve(threadNum);
            for (std::size_t i = 0; i < threadNum; ++i) {
                mThreads.emplace_back([this]() { workerLoop(); });
            }
        }

        ~StaticThreadPool() {
            mActive.store(false, std::memory_order_release);
            mSemaphore.release(mThreads.size());
        }

        [[nodiscard]] auto schedule(TaskPriority prio = TaskPriority::Normal) noexcept {
            struct Awaiter {
                StaticThreadPool &pool;
                TaskPriority      p;

                bool await_ready() const noexcept { return false; }
                bool await_suspend(std::coroutine_handle<> h) const { return pool.enqueue(h, p); }
                void await_resume() const noexcept {}
            };
            return Awaiter{*this, prio};
        }

    protected:
        bool enqueue(std::coroutine_handle<> task, TaskPriority prio) {
            assert(prio < TaskPriority::Count && "prio is invalid");
            mQueues[static_cast<int>(prio)].push(task);
            mSemaphore.release();
            return true;
        }

        void workerLoop() noexcept {
            std::coroutine_handle<> task;
            while (mActive.load(std::memory_order_acquire)) {
                for (size_t i = 0; i < static_cast<size_t>(TaskPriority::Count); ++i) {
                    task = mQueues[i].tryPop();
                    if (task) break;
                }

                if (task)
                    task.resume();
                else
                    mSemaphore.acquire();
            }
        }

        static constexpr size_t QUEUE_SIZE = 8192;

        std::array<SPMCRingBuffer<QUEUE_SIZE>, (std::size_t)TaskPriority::Count> mQueues;
        std::atomic<bool>                                                        mActive{true};
        std::counting_semaphore<>                                                mSemaphore{0};
        std::vector<std::jthread>                                                mThreads;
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

        // 单个通道：带锁的无界动态缓冲
        struct alignas(CACHE_LINE) Lane {
            std::mutex                           mBufferMutex;
            std::vector<std::coroutine_handle<>> mBuffer;
            std::atomic<size_t>                  mSizeApprox{0};

            void push(std::coroutine_handle<> h) {
                std::lock_guard<std::mutex> g(mBufferMutex);
                mBuffer.push_back(h);
                mSizeApprox.store(mBuffer.size(), std::memory_order_relaxed);
            }

            std::coroutine_handle<> pop() {
                if (mSizeApprox.load(std::memory_order_relaxed) == 0) return nullptr;
                std::lock_guard<std::mutex> g(mBufferMutex);
                if (mBuffer.empty()) return nullptr;
                auto h = mBuffer.back();
                mBuffer.pop_back();
                mSizeApprox.store(mBuffer.size(), std::memory_order_relaxed);
                return h;
            }

            // 偷一半
            size_t stealBatch(std::vector<std::coroutine_handle<>> &dest, size_t maxSteal) {
                if (mSizeApprox.load(std::memory_order_relaxed) == 0) return 0;
                std::unique_lock<std::mutex> g(mBufferMutex, std::try_to_lock);
                if (!g.owns_lock() || mBuffer.empty()) return 0;

                size_t count = std::min((mBuffer.size() + 1) / 2, maxSteal);
                dest.insert(dest.end(), mBuffer.end() - count, mBuffer.end());
                mBuffer.erase(mBuffer.end() - count, mBuffer.end());
                mSizeApprox.store(mBuffer.size(), std::memory_order_relaxed);
                return count;
            }
        };

        struct alignas(CACHE_LINE) WorkerContext {
            std::vector<std::coroutine_handle<>> mLocalBatch;
            FastRand                             mPRNG;

            WorkerContext() : mPRNG() { mLocalBatch.reserve(32); }
        };

    public:
        explicit MultiLaneThreadPool(size_t threadCount = std::thread::hardware_concurrency()) :
            mNumLanes(std::max<size_t>(1, threadCount)), mLanes(mNumLanes), mWorkers(mNumLanes) {
            for (size_t i = 0; i < mNumLanes; ++i) { mWorkers[i] = std::make_unique<WorkerContext>(); }

            mThreads.reserve(mNumLanes);
            for (size_t i = 0; i < mNumLanes; ++i) {
                mThreads.emplace_back([this, i] { workerLoop(i); });
            }
        }

        ~MultiLaneThreadPool() {
            mDone.store(true, std::memory_order_release);
            mWakeCounter.fetch_add(1, std::memory_order_release);
            mWakeCounter.notify_all();
            for (auto &t : mThreads) {
                if (t.joinable()) t.join();
            }
        }

        inline static thread_local FastRand tFastRand{};

        void submit(std::coroutine_handle<> handle) {
            static thread_local uint32_t sLocalLaneCursor = tFastRand();

            // 轮询插入
            uint32_t target = sLocalLaneCursor;
            target = (target + 1 >= mNumLanes) ? 0 : target + 1;
            sLocalLaneCursor = target;
            mLanes[target].push(handle);

            notifyOneWorker();
        }

        struct [[nodiscard]] ScheduleAwaiter {
            MultiLaneThreadPool &pool;

            constexpr bool await_ready() const noexcept { return false; }
            void           await_suspend(std::coroutine_handle<> h) const { pool.submit(h); }
            constexpr void await_resume() const noexcept {}
        };

        ScheduleAwaiter schedule() noexcept { return ScheduleAwaiter{*this}; }

    private:
        void notifyOneWorker() noexcept {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (mSleepingCount.load(std::memory_order_relaxed) > 0) {
                mWakeCounter.fetch_add(1, std::memory_order_release);
                mWakeCounter.notify_one();
            }
        }

        // Power of Two Choices (双选优)
        std::coroutine_handle<> stealWork(size_t selfId, WorkerContext &ctx) {
            const size_t n = mNumLanes;
            if (n <= 1) return nullptr;

            uint32_t victimA = ctx.mPRNG.nextBounded(n);
            if (victimA == selfId) victimA = (victimA + 1 == n) ? 0 : victimA + 1;

            uint32_t victimB = ctx.mPRNG.nextBounded(n);
            if (victimB == selfId || victimB == victimA) {
                victimB = (victimA + 1 == n) ? 0 : victimA + 1;
                if (victimB == selfId) victimB = (victimB + 1 == n) ? 0 : victimB + 1;
            }

            // 挑估算长度更大的那个去偷
            const size_t pick = (mLanes[victimA].mSizeApprox.load(std::memory_order_relaxed)
                                 >= mLanes[victimB].mSizeApprox.load(std::memory_order_relaxed))
                                  ? victimA
                                  : victimB;

            if (mLanes[pick].stealBatch(ctx.mLocalBatch, 16) > 0) {
                auto h = ctx.mLocalBatch.back();
                ctx.mLocalBatch.pop_back();
                return h;
            }
            return nullptr;
        }

        void workerLoop(size_t workerId) {
            WorkerContext &ctx = *mWorkers[workerId];
            Lane          &myLane = mLanes[workerId];

            std::coroutine_handle<> handle{};

            while (!mDone.load(std::memory_order_acquire)) {
                // 本地批处理暂存区 (前一次窃取回来的剩余任务)
                if (!ctx.mLocalBatch.empty()) {
                    auto h = ctx.mLocalBatch.back();
                    ctx.mLocalBatch.pop_back();
                    h.resume();
                    continue;
                }

                handle = myLane.pop();
                if (handle) {
                    handle.resume();
                    continue;
                }

                handle = stealWork(workerId, ctx);
                if (handle) {
                    handle.resume();
                    continue;
                }

                bool             found = false;
                constexpr size_t SPIN_LIMITS = 16;
                for (size_t spin = 0; spin < SPIN_LIMITS; ++spin) {
                    CPU_PAUSE();
                    if (myLane.mSizeApprox.load(std::memory_order_relaxed) > 0) {
                        found = true;
                        break;
                    }
                }
                if (found) continue;

                uint32_t epoch = mWakeCounter.load(std::memory_order_acquire);
                if (myLane.mSizeApprox.load(std::memory_order_relaxed) > 0 || mDone.load(std::memory_order_relaxed)) {
                    continue;
                }

                mSleepingCount.fetch_add(1, std::memory_order_seq_cst);
                if (myLane.mSizeApprox.load(std::memory_order_seq_cst) > 0 || mDone.load(std::memory_order_seq_cst)) {
                    mSleepingCount.fetch_sub(1, std::memory_order_seq_cst);
                    continue;
                }
                mWakeCounter.wait(epoch, std::memory_order_relaxed);
                mSleepingCount.fetch_sub(1, std::memory_order_relaxed);
            }
        }

        const size_t                                mNumLanes;
        std::vector<Lane>                           mLanes;
        std::vector<std::unique_ptr<WorkerContext>> mWorkers;
        std::vector<std::jthread>                   mThreads;

        alignas(CACHE_LINE) std::atomic<bool> mDone{false};
        alignas(CACHE_LINE) std::atomic<uint32_t> mWakeCounter{0};
        alignas(CACHE_LINE) std::atomic<size_t> mSleepingCount{0};
    };

} // namespace xaline::coro