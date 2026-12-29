#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <coroutine>
#include <exception>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>

namespace xaline::coro {

namespace detail {

struct FinalAwaiter {
    bool await_ready() const noexcept { return false; }

    template <typename Promise>
    std::coroutine_handle<> await_suspend(std::coroutine_handle<Promise> h) const noexcept {
        if (auto cont = h.promise().mContinuation) {
            return cont;
        }
        return std::noop_coroutine();
    }

    void await_resume() const noexcept {}
};

struct PromiseBase {
    std::coroutine_handle<> mContinuation{};
    std::exception_ptr mException{};

    std::suspend_always initial_suspend() const noexcept { return {}; }
    FinalAwaiter final_suspend() const noexcept { return {}; }
    void unhandled_exception() noexcept { mException = std::current_exception(); }
};

} // namespace detail

template <typename T = void>
class [[nodiscard]] Task {
public:
    struct promise_type : detail::PromiseBase {
        std::optional<T> mValue;

        Task get_return_object() noexcept {
            return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
        }

        template <typename U>
            requires std::convertible_to<U, T>
        void return_value(U&& value) noexcept(std::is_nothrow_constructible_v<T, U>) {
            mValue.emplace(std::forward<U>(value));
        }

        T&& takeValue() {
            if (mException) std::rethrow_exception(mException);
            if (!mValue) throw std::logic_error("Task completed without value");
            return std::move(*mValue);
        }
    };

    using Handle = std::coroutine_handle<promise_type>;

    Task() noexcept = default;
    explicit Task(Handle h) noexcept : mHandle(h) {}
    Task(Task&& o) noexcept : mHandle(std::exchange(o.mHandle, {})) {}
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;

    Task& operator=(Task&& o) noexcept {
        if (this != &o) {
            if (mHandle) mHandle.destroy();
            mHandle = std::exchange(o.mHandle, {});
        }
        return *this;
    }

    ~Task() noexcept {
        if (mHandle) mHandle.destroy();
    }

    bool valid() const noexcept { return static_cast<bool>(mHandle); }

    auto operator co_await() && noexcept {
        struct Awaiter {
            Handle mHandle;
            bool await_ready() const noexcept { return !mHandle || mHandle.done(); }
            std::coroutine_handle<> await_suspend(std::coroutine_handle<> caller) noexcept {
                mHandle.promise().mContinuation = caller;
                return mHandle;
            }
            T await_resume() {
                if (!mHandle) throw std::logic_error("co_await on empty Task");
                return mHandle.promise().takeValue();
            }
        };
        return Awaiter{mHandle};
    }

    auto operator co_await() & noexcept {
        struct Awaiter {
            Handle mHandle;
            bool await_ready() const noexcept { return !mHandle || mHandle.done(); }
            std::coroutine_handle<> await_suspend(std::coroutine_handle<> caller) noexcept {
                mHandle.promise().mContinuation = caller;
                return mHandle;
            }
            T& await_resume() {
                if (!mHandle) throw std::logic_error("co_await on empty Task");
                if (mHandle.promise().mException) std::rethrow_exception(mHandle.promise().mException);
                if (!mHandle.promise().mValue) throw std::logic_error("Task completed without value");
                return *mHandle.promise().mValue;
            }
        };
        return Awaiter{mHandle};
    }

private:
    Handle mHandle{};
};

template <>
class [[nodiscard]] Task<void> {
public:
    struct promise_type : detail::PromiseBase {
        Task get_return_object() noexcept {
            return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        void return_void() const noexcept {}
        void checkException() {
            if (mException) std::rethrow_exception(mException);
        }
    };

    using Handle = std::coroutine_handle<promise_type>;

    Task() noexcept = default;
    explicit Task(Handle h) noexcept : mHandle(h) {}
    Task(Task&& o) noexcept : mHandle(std::exchange(o.mHandle, {})) {}
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;

    Task& operator=(Task&& o) noexcept {
        if (this != &o) {
            if (mHandle) mHandle.destroy();
            mHandle = std::exchange(o.mHandle, {});
        }
        return *this;
    }

    ~Task() noexcept {
        if (mHandle) mHandle.destroy();
    }

    bool valid() const noexcept { return static_cast<bool>(mHandle); }

    auto operator co_await() const noexcept {
        struct Awaiter {
            Handle mHandle;
            bool await_ready() const noexcept { return !mHandle || mHandle.done(); }
            std::coroutine_handle<> await_suspend(std::coroutine_handle<> caller) noexcept {
                mHandle.promise().mContinuation = caller;
                return mHandle;
            }
            void await_resume() {
                if (!mHandle) throw std::logic_error("co_await on empty Task<void>");
                mHandle.promise().checkException();
            }
        };
        return Awaiter{mHandle};
    }

private:
    Handle mHandle{};
};

// Tracked structured scope for spawned coroutines:
// - Mutex + CV synchronization eliminates C++20 atomic::notify_all() destruction UAF
// - Intrusive promise list allows safe orphan destruction if the event loop stopped abnormally
// - Static member coroutine avoids immediately-invoked coroutine lambda lifetime hazards (CP.51)
struct TrackedScope {
    struct SpawnedTask {
        struct promise_type {
            TrackedScope* mScope = nullptr;
            promise_type* mPrev = nullptr;
            promise_type* mNext = nullptr;

            SpawnedTask get_return_object() noexcept {
                return SpawnedTask{std::coroutine_handle<promise_type>::from_promise(*this)};
            }
            std::suspend_always initial_suspend() const noexcept { return {}; }
            auto final_suspend() const noexcept {
                struct DestroyAwaiter {
                    bool await_ready() const noexcept { return false; }
                    void await_suspend(std::coroutine_handle<promise_type> h) const noexcept {
                        TrackedScope* s = h.promise().mScope;
                        if (s) {
                            std::lock_guard lock(s->mMutex);
                            s->unlinkLocked(&h.promise());
                            h.promise().mScope = nullptr;
                        }
                        h.destroy();
                        if (s) {
                            std::function<void()> onIdleCb;
                            {
                                std::lock_guard lock(s->mMutex);
                                std::size_t rem = s->active.fetch_sub(1, std::memory_order_acq_rel) - 1;
                                if (rem == 0) {
                                    onIdleCb = std::move(s->mOnIdle);
                                    s->mIdleCv.notify_all();
                                }
                            }
                            if (onIdleCb) {
                                try {
                                    onIdleCb();
                                } catch (...) {
                                }
                            }
                        }
                    }
                    void await_resume() const noexcept {}
                };
                return DestroyAwaiter{};
            }
            void return_void() const noexcept {}
            void unhandled_exception() const noexcept {}
        };

        std::coroutine_handle<promise_type> mHandle{};
    };

    std::atomic<std::size_t> active{0};
    mutable std::mutex mMutex;
    mutable std::condition_variable mIdleCv;
    SpawnedTask::promise_type* mHead = nullptr;
    SpawnedTask::promise_type* mTail = nullptr;
    std::function<void()> mOnIdle;

    TrackedScope() = default;
    TrackedScope(const TrackedScope&) = delete;
    TrackedScope& operator=(const TrackedScope&) = delete;

    ~TrackedScope() noexcept {
        destroyOrphans();
    }

    void linkLocked(SpawnedTask::promise_type* p) noexcept {
        p->mPrev = mTail;
        p->mNext = nullptr;
        if (mTail) mTail->mNext = p;
        else mHead = p;
        mTail = p;
    }

    void unlinkLocked(SpawnedTask::promise_type* p) noexcept {
        if (p->mPrev) p->mPrev->mNext = p->mNext;
        else if (mHead == p) mHead = p->mNext;
        if (p->mNext) p->mNext->mPrev = p->mPrev;
        else if (mTail == p) mTail = p->mPrev;
        p->mPrev = nullptr;
        p->mNext = nullptr;
    }

    static SpawnedTask runTask(Task<void> t) {
        try {
            co_await std::move(t);
        } catch (...) {
        }
    }

    void spawn(Task<void> task) {
        // Allocate coroutine frame BEFORE incrementing active so bad_alloc never leaks active count
        SpawnedTask runner = runTask(std::move(task));
        {
            std::lock_guard lock(mMutex);
            auto& p = runner.mHandle.promise();
            p.mScope = this;
            linkLocked(&p);
            active.fetch_add(1, std::memory_order_acq_rel);
        }
        runner.mHandle.resume();
    }

    void waitIdle() const noexcept {
        std::unique_lock lock(mMutex);
        mIdleCv.wait(lock, [this] { return active.load(std::memory_order_acquire) == 0; });
    }

    bool waitIdleFor(std::chrono::milliseconds timeout) const noexcept {
        std::unique_lock lock(mMutex);
        return mIdleCv.wait_for(lock, timeout, [this] {
            return active.load(std::memory_order_acquire) == 0;
        });
    }

    void notifyWhenIdle(std::function<void()> cb) {
        std::function<void()> fireNow;
        {
            std::lock_guard lock(mMutex);
            if (active.load(std::memory_order_acquire) == 0) {
                fireNow = std::move(cb);
            } else {
                mOnIdle = std::move(cb);
            }
        }
        if (fireNow) fireNow();
    }

    // Only call when the owning event loop is no longer running (e.g. destructor fallback)
    void destroyOrphans() noexcept {
        while (true) {
            std::coroutine_handle<SpawnedTask::promise_type> h{};
            {
                std::lock_guard lock(mMutex);
                if (!mHead) break;
                auto* p = mHead;
                unlinkLocked(p);
                p->mScope = nullptr;
                active.fetch_sub(1, std::memory_order_acq_rel);
                h = std::coroutine_handle<SpawnedTask::promise_type>::from_promise(*p);
            }
            if (h) h.destroy();
        }
    }
};

} // namespace xaline::coro
