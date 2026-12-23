#pragma once

#include <atomic>
#include <coroutine>
#include <exception>
#include <optional>
#include <semaphore>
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
            T await_resume() { return mHandle.promise().takeValue(); }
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
                if (mHandle.promise().mException) std::rethrow_exception(mHandle.promise().mException);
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
            void await_resume() { mHandle.promise().checkException(); }
        };
        return Awaiter{mHandle};
    }

private:
    Handle mHandle{};
};

// Tracked fire-and-forget task that self-destroys upon completion and updates an active counter
struct TrackedScope {
    std::atomic<std::size_t> active{0};

    struct SpawnedTask {
        struct promise_type {
            TrackedScope* mScope = nullptr;

            SpawnedTask get_return_object() noexcept {
                return SpawnedTask{std::coroutine_handle<promise_type>::from_promise(*this)};
            }
            std::suspend_always initial_suspend() const noexcept { return {}; }
            auto final_suspend() const noexcept {
                struct DestroyAwaiter {
                    TrackedScope* scope;
                    bool await_ready() const noexcept { return false; }
                    void await_suspend(std::coroutine_handle<promise_type> h) const noexcept {
                        TrackedScope* s = scope;
                        h.destroy();
                        if (s) {
                            s->active.fetch_sub(1, std::memory_order_release);
                            s->active.notify_all();
                        }
                    }
                    void await_resume() const noexcept {}
                };
                return DestroyAwaiter{mScope};
            }
            void return_void() const noexcept {}
            void unhandled_exception() const noexcept {}
        };

        std::coroutine_handle<promise_type> mHandle;
    };

    void spawn(Task<void> task) {
        active.fetch_add(1, std::memory_order_acq_rel);
        auto runner = [](Task<void> t) -> SpawnedTask {
            try {
                co_await std::move(t);
            } catch (...) {
            }
        }(std::move(task));
        runner.mHandle.promise().mScope = this;
        runner.mHandle.resume();
    }

    void waitIdle() const noexcept {
        std::size_t cur = active.load(std::memory_order_acquire);
        while (cur > 0) {
            active.wait(cur, std::memory_order_acquire);
            cur = active.load(std::memory_order_acquire);
        }
    }
};

} // namespace xaline::coro
