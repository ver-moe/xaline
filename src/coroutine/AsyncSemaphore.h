#pragma once

#include <coroutine>
#include <atomic>
#include <cstddef>
#include <utility>
#include <cassert>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif

class async_semaphore {
public:
    // RAII 作用域自动释放守卫
    class [[nodiscard]] guard {
    public:
        explicit guard(async_semaphore& sem) noexcept : sem_(&sem) {}
        ~guard() { if (sem_) sem_->release(); }

        guard(const guard&) = delete;
        guard& operator=(const guard&) = delete;

        guard(guard&& other) noexcept : sem_(std::exchange(other.sem_, nullptr)) {}
        guard& operator=(guard&& other) noexcept {
            if (this != &other) {
                if (sem_) sem_->release();
                sem_ = std::exchange(other.sem_, nullptr);
            }
            return *this;
        }

    private:
        async_semaphore* sem_;
    };

    // 侵入式 Awaiter：节点直接存在于协程帧中，零堆内存分配
    struct awaiter {
        async_semaphore& sem_;
        awaiter* next_{nullptr};
        std::coroutine_handle<> handle_{nullptr};

        explicit awaiter(async_semaphore& sem) noexcept : sem_(sem) {}

        // Fast-path: 若计数 > 0，直接 CAS 扣减，不挂起
        bool await_ready() const noexcept {
            return sem_.try_acquire();
        }

        // Slow-path: 配额不足，进入等待队列
        bool await_suspend(std::coroutine_handle<> h) noexcept {
            return sem_.enqueue_waiter(this, h);
        }

        void await_resume() const noexcept {}
    };

    struct scoped_awaiter : private awaiter {
        using awaiter::awaiter;
        using awaiter::await_ready;
        using awaiter::await_suspend;

        guard await_resume() noexcept {
            return guard{this->sem_};
        }
    };

    explicit async_semaphore(std::ptrdiff_t initial_count = 1) noexcept 
        : count_(initial_count) {
        assert(initial_count >= 0);
    }

    ~async_semaphore() {
        assert(head_ == nullptr && "Destructing semaphore with active waiters!");
    }

    async_semaphore(const async_semaphore&) = delete;
    async_semaphore& operator=(const async_semaphore&) = delete;

    // 非阻塞尝试获取
    bool try_acquire() noexcept {
        auto old_count = count_.load(std::memory_order_relaxed);
        while (old_count > 0) {
            if (count_.compare_exchange_weak(old_count, old_count - 1,
                                             std::memory_order_acquire,
                                             std::memory_order_relaxed)) {
                return true;
            }
        }
        return false;
    }

    // 异步获取（手动 release）
    [[nodiscard]] awaiter acquire() noexcept {
        return awaiter{*this};
    }

    // 异步获取（RAII 守卫模式，推荐）
    [[nodiscard]] scoped_awaiter scoped_acquire() noexcept {
        return scoped_awaiter{*this};
    }

    // 归还/释放配额
    void release(std::ptrdiff_t update = 1) noexcept {
        assert(update > 0);
        awaiter* to_resume_head = nullptr;
        awaiter* to_resume_tail = nullptr;

        lock();
        // 如果有挂起的协程，优先以 Direct Handoff 方式将配额转交
        while (update > 0 && head_ != nullptr) {
            awaiter* w = head_;
            head_ = head_->next_;
            if (!head_) {
                tail_ = nullptr;
            }
            w->next_ = nullptr;

            if (!to_resume_head) {
                to_resume_head = to_resume_tail = w;
            } else {
                to_resume_tail->next_ = w;
                to_resume_tail = w;
            }
            --update;
        }

        // 队列清空后还有富余配额，才递增计数器
        if (update > 0) {
            count_.fetch_add(update, std::memory_order_release);
        }
        unlock();

        // 关键性能点：必须在临界区外执行 resume，防止级联锁竞争与死锁
        while (to_resume_head) {
            awaiter* next = to_resume_head->next_;
            to_resume_head->handle_.resume();
            to_resume_head = next;
        }
    }

private:
    bool enqueue_waiter(awaiter* w, std::coroutine_handle<> h) noexcept {
        lock();
        // 双重检查：挂起期间可能有其他线程已 release
        if (count_.load(std::memory_order_relaxed) > 0) {
            count_.fetch_sub(1, std::memory_order_relaxed);
            unlock();
            return false; // 返回 false 表示不挂起，立即继续执行
        }

        w->handle_ = h;
        w->next_ = nullptr;
        if (!tail_) {
            head_ = tail_ = w;
        } else {
            tail_->next_ = w;
            tail_ = w;
        }
        unlock();
        return true; // 挂起当前协程
    }

    // 极轻量的 TTAS 自旋锁（临界区仅含 3~5 条指针指令）
    void lock() noexcept {
        while (spin_.test_and_set(std::memory_order_acquire)) {
            while (spin_.test(std::memory_order_relaxed)) {
#if defined(__x86_64__) || defined(_M_X64)
                _mm_pause();
#elif defined(__aarch64__)
                asm volatile("yield" ::: "memory");
#endif
            }
        }
    }

    void unlock() noexcept {
        spin_.clear(std::memory_order_release);
    }

    std::atomic<std::ptrdiff_t> count_;
    std::atomic_flag spin_ = ATOMIC_FLAG_INIT;
    awaiter* head_{nullptr};
    awaiter* tail_{nullptr};
};