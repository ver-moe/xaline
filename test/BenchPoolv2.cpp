#include "coroutine/StaticThreadPool.h"

using namespace xaline::coro;

struct ReusableCoro {
    struct promise_type {
        ReusableCoro get_return_object() {
            return ReusableCoro{std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; } // 永不自动析构
        void                return_void() noexcept {}
        void                unhandled_exception() noexcept { std::terminate(); }
    };

    struct SuspendOnce {
        bool await_ready() const noexcept { return false; }
        void await_suspend(std::coroutine_handle<>) noexcept {}
        void await_resume() noexcept {}
    };

    std::coroutine_handle<promise_type> handle;

    // 静态构造：启动后循环等待 resume
    static ReusableCoro create(std::atomic<uint64_t> &counter, const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            counter.fetch_add(1, std::memory_order_relaxed);
            co_await SuspendOnce{}; // 挂起并归还执行权给 WorkerLoop，绝不销毁协程帧
        }
    }

    void destroy() {
        if (handle) handle.destroy();
    }
};

struct SafeBenchCoro {
    struct promise_type;
    using Handle = std::coroutine_handle<promise_type>;

    // 关键：利用 await_suspend 保证只有在完全挂起后才发出完成信号
    struct SafeAwaiter {
        std::atomic<size_t> *batch_done_counter;

        constexpr bool await_ready() const noexcept { return false; }

        void await_suspend(Handle) noexcept {
            // 此时协程帧已完全就绪，发出信号绝无 Race Condition
            batch_done_counter->fetch_add(1, std::memory_order_release);
        }

        constexpr void await_resume() const noexcept {}
    };

    struct promise_type {
        SafeBenchCoro       get_return_object() { return SafeBenchCoro{Handle::from_promise(*this)}; }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        void                return_void() noexcept {}
        void                unhandled_exception() noexcept { std::terminate(); }
    };

    Handle handle;

    // 静态构造工厂
    static SafeBenchCoro create(std::atomic<size_t> &batch_done_counter, const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            // 挂起并安全自增
            co_await SafeAwaiter{&batch_done_counter};
        }
    }

    void destroy() {
        if (handle) handle.destroy();
    }
};

NOINLINE void benchmark_pure_queue_throughput(MultiLaneThreadPool &tp, size_t batch_size = 25000) {
    std::atomic<bool> stop{false};

    // 两个独立的批次，互不重叠
    alignas(64) std::atomic<size_t> counter_a{0};
    alignas(64) std::atomic<size_t> counter_b{0};

    std::vector<SafeBenchCoro> batch_a;
    std::vector<SafeBenchCoro> batch_b;
    batch_a.reserve(batch_size);
    batch_b.reserve(batch_size);

    for (size_t i = 0; i < batch_size; ++i) {
        batch_a.push_back(SafeBenchCoro::create(counter_a, stop));
        batch_b.push_back(SafeBenchCoro::create(counter_b, stop));
    }

    uint64_t total_executed = 0;
    auto     start_time = std::chrono::high_resolution_clock::now();

    // 1. 启动流水线：同时将 Batch A 与 Batch B 灌入
    for (size_t i = 0; i < batch_size; ++i) tp.submit(batch_a[i].handle);
    for (size_t i = 0; i < batch_size; ++i) tp.submit(batch_b[i].handle);

    // 2. 双缓冲循环流水线，运行 5 秒
    auto deadline = start_time + std::chrono::seconds(5);
    while (std::chrono::high_resolution_clock::now() < deadline) {
        // 等待 Batch A 完全挂起完毕（此时全池正在吃 Batch B）
        while (counter_a.load(std::memory_order_acquire) < batch_size) { _mm_pause(); }
        counter_a.store(0, std::memory_order_relaxed);
        total_executed += batch_size;

        // 重新灌入 Batch A（绝不会与之前的自己重叠）
        for (size_t i = 0; i < batch_size; ++i) { tp.submit(batch_a[i].handle); }

        // 等待 Batch B 完全挂起完毕（此时全池正在吃刚刚填入的 Batch A）
        while (counter_b.load(std::memory_order_acquire) < batch_size) { _mm_pause(); }
        counter_b.store(0, std::memory_order_relaxed);
        total_executed += batch_size;

        // 重新灌入 Batch B
        for (size_t i = 0; i < batch_size; ++i) { tp.submit(batch_b[i].handle); }
    }

    auto end_time = std::chrono::high_resolution_clock::now();

    // 等待残留任务结束并清理
    while (counter_a.load(std::memory_order_relaxed) < batch_size
           || counter_b.load(std::memory_order_relaxed) < batch_size) {
        std::this_thread::yield();
    }

    stop.store(true, std::memory_order_relaxed);

    for (auto &c : batch_a) {
        if (!c.handle.done()) c.handle.resume();
        c.destroy();
    }
    for (auto &c : batch_b) {
        if (!c.handle.done()) c.handle.resume();
        c.destroy();
    }

    double secs = std::chrono::duration<double>(end_time - start_time).count();
    printf("[双缓冲纯吞吐压测] 无UB吞吐: %.2f Mops/s (百万次/秒)\n", (total_executed / secs) / 1'000'000.0);
}

struct HeavyCoro {
    struct promise_type {
        HeavyCoro get_return_object() { return HeavyCoro{std::coroutine_handle<promise_type>::from_promise(*this)}; }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        void                return_void() noexcept {}
        void                unhandled_exception() noexcept { std::terminate(); }
    };

    struct SuspendOnce {
        bool await_ready() const noexcept { return false; }
        void await_suspend(std::coroutine_handle<>) noexcept {}
        void await_resume() noexcept {}
    };

    std::coroutine_handle<promise_type> handle;

    static HeavyCoro create(std::atomic<uint64_t> &counter, const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            // 模拟计算卡顿，制造负载不均
            volatile int dummy = 0;
            for (int i = 0; i < 8000; ++i) dummy += i;
            counter.fetch_add(1, std::memory_order_relaxed);
            co_await SuspendOnce{};
        }
    }

    void destroy() {
        if (handle) handle.destroy();
    }
};

NOINLINE void
benchmark_stealing_under_imbalance(MultiLaneThreadPool &tp, size_t batch_size = 20000, size_t rounds = 100) {
    std::atomic<uint64_t> completed{0};
    std::atomic<bool>     stop{false};

    const size_t light_count = static_cast<size_t>(batch_size * 0.95);
    const size_t heavy_count = static_cast<size_t>(batch_size * 0.05);

    std::vector<ReusableCoro> light_tasks;
    std::vector<HeavyCoro>    heavy_tasks;
    light_tasks.reserve(light_count);
    heavy_tasks.reserve(heavy_count);

    // 预分配：仅在启动前分配 1 次，测试期间 0 堆内存开销
    for (size_t i = 0; i < light_count; ++i) { light_tasks.push_back(ReusableCoro::create(completed, stop)); }
    for (size_t i = 0; i < heavy_count; ++i) { heavy_tasks.push_back(HeavyCoro::create(completed, stop)); }

    auto start = std::chrono::high_resolution_clock::now();

    // 轮次复用：反复打入倾斜任务，拉长采样窗口
    for (size_t r = 0; r < rounds; ++r) {
        const uint64_t target = (r + 1) * batch_size;

        for (size_t i = 0; i < light_tasks.size(); ++i) tp.submit(light_tasks[i].handle);
        for (size_t i = 0; i < heavy_tasks.size(); ++i) tp.submit(heavy_tasks[i].handle);

        while (completed.load(std::memory_order_relaxed) < target) { std::this_thread::yield(); }
    }

    auto end = std::chrono::high_resolution_clock::now();
    stop.store(true, std::memory_order_relaxed);

    // 彻底完成后清理
    for (auto &t : light_tasks) {
        if (!t.handle.done()) t.handle.resume();
        t.destroy();
    }
    for (auto &t : heavy_tasks) {
        if (!t.handle.done()) t.handle.resume();
        t.destroy();
    }

    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    printf("[负载倾斜压测] 运行 %zu 轮 (共 %zu 任务), 总耗时: %lld ms\n", rounds, rounds * batch_size, ms);
}

NOINLINE void benchmark_external_producer_storm(MultiLaneThreadPool &tp, size_t num_producers = 4) {
    std::atomic<bool> stop{false};
    std::atomic<bool> start_gate{false};
    constexpr size_t  BATCH_SIZE = 4000;
    constexpr int     ROUNDS = 200;

    struct ProducerBuffer {
        alignas(64) std::atomic<size_t> counter_a{0};
        alignas(64) std::atomic<size_t> counter_b{0};
        std::vector<SafeBenchCoro> batch_a;
        std::vector<SafeBenchCoro> batch_b;
    };

    std::vector<ProducerBuffer> buffers(num_producers);
    for (size_t p = 0; p < num_producers; ++p) {
        for (size_t i = 0; i < BATCH_SIZE; ++i) {
            buffers[p].batch_a.push_back(SafeBenchCoro::create(buffers[p].counter_a, stop));
            buffers[p].batch_b.push_back(SafeBenchCoro::create(buffers[p].counter_b, stop));
        }
    }

    std::vector<std::jthread> producers;
    for (size_t p = 0; p < num_producers; ++p) {
        producers.emplace_back([&, p] {
            while (!start_gate.load(std::memory_order_relaxed));
            auto &buf = buffers[p];

            for (int r = 0; r < ROUNDS; ++r) {
                // 投递 A，等待上一次的 B 结束
                for (size_t i = 0; i < BATCH_SIZE; ++i) tp.submit(buf.batch_a[i].handle);
                while (r > 0 && buf.counter_b.load(std::memory_order_acquire) < BATCH_SIZE) _mm_pause();
                buf.counter_b.store(0, std::memory_order_relaxed);

                // 投递 B，等待上一次的 A 结束
                for (size_t i = 0; i < BATCH_SIZE; ++i) tp.submit(buf.batch_b[i].handle);
                while (buf.counter_a.load(std::memory_order_acquire) < BATCH_SIZE) _mm_pause();
                buf.counter_a.store(0, std::memory_order_relaxed);
            }
        });
    }

    auto t0 = std::chrono::high_resolution_clock::now();
    start_gate.store(true, std::memory_order_release);

    for (auto &t : producers) t.join();
    auto t1 = std::chrono::high_resolution_clock::now();

    stop.store(true, std::memory_order_relaxed);
    for (auto &buf : buffers) {
        for (auto &c : buf.batch_a) {
            if (!c.handle.done()) c.handle.resume();
            c.destroy();
        }
        for (auto &c : buf.batch_b) {
            if (!c.handle.done()) c.handle.resume();
            c.destroy();
        }
    }

    const uint64_t total_tasks = num_producers * BATCH_SIZE * 2 * ROUNDS;
    double         secs = std::chrono::duration<double>(t1 - t0).count();
    printf("[多外部生产者并发轰炸] 无UB真实处理速率: %.2f Mops/s\n", (total_tasks / secs) / 1'000'000.0);
}

NOINLINE void benchmark_burst_wakeup_latency(MultiLaneThreadPool &tp) {
    constexpr size_t BATCH_SIZE = 64;
    constexpr int    ROUNDS = 2000;

    std::atomic<uint64_t> completed{0};
    std::atomic<bool>     stop{false};

    std::vector<ReusableCoro> coros;
    for (size_t i = 0; i < BATCH_SIZE; ++i) { coros.push_back(ReusableCoro::create(completed, stop)); }

    std::vector<double> latencies_us;
    latencies_us.reserve(ROUNDS);

    for (int r = 0; r < ROUNDS; ++r) {
        // 关键：睡眠 1ms，确保所有工作线程彻底休眠到内核中 (WaitOnAddress)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));

        uint64_t before = completed.load(std::memory_order_relaxed);
        auto     t0 = std::chrono::high_resolution_clock::now();

        // 瞬间倾泻 64 个任务
        for (size_t i = 0; i < BATCH_SIZE; ++i) { tp.submit(coros[i].handle); }

        // 等待这一批 64 个全部被唤醒并执行完
        while (completed.load(std::memory_order_relaxed) < before + BATCH_SIZE) { _mm_pause(); }

        auto t1 = std::chrono::high_resolution_clock::now();
        latencies_us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }

    stop.store(true, std::memory_order_relaxed);
    for (auto &c : coros) {
        if (!c.handle.done()) c.handle.resume();
        c.destroy();
    }

    std::sort(latencies_us.begin(), latencies_us.end());
    printf(
        "[浪涌唤醒延迟压测 (微秒)] P50: %.1f us | P95: %.1f us | P99: %.1f us | Max: %.1f us\n",
        latencies_us[ROUNDS * 0.50],
        latencies_us[ROUNDS * 0.95],
        latencies_us[ROUNDS * 0.99],
        latencies_us.back()
    );
}

int main() {
    MultiLaneThreadPool pool;
    // benchmark_pure_queue_throughput(pool);
    // benchmark_stealing_under_imbalance(pool);
    // benchmark_external_producer_storm(pool);
    benchmark_burst_wakeup_latency(pool);
}