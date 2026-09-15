#include "coroutine/AsyncScope.h"
#include "coroutine/StaticThreadPool.h"
#include "coroutine/SyncWait.h"
#include "coroutine/Task.h"
#include <iostream>
#include <mutex>
#include <vector>
#include <chrono>
#include <algorithm>
#include <numeric>
#include <iomanip>
#include <cmath>

using namespace xaline;

using TestedPool = coro::MultiLaneThreadPool;

namespace bench {

    // 线程私有统计缓冲，避免测量代码本身的锁争用干扰测试
    struct ThreadLocalStats {
        std::vector<uint32_t> latencies_ns; // 存储纳秒
    };

    inline thread_local ThreadLocalStats tls_stats;

    // 全局注册表，用于在测试结束后汇总各线程数据
    struct StatsCollector {
        std::vector<ThreadLocalStats *> all_threads;
        std::mutex                      mtx;

        void register_thread(ThreadLocalStats *s) {
            std::lock_guard lock(mtx);
            all_threads.push_back(s);
        }
    } g_collector;

    void record_latency(uint64_t ns) {
        if (tls_stats.latencies_ns.empty()) {
            tls_stats.latencies_ns.reserve(65536);
            g_collector.register_thread(&tls_stats);
        }
        // 超过 4 秒的截断，防止溢出 uint32
        tls_stats.latencies_ns.push_back(static_cast<uint32_t>(std::min<uint64_t>(ns, 4000000000ULL)));
    }

    coro::Task<void> pingpongTest(TestedPool &tp1, TestedPool &tp2, size_t count) {
        size_t rcount = count / 2;
        while (rcount > 0) {
            auto start = std::chrono::steady_clock::now();
            co_await tp1.schedule();
            auto     end = std::chrono::steady_clock::now();
            uint64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
            record_latency(ns);

            start = std::chrono::steady_clock::now();
            co_await tp2.schedule();

            end = std::chrono::steady_clock::now();
            ns = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
            record_latency(ns);
            --rcount;
        }
    }

    // 模拟单个客户端连接的协程生命周期
    coro::Task<void> clientSessionBench(TestedPool &tp, int hopsPerClient) {
        for (int i = 0; i < hopsPerClient; ++i) {
            auto start = std::chrono::steady_clock::now();

            // 核心切片：测量从发起调度到在工作线程中被恢复的纯等待耗时
            co_await tp.schedule();

            auto     end = std::chrono::steady_clock::now();
            uint64_t ns = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
            record_latency(ns);
        }
        co_return;
    }

    // 单 IO 线程高频向线程池注入任务测试（模拟 IO 线程收到完成包后派发）
    coro::Task<void> ioInjectorBench(TestedPool &tp, int totalTasks) {
        coro::AsyncScope scope;
        for (int i = 0; i < totalTasks; ++i) {
            scope.spawn([](TestedPool &p) -> coro::Task<void> {
                auto start = std::chrono::steady_clock::now();
                co_await p.schedule();
                auto end = std::chrono::steady_clock::now();
                record_latency(std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count());
            }(tp));
        }
        co_await scope.join();
    }

    void printReport(const std::string &title, double total_time_sec) {
        std::vector<uint32_t> all_latencies;
        for (auto *t : g_collector.all_threads) {
            all_latencies.insert(all_latencies.end(), t->latencies_ns.begin(), t->latencies_ns.end());
            t->latencies_ns.clear();
        }

        if (all_latencies.empty()) {
            std::cout << "No samples collected!\n";
            return;
        }

        std::sort(all_latencies.begin(), all_latencies.end());

        size_t total_ops = all_latencies.size();
        double qps = total_ops / total_time_sec;

        auto get_pct = [&](double pct) -> double {
            size_t idx = static_cast<size_t>(std::ceil(pct * total_ops / 100.0)) - 1;
            return all_latencies[std::clamp(idx, size_t(0), total_ops - 1)] / 1000.0; // 转微秒 (us)
        };

        double sum = std::accumulate(all_latencies.begin(), all_latencies.end(), 0.0);
        double avg_us = (sum / total_ops) / 1000.0;

        std::cout << "\n======================================================\n";
        std::cout << " Benchmark: " << title << "\n";
        std::cout << "======================================================\n";
        std::cout << " Total Hops:     " << total_ops << " ops\n";
        std::cout << " Total Time:     " << std::fixed << std::setprecision(4) << total_time_sec << " s\n";
        std::cout << " Throughput:     " << std::fixed << std::setprecision(2) << qps << " Ops/sec (" << (qps / 10000.0)
                  << " 万/秒)\n";
        std::cout << "---------------- Latency (Microseconds) --------------\n";
        std::cout << " Min:            " << std::fixed << std::setprecision(2) << all_latencies.front() / 1000.0
                  << " us\n";
        std::cout << " Avg:            " << avg_us << " us\n";
        std::cout << " P50 (Median):   " << get_pct(50.0) << " us\n";
        std::cout << " P90:            " << get_pct(90.0) << " us\n";
        std::cout << " P99:            " << get_pct(99.0) << " us\n";
        std::cout << " P99.9:          " << get_pct(99.9) << " us\n";
        std::cout << " Max:            " << get_pct(100.0) << " us\n";
        std::cout << "======================================================\n\n";

        g_collector.all_threads.clear();
    }

} // namespace bench

int main() {
    constexpr int CONCURRENT_CLIENTS = 5000;
    constexpr int HOPS_PER_CLIENT = 33; // 模拟 264KB / 8KB 的分块调用次数
    constexpr int THREAD_POOL_SIZE = 16;

    // -------------------------------------------------------------
    // 场景 A：跨池调度效率测试
    // -------------------------------------------------------------
    {
        std::cout << "Running Scenario A: PingPong test...\n\n";
        constexpr int SCHEDULE_COUNT = 500000;

        auto t0 = std::chrono::steady_clock::now();

        TestedPool tp1(14);
        TestedPool tp2(2);
        syncWait(bench::pingpongTest(tp1, tp2, SCHEDULE_COUNT));

        auto   t1 = std::chrono::steady_clock::now();
        double elapsed = std::chrono::duration_cast<std::chrono::duration<double>>(t1 - t0).count();

        bench::printReport("PingPong test", elapsed);
    }

    std::cout << "Initializing ThreadPool with " << THREAD_POOL_SIZE << " workers...\n";
    TestedPool tp(THREAD_POOL_SIZE);

    // -------------------------------------------------------------
    // 场景 B：5000 并发突发测试（模拟全量并发请求到达时的车踩车现象）
    // -------------------------------------------------------------
    {
        std::cout << "Running Scenario B: 5000 Concurrent Coroutines Contention Bench...\n";
        coro::AsyncScope scope;

        auto t0 = std::chrono::steady_clock::now();

        for (int i = 0; i < CONCURRENT_CLIENTS; ++i) { scope.spawn(bench::clientSessionBench(tp, HOPS_PER_CLIENT)); }

        // 等待 165,000 次调度全部完成
        auto joinTask = [&]() -> coro::Task<void> { co_await scope.join(); };

        coro::syncWait(joinTask());

        auto   t1 = std::chrono::steady_clock::now();
        double elapsed = std::chrono::duration_cast<std::chrono::duration<double>>(t1 - t0).count();

        bench::printReport("5000 Connections x 33 Hops (Total 165k ops)", elapsed);
    }

    // -------------------------------------------------------------
    // 场景 C：持续吞吐压测（单生产者连续推送 20 万次调度）
    // -------------------------------------------------------------
    {
        std::cout << "Running Scenario C: Single Producer Sequential Injection (200k ops)...\n";
        constexpr int INJECT_COUNT = 200000;

        auto t0 = std::chrono::steady_clock::now();

        auto injectTask = [&]() -> coro::Task<void> { co_await bench::ioInjectorBench(tp, INJECT_COUNT); };
        syncWait(injectTask());

        auto   t1 = std::chrono::steady_clock::now();
        double elapsed = std::chrono::duration_cast<std::chrono::duration<double>>(t1 - t0).count();

        bench::printReport("Single-Thread Injection (200k sequential hops)", elapsed);
    }

    return 0;
}