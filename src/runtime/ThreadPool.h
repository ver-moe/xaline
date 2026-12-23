#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace xaline::runtime {

class ThreadPool {
    std::vector<std::thread> mWorkers;
    std::deque<std::function<void()>> mQueue;
    mutable std::mutex mMutex;
    std::condition_variable mCv;
    std::condition_variable mIdleCv;
    std::size_t mInFlight = 0;
    bool mStopping = false;

public:
    explicit ThreadPool(int numThreads = 2) {
        if (numThreads < 1) numThreads = 1;
        mWorkers.reserve(static_cast<std::size_t>(numThreads));
        for (int i = 0; i < numThreads; ++i) {
            mWorkers.emplace_back([this] { workerLoop(); });
        }
    }

    ~ThreadPool() { shutdown(); }

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    bool post(std::function<void()> fn) {
        {
            std::lock_guard lock(mMutex);
            if (mStopping) return false;
            mQueue.push_back(std::move(fn));
        }
        mCv.notify_one();
        return true;
    }

    void waitIdle() {
        std::unique_lock lock(mMutex);
        mIdleCv.wait(lock, [this] { return mQueue.empty() && mInFlight == 0; });
    }

    void shutdown() {
        {
            std::lock_guard lock(mMutex);
            if (mStopping) return;
            mStopping = true;
        }
        mCv.notify_all();
        for (auto& t : mWorkers) {
            if (t.joinable()) t.join();
        }
        mWorkers.clear();
    }

    int threadCount() const noexcept { return static_cast<int>(mWorkers.size()); }

private:
    void workerLoop() {
        while (true) {
            std::function<void()> task;
            {
                std::unique_lock lock(mMutex);
                mCv.wait(lock, [this] { return mStopping || !mQueue.empty(); });
                if (mStopping && mQueue.empty()) return;
                task = std::move(mQueue.front());
                mQueue.pop_front();
                ++mInFlight;
            }
            try {
                task();
            } catch (...) {
            }
            {
                std::lock_guard lock(mMutex);
                --mInFlight;
                if (mQueue.empty() && mInFlight == 0) {
                    mIdleCv.notify_all();
                }
            }
        }
    }
};

} // namespace xaline::runtime
