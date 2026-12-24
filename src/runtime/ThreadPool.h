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
    std::size_t mWaiting = 0;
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
        bool shouldNotify = false;
        {
            std::lock_guard lock(mMutex);
            if (mStopping) return false;
            mQueue.push_back(std::move(fn));
            shouldNotify = (mWaiting > 0);
        }
        if (shouldNotify) {
            mCv.notify_one();
        }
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
        std::unique_lock lock(mMutex);
        while (true) {
            if (mQueue.empty()) {
                if (mInFlight == 0) {
                    mIdleCv.notify_all();
                }
                if (mStopping) return;
                ++mWaiting;
                mCv.wait(lock, [this] { return mStopping || !mQueue.empty(); });
                --mWaiting;
                if (mStopping && mQueue.empty()) return;
            }
            std::function<void()> task = std::move(mQueue.front());
            mQueue.pop_front();
            ++mInFlight;
            lock.unlock();
            try {
                task();
            } catch (...) {
            }
            lock.lock();
            --mInFlight;
        }
    }
};

} // namespace xaline::runtime
