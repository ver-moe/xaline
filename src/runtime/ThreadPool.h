#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <climits>
#include <pthread.h>
#include <unistd.h>
#endif

namespace xaline::runtime {

class ThreadPool {
#ifdef _WIN32
    std::vector<std::thread> mWorkers;
#else
    std::vector<pthread_t> mWorkers;
#endif
    std::deque<std::function<void()>> mQueue;
    mutable std::mutex mMutex;
    std::condition_variable mCv;
    std::condition_variable mIdleCv;
    std::size_t mInFlight = 0;
    std::size_t mWaiting = 0;
    bool mStopping = false;
    bool mStarted = false;

#ifndef _WIN32
    static void* posixWorkerEntry(void* arg) {
        static_cast<ThreadPool*>(arg)->workerLoop();
        return nullptr;
    }
#endif

public:
    explicit ThreadPool(int numThreads = 1, bool autoStart = true) {
        if (autoStart) {
            start(numThreads);
        }
    }

    void start(int numThreads = 1) {
        if (numThreads < 1) numThreads = 1;
        {
            std::lock_guard lock(mMutex);
            if (mStarted || mStopping) return;
            mStarted = true;
        }
        mWorkers.reserve(static_cast<std::size_t>(numThreads));
#ifdef _WIN32
        try {
            for (int i = 0; i < numThreads; ++i) {
                mWorkers.emplace_back([this] { workerLoop(); });
            }
        } catch (...) {
            shutdown();
            throw;
        }
#else
        // Use compact 512 KiB worker thread stack instead of glibc's 8 MiB default (saves 7.5 MiB VM/worker)
        std::size_t stackBytes = 512u * 1024u;
#ifdef PTHREAD_STACK_MIN
        std::size_t sysMin = static_cast<std::size_t>(PTHREAD_STACK_MIN);
        if (sysMin > stackBytes) stackBytes = sysMin;
#endif
        pthread_attr_t attr;
        bool hasAttr = (pthread_attr_init(&attr) == 0);
        if (hasAttr) {
            pthread_attr_setstacksize(&attr, stackBytes);
        }
        int lastErr = 0;
        for (int i = 0; i < numThreads; ++i) {
            pthread_t tid{};
            int rc = pthread_create(&tid, hasAttr ? &attr : nullptr, &ThreadPool::posixWorkerEntry, this);
            if (rc != 0 && hasAttr) {
                rc = pthread_create(&tid, nullptr, &ThreadPool::posixWorkerEntry, this);
            }
            if (rc == 0) {
                mWorkers.push_back(tid);
            } else {
                lastErr = rc;
                break;
            }
        }
        if (hasAttr) {
            pthread_attr_destroy(&attr);
        }
        if (mWorkers.size() < static_cast<std::size_t>(numThreads)) {
            shutdown();
            throw std::runtime_error("ThreadPool: pthread_create failed (rc=" + std::to_string(lastErr) + ")");
        }
#endif
        mCv.notify_all();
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
#ifdef _WIN32
        for (auto& t : mWorkers) {
            if (t.joinable()) t.join();
        }
#else
        for (pthread_t tid : mWorkers) {
            pthread_join(tid, nullptr);
        }
#endif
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
