#pragma once

#include <atomic>
#include <cstddef>
#include <thread>

#if defined(_WIN32_WINNT) || defined(_WIN32)
#    include <intrin.h>
#    define CPU_PAUSE() _mm_pause()
#elif defined(__GNUC__) || defined(__clang__)
#    define CPU_PAUSE() __builtin_ia32_pause()
#else
#    define CPU_PAUSE() std::this_thread::yield()
#endif

extern "C" __declspec(dllimport) int __stdcall SwitchToThread();
extern "C" __declspec(dllimport) unsigned long SleepEx(unsigned long dwMilliseconds, int bAlertable);

namespace xaline::coro {

    class SpinMutex {
        static constexpr size_t MAX_SPIN_COUNT = 16;

    public:
        SpinMutex() noexcept = default;

        bool try_lock() noexcept { return !mLocked.exchange(true, std::memory_order_acquire); }

        void lock() noexcept {
            while (!try_lock()) {
                static const std::uint32_t INITAL_SPIN_COUNT =
                    std::thread::hardware_concurrency() > 1 ? 0 : MAX_SPIN_COUNT;

                while (mLocked.load(std::memory_order_relaxed)) {
                    std::uint32_t spunCount = INITAL_SPIN_COUNT;
                    if (spunCount) [[likely]] {
                        const std::uint32_t loopCount = 2u << spunCount;
                        for (std::uint32_t i = 0; i < loopCount; ++i) {
                            CPU_PAUSE();
                            CPU_PAUSE();
                        }
                        ++spunCount;
                        if (spunCount == 0) spunCount = 10;
                        continue;
                    }
                    yieldThread(spunCount);
                }
            }
        }

        void unlock() noexcept { mLocked.store(false, std::memory_order_release); }

    private:
        static void yieldThread(std::uint32_t &spunCount) noexcept {
            const auto yieldCount = spunCount - MAX_SPIN_COUNT;
            if (yieldCount % 20 == 19) {
                SleepEx(1, 0);
            } else if (yieldCount % 5 == 4) {
                SleepEx(0, 0);
            } else {
                SwitchToThread();
            }
            ++spunCount;
            if (spunCount == 0) spunCount = 10;
        }

        std::atomic<bool> mLocked;
    };

} // namespace xaline::coro