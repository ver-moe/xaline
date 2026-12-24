#pragma once

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <format>
#include <mutex>
#include <string_view>

namespace xaline::log {

enum class Level : int {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
    Silent = 4,
};

inline std::atomic<int> gLevel{static_cast<int>(Level::Info)};
inline std::mutex gLogMutex;

inline void setLevel(Level lvl) noexcept {
    gLevel.store(static_cast<int>(lvl), std::memory_order_relaxed);
}

inline Level getLevel() noexcept {
    return static_cast<Level>(gLevel.load(std::memory_order_relaxed));
}

inline const char* levelName(Level lvl) noexcept {
    switch (lvl) {
    case Level::Debug: return "DEBUG";
    case Level::Info:  return "INFO ";
    case Level::Warn:  return "WARN ";
    case Level::Error: return "ERROR";
    default:           return "     ";
    }
}

inline void writeLine(Level lvl, std::string_view msg) {
    if (static_cast<int>(lvl) < gLevel.load(std::memory_order_relaxed)) return;

    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tmBuf{};
#ifdef _WIN32
    localtime_s(&tmBuf, &tt);
#else
    localtime_r(&tt, &tmBuf);
#endif
    char timeBuf[80];
    std::snprintf(
        timeBuf, sizeof(timeBuf), "%04d-%02d-%02d %02d:%02d:%02d",
        tmBuf.tm_year + 1900, tmBuf.tm_mon + 1, tmBuf.tm_mday,
        tmBuf.tm_hour, tmBuf.tm_min, tmBuf.tm_sec
    );

    std::lock_guard lock(gLogMutex);
    std::FILE* out = (lvl >= Level::Warn) ? stderr : stdout;
    std::fprintf(out, "[%s] [%s] %.*s\n", timeBuf, levelName(lvl),
                 static_cast<int>(msg.size()), msg.data());
    std::fflush(out);
}

template <typename... Args>
inline void debug(std::format_string<Args...> fmt, Args&&... args) {
    if (static_cast<int>(Level::Debug) < gLevel.load(std::memory_order_relaxed)) return;
    writeLine(Level::Debug, std::format(fmt, std::forward<Args>(args)...));
}

template <typename... Args>
inline void info(std::format_string<Args...> fmt, Args&&... args) {
    if (static_cast<int>(Level::Info) < gLevel.load(std::memory_order_relaxed)) return;
    writeLine(Level::Info, std::format(fmt, std::forward<Args>(args)...));
}

template <typename... Args>
inline void warn(std::format_string<Args...> fmt, Args&&... args) {
    if (static_cast<int>(Level::Warn) < gLevel.load(std::memory_order_relaxed)) return;
    writeLine(Level::Warn, std::format(fmt, std::forward<Args>(args)...));
}

template <typename... Args>
inline void error(std::format_string<Args...> fmt, Args&&... args) {
    if (static_cast<int>(Level::Error) < gLevel.load(std::memory_order_relaxed)) return;
    writeLine(Level::Error, std::format(fmt, std::forward<Args>(args)...));
}

} // namespace xaline::log
