#pragma once

#include <utility>
#include <windows.h>

namespace xaline::coro::win32 {

    class Handle {
        HANDLE mHandle = INVALID_HANDLE_VALUE;

    public:
        Handle() = default;
        Handle(HANDLE handle) noexcept : mHandle(handle) {}
        ~Handle() noexcept { close(); }

        Handle(const Handle &) = delete;
        Handle &operator=(const Handle &) = delete;

        Handle(Handle &&other) noexcept : mHandle(std::exchange(other.mHandle, INVALID_HANDLE_VALUE)) {}
        Handle &operator=(Handle &&other) noexcept {
            if (this != &other) {
                close();
                mHandle = std::exchange(other.mHandle, INVALID_HANDLE_VALUE);
            }
            return *this;
        }
        Handle &operator=(HANDLE handle) noexcept {
            close();
            mHandle = std::exchange(handle, INVALID_HANDLE_VALUE);
            return *this;
        }

        void close() noexcept {
            if (mHandle != INVALID_HANDLE_VALUE) {
                CloseHandle(mHandle);
                mHandle = INVALID_HANDLE_VALUE;
            }
        }

        HANDLE get() const noexcept { return mHandle; }
        bool   isValid() const noexcept { return mHandle != INVALID_HANDLE_VALUE; }
    };

} // namespace xaline::coro::win32