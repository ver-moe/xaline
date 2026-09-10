#pragma once

#include <cstdint>
#include <utility>
#include <winsock2.h>

namespace xaline::net::win32 {

    using socket_t = std::uintptr_t;

    class SocketHandle {
        socket_t mHandle = INVALID_SOCKET;

    public:
        SocketHandle() = default;
        SocketHandle(socket_t handle) noexcept : mHandle(handle) {}
        ~SocketHandle() { close(); }

        SocketHandle(const SocketHandle &) = delete;
        SocketHandle &operator=(const SocketHandle &) = delete;

        SocketHandle(SocketHandle &&other) noexcept : mHandle(std::exchange(other.mHandle, INVALID_SOCKET)) {}
        SocketHandle &operator=(SocketHandle &&other) noexcept {
            if (this != &other) {
                close();
                mHandle = std::exchange(other.mHandle, INVALID_SOCKET);
            }
            return *this;
        }
        SocketHandle &operator=(socket_t handle) noexcept {
            close();
            mHandle = std::exchange(handle, INVALID_SOCKET);
            return *this;
        }

        void close() noexcept {
            if (mHandle != INVALID_SOCKET) {
                closesocket(mHandle);
                mHandle = INVALID_SOCKET;
            }
        }

        socket_t get() const noexcept { return mHandle; }
        bool     isValid() const noexcept { return mHandle != INVALID_SOCKET; }
    };

} // namespace xaline::net::win32