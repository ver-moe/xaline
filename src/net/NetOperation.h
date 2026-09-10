#pragma once

#include "coroutine/IoContext.h"
#include "Handle.h"

namespace xaline::net {

    struct [[nodiscard]] NetOperation : coro::IoOperation {
        bool await_ready() const noexcept { return false; }

        // 若结果为需要挂起(WSA_IO_PENDING)，返回true，否则返回false。自动设置 mErrorCode
        bool handleIoResult(bool ok) noexcept {
            if (ok == TRUE) return false;
            return getAndCheckErrorCode();
        }

        // 若结果为需要挂起(WSA_IO_PENDING)，返回true，否则返回false。自动设置 mErrorCode
        bool handleIoResult(int result) noexcept {
            if (result != SOCKET_ERROR) return false;
            return getAndCheckErrorCode();
        }

        bool getAndCheckErrorCode() noexcept {
            int err = WSAGetLastError();
            if (err == WSA_IO_PENDING) return true;
            mErrorCode = err;
            return false;
        }

        // 如有错误，自动设置 mErrorCode，返回nullptr
        template <typename Func>
            requires std::is_pointer_v<Func> && std::is_function_v<std::remove_pointer_t<Func>>
        Func getExFuncPtr(win32::SocketHandle &handle, GUID guid) noexcept {
            Func  lpfnEx = NULL;
            DWORD bytes = 0;
            int   result = WSAIoctl(
                handle.get(),
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                &guid,
                sizeof(guid),
                &lpfnEx,
                sizeof(lpfnEx),
                &bytes,
                NULL,
                NULL
            );
            if (result == SOCKET_ERROR) {
                mErrorCode = WSAGetLastError();
                return nullptr;
            }
            return lpfnEx;
        }
    };

} // namespace xaline::net