#pragma once

#include <cstdint>
#include <system_error>
#include "IoOperation.h"
#include "support/Expected.h"

namespace xaline::coro {

    struct [[nodiscard]] FileOperation : coro::IoOperation {
        HANDLE mFileHandle;
        LPVOID mBuffer;
        DWORD  mBufferSize;

        FileOperation(HANDLE fileHandle, uint64_t offset, LPVOID buffer, size_t bufferSize) noexcept :
            mFileHandle(fileHandle), mBuffer(buffer), mBufferSize(std::min((DWORD)bufferSize, DWORD{0xFFFFFFFF})) {
            Offset = static_cast<DWORD>(offset);
            OffsetHigh = static_cast<DWORD>(offset >> 32);
        }
        HANDLE getCancelableHandle() const noexcept { return mFileHandle; }

        bool await_ready() const noexcept { return false; }

        Expected<size_t, std::error_code> await_resume() noexcept {
            if (mErrorCode != ERROR_SUCCESS) {
                return {unexpected, static_cast<int>(mErrorCode), std::system_category()};
            }
            return mBytesTransferred;
        }

        // 若结果为需要挂起(ERROR_IO_PENDING)，返回false，否则返回true。自动设置 mErrorCode
        bool handleIoResult(bool ok) noexcept {
            if (ok == TRUE) return false;
            int err = GetLastError();
            if (err == ERROR_IO_PENDING) return true;
            mErrorCode = err;
            return false;
        }
    };

} // namespace xaline::coro