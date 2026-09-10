#pragma once

#include <coroutine>

#ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace xaline::coro {

    struct IoOperation : public OVERLAPPED {
        std::coroutine_handle<> mContinuation = nullptr;
        DWORD                   mBytesTransferred = 0;
        DWORD                   mErrorCode = 0;

        constexpr IoOperation() noexcept {
            Internal = 0;
            InternalHigh = 0;
            Offset = 0;
            OffsetHigh = 0;
            hEvent = 0;
        }
    };

} // namespace xaline::coro