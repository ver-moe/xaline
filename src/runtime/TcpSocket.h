#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#ifdef _WIN32
#include <winsock2.h>
#include <mswsock.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#endif

#include "runtime/IoContext.h"
#include "runtime/Task.h"

namespace xaline::runtime {

struct IoResult {
    std::size_t bytes = 0;
    int error = 0; // 0 = success, otherwise OS error code (WSA / errno)
};

class WinsockGuard {
public:
    static void ensureInit();
};

class TcpSocket {
#ifdef _WIN32
    SOCKET mSock = INVALID_SOCKET;
    LPFN_ACCEPTEX mAcceptEx = nullptr;
    LPFN_GETACCEPTEXSOCKADDRS mGetAcceptExSockaddrs = nullptr;
    bool mSkipCompletionOnSuccess = false;
#else
    int mFd = -1;
    bool mIsUnix = false;
    std::string mUnixPath;
#endif
    bool mCancelled = false;
    IoContext* mIo = nullptr;
    std::string mPeerIp;
    uint16_t mLocalPort = 0;

public:
    TcpSocket() noexcept = default;
    explicit TcpSocket(IoContext* io) noexcept : mIo(io) {}
    ~TcpSocket() noexcept { close(); }

    TcpSocket(const TcpSocket&) = delete;
    TcpSocket& operator=(const TcpSocket&) = delete;
    TcpSocket(TcpSocket&& o) noexcept;
    TcpSocket& operator=(TcpSocket&& o) noexcept;

    bool valid() const noexcept {
#ifdef _WIN32
        return mSock != INVALID_SOCKET;
#else
        return mFd >= 0;
#endif
    }

    int openTcpV4(IoContext& io);
    int listen(std::string_view bindHost, uint16_t port, int backlog = 1024);
    int openUnix(IoContext& io);
    int listenUnix(std::string_view path, uint32_t mode = 0660, int backlog = 1024);
    void close() noexcept;
    void cancelIo() noexcept;

    uint16_t localPort() const noexcept { return mLocalPort; }
    bool isUnix() const noexcept {
#ifdef _WIN32
        return false;
#else
        return mIsUnix;
#endif
    }
    std::string_view unixPath() const noexcept {
#ifdef _WIN32
        return {};
#else
        return mUnixPath;
#endif
    }
    const std::string& peerIp() const noexcept { return mPeerIp; }
    IoContext* ioContext() const noexcept { return mIo; }

    coro::Task<int> accept(TcpSocket& clientOut);
    coro::Task<IoResult> recv(void* buf, std::size_t len, int timeoutMs = 0);
    coro::Task<int> sendAll(const void* buf, std::size_t len, int timeoutMs = 15000);
    coro::Task<int> sendvAll(const void* buf1, std::size_t len1, const void* buf2, std::size_t len2, int timeoutMs = 15000);
#ifndef _WIN32
    // Wait until socket becomes readable/closed without holding a receive buffer (zero-buffer idle keep-alive!)
    coro::Task<int> waitReadable(int timeoutMs = 0);
#endif

#ifdef _WIN32
    // Direct zero-allocation awaiters (embed OVERLAPPED + IoTimerNode inside caller's coroutine frame)
    struct DirectRecvAwaiter : IoOperation {
        SOCKET sock = INVALID_SOCKET;
        IoContext* io = nullptr;
        WSABUF wsaBuf{};
        int timeoutMs = 0;
        bool skipOnSuccess = false;
        bool preCancelled = false;
        bool timerArmed = false;
        IoTimerNode timerNode{};

        ~DirectRecvAwaiter() noexcept {
            if (timerArmed && io) {
                io->cancelIoTimer(timerNode);
                timerArmed = false;
            }
        }

        static void onTimeout(void* p) noexcept {
            auto* self = static_cast<DirectRecvAwaiter*>(p);
            CancelIoEx(reinterpret_cast<HANDLE>(self->sock), static_cast<OVERLAPPED*>(self));
        }

        bool await_ready() const noexcept { return false; }

        bool await_suspend(std::coroutine_handle<> h) {
            if (!io || sock == INVALID_SOCKET) {
                errorCode = WSAEINVAL;
                return false;
            }
            if (preCancelled) {
                errorCode = WSA_OPERATION_ABORTED;
                return false;
            }
            continuation = h;
            DWORD flags = 0;
            int rc = WSARecv(sock, &wsaBuf, 1, &bytesTransferred, &flags, this, nullptr);
            if (rc == 0) {
                if (skipOnSuccess) {
                    errorCode = ERROR_SUCCESS;
                    return false;
                }
                if (timeoutMs > 0) {
                    timerArmed = true;
                    io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                }
                return true;
            }
            int err = WSAGetLastError();
            if (err == WSA_IO_PENDING) {
                if (timeoutMs > 0) {
                    timerArmed = true;
                    io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                }
                return true;
            }
            errorCode = static_cast<DWORD>(err);
            return false;
        }

        IoResult await_resume() noexcept {
            if (timerArmed && io) {
                io->cancelIoTimer(timerNode);
                timerArmed = false;
            }
            return IoResult{bytesTransferred, static_cast<int>(errorCode)};
        }
    };

    struct DirectSendvAwaiter : IoOperation {
        SOCKET sock = INVALID_SOCKET;
        IoContext* io = nullptr;
        WSABUF bufs[2]{};
        DWORD bufCount = 0;
        int timeoutMs = 15000;
        bool skipOnSuccess = false;
        bool preCancelled = false;
        bool timerArmed = false;
        IoTimerNode timerNode{};

        ~DirectSendvAwaiter() noexcept {
            if (timerArmed && io) {
                io->cancelIoTimer(timerNode);
                timerArmed = false;
            }
        }

        static void onTimeout(void* p) noexcept {
            auto* self = static_cast<DirectSendvAwaiter*>(p);
            CancelIoEx(reinterpret_cast<HANDLE>(self->sock), static_cast<OVERLAPPED*>(self));
        }

        bool await_ready() const noexcept { return false; }

        bool await_suspend(std::coroutine_handle<> h) {
            if (!io || sock == INVALID_SOCKET) {
                errorCode = WSAEINVAL;
                return false;
            }
            if (preCancelled) {
                errorCode = WSA_OPERATION_ABORTED;
                return false;
            }
            if (bufCount == 0) {
                errorCode = ERROR_SUCCESS;
                bytesTransferred = 0;
                return false;
            }
            continuation = h;
            int rc = WSASend(sock, bufs, bufCount, &bytesTransferred, 0, this, nullptr);
            if (rc == 0) {
                if (skipOnSuccess) {
                    errorCode = ERROR_SUCCESS;
                    return false;
                }
                if (timeoutMs > 0) {
                    timerArmed = true;
                    io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                }
                return true;
            }
            int err = WSAGetLastError();
            if (err == WSA_IO_PENDING) {
                if (timeoutMs > 0) {
                    timerArmed = true;
                    io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                }
                return true;
            }
            errorCode = static_cast<DWORD>(err);
            return false;
        }

        IoResult await_resume() noexcept {
            if (timerArmed && io) {
                io->cancelIoTimer(timerNode);
                timerArmed = false;
            }
            return IoResult{bytesTransferred, static_cast<int>(errorCode)};
        }
    };

    DirectRecvAwaiter recvDirect(void* buf, std::size_t len, int timeoutMs = 0) noexcept {
        DirectRecvAwaiter aw{};
        aw.sock = mSock;
        aw.io = mIo;
        aw.wsaBuf.buf = static_cast<CHAR*>(buf);
        aw.wsaBuf.len = static_cast<ULONG>(std::min<std::size_t>(len, 1u << 24));
        aw.timeoutMs = timeoutMs;
        aw.skipOnSuccess = mSkipCompletionOnSuccess;
        aw.preCancelled = mCancelled;
        return aw;
    }

    DirectSendvAwaiter sendvDirect(
        const void* buf1, std::size_t len1,
        const void* buf2, std::size_t len2,
        int timeoutMs = 15000
    ) noexcept {
        DirectSendvAwaiter aw{};
        aw.sock = mSock;
        aw.io = mIo;
        aw.timeoutMs = timeoutMs;
        aw.skipOnSuccess = mSkipCompletionOnSuccess;
        aw.preCancelled = mCancelled;
        if (len1 > 0) {
            aw.bufs[aw.bufCount].buf = const_cast<CHAR*>(static_cast<const char*>(buf1));
            aw.bufs[aw.bufCount].len = static_cast<ULONG>(std::min<std::size_t>(len1, 1u << 24));
            ++aw.bufCount;
        }
        if (len2 > 0) {
            aw.bufs[aw.bufCount].buf = const_cast<CHAR*>(static_cast<const char*>(buf2));
            aw.bufs[aw.bufCount].len = static_cast<ULONG>(std::min<std::size_t>(len2, 1u << 24));
            ++aw.bufCount;
        }
        return aw;
    }
#else
    // Non-blocking immediate fast path on Linux epoll (zero coroutine alloc when socket is ready)
    bool tryRecvNow(void* buf, std::size_t len, IoResult& out) noexcept {
        if (!mIo || mFd < 0) { out = IoResult{0, EINVAL}; return true; }
        if (mCancelled || mIo->isStopping()) { out = IoResult{0, ECANCELED}; return true; }
        while (true) {
            ssize_t n = ::recv(mFd, buf, std::min<std::size_t>(len, 1u << 24), MSG_DONTWAIT);
            if (n >= 0) { out = IoResult{static_cast<std::size_t>(n), 0}; return true; }
            int err = errno;
            if (err == EINTR) continue;
            if (err == EAGAIN || err == EWOULDBLOCK) return false;
            out = IoResult{0, err};
            return true;
        }
    }

    // Returns 0 if sent completely, -1 if partial/EAGAIN (sentOut updated), or >0 OS error code
    int trySendvNow(
        const void* buf1, std::size_t len1,
        const void* buf2, std::size_t len2,
        std::size_t& sentOut
    ) noexcept {
        sentOut = 0;
        if (!mIo || mFd < 0) return EINVAL;
        if (mCancelled || mIo->isStopping()) return ECANCELED;
        if (len1 == 0 && len2 == 0) return 0;
        iovec iov[2]{};
        std::size_t iovCnt = 0;
        if (len1 > 0) {
            iov[iovCnt].iov_base = const_cast<void*>(buf1);
            iov[iovCnt].iov_len = std::min<std::size_t>(len1, 1u << 24);
            ++iovCnt;
        }
        if (len2 > 0) {
            iov[iovCnt].iov_base = const_cast<void*>(buf2);
            iov[iovCnt].iov_len = std::min<std::size_t>(len2, 1u << 24);
            ++iovCnt;
        }
        msghdr msg{};
        msg.msg_iov = iov;
        msg.msg_iovlen = iovCnt;
        while (true) {
            ssize_t n = ::sendmsg(mFd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n > 0) {
                sentOut = static_cast<std::size_t>(n);
                return (sentOut == len1 + len2) ? 0 : -1;
            }
            if (n == 0) return ECONNRESET;
            int err = errno;
            if (err == EINTR) continue;
            if (err == EAGAIN || err == EWOULDBLOCK) return -1;
            return err;
        }
    }
#endif
};

} // namespace xaline::runtime
