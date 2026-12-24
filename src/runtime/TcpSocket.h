#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#ifdef _WIN32
#include <winsock2.h>
#include <mswsock.h>
#include <ws2tcpip.h>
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
#else
    int mFd = -1;
#endif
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
    void close() noexcept;
    void cancelIo() noexcept;

    uint16_t localPort() const noexcept { return mLocalPort; }
    const std::string& peerIp() const noexcept { return mPeerIp; }
    IoContext* ioContext() const noexcept { return mIo; }

    coro::Task<int> accept(TcpSocket& clientOut);
    coro::Task<IoResult> recv(void* buf, std::size_t len, int timeoutMs = 0);
    coro::Task<int> sendAll(const void* buf, std::size_t len, int timeoutMs = 15000);
    coro::Task<int> sendvAll(const void* buf1, std::size_t len1, const void* buf2, std::size_t len2, int timeoutMs = 15000);
};

} // namespace xaline::runtime
