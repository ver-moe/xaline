#include "runtime/TcpSocket.h"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <utility>

#ifndef _WIN32
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace xaline::runtime {

void WinsockGuard::ensureInit() {
#ifdef _WIN32
    static std::once_flag flag;
    std::call_once(flag, [] {
        WSADATA wsa{};
        int rc = WSAStartup(MAKEWORD(2, 2), &wsa);
        if (rc != 0) {
            throw std::runtime_error("WSAStartup failed");
        }
    });
#endif
}

TcpSocket::TcpSocket(TcpSocket&& o) noexcept
#ifdef _WIN32
    : mSock(std::exchange(o.mSock, INVALID_SOCKET)),
      mAcceptEx(std::exchange(o.mAcceptEx, nullptr)),
      mGetAcceptExSockaddrs(std::exchange(o.mGetAcceptExSockaddrs, nullptr)),
      mSkipCompletionOnSuccess(std::exchange(o.mSkipCompletionOnSuccess, false)),
#else
    : mFd(std::exchange(o.mFd, -1)),
      mIsUnix(std::exchange(o.mIsUnix, false)),
      mUnixPath(std::move(o.mUnixPath)),
#endif
      mCancelled(std::exchange(o.mCancelled, false)),
      mIo(std::exchange(o.mIo, nullptr)),
      mPeerIp(std::move(o.mPeerIp)),
      mLocalPort(std::exchange(o.mLocalPort, 0)) {}

TcpSocket& TcpSocket::operator=(TcpSocket&& o) noexcept {
    if (this != &o) {
        close();
#ifdef _WIN32
        mSock = std::exchange(o.mSock, INVALID_SOCKET);
        mAcceptEx = std::exchange(o.mAcceptEx, nullptr);
        mGetAcceptExSockaddrs = std::exchange(o.mGetAcceptExSockaddrs, nullptr);
        mSkipCompletionOnSuccess = std::exchange(o.mSkipCompletionOnSuccess, false);
#else
        mFd = std::exchange(o.mFd, -1);
        mIsUnix = std::exchange(o.mIsUnix, false);
        mUnixPath = std::move(o.mUnixPath);
#endif
        mCancelled = std::exchange(o.mCancelled, false);
        mIo = std::exchange(o.mIo, nullptr);
        mPeerIp = std::move(o.mPeerIp);
        mLocalPort = std::exchange(o.mLocalPort, 0);
    }
    return *this;
}

void TcpSocket::close() noexcept {
#ifdef _WIN32
    if (mSock != INVALID_SOCKET) {
        closesocket(mSock);
        mSock = INVALID_SOCKET;
    }
    mSkipCompletionOnSuccess = false;
#else
    if (mFd >= 0) {
        if (mIo) mIo->removeFd(mFd);
        ::close(mFd);
        mFd = -1;
    }
    if (!mUnixPath.empty()) {
        ::unlink(mUnixPath.c_str());
        mUnixPath.clear();
    }
    mIsUnix = false;
#endif
    mCancelled = false;
}

void TcpSocket::cancelIo() noexcept {
    mCancelled = true;
#ifdef _WIN32
    if (mSock != INVALID_SOCKET) {
        CancelIoEx(reinterpret_cast<HANDLE>(mSock), nullptr);
    }
#else
    if (mFd >= 0 && mIo) {
        mIo->cancelFd(mFd);
    }
#endif
}

int TcpSocket::openTcpV4(IoContext& io) {
    WinsockGuard::ensureInit();
    close();
    mIo = &io;
    mCancelled = false;
#ifdef _WIN32
    mSock = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (mSock == INVALID_SOCKET) return WSAGetLastError();
    if (!io.attach(reinterpret_cast<HANDLE>(mSock))) {
        int err = static_cast<int>(GetLastError());
        close();
        return err;
    }
    mSkipCompletionOnSuccess = (SetFileCompletionNotificationModes(
        reinterpret_cast<HANDLE>(mSock),
        FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE
    ) != FALSE);
    BOOL nodelay = TRUE;
    setsockopt(mSock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
    return 0;
#else
    mFd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (mFd < 0) return errno;
    int nodelay = 1;
    setsockopt(mFd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    return 0;
#endif
}

int TcpSocket::listen(std::string_view bindHost, uint16_t port, int backlog) {
    WinsockGuard::ensureInit();
#ifdef _WIN32
    if (mSock == INVALID_SOCKET || !mIo) return WSAEINVAL;

    BOOL reuse = TRUE;
    setsockopt(mSock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (bindHost.empty() || bindHost == "0.0.0.0" || bindHost == "*") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        std::string hostStr(bindHost);
        if (inet_pton(AF_INET, hostStr.c_str(), &addr.sin_addr) != 1) {
            return WSAEINVAL;
        }
    }

    if (::bind(mSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        return WSAGetLastError();
    }

    sockaddr_in bound{};
    int boundLen = sizeof(bound);
    if (getsockname(mSock, reinterpret_cast<sockaddr*>(&bound), &boundLen) == 0) {
        mLocalPort = ntohs(bound.sin_port);
    } else {
        mLocalPort = port;
    }

    if (::listen(mSock, backlog) == SOCKET_ERROR) {
        return WSAGetLastError();
    }

    GUID acceptGuid = WSAID_ACCEPTEX;
    DWORD bytes = 0;
    if (WSAIoctl(mSock, SIO_GET_EXTENSION_FUNCTION_POINTER, &acceptGuid, sizeof(acceptGuid),
                 &mAcceptEx, sizeof(mAcceptEx), &bytes, nullptr, nullptr) == SOCKET_ERROR) {
        return WSAGetLastError();
    }
    GUID addrGuid = WSAID_GETACCEPTEXSOCKADDRS;
    if (WSAIoctl(mSock, SIO_GET_EXTENSION_FUNCTION_POINTER, &addrGuid, sizeof(addrGuid),
                 &mGetAcceptExSockaddrs, sizeof(mGetAcceptExSockaddrs), &bytes, nullptr, nullptr) == SOCKET_ERROR) {
        return WSAGetLastError();
    }
    return 0;
#else
    if (mFd < 0 || !mIo) return EINVAL;

    int reuse = 1;
    setsockopt(mFd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
    setsockopt(mFd, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (bindHost.empty() || bindHost == "0.0.0.0" || bindHost == "*") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        std::string hostStr(bindHost);
        if (inet_pton(AF_INET, hostStr.c_str(), &addr.sin_addr) != 1) {
            return EINVAL;
        }
    }

    if (::bind(mFd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        return errno;
    }

    sockaddr_in bound{};
    socklen_t boundLen = sizeof(bound);
    if (getsockname(mFd, reinterpret_cast<sockaddr*>(&bound), &boundLen) == 0) {
        mLocalPort = ntohs(bound.sin_port);
    } else {
        mLocalPort = port;
    }

    if (::listen(mFd, backlog) < 0) {
        return errno;
    }
#ifdef TCP_FASTOPEN
    int tfoQlen = 128;
    setsockopt(mFd, IPPROTO_TCP, TCP_FASTOPEN, &tfoQlen, sizeof(tfoQlen));
#endif
    return 0;
#endif
}

int TcpSocket::openUnix(IoContext& io) {
#ifdef _WIN32
    (void)io;
    return WSAEOPNOTSUPP;
#else
    close();
    mIo = &io;
    mFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (mFd < 0) return errno;
    mIsUnix = true;
    return 0;
#endif
}

int TcpSocket::listenUnix(std::string_view path, uint32_t mode, int backlog) {
#ifdef _WIN32
    (void)path;
    (void)mode;
    (void)backlog;
    return WSAEOPNOTSUPP;
#else
    if (mFd < 0 || !mIo || !mIsUnix || path.empty()) return EINVAL;

    sockaddr_un addr{};
    if (path.size() >= sizeof(addr.sun_path)) return ENAMETOOLONG;

    std::string pathStr(path);
    std::filesystem::path fsPath(pathStr);
    if (fsPath.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(fsPath.parent_path(), ec);
    }

    // Safely remove stale socket file only if it really is a socket (never unlink regular files)
    struct stat st{};
    if (::lstat(pathStr.c_str(), &st) == 0) {
        if (S_ISSOCK(st.st_mode)) {
            ::unlink(pathStr.c_str());
        } else {
            return EADDRINUSE;
        }
    }

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, pathStr.data(), pathStr.size());
    addr.sun_path[pathStr.size()] = '\0';

    socklen_t addrLen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + pathStr.size() + 1);
    if (::bind(mFd, reinterpret_cast<sockaddr*>(&addr), addrLen) < 0) {
        return errno;
    }
    ::chmod(pathStr.c_str(), static_cast<mode_t>(mode & 0777u));

    if (::listen(mFd, backlog) < 0) {
        int err = errno;
        ::unlink(pathStr.c_str());
        return err;
    }
    mUnixPath = std::move(pathStr);
    mLocalPort = 0;
    return 0;
#endif
}

coro::Task<int> TcpSocket::accept(TcpSocket& clientOut) {
#ifdef _WIN32
    if (!mIo || mSock == INVALID_SOCKET || !mAcceptEx) co_return WSAEINVAL;
    int openErr = clientOut.openTcpV4(*mIo);
    if (openErr != 0) co_return openErr;

    constexpr DWORD kAddrLen = sizeof(sockaddr_in6) + 16;

    struct AcceptAwaiter : IoOperation {
        SOCKET listener;
        SOCKET client;
        LPFN_ACCEPTEX fnAcceptEx;
        bool skipOnSuccess = false;
        char addrBuf[kAddrLen * 2]{};

        bool await_ready() const noexcept { return false; }

        bool await_suspend(std::coroutine_handle<> h) noexcept {
            continuation = h;
            DWORD bytes = 0;
            BOOL ok = fnAcceptEx(listener, client, addrBuf, 0, kAddrLen, kAddrLen, &bytes, this);
            if (ok) {
                if (skipOnSuccess) {
                    errorCode = ERROR_SUCCESS;
                    return false;
                }
                return true;
            }
            int err = WSAGetLastError();
            if (err == WSA_IO_PENDING) return true;
            errorCode = static_cast<DWORD>(err);
            return false;
        }

        int await_resume() const noexcept { return static_cast<int>(errorCode); }
    };

    if (mCancelled) {
        clientOut.close();
        co_return WSA_OPERATION_ABORTED;
    }
    AcceptAwaiter aw{};
    aw.listener = mSock;
    aw.client = clientOut.mSock;
    aw.fnAcceptEx = mAcceptEx;
    aw.skipOnSuccess = mSkipCompletionOnSuccess;

    int err = co_await aw;
    if (err != 0) {
        clientOut.close();
        co_return err;
    }

    if (setsockopt(clientOut.mSock, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                   reinterpret_cast<const char*>(&mSock), sizeof(mSock)) == SOCKET_ERROR) {
        int sockErr = WSAGetLastError();
        clientOut.close();
        co_return sockErr;
    }

    if (mGetAcceptExSockaddrs) {
        sockaddr* localSa = nullptr;
        sockaddr* remoteSa = nullptr;
        INT localLen = 0;
        INT remoteLen = 0;
        mGetAcceptExSockaddrs(
            aw.addrBuf, 0, kAddrLen, kAddrLen,
            &localSa, &localLen, &remoteSa, &remoteLen
        );
        if (remoteSa && remoteSa->sa_family == AF_INET) {
            char ipBuf[INET_ADDRSTRLEN]{};
            auto* sin = reinterpret_cast<sockaddr_in*>(remoteSa);
            if (inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
                clientOut.mPeerIp = ipBuf;
            }
        } else if (remoteSa && remoteSa->sa_family == AF_INET6) {
            char ipBuf[INET6_ADDRSTRLEN]{};
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(remoteSa);
            if (inet_ntop(AF_INET6, &sin6->sin6_addr, ipBuf, sizeof(ipBuf))) {
                clientOut.mPeerIp = ipBuf;
            }
        }
    }
    co_return 0;
#else
    if (!mIo || mFd < 0) co_return EINVAL;

    while (true) {
        if (mCancelled || mIo->isStopping() || mFd < 0) co_return ECANCELED;

        sockaddr_storage ss{};
        socklen_t ssLen = sizeof(ss);
        int cfd = ::accept4(mFd, reinterpret_cast<sockaddr*>(&ss), &ssLen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd >= 0) {
            if (!mIsUnix) {
                int nodelay = 1;
                setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            }
            clientOut.close();
            clientOut.mIo = mIo;
            clientOut.mFd = cfd;
            clientOut.mIsUnix = mIsUnix;
            clientOut.mCancelled = false;
            clientOut.mPeerIp.clear();
            if (mIsUnix || ss.ss_family == AF_UNIX) {
                clientOut.mPeerIp = "127.0.0.1";
            } else if (ss.ss_family == AF_INET) {
                char ipBuf[INET_ADDRSTRLEN]{};
                auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
                if (inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
                    clientOut.mPeerIp = ipBuf;
                }
            } else if (ss.ss_family == AF_INET6) {
                char ipBuf[INET6_ADDRSTRLEN]{};
                auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
                if (inet_ntop(AF_INET6, &sin6->sin6_addr, ipBuf, sizeof(ipBuf))) {
                    clientOut.mPeerIp = ipBuf;
                }
            }
            co_return 0;
        }

        int err = errno;
        if (err == EINTR) continue;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            struct WaitRead {
                IoContext* io;
                int fd;
                bool await_ready() const noexcept { return false; }
                void await_suspend(std::coroutine_handle<> h) { io->watchRead(fd, h); }
                void await_resume() const noexcept {}
            };
            co_await WaitRead{mIo, mFd};
            continue;
        }
        co_return err;
    }
#endif
}

coro::Task<IoResult> TcpSocket::recv(void* buf, std::size_t len, int timeoutMs) {
#ifdef _WIN32
    if (!mIo || mSock == INVALID_SOCKET) co_return IoResult{0, WSAEINVAL};
    if (mCancelled) co_return IoResult{0, WSA_OPERATION_ABORTED};

    struct RecvAwaiter : IoOperation {
        SOCKET sock;
        IoContext* io;
        WSABUF wsaBuf;
        int timeoutMs;
        bool skipOnSuccess = false;
        bool timerArmed = false;
        IoTimerNode timerNode;

        ~RecvAwaiter() noexcept {
            if (timerArmed && io) {
                io->cancelIoTimer(timerNode);
                timerArmed = false;
            }
        }

        static void onTimeout(void* p) noexcept {
            auto* self = static_cast<RecvAwaiter*>(p);
            CancelIoEx(reinterpret_cast<HANDLE>(self->sock), static_cast<OVERLAPPED*>(self));
        }

        bool await_ready() const noexcept { return false; }

        bool await_suspend(std::coroutine_handle<> h) {
            continuation = h;
            DWORD flags = 0;
            int rc = WSARecv(sock, &wsaBuf, 1, &bytesTransferred, &flags, this, nullptr);
            if (rc == 0) {
                if (skipOnSuccess) {
                    errorCode = ERROR_SUCCESS;
                    return false;
                }
                if (timeoutMs > 0 && io) {
                    timerArmed = true;
                    io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                }
                return true;
            }
            int err = WSAGetLastError();
            if (err == WSA_IO_PENDING) {
                if (timeoutMs > 0 && io) {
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

    RecvAwaiter aw{};
    aw.sock = mSock;
    aw.io = mIo;
    aw.wsaBuf.buf = static_cast<CHAR*>(buf);
    aw.wsaBuf.len = static_cast<ULONG>(std::min<std::size_t>(len, 1u << 24));
    aw.timeoutMs = timeoutMs;
    aw.skipOnSuccess = mSkipCompletionOnSuccess;
    co_return co_await aw;
#else
    if (!mIo || mFd < 0) co_return IoResult{0, EINVAL};

    while (true) {
        if (mCancelled || mIo->isStopping() || mFd < 0) co_return IoResult{0, ECANCELED};

        ssize_t n = ::recv(mFd, buf, std::min<std::size_t>(len, 1u << 24), MSG_DONTWAIT);
        if (n >= 0) {
            co_return IoResult{static_cast<std::size_t>(n), 0};
        }
        int err = errno;
        if (err == EINTR) continue;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            struct WaitReadTimeout {
                IoContext* io;
                int fd;
                int timeoutMs;
                IoTimerNode timerNode;
                bool timerArmed = false;
                bool timedOut = false;

                ~WaitReadTimeout() noexcept {
                    if (timerArmed && io) {
                        io->cancelIoTimer(timerNode);
                        timerArmed = false;
                    }
                }

                static void onTimeout(void* p) noexcept {
                    auto* self = static_cast<WaitReadTimeout*>(p);
                    if (auto waiter = self->io->takeReadWaiter(self->fd)) {
                        self->timedOut = true;
                        waiter.resume();
                    }
                }

                bool await_ready() const noexcept { return false; }

                void await_suspend(std::coroutine_handle<> h) {
                    io->watchRead(fd, h);
                    if (timeoutMs > 0) {
                        timerArmed = true;
                        io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                    }
                }

                bool await_resume() noexcept {
                    if (timerArmed && io) {
                        io->cancelIoTimer(timerNode);
                        timerArmed = false;
                    }
                    return timedOut;
                }
            };

            WaitReadTimeout waitAw{};
            waitAw.io = mIo;
            waitAw.fd = mFd;
            waitAw.timeoutMs = timeoutMs;
            bool timedOut = co_await waitAw;
            if (timedOut) co_return IoResult{0, ETIMEDOUT};
            continue;
        }
        co_return IoResult{0, err};
    }
#endif
}

coro::Task<int> TcpSocket::sendAll(const void* buf, std::size_t len, int timeoutMs) {
    co_return co_await sendvAll(buf, len, nullptr, 0, timeoutMs);
}

coro::Task<int> TcpSocket::sendvAll(
    const void* buf1, std::size_t len1,
    const void* buf2, std::size_t len2,
    int timeoutMs
) {
#ifdef _WIN32
    if (!mIo || mSock == INVALID_SOCKET) co_return WSAEINVAL;
    if (mCancelled) co_return WSA_OPERATION_ABORTED;

    const char* p1 = static_cast<const char*>(buf1);
    const char* p2 = static_cast<const char*>(buf2);
    std::size_t rem1 = len1;
    std::size_t rem2 = len2;

    while (rem1 > 0 || rem2 > 0) {
        if (mCancelled) co_return WSA_OPERATION_ABORTED;
        struct SendAwaiter : IoOperation {
            SOCKET sock;
            IoContext* io;
            WSABUF bufs[2];
            DWORD bufCount;
            int timeoutMs;
            bool skipOnSuccess = false;
            bool timerArmed = false;
            IoTimerNode timerNode;

            ~SendAwaiter() noexcept {
                if (timerArmed && io) {
                    io->cancelIoTimer(timerNode);
                    timerArmed = false;
                }
            }

            static void onTimeout(void* p) noexcept {
                auto* self = static_cast<SendAwaiter*>(p);
                CancelIoEx(reinterpret_cast<HANDLE>(self->sock), static_cast<OVERLAPPED*>(self));
            }

            bool await_ready() const noexcept { return false; }

            bool await_suspend(std::coroutine_handle<> h) {
                continuation = h;
                int rc = WSASend(sock, bufs, bufCount, &bytesTransferred, 0, this, nullptr);
                if (rc == 0) {
                    if (skipOnSuccess) {
                        errorCode = ERROR_SUCCESS;
                        return false;
                    }
                    if (timeoutMs > 0 && io) {
                        timerArmed = true;
                        io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                    }
                    return true;
                }
                int err = WSAGetLastError();
                if (err == WSA_IO_PENDING) {
                    if (timeoutMs > 0 && io) {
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

        SendAwaiter aw{};
        aw.sock = mSock;
        aw.io = mIo;
        aw.timeoutMs = timeoutMs;
        aw.skipOnSuccess = mSkipCompletionOnSuccess;
        aw.bufCount = 0;
        if (rem1 > 0) {
            aw.bufs[aw.bufCount].buf = const_cast<CHAR*>(p1);
            aw.bufs[aw.bufCount].len = static_cast<ULONG>(std::min<std::size_t>(rem1, 1u << 24));
            ++aw.bufCount;
        }
        if (rem2 > 0) {
            aw.bufs[aw.bufCount].buf = const_cast<CHAR*>(p2);
            aw.bufs[aw.bufCount].len = static_cast<ULONG>(std::min<std::size_t>(rem2, 1u << 24));
            ++aw.bufCount;
        }

        IoResult res = co_await aw;
        if (res.error != 0) co_return res.error;
        if (res.bytes == 0) co_return WSAECONNRESET;

        std::size_t sent = res.bytes;
        if (rem1 > 0) {
            std::size_t take = std::min(rem1, sent);
            p1 += take;
            rem1 -= take;
            sent -= take;
        }
        if (sent > 0 && rem2 > 0) {
            std::size_t take = std::min(rem2, sent);
            p2 += take;
            rem2 -= take;
        }
    }
    co_return 0;
#else
    if (!mIo || mFd < 0) co_return EINVAL;

    const char* p1 = static_cast<const char*>(buf1);
    const char* p2 = static_cast<const char*>(buf2);
    std::size_t rem1 = len1;
    std::size_t rem2 = len2;

    while (rem1 > 0 || rem2 > 0) {
        if (mCancelled || mIo->isStopping() || mFd < 0) co_return ECANCELED;

        iovec iov[2]{};
        std::size_t iovCnt = 0;
        if (rem1 > 0) {
            iov[iovCnt].iov_base = const_cast<char*>(p1);
            iov[iovCnt].iov_len = std::min<std::size_t>(rem1, 1u << 24);
            ++iovCnt;
        }
        if (rem2 > 0) {
            iov[iovCnt].iov_base = const_cast<char*>(p2);
            iov[iovCnt].iov_len = std::min<std::size_t>(rem2, 1u << 24);
            ++iovCnt;
        }

        msghdr msg{};
        msg.msg_iov = iov;
        msg.msg_iovlen = iovCnt;

        ssize_t n = ::sendmsg(mFd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            std::size_t sent = static_cast<std::size_t>(n);
            if (rem1 > 0) {
                std::size_t take = std::min(rem1, sent);
                p1 += take;
                rem1 -= take;
                sent -= take;
            }
            if (sent > 0 && rem2 > 0) {
                std::size_t take = std::min(rem2, sent);
                p2 += take;
                rem2 -= take;
            }
            continue;
        }
        if (n == 0) co_return ECONNRESET;

        int err = errno;
        if (err == EINTR) continue;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            struct WaitWriteTimeout {
                IoContext* io;
                int fd;
                int timeoutMs;
                IoTimerNode timerNode;
                bool timerArmed = false;
                bool timedOut = false;

                ~WaitWriteTimeout() noexcept {
                    if (timerArmed && io) {
                        io->cancelIoTimer(timerNode);
                        timerArmed = false;
                    }
                }

                static void onTimeout(void* p) noexcept {
                    auto* self = static_cast<WaitWriteTimeout*>(p);
                    if (auto waiter = self->io->takeWriteWaiter(self->fd)) {
                        self->timedOut = true;
                        waiter.resume();
                    }
                }

                bool await_ready() const noexcept { return false; }

                void await_suspend(std::coroutine_handle<> h) {
                    io->watchWrite(fd, h);
                    if (timeoutMs > 0) {
                        timerArmed = true;
                        io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
                    }
                }

                bool await_resume() noexcept {
                    if (timerArmed && io) {
                        io->cancelIoTimer(timerNode);
                        timerArmed = false;
                    }
                    return timedOut;
                }
            };

            WaitWriteTimeout waitAw{};
            waitAw.io = mIo;
            waitAw.fd = mFd;
            waitAw.timeoutMs = timeoutMs;
            bool timedOut = co_await waitAw;
            if (timedOut) co_return ETIMEDOUT;
            continue;
        }
        co_return err;
    }
    co_return 0;
#endif
}

#ifndef _WIN32
coro::Task<int> TcpSocket::waitReadable(int timeoutMs) {
    if (!mIo || mFd < 0) co_return EINVAL;
    if (mCancelled || mIo->isStopping()) co_return ECANCELED;

    struct WaitReadOnly {
        IoContext* io;
        int fd;
        int timeoutMs;
        IoTimerNode timerNode;
        bool timerArmed = false;
        bool timedOut = false;

        ~WaitReadOnly() noexcept {
            if (timerArmed && io) {
                io->cancelIoTimer(timerNode);
                timerArmed = false;
            }
        }

        static void onTimeout(void* p) noexcept {
            auto* self = static_cast<WaitReadOnly*>(p);
            if (auto waiter = self->io->takeReadWaiter(self->fd)) {
                self->timedOut = true;
                waiter.resume();
            }
        }

        bool await_ready() const noexcept { return false; }

        void await_suspend(std::coroutine_handle<> h) {
            io->watchRead(fd, h);
            if (timeoutMs > 0) {
                timerArmed = true;
                io->armIoTimer(timerNode, std::chrono::milliseconds(timeoutMs), &onTimeout, this);
            }
        }

        bool await_resume() noexcept {
            if (timerArmed && io) {
                io->cancelIoTimer(timerNode);
                timerArmed = false;
            }
            return timedOut;
        }
    };

    WaitReadOnly waitAw{};
    waitAw.io = mIo;
    waitAw.fd = mFd;
    waitAw.timeoutMs = timeoutMs;
    bool timedOut = co_await waitAw;
    if (timedOut) co_return ETIMEDOUT;
    if (mCancelled || mIo->isStopping() || mFd < 0) co_return ECANCELED;
    co_return 0;
}
#endif

} // namespace xaline::runtime
