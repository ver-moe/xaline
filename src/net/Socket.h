#pragma once

#include <algorithm>
#include <coroutine>
#include <cstdint>
#include <new>
#include <ranges>
#include <span>
#include <stop_token>
#include <type_traits>
#include <winsock2.h>
#include <mswsock.h>
#include <ws2tcpip.h>

#include "IPEndpoint.h"
#include "NetOperation.h"
#include "NetResult.h"
#include "SocketInit.h" // IWYU pragma: keep
#include "support/Expected.h"
#include "coroutine/FileBase.h"

namespace xaline::net {

    class [[nodiscard]] Socket {
        win32::SocketHandle mHandle;
        IPEndpoint          mLocalEndPoint;
        IPEndpoint          mRemoteEndPoint;

        enum class Protocol : std::uint8_t { TCP, UDP };

        static NetResult<win32::SocketHandle>
        createSocket(int addressFamily, int socketType, int protocol, coro::IoContext &ctx) {
            win32::SocketHandle socketHandle = WSASocketW(
                addressFamily, socketType, protocol, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT
            );
            if (!socketHandle.isValid()) return {unexpected, GetLastError(), "WSASocketW"};

            if (!ctx.attach((HANDLE)socketHandle.get())) return {unexpected, GetLastError(), "CreateIoCompletionPort"};

            const UCHAR flags = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE;
            if (!SetFileCompletionNotificationModes((HANDLE)socketHandle.get(), flags))
                return {unexpected, GetLastError(), "SetFileCompletionNotificationModes"};

            if (socketType == SOCK_STREAM) {
                BOOL      value = TRUE;
                const int result = setsockopt(
                    socketHandle.get(), SOL_SOCKET, SO_DONTLINGER, reinterpret_cast<const char *>(&value), sizeof(value)
                );
                if (result == SOCKET_ERROR)
                    return {unexpected, WSAGetLastError(), "SetFileCompletionNotificationModes"};
            }

            return socketHandle;
        }

        template <typename T, bool Const = false>
        static constexpr bool isConvertibleToCharSpan =
            std::is_constructible_v<std::span<char>, T> || std::is_constructible_v<std::span<unsigned char>, T>
            || std::is_constructible_v<std::span<signed char>, T>;

        template <typename T>
        static constexpr bool isConvertibleToCharSpan<T, true> =
            std::is_constructible_v<std::span<const char>, T>
            || std::is_constructible_v<std::span<const unsigned char>, T>
            || std::is_constructible_v<std::span<const signed char>, T>;

    public:
        explicit Socket(win32::SocketHandle handle) noexcept : mHandle(std::move(handle)) {}

        win32::SocketHandle       &getSocketHandle() noexcept { return mHandle; }
        const win32::SocketHandle &getSocketHandle() const noexcept { return mHandle; }

        static NetResult<Socket> createTCPv4(coro::IoContext &ctx) {
            return {createSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, ctx)};
        }
        static NetResult<Socket> createTCPv6(coro::IoContext &ctx) {
            return {createSocket(AF_INET6, SOCK_STREAM, IPPROTO_TCP, ctx)};
        }
        static NetResult<Socket> createUDPv4(coro::IoContext &ctx) {
            return {createSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, ctx)};
        }
        static NetResult<Socket> createUDPv6(coro::IoContext &ctx) {
            return {createSocket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, ctx)};
        }

        NetResult<void> bind(const IPEndpoint &localEp) {
            SOCKADDR_STORAGE sockaddrStorage{};

            SOCKADDR &sockaddr = reinterpret_cast<SOCKADDR &>(sockaddrStorage);
            int       namelen = localEp.toSockAddr(sockaddr);

            int result = ::bind(mHandle.get(), &sockaddr, namelen);
            if (result != 0) return {unexpected, WSAGetLastError(), "bind(localEp)"};

            int sockaddrLen = sizeof(sockaddrStorage);
            result = getsockname(mHandle.get(), &sockaddr, &sockaddrLen);
            mLocalEndPoint = result == 0 ? IPEndpoint::fromSockAddr(sockaddr) : localEp;
            return {};
        }

        NetResult<void> listen() {
            int result = ::listen(mHandle.get(), SOMAXCONN);
            if (result == SOCKET_ERROR) return {unexpected, WSAGetLastError(), "listen()"};
            return {};
        }

        // 正常关闭 socket 连接（有TIME_WAIT）
        void close() noexcept { mHandle.close(); }

        // 炸掉 socket 连接（没有TIME_WAIT）
        void abort() noexcept {
            if (mHandle.isValid()) {
                LINGER linger;
                linger.l_onoff = 1;
                linger.l_linger = 0;
                setsockopt(mHandle.get(), SOL_SOCKET, SO_LINGER, (const char *)&linger, sizeof(linger));
                mHandle.close();
            }
        }

        NetResult<void> closeSend() {
            int result = shutdown(mHandle.get(), SD_SEND);
            if (result == SOCKET_ERROR) return {unexpected, WSAGetLastError(), "shutdown(SD_SEND)"};
            return {};
        }

        NetResult<void> closeRecv() {
            int result = shutdown(mHandle.get(), SD_RECEIVE);
            if (result == SOCKET_ERROR) return {unexpected, WSAGetLastError(), "shutdown(SD_RECEIVE)"};
            return {};
        }

        struct [[nodiscard]] DisconnectOperation : NetOperation {
            Socket &mSocket;
            DisconnectOperation(Socket &s) noexcept : mSocket(s) {}
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                auto lpfnDisconnectEx = getExFuncPtr<LPFN_DISCONNECTEX>(mSocket.mHandle, WSAID_DISCONNECTEX);
                if (!lpfnDisconnectEx) return false;
                bool ok = lpfnDisconnectEx(mSocket.mHandle.get(), this, 0, 0);
                return handleIoResult(ok);
            }
            NetResult<void> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, (int)mErrorCode, "DisconnectEx"};
                return {};
            }
        };

        auto disconnect() noexcept { return DisconnectOperation{*this}; }

        struct [[nodiscard]] AcceptOperation : NetOperation {
            Socket   &mListeningSocket;
            Socket   &mAcceptingSocket;
            std::byte mBuffer[88]{};

            static constexpr size_t ADDR_LEN = std::max(sizeof(SOCKADDR_IN), sizeof(SOCKADDR_IN6)) + 16;
            static_assert(sizeof(mBuffer) >= ADDR_LEN * 2);

            AcceptOperation(Socket &l, Socket &a) noexcept : mListeningSocket(l), mAcceptingSocket(a) {}
            win32::socket_t getCancelableHandle() const noexcept { return mListeningSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                auto lpfnAcceptEx = getExFuncPtr<LPFN_ACCEPTEX>(mListeningSocket.mHandle, WSAID_ACCEPTEX);
                if (!lpfnAcceptEx) return false;
                DWORD bytesReceived = 0;
                bool  ok = lpfnAcceptEx(
                    mListeningSocket.mHandle.get(),
                    mAcceptingSocket.mHandle.get(),
                    mBuffer,
                    0,
                    ADDR_LEN,
                    ADDR_LEN,
                    &bytesReceived,
                    this
                );
                return handleIoResult(ok);
            }

            NetResult<void> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, static_cast<int>(mErrorCode), "AcceptEx"};
                auto lpfnGetAcceptExSockaddrs =
                    getExFuncPtr<LPFN_GETACCEPTEXSOCKADDRS>(mAcceptingSocket.mHandle, WSAID_GETACCEPTEXSOCKADDRS);
                if (mErrorCode != ERROR_SUCCESS)
                    return {unexpected, static_cast<int>(mErrorCode), "getExFuncPtr<LPFN_GETACCEPTEXSOCKADDRS>"};
                sockaddr *localSockaddr = nullptr;
                sockaddr *remoteSockaddr = nullptr;
                INT       localSockaddrLength;
                INT       remoteSockaddrLength;
                lpfnGetAcceptExSockaddrs(
                    mBuffer,
                    0,
                    ADDR_LEN,
                    ADDR_LEN,
                    &localSockaddr,
                    &localSockaddrLength,
                    &remoteSockaddr,
                    &remoteSockaddrLength
                );
                mAcceptingSocket.mLocalEndPoint = IPEndpoint::fromSockAddr(*localSockaddr);
                mAcceptingSocket.mRemoteEndPoint = IPEndpoint::fromSockAddr(*remoteSockaddr);
                SOCKET socket = mListeningSocket.mHandle.get();
                int    result = setsockopt(
                    mAcceptingSocket.mHandle.get(),
                    SOL_SOCKET,
                    SO_UPDATE_ACCEPT_CONTEXT,
                    (const char *)&socket,
                    sizeof(SOCKET)
                );
                if (result == SOCKET_ERROR)
                    return {unexpected, WSAGetLastError(), "setsockopt(SO_UPDATE_ACCEPT_CONTEXT)"};

                return {};
            }
        };

        auto accept(Socket &acceptingSocket) noexcept { return AcceptOperation{*this, acceptingSocket}; }

        auto accept(Socket &acceptingSocket, std::stop_token tk) noexcept {
            return coro::CancelableOperation<AcceptOperation>{std::move(tk), *this, acceptingSocket};
        }

        struct [[nodiscard]] ConnectOperation : NetOperation {
            Socket    &mSocket;
            IPEndpoint mRemoteEp;

            ConnectOperation(Socket &s, IPEndpoint remoteEp) noexcept : mSocket(s), mRemoteEp(std::move(remoteEp)) {}
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                auto lpfnConnectEx = getExFuncPtr<LPFN_CONNECTEX>(mSocket.mHandle, WSAID_CONNECTEX);
                if (!lpfnConnectEx) return false;

                SOCKADDR_STORAGE remoteSockaddrStorage;
                SOCKADDR        &sockaddr = reinterpret_cast<SOCKADDR &>(remoteSockaddrStorage);
                int              addrLength = mRemoteEp.toSockAddr(sockaddr);
                DWORD            bytesSent = 0;
                bool ok = lpfnConnectEx(mSocket.mHandle.get(), &sockaddr, addrLength, nullptr, 0, &bytesSent, this);
                return handleIoResult(ok);
            }
            NetResult<void> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) { return {unexpected, static_cast<int>(mErrorCode), "ConnectEx"}; }
                int result = setsockopt(mSocket.mHandle.get(), SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0);
                if (result == SOCKET_ERROR) {
                    return {unexpected, WSAGetLastError(), "setsockopt(SO_UPDATE_CONNECT_CONTEXT)"};
                }
                return {};
            }
        };

        auto connect(const IPEndpoint &remoteEp) noexcept { return ConnectOperation{*this, remoteEp}; }
        auto connect(const IPEndpoint &remoteEp, std::uint16_t port) noexcept {
            IPEndpoint newPort = remoteEp;
            newPort.setPort(port);
            return ConnectOperation{*this, std::move(newPort)};
        }

        auto connect(const IPEndpoint &remoteEp, std::stop_token tk) noexcept {
            return coro::CancelableOperation<ConnectOperation>{std::move(tk), *this, remoteEp};
        }
        auto connect(const IPEndpoint &remoteEp, std::uint16_t port, std::stop_token tk) noexcept {
            IPEndpoint newPort = remoteEp;
            newPort.setPort(port);
            return coro::CancelableOperation<ConnectOperation>{std::move(tk), *this, std::move(newPort)};
        }

        struct [[nodiscard]] RecvOperation : NetOperation {
            Socket &mSocket;
            WSABUF  mBuffer;

            RecvOperation(Socket &s, char *buffer, std::size_t size) noexcept :
                mSocket(s), mBuffer((ULONG)size, buffer) {}
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                DWORD flags = 0;
                int   result = WSARecv(mSocket.mHandle.get(), &mBuffer, 1, &mBytesTransferred, &flags, this, nullptr);
                return handleIoResult(result);
            }
            NetResult<std::size_t> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, (int)mErrorCode};
                return mBytesTransferred;
            }
        };

        auto recv(void *buffer, std::size_t size) noexcept {
            return RecvOperation{*this, static_cast<char *>(buffer), size};
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto recv(T &&buffer) noexcept {
            return recv(std::ranges::data(buffer), std::ranges::size(buffer));
        }

        auto recv(void *buffer, std::size_t size, std::stop_token tk) noexcept {
            return coro::CancelableOperation<RecvOperation>{std::move(tk), *this, static_cast<char *>(buffer), size};
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto recv(T &&buffer, std::stop_token tk) noexcept {
            return recv(std::ranges::data(buffer), std::ranges::size(buffer), std::move(tk));
        }

        struct RecvFromResult {
            std::size_t mBytesTransferred;
            IPEndpoint  mEndPoint;
        };

        struct [[nodiscard]] RecvFromOperation : NetOperation {
            Socket &mSocket;
            WSABUF  mBuffer;
            alignas(4) std::uint8_t mSourceSockaddrStorage[28];
            int mSourceSockaddrLength;

            RecvFromOperation(Socket &s, char *buffer, std::size_t size) noexcept :
                mSocket(s), mBuffer((ULONG)size, buffer) {}
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                DWORD flags = 0;
                mSourceSockaddrLength = sizeof(mSourceSockaddrStorage);
                int result = WSARecvFrom(
                    mSocket.mHandle.get(),
                    &mBuffer,
                    1,
                    &mBytesTransferred,
                    &flags,
                    reinterpret_cast<SOCKADDR *>(&mSourceSockaddrStorage),
                    &mSourceSockaddrLength,
                    this,
                    nullptr
                );
                return handleIoResult(result);
            }
            NetResult<RecvFromResult> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, (int)mErrorCode};
                return {
                    inPlace,
                    mBytesTransferred,
                    IPEndpoint::fromSockAddr(*std::launder(reinterpret_cast<SOCKADDR *>(&mSourceSockaddrStorage)))
                };
            }
        };

        auto recvFrom(void *buffer, std::size_t size) noexcept {
            return RecvFromOperation{*this, static_cast<char *>(buffer), size};
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto recvFrom(T &&buffer) noexcept {
            return recvFrom(std::ranges::data(buffer), std::ranges::size(buffer));
        }

        auto recvFrom(void *buffer, std::size_t size, std::stop_token tk) noexcept {
            return coro::CancelableOperation<RecvFromOperation>{
                std::move(tk), *this, static_cast<char *>(buffer), size
            };
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto recvFrom(T &&buffer, std::stop_token tk) noexcept {
            return recvFrom(std::ranges::data(buffer), std::ranges::size(buffer), std::move(tk));
        }

        struct [[nodiscard]] SendOperation : NetOperation {
            Socket &mSocket;
            WSABUF  mBuffer;

            SendOperation(Socket &s, char *buffer, std::size_t size) noexcept :
                mSocket(s), mBuffer((ULONG)size, buffer) {}
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                int result = WSASend(mSocket.mHandle.get(), &mBuffer, 1, &mBytesTransferred, 0, this, nullptr);
                return handleIoResult(result);
            }
            NetResult<std::size_t> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, (int)mErrorCode};
                return mBytesTransferred;
            }
        };

        auto send(const void *buffer, std::size_t size) noexcept {
            return SendOperation{*this, static_cast<char *>(const_cast<void *>(buffer)), size};
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto send(T &&buffer) noexcept {
            return send(std::ranges::data(buffer), std::ranges::size(buffer));
        }

        auto send(const void *buffer, std::size_t size, std::stop_token tk) noexcept {
            return coro::CancelableOperation<SendOperation>{
                std::move(tk), *this, static_cast<char *>(const_cast<void *>(buffer)), size
            };
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto send(T &&buffer, std::stop_token tk) noexcept {
            return send(std::ranges::data(buffer), std::ranges::size(buffer), std::move(tk));
        }

        struct [[nodiscard]] SendToOperation : NetOperation {
            Socket    &mSocket;
            IPEndpoint mDest;
            WSABUF     mBuffer;

            SendToOperation(Socket &s, const IPEndpoint &dest, char *buffer, std::size_t size) noexcept :
                mSocket(s), mDest(dest), mBuffer((ULONG)size, buffer) {}
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                SOCKADDR_STORAGE addrStorage;
                SOCKADDR        &sockaddr = reinterpret_cast<SOCKADDR &>(addrStorage);
                const int        addrLength = mDest.toSockAddr(sockaddr);
                int              result = WSASendTo(
                    mSocket.mHandle.get(), &mBuffer, 1, &mBytesTransferred, 0, &sockaddr, addrLength, this, nullptr
                );
                return handleIoResult(result);
            }
            NetResult<std::size_t> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, (int)mErrorCode};
                return mBytesTransferred;
            }
        };

        auto sendTo(const IPEndpoint &dest, const void *buffer, std::size_t size) noexcept {
            return SendToOperation{*this, dest, static_cast<char *>(const_cast<void *>(buffer)), size};
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto sendTo(const IPEndpoint &dest, T &&buffer) noexcept {
            return sendTo(dest, std::ranges::data(buffer), std::ranges::size(buffer));
        }

        auto sendTo(const IPEndpoint &dest, const void *buffer, std::size_t size, std::stop_token tk) noexcept {
            return coro::CancelableOperation<SendToOperation>{
                std::move(tk), *this, dest, static_cast<char *>(const_cast<void *>(buffer)), size
            };
        }
        template <typename T>
            requires isConvertibleToCharSpan<T, true>
        auto sendTo(const IPEndpoint &dest, T &&buffer, std::stop_token tk) noexcept {
            return sendTo(dest, std::ranges::data(buffer), std::ranges::size(buffer), std::move(tk));
        }

        struct [[nodiscard]] TransmitFileOperation : NetOperation {
            Socket     &mSocket;
            HANDLE      mFile;
            std::size_t mSize;
            std::size_t mBlockSize;

            TransmitFileOperation(
                Socket &s, const coro::FileBase &file, std::size_t size, std::size_t blockSize
            ) noexcept :
                mSocket(s), mFile(file.getHandle().get()), mSize(size), mBlockSize(blockSize) {}
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                auto lpfnTransmitFile = getExFuncPtr<LPFN_TRANSMITFILE>(mSocket.mHandle, WSAID_TRANSMITFILE);
                bool result =
                    lpfnTransmitFile(mSocket.mHandle.get(), mFile, mSize, mBlockSize, this, nullptr, TF_WRITE_BEHIND);
                return handleIoResult(result);
            }
            NetResult<std::size_t> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, (int)mErrorCode};
                return mBytesTransferred;
            }
        };

        auto transmitFile(const coro::FileBase &file, std::size_t size = 0, std::size_t blockSize = 0) noexcept {
            return TransmitFileOperation{*this, file, size, blockSize};
        }

        struct [[nodiscard]] SendVOperation : NetOperation {
            Socket             &mSocket;
            std::vector<WSABUF> mBuffers;

            template <typename... Args>
            SendVOperation(Socket &s, Args &&...buffers) noexcept : mSocket(s), mBuffers(sizeof...(buffers)) {
                auto _ = {
                    (mBuffers.emplace_back((ULONG)std::ranges::size(buffers), (char *)std::ranges::data(buffers)), 0)...
                };
            }
            win32::socket_t getCancelableHandle() const noexcept { return mSocket.getSocketHandle().get(); }
            bool            await_suspend(std::coroutine_handle<> h) noexcept {
                this->mContinuation = h;
                int result = WSASend(
                    mSocket.mHandle.get(), mBuffers.data(), (DWORD)mBuffers.size(), &mBytesTransferred, 0, this, nullptr
                );
                return handleIoResult(result);
            }
            NetResult<std::size_t> await_resume() noexcept {
                if (mErrorCode != ERROR_SUCCESS) return {unexpected, (int)mErrorCode};
                return mBytesTransferred;
            }
        };

        template <typename... Args>
            requires(sizeof...(Args) > 1 && (isConvertibleToCharSpan<Args, true> && ...))
        auto sendv(Args &&...args) noexcept {
            return SendVOperation{*this, std::forward<Args>(args)...};
        }
        template <typename... Args>
            requires(sizeof...(Args) > 1 && (isConvertibleToCharSpan<Args, true> && ...))
        auto sendv(std::stop_token tk, Args &&...args) noexcept {
            return coro::CancelableOperation<SendVOperation>{std::move(tk), *this, std::forward<Args>(args)...};
        }
    };

} // namespace xaline::net
