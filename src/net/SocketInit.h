#pragma once

#include <atomic>
#include <system_error>
#include <winsock2.h>

namespace xaline::net {

    class SocketInit {
        struct InitData {
            std::atomic_int initCount;
            std::atomic_int initResult;
        };

        SocketInit() {
            if (sInitData.initCount.fetch_add(1, std::memory_order_acquire) == 0) {
                WSADATA    winsockData;
                const WORD requestedVersion = MAKEWORD(2, 2);
                const int  result = WSAStartup(requestedVersion, &winsockData);
                if (result == SOCKET_ERROR) {
                    sInitData.initResult.store(result, std::memory_order_release);
                    throw std::system_error{WSAGetLastError(), std::system_category(), "WSAStartup failed"};
                }
            }
        }

        ~SocketInit() {
            if (sInitData.initCount.fetch_sub(1, std::memory_order_acq_rel) == 1) WSACleanup();
        }

        inline static InitData sInitData{};
        static SocketInit      sInit;
    };

    inline SocketInit SocketInit::sInit{}; // 自动初始化

} // namespace xaline::net
