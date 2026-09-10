#pragma once

#include "coroutine/IoContext.h"
#include "coroutine/Task.h"
#include "net/NetResult.h"
#include "protocol/http/Basic.h"

namespace xaline {

    class HttpClient {
        coro::IoContext &m_ctx;

    public:
        HttpClient(coro::IoContext &ctx) : m_ctx(ctx) {}

        coro::Task<net::NetResult<protocol::http::Response>>
        fetch(std::string_view host, uint16_t port, std::string_view req_data);
    };

} // namespace xaline