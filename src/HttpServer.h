#pragma once

#include <iostream>
#include "HttpRouter.h"
#include "coroutine/AsyncScope.h"
#include "coroutine/Task.h"
#include "macros.h"
#include "net/NetResult.h"
#include "net/Socket.h"
#include "picohttpparser.h"
#include "protocol/http/Basic.h"
#include "support/Expected.h"
#include "support/StringUtils.h"

namespace xaline {

    class HttpServer {
        HttpRouter &mRouter;
        net::Socket mListener;

    public:
        HttpServer(HttpRouter &router) : mRouter(router), mListener({}) {}

        net::NetResult<void> listen(coro::IoContext &ctx, std::uint16_t port) {
            XL_ASSIGN(mListener, net::Socket::createTCPv4(ctx));
            XL_CHECK(mListener.bind({
                net::IPv4Endpoint{net::IPv4Address{0, 0, 0, 0}, port}
            }));
            XL_CHECK(mListener.listen());
            return {};
        }

        coro::Task<net::NetResult<void>> run(coro::IoContext &ctx) {
            coro::AsyncScope scope;
            while (true) {
                CO_ASSIGN(net::Socket connection, net::Socket::createTCPv4(ctx));
                CO_CHECK(co_await mListener.accept(connection));
                scope.spawn(handleHttpConnection(std::move(connection)));
            }
            co_return {};
        }

        coro::Task<net::NetResult<void>> handleHttpConnection(net::Socket sock) {
            CO_TRY->coro::Task<net::NetResult<void>> {
                std::vector<char> buffer(2 * 1024);
                size_t            currentLen = 0;
                size_t            prevLen = 0;
                while (true) {
                    prevLen = currentLen;
                    CO_ASSIGN_OP(
                        currentLen, +=, co_await sock.recv(buffer.data() + currentLen, buffer.size() - currentLen)
                    );
                    if (prevLen == currentLen) co_return {};

                    const char *method;
                    size_t      methodLen;
                    const char *path;
                    size_t      pathLen;
                    int         minorVersion;
                    phr_header  headers[100];
                    size_t      numHeaders = 100;

                    int parsedBytes = phr_parse_request(
                        buffer.data(),
                        currentLen,
                        &method,
                        &methodLen,
                        &path,
                        &pathLen,
                        &minorVersion,
                        headers,
                        &numHeaders,
                        prevLen
                    );

                    if (parsedBytes > 0) {
                        protocol::http::Request req;
                        req.method = {method, methodLen};
                        req.path = {path, pathLen};
                        req.minor_version = minorVersion;
                        req.headers.reserve(numHeaders);
                        for (size_t i = 0; i < numHeaders; ++i) {
                            req.headers.push_back({
                                {headers[i].name,  headers[i].name_len },
                                {headers[i].value, headers[i].value_len}
                            });
                        }
                        auto   iter = std::ranges::find(req.headers, "Content-Length", &protocol::http::Header::name);
                        size_t contentLength = 0;
                        if (iter != req.headers.end() && consumeInteger(iter->value, 10, contentLength)) co_return {};

                        constexpr size_t MAX_BODY_SIZE = 2 * 1024 * 1024;
                        if (contentLength > MAX_BODY_SIZE) {
                            // TODO: send 413 Payload Too Large
                            co_return {};
                        }
                        size_t bodyBytesAlreadyReceived = currentLen - parsedBytes;
                        if (bodyBytesAlreadyReceived < contentLength) {
                            if (parsedBytes + contentLength > buffer.size()) {
                                buffer.resize(parsedBytes + contentLength);
                            }
                            while (true) {
                                prevLen = currentLen;
                                CO_ASSIGN_OP(
                                    currentLen,
                                    +=,
                                    co_await sock.recv(buffer.data() + currentLen, buffer.size() - currentLen)
                                );
                                if (prevLen == currentLen) co_return {};
                            }
                            req.body = {buffer.data() + parsedBytes, currentLen};
                        }
                        // std::cout << "[Debug] <--- " << req.method << " " << req.path << '\n';
                        protocol::http::Response response = co_await mRouter.dispatch(req);
                        co_await send(sock, response);
                        // std::cout << "[Debug] " << req.method << " " << req.path << " --->\n";
                        buffer.resize(2 * 1024);
                        prevLen = currentLen = 0;
                        continue;
                    } else if (parsedBytes == -1) { // failed
                        co_return {};
                    }
                    // parsedBytes == -2, request is partial
                    if (currentLen == buffer.size()) {
                        constexpr size_t MAX_HEADER_SIZE = 32 * 1024; // 32 KiB
                        if (buffer.size() >= MAX_HEADER_SIZE) {
                            // TODO: send 413 Header Too Large
                            co_return {};
                        }
                        buffer.resize(buffer.size() * 2);
                    }
                }
                co_return {};
            }
            CO_CATCH(res) { std::cerr << "[Error] " << res.error().message() << '\n'; }
            co_return {};
        }

        coro::Task<net::NetResult<void>> send(net::Socket &sock, protocol::http::Response &response) {
            response.headers.push_back({"Content-Type", "application/json; charset=utf-8"});
            // response.headers.push_back({"Content-Type", "text/plain"});
            response.headers.push_back({"Server", "xaline/1.0"});
            co_return co_await sock.sendv(response.serializeHeaders(), response.body);
        }
    };

} // namespace xaline