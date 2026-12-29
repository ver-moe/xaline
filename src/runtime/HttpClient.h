#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

struct ssl_ctx_st;

namespace xaline::runtime {

struct ClientResponse {
    int status = 0; // 0 indicates network/TLS/parse failure
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    std::string error;

    bool ok() const noexcept { return status >= 200 && status < 300; }
};

struct ClientRequest {
    std::string method = "GET";
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    int timeoutMs = 5000;
    std::size_t maxResponseBytes = 2 * 1024 * 1024;
    int maxRedirects = 0;
    bool httpsOnlyRedirects = true;
};

class HttpClient {
public:
    // Shared TLS client context (TLS >= 1.2, peer verification, Windows root store & cross-distro Linux CA probe)
    static ssl_ctx_st* sharedClientSslCtx();

    // Non-blocking TCP connect with steady_clock deadline (uses poll() on POSIX — safe for fd >= 1024)
    // Returns native socket handle (intptr_t; -1 / INVALID_SOCKET on failure).
    static std::intptr_t connectTcpWithTimeout(
        const std::string& host,
        uint16_t port,
        int timeoutMs,
        std::string& errOut
    );

    static ClientResponse send(const ClientRequest& req);

    static ClientResponse get(
        std::string_view url,
        std::vector<std::pair<std::string, std::string>> headers = {},
        int timeoutMs = 5000
    );

    static ClientResponse getUnix(
        std::string_view unixSocketPath,
        std::string_view targetPath = "/healthz",
        int timeoutMs = 3000
    );

    static ClientResponse postJson(
        std::string_view url,
        std::string_view jsonBody,
        std::vector<std::pair<std::string, std::string>> headers = {},
        int timeoutMs = 5000
    );

    static ClientResponse postForm(
        std::string_view url,
        std::string_view formBody,
        std::vector<std::pair<std::string, std::string>> headers = {},
        int timeoutMs = 5000
    );
};

} // namespace xaline::runtime
