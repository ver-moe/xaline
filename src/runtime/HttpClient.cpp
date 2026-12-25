#include "runtime/HttpClient.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wincrypt.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <picohttpparser.h>

#include "runtime/TcpSocket.h"
#include "util/StringUtil.h"

namespace xaline::runtime {

namespace {

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;
inline void closeNativeSocket(NativeSocket s) noexcept { closesocket(s); }
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;
inline void closeNativeSocket(NativeSocket s) noexcept { ::close(s); }
#endif

SSL_CTX* getSharedSslCtx() {
    static std::once_flag once;
    static SSL_CTX* ctx = nullptr;
    std::call_once(once, [] {
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) return;
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

#ifdef _WIN32
        // Load Windows system root certificates into OpenSSL X509_STORE
        if (HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT")) {
            X509_STORE* store = SSL_CTX_get_cert_store(ctx);
            PCCERT_CONTEXT pContext = nullptr;
            while ((pContext = CertEnumCertificatesInStore(hStore, pContext)) != nullptr) {
                const unsigned char* certBytes = pContext->pbCertEncoded;
                if (X509* x509 = d2i_X509(nullptr, &certBytes, static_cast<long>(pContext->cbCertEncoded))) {
                    X509_STORE_add_cert(store, x509);
                    X509_free(x509);
                }
            }
            CertCloseStore(hStore, 0);
        }
#else
        // Static musl binaries compiled on Alpine default to /etc/ssl; also probe RHEL/CentOS/SUSE CA paths
        if (!std::getenv("SSL_CERT_FILE")) {
            static constexpr const char* kCaBundles[] = {
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/ca-bundle.pem",
                "/etc/ssl/cert.pem"
            };
            for (const char* path : kCaBundles) {
                if (::access(path, R_OK) == 0) {
                    if (SSL_CTX_load_verify_locations(ctx, path, nullptr) == 1) {
                        break;
                    }
                }
            }
        }
#endif
    });
    return ctx;
}

NativeSocket connectWithTimeout(const std::string& host, uint16_t port, int timeoutMs, std::string& errOut) {
    WinsockGuard::ensureInit();

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfo* res = nullptr;
    std::string portStr = std::to_string(port);
    int gai = getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res);
    if (gai != 0 || !res) {
        errOut = "DNS resolution failed";
        return kInvalidSocket;
    }

    NativeSocket sock = kInvalidSocket;
    for (addrinfo* rp = res; rp != nullptr; rp = rp->ai_next) {
        sock = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == kInvalidSocket) continue;

#ifdef _WIN32
        u_long nonBlocking = 1;
        ioctlsocket(sock, FIONBIO, &nonBlocking);
        int rc = ::connect(sock, rp->ai_addr, static_cast<int>(rp->ai_addrlen));
        if (rc == SOCKET_ERROR) {
            int wsaErr = WSAGetLastError();
            if (wsaErr == WSAEWOULDBLOCK || wsaErr == WSAEINPROGRESS) {
                fd_set writeSet, errSet;
                FD_ZERO(&writeSet);
                FD_ZERO(&errSet);
                FD_SET(sock, &writeSet);
                FD_SET(sock, &errSet);
                timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
                int sel = select(0, nullptr, &writeSet, &errSet, &tv);
                int soErr = 0;
                int soLen = sizeof(soErr);
                if (sel > 0 && FD_ISSET(sock, &writeSet) &&
                    getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soLen) == 0 &&
                    soErr == 0) {
                    rc = 0;
                }
            }
        }
        if (rc == 0) {
            u_long blocking = 0;
            ioctlsocket(sock, FIONBIO, &blocking);
            DWORD tvMs = static_cast<DWORD>(std::max(500, timeoutMs));
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tvMs), sizeof(tvMs));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tvMs), sizeof(tvMs));
            BOOL nodelay = TRUE;
            setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
            break;
        }
#else
        int flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        int rc = -1;
        do {
            rc = ::connect(sock, rp->ai_addr, rp->ai_addrlen);
        } while (rc < 0 && errno == EINTR);
        if (rc < 0 && errno == EINPROGRESS) {
            int sel = -1;
            do {
                fd_set writeSet;
                FD_ZERO(&writeSet);
                FD_SET(sock, &writeSet);
                timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
                sel = ::select(sock + 1, nullptr, &writeSet, nullptr, &tv);
                if (sel > 0 && FD_ISSET(sock, &writeSet)) {
                    int soErr = 0;
                    socklen_t soLen = sizeof(soErr);
                    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &soErr, &soLen) == 0 && soErr == 0) {
                        rc = 0;
                    }
                    break;
                }
            } while (sel < 0 && errno == EINTR);
        }
        if (rc == 0) {
            if (flags >= 0) fcntl(sock, F_SETFL, flags);
            int ms = std::max(500, timeoutMs);
            timeval tv{ms / 1000, (ms % 1000) * 1000};
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            int nodelay = 1;
            setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
            break;
        }
#endif
        closeNativeSocket(sock);
        sock = kInvalidSocket;
    }

    freeaddrinfo(res);
    if (sock == kInvalidSocket) {
        errOut = "TCP connect failed or timed out";
    }
    return sock;
}

} // namespace

static ClientResponse sendOnce(const ClientRequest& req) {
    ClientResponse resp;
    auto parsed = util::parseHttpUrl(req.url);
    if (!parsed) {
        resp.error = "Invalid URL";
        return resp;
    }

    NativeSocket sock = connectWithTimeout(parsed->host, parsed->port, req.timeoutMs, resp.error);
    if (sock == kInvalidSocket) return resp;

    SSL* ssl = nullptr;
    auto cleanup = [&]() {
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
        if (sock != kInvalidSocket) {
            closeNativeSocket(sock);
            sock = kInvalidSocket;
        }
    };

    if (parsed->scheme == "https") {
        SSL_CTX* ctx = getSharedSslCtx();
        if (!ctx) {
            resp.error = "SSL_CTX initialization failed";
            cleanup();
            return resp;
        }
        ssl = SSL_new(ctx);
        if (!ssl) {
            resp.error = "SSL_new failed";
            cleanup();
            return resp;
        }
        SSL_set_fd(ssl, static_cast<int>(sock));
        SSL_set_tlsext_host_name(ssl, parsed->host.c_str());
        SSL_set1_host(ssl, parsed->host.c_str());
        if (SSL_connect(ssl) != 1) {
            resp.error = "TLS handshake failed";
            cleanup();
            return resp;
        }
    }

    auto writeAll = [&](const char* data, std::size_t len) -> bool {
        std::size_t off = 0;
        while (off < len) {
            int chunk = static_cast<int>(std::min<std::size_t>(len - off, 16384));
#ifdef _WIN32
            int n = ssl ? SSL_write(ssl, data + off, chunk) : ::send(sock, data + off, chunk, 0);
            if (n <= 0) return false;
#else
            int n = 0;
            if (ssl) {
                n = SSL_write(ssl, data + off, chunk);
                if (n <= 0) return false;
            } else {
                do {
                    n = static_cast<int>(::send(sock, data + off, static_cast<std::size_t>(chunk), MSG_NOSIGNAL));
                } while (n < 0 && errno == EINTR);
                if (n <= 0) return false;
            }
#endif
            off += static_cast<std::size_t>(n);
        }
        return true;
    };

    auto readSome = [&](char* buf, std::size_t cap) -> int {
#ifdef _WIN32
        return ssl ? SSL_read(ssl, buf, static_cast<int>(cap)) : ::recv(sock, buf, static_cast<int>(cap), 0);
#else
        if (ssl) return SSL_read(ssl, buf, static_cast<int>(cap));
        int n = 0;
        do {
            n = static_cast<int>(::recv(sock, buf, cap, 0));
        } while (n < 0 && errno == EINTR);
        return n;
#endif
    };

    // Build HTTP/1.1 request
    std::string wire;
    wire.reserve(256 + req.body.size());
    wire += req.method;
    wire += ' ';
    wire += parsed->path;
    if (!parsed->query.empty()) {
        wire += '?';
        wire += parsed->query;
    }
    wire += " HTTP/1.1\r\nHost: ";
    wire += parsed->hostHeader();
    wire += "\r\nConnection: close\r\n";

    bool hasUserAgent = false;
    bool hasContentLength = false;
    for (const auto& [k, v] : req.headers) {
        if (util::iequals(k, "user-agent")) hasUserAgent = true;
        if (util::iequals(k, "content-length")) hasContentLength = true;
        wire += k;
        wire += ": ";
        wire += v;
        wire += "\r\n";
    }
    if (!hasUserAgent) {
        wire += "User-Agent: xaline/1.0\r\n";
    }
    if (!hasContentLength && (!req.body.empty() || req.method == "POST" || req.method == "PUT")) {
        wire += "Content-Length: ";
        wire += std::to_string(req.body.size());
        wire += "\r\n";
    }
    wire += "\r\n";
    wire += req.body;

    if (!writeAll(wire.data(), wire.size())) {
        resp.error = "Failed to send HTTP request";
        cleanup();
        return resp;
    }

    // Read response (bounded by req.maxResponseBytes to keep VPS RAM safe)
    const std::size_t maxRespBytes = std::max<std::size_t>(4096, req.maxResponseBytes);
    std::string raw;
    raw.reserve(std::min<std::size_t>(maxRespBytes, 65536));
    char chunk[8192];
    bool truncated = false;
    while (true) {
        int n = readSome(chunk, sizeof(chunk));
        if (n <= 0) break;
        if (raw.size() + static_cast<std::size_t>(n) > maxRespBytes) {
            truncated = true;
            break;
        }
        raw.append(chunk, static_cast<std::size_t>(n));
    }
    cleanup();

    if (truncated) {
        resp.error = "HTTP response exceeded maxResponseBytes limit";
        return resp;
    }

    if (raw.empty()) {
        resp.error = "Empty HTTP response";
        return resp;
    }

    int minorVer = 0;
    int status = 0;
    const char* msg = nullptr;
    std::size_t msgLen = 0;
    phr_header hdrs[100];
    std::size_t numHdrs = 100;
    int pret = phr_parse_response(
        raw.data(), raw.size(), &minorVer, &status, &msg, &msgLen, hdrs, &numHdrs, 0
    );
    if (pret <= 0) {
        resp.error = "Invalid HTTP response";
        return resp;
    }

    resp.status = status;
    bool chunked = false;
    for (std::size_t i = 0; i < numHdrs; ++i) {
        std::string_view k(hdrs[i].name, hdrs[i].name_len);
        std::string_view v(hdrs[i].value, hdrs[i].value_len);
        resp.headers.emplace_back(k, v);
        if (util::iequals(k, "transfer-encoding") && util::toLower(v).find("chunked") != std::string::npos) {
            chunked = true;
        }
    }

    std::string body = raw.substr(static_cast<std::size_t>(pret));
    if (chunked && !body.empty()) {
        phr_chunked_decoder dec{};
        std::size_t bodyLen = body.size();
        ssize_t ret = phr_decode_chunked(&dec, body.data(), &bodyLen);
        if (ret >= 0 || ret == -2) {
            body.resize(bodyLen);
        }
    }
    resp.body = std::move(body);
    return resp;
}

ClientResponse HttpClient::send(const ClientRequest& req) {
    if (req.maxRedirects <= 0) {
        return sendOnce(req);
    }

    ClientRequest cur = req;
    const int limit = std::min(req.maxRedirects, 10);
    for (int hop = 0; hop <= limit; ++hop) {
        ClientResponse resp = sendOnce(cur);
        bool isRedir = (resp.status == 301 || resp.status == 302 ||
                        resp.status == 303 || resp.status == 307 || resp.status == 308);
        if (!isRedir || hop == limit) {
            return resp;
        }

        std::string location;
        for (const auto& [k, v] : resp.headers) {
            if (util::iequals(k, "location")) {
                location = v;
                break;
            }
        }
        if (location.empty()) return resp;

        auto prevUrl = util::parseHttpUrl(cur.url);
        std::string nextUrl;
        if (location.starts_with("http://") || location.starts_with("https://")) {
            nextUrl = location;
        } else if (location.starts_with("//") && prevUrl) {
            nextUrl = prevUrl->scheme + ":" + location;
        } else if (location.starts_with("/") && prevUrl) {
            nextUrl = prevUrl->origin() + location;
        } else {
            return resp;
        }

        auto parsedNext = util::parseHttpUrl(nextUrl);
        if (!parsedNext) {
            resp.status = 0;
            resp.body.clear();
            resp.error = "Invalid redirect URL";
            return resp;
        }
        if (cur.httpsOnlyRedirects && parsedNext->scheme != "https") {
            resp.status = 0;
            resp.body.clear();
            resp.error = "Refused non-HTTPS redirect";
            return resp;
        }

        // Strip Authorization header across origins
        if (!prevUrl || prevUrl->origin() != parsedNext->origin()) {
            std::erase_if(cur.headers, [](const auto& kv) {
                return util::iequals(kv.first, "authorization");
            });
        }
        if (resp.status == 303 || ((resp.status == 301 || resp.status == 302) && cur.method == "POST")) {
            cur.method = "GET";
            cur.body.clear();
        }
        cur.url = std::move(nextUrl);
    }
    ClientResponse fail;
    fail.error = "Too many redirects";
    return fail;
}

ClientResponse HttpClient::getUnix(
    std::string_view unixSocketPath,
    std::string_view targetPath,
    int timeoutMs
) {
    ClientResponse resp;
#ifdef _WIN32
    (void)unixSocketPath;
    (void)targetPath;
    (void)timeoutMs;
    resp.error = "AF_UNIX is not supported on Windows";
    return resp;
#else
    sockaddr_un addr{};
    if (unixSocketPath.empty() || unixSocketPath.size() >= sizeof(addr.sun_path)) {
        resp.error = "Invalid UNIX socket path";
        return resp;
    }
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        resp.error = "socket(AF_UNIX) failed";
        return resp;
    }
    int ms = std::max(500, timeoutMs);
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, unixSocketPath.data(), unixSocketPath.size());
    addr.sun_path[unixSocketPath.size()] = '\0';
    socklen_t addrLen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + unixSocketPath.size() + 1);

    int rc = -1;
    do {
        rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), addrLen);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        ::close(fd);
        resp.error = "AF_UNIX connect failed";
        return resp;
    }

    std::string wire = "GET ";
    wire += targetPath.empty() ? std::string_view("/healthz") : targetPath;
    wire += " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

    std::size_t off = 0;
    while (off < wire.size()) {
        ssize_t n = 0;
        do {
            n = ::send(fd, wire.data() + off, wire.size() - off, MSG_NOSIGNAL);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            ::close(fd);
            resp.error = "AF_UNIX send failed";
            return resp;
        }
        off += static_cast<std::size_t>(n);
    }

    std::string raw;
    char buf[4096];
    while (raw.size() < 65536) {
        ssize_t n = 0;
        do {
            n = ::recv(fd, buf, sizeof(buf), 0);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        raw.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);

    int minorVer = 0, status = 0;
    const char* msg = nullptr;
    std::size_t msgLen = 0;
    phr_header hdrs[64];
    std::size_t numHdrs = 64;
    int pret = phr_parse_response(raw.data(), raw.size(), &minorVer, &status, &msg, &msgLen, hdrs, &numHdrs, 0);
    if (pret <= 0) {
        resp.error = "Invalid HTTP response";
        return resp;
    }
    resp.status = status;
    for (std::size_t i = 0; i < numHdrs; ++i) {
        resp.headers.emplace_back(
            std::string(hdrs[i].name, hdrs[i].name_len),
            std::string(hdrs[i].value, hdrs[i].value_len)
        );
    }
    resp.body = raw.substr(static_cast<std::size_t>(pret));
    return resp;
#endif
}

ClientResponse HttpClient::get(
    std::string_view url,
    std::vector<std::pair<std::string, std::string>> headers,
    int timeoutMs
) {
    ClientRequest req;
    req.method = "GET";
    req.url = std::string(url);
    req.headers = std::move(headers);
    req.timeoutMs = timeoutMs;
    return send(req);
}

ClientResponse HttpClient::postJson(
    std::string_view url,
    std::string_view jsonBody,
    std::vector<std::pair<std::string, std::string>> headers,
    int timeoutMs
) {
    ClientRequest req;
    req.method = "POST";
    req.url = std::string(url);
    req.headers = std::move(headers);
    req.headers.emplace_back("Content-Type", "application/json; charset=UTF-8");
    req.body = std::string(jsonBody);
    req.timeoutMs = timeoutMs;
    return send(req);
}

ClientResponse HttpClient::postForm(
    std::string_view url,
    std::string_view formBody,
    std::vector<std::pair<std::string, std::string>> headers,
    int timeoutMs
) {
    ClientRequest req;
    req.method = "POST";
    req.url = std::string(url);
    req.headers = std::move(headers);
    req.headers.emplace_back("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
    req.body = std::string(formBody);
    req.timeoutMs = timeoutMs;
    return send(req);
}

} // namespace xaline::runtime
