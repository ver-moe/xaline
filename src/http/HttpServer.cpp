#include "http/HttpServer.h"

#include <algorithm>
#include <cstring>
#include <mutex>

#include <picohttpparser.h>

#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::http {

HttpServer::HttpServer(runtime::IoContext& io, ServerOptions opts, RequestHandler handler)
    : mIo(io), mOpts(std::move(opts)), mHandler(std::move(handler)) {}

HttpServer::~HttpServer() {
    stop();
}

int HttpServer::start() {
    int err = mListener.openTcpV4(mIo);
    if (err != 0) return err;
    err = mListener.listen(mOpts.bindHost, mOpts.port);
    if (err != 0) return err;

    mRunning.store(true, std::memory_order_release);
    mConnScope.spawn(acceptLoop());
    return 0;
}

void HttpServer::stop() {
    bool wasRunning = mRunning.exchange(false, std::memory_order_acq_rel);
    if (wasRunning) {
        mListener.cancelIo();
        mListener.close();
    }
}

std::string HttpServer::cachedDateHeader() {
    static std::mutex mtx;
    static int64_t lastSec = -1;
    static std::string cached;
    int64_t nowSec = util::nowEpochSec();
    std::lock_guard lock(mtx);
    if (nowSec != lastSec) {
        lastSec = nowSec;
        cached = util::formatRfc1123Utc(nowSec * 1000LL);
    }
    return cached;
}

coro::Task<void> HttpServer::acceptLoop() {
    while (mRunning.load(std::memory_order_acquire) && !mIo.isStopping()) {
        runtime::TcpSocket client;
        int err = co_await mListener.accept(client);
        if (err != 0) {
            if (!mRunning.load(std::memory_order_acquire) || mIo.isStopping()) break;
            log::warn("Accept failed with error {}", err);
            continue;
        }
        mConnScope.spawn(handleConnection(std::move(client)));
    }
}

namespace {

std::string resolveClientIp(const Request& req, bool trustProxy) {
    if (trustProxy) {
        if (auto cf = req.header("cf-connecting-ip"); cf && !cf->empty()) {
            return util::trim(*cf);
        }
        if (auto xff = req.header("x-forwarded-for"); xff && !xff->empty()) {
            auto comma = xff->find(',');
            std::string_view first = (comma == std::string_view::npos) ? *xff : xff->substr(0, comma);
            auto trimmed = util::trimView(first);
            if (!trimmed.empty()) return std::string(trimmed);
        }
        if (auto realIp = req.header("x-real-ip"); realIp && !realIp->empty()) {
            return util::trim(*realIp);
        }
    }
    return req.remoteIp;
}

std::string resolveServerOrigin(const Request& req, bool trustProxy) {
    std::string proto = "http";
    if (trustProxy) {
        if (auto xfp = req.header("x-forwarded-proto"); xfp && !xfp->empty()) {
            auto comma = xfp->find(',');
            std::string_view first = (comma == std::string_view::npos) ? *xfp : xfp->substr(0, comma);
            auto t = util::toLower(util::trimView(first));
            if (t == "http" || t == "https") proto = std::move(t);
        }
    }
    std::string host = "localhost";
    if (trustProxy) {
        if (auto xfh = req.header("x-forwarded-host"); xfh && !xfh->empty()) {
            auto comma = xfh->find(',');
            host = util::trim((comma == std::string_view::npos) ? *xfh : xfh->substr(0, comma));
        } else if (auto h = req.header("host"); h && !h->empty()) {
            host = util::trim(*h);
        }
    } else if (auto h = req.header("host"); h && !h->empty()) {
        host = util::trim(*h);
    }
    return proto + "://" + host;
}

} // namespace

coro::Task<void> HttpServer::handleConnection(runtime::TcpSocket sock) {
    constexpr std::size_t kInitialBufSize = 2048;
    std::vector<char> buf(kInitialBufSize);
    std::size_t dataLen = 0;
    Request req;
    req.headers.reserve(16);
    req.query.pairs.reserve(8);

    auto sendQuickError = [&](int code, std::string_view msg) -> coro::Task<void> {
        Response r = Response::json(
            "{\"errno\":" + std::to_string(code) + ",\"errmsg\":\"" + std::string(msg) + "\"}", code
        );
        r.setHeader("Server", "xaline/" XALINE_VERSION);
        std::string hdr = r.serializeHeaders(false, cachedDateHeader());
        co_await sock.sendvAll(hdr.data(), hdr.size(), r.body.data(), r.body.size());
    };

    while (mRunning.load(std::memory_order_acquire) && !mIo.isStopping()) {
        std::size_t prevLen = 0;
        int headerBytes = -2;
        const char* methodPtr = nullptr;
        std::size_t methodLen = 0;
        const char* targetPtr = nullptr;
        std::size_t targetLen = 0;
        int minorVer = 1;
        phr_header rawHeaders[100];
        std::size_t numHeaders = 100;

        // Parse headers (may already have pipelined data in buf)
        while (true) {
            if (dataLen > 0) {
                numHeaders = 100;
                headerBytes = phr_parse_request(
                    buf.data(), dataLen, &methodPtr, &methodLen,
                    &targetPtr, &targetLen, &minorVer, rawHeaders, &numHeaders, prevLen
                );
                if (headerBytes > 0) break;
                if (headerBytes == -1) {
                    co_await sendQuickError(400, "Bad Request");
                    co_return;
                }
            }

            if (dataLen >= mOpts.maxHeaderBytes) {
                co_await sendQuickError(431, "Request Header Fields Too Large");
                co_return;
            }
            if (dataLen == buf.size()) {
                buf.resize(std::min(buf.size() * 2, mOpts.maxHeaderBytes));
            }

            prevLen = dataLen;
            int timeoutMs = (dataLen == 0) ? (mOpts.idleTimeoutSec * 1000) : (mOpts.readTimeoutSec * 1000);
            auto rr = co_await sock.recv(buf.data() + dataLen, buf.size() - dataLen, timeoutMs);
            if (rr.error != 0 || rr.bytes == 0) {
                co_return;
            }
            dataLen += rr.bytes;
        }

        req.rawMethod.assign(methodPtr, methodLen);
        req.method = req.rawMethod;
        req.rawTarget.assign(targetPtr, targetLen);
        req.path.clear();
        req.queryString.clear();
        req.query.pairs.clear();
        req.headers.clear();
        req.body.clear();
        req.minorVersion = minorVer;
        req.remoteIp = sock.peerIp();
        if (req.headers.capacity() < numHeaders) req.headers.reserve(numHeaders);

        bool hasContentLength = false;
        std::size_t contentLength = 0;
        bool isChunked = false;
        bool connClose = (minorVer == 0);
        bool connKeepAlive = false;

        for (std::size_t i = 0; i < numHeaders; ++i) {
            std::string_view k(rawHeaders[i].name, rawHeaders[i].name_len);
            std::string_view v(rawHeaders[i].value, rawHeaders[i].value_len);
            req.headers.push_back({std::string(k), std::string(v)});

            if (util::iequals(k, "content-length")) {
                auto parsedLen = util::parseInt64(util::trimView(v));
                if (!parsedLen || *parsedLen < 0) {
                    co_await sendQuickError(400, "Invalid Content-Length");
                    co_return;
                }
                hasContentLength = true;
                contentLength = static_cast<std::size_t>(*parsedLen);
            } else if (util::iequals(k, "transfer-encoding")) {
                if (util::toLower(v).find("chunked") != std::string::npos) {
                    isChunked = true;
                }
            } else if (util::iequals(k, "connection")) {
                auto low = util::toLower(v);
                if (low.find("close") != std::string::npos) connClose = true;
                if (low.find("keep-alive") != std::string::npos) connKeepAlive = true;
            }
        }
        req.keepAlive = !connClose && (minorVer >= 1 || connKeepAlive);

        // Read body if present
        std::size_t consumedTotal = static_cast<std::size_t>(headerBytes);
        if (isChunked) {
            phr_chunked_decoder decoder{};
            decoder.consume_trailer = 1;
            std::string chunkBuf(buf.data() + headerBytes, dataLen - static_cast<std::size_t>(headerBytes));
            std::size_t decodedTotal = 0;

            while (true) {
                std::size_t chunkLen = chunkBuf.size() - decodedTotal;
                ssize_t ret = phr_decode_chunked(&decoder, chunkBuf.data() + decodedTotal, &chunkLen);
                if (ret == -1) {
                    co_await sendQuickError(400, "Malformed chunked body");
                    co_return;
                }
                decodedTotal += chunkLen;
                if (decodedTotal > mOpts.maxBodyBytes) {
                    co_await sendQuickError(413, "Payload Too Large");
                    co_return;
                }
                if (ret >= 0) {
                    // ret is trailing undecoded bytes starting at offset decodedTotal
                    std::size_t leftover = static_cast<std::size_t>(ret);
                    req.body.assign(chunkBuf.data(), decodedTotal);
                    if (leftover > 0) {
                        if (buf.size() < leftover) buf.resize(leftover);
                        std::memmove(buf.data(), chunkBuf.data() + decodedTotal, leftover);
                        dataLen = leftover;
                    } else {
                        dataLen = 0;
                    }
                    consumedTotal = 0; // already shifted
                    break;
                }
                // ret == -2: need more bytes
                chunkBuf.resize(decodedTotal);
                char tmp[4096];
                auto rr = co_await sock.recv(tmp, sizeof(tmp), mOpts.readTimeoutSec * 1000);
                if (rr.error != 0 || rr.bytes == 0) co_return;
                chunkBuf.append(tmp, rr.bytes);
            }
        } else if (hasContentLength && contentLength > 0) {
            if (contentLength > mOpts.maxBodyBytes) {
                co_await sendQuickError(413, "Payload Too Large");
                co_return;
            }
            std::size_t needed = static_cast<std::size_t>(headerBytes) + contentLength;
            if (buf.size() < needed) {
                buf.resize(needed);
            }
            while (dataLen < needed) {
                auto rr = co_await sock.recv(buf.data() + dataLen, needed - dataLen, mOpts.readTimeoutSec * 1000);
                if (rr.error != 0 || rr.bytes == 0) co_return;
                dataLen += rr.bytes;
            }
            req.body.assign(buf.data() + headerBytes, contentLength);
            consumedTotal = needed;
        }

        // Shift any remaining pipelined bytes to front of buffer
        if (consumedTotal > 0) {
            std::size_t leftover = dataLen - consumedTotal;
            if (leftover > 0) {
                std::memmove(buf.data(), buf.data() + consumedTotal, leftover);
            }
            dataLen = leftover;
        }

        // Split path & query string
        if (auto qpos = req.rawTarget.find('?'); qpos != std::string::npos) {
            req.path = util::urlDecode(std::string_view(req.rawTarget).substr(0, qpos), false);
            req.queryString = req.rawTarget.substr(qpos + 1);
            req.query = util::parseQueryString(req.queryString);
        } else {
            req.path = util::urlDecode(req.rawTarget, false);
        }

        // Waline POST ?method=GET|PUT|DELETE override
        if (req.rawMethod == "POST") {
            if (auto m = req.query.get("method")) {
                auto upper = util::toUpper(*m);
                if (upper == "GET" || upper == "PUT" || upper == "DELETE") {
                    req.method = std::move(upper);
                }
            }
        }

        req.clientIp = resolveClientIp(req, mOpts.trustProxy);
        req.serverOrigin = resolveServerOrigin(req, mOpts.trustProxy);

        // Dispatch request
        Response resp;
        bool isHead = (req.method == "HEAD");
        if (req.method == "OPTIONS") {
            resp = Response::noContent();
            applyCorsHeaders(req, resp);
        } else {
            try {
                if (isHead) req.method = "GET";
                resp = co_await mHandler(req);
            } catch (const std::exception& ex) {
                log::error("Unhandled exception for {} {}: {}", req.rawMethod, req.path, ex.what());
                resp = Response::json("{\"errno\":500,\"errmsg\":\"Internal Server Error\"}", 500);
            } catch (...) {
                log::error("Unknown exception for {} {}", req.rawMethod, req.path);
                resp = Response::json("{\"errno\":500,\"errmsg\":\"Internal Server Error\"}", 500);
            }
            applyCorsHeaders(req, resp);
        }

        if (!resp.hasHeader("Server")) resp.setHeader("Server", "xaline/" XALINE_VERSION);
        if (!resp.hasHeader("X-Waline-Version")) resp.setHeader("X-Waline-Version", "1.45.0");

        std::string hdrWire = resp.serializeHeaders(req.keepAlive, cachedDateHeader());
        int sendErr = isHead
            ? co_await sock.sendAll(hdrWire.data(), hdrWire.size())
            : co_await sock.sendvAll(hdrWire.data(), hdrWire.size(), resp.body.data(), resp.body.size());
        if (sendErr != 0 || !req.keepAlive) {
            co_return;
        }

        // Reclaim buffer memory after large requests so idle keep-alive connections stay tiny
        if (buf.size() > 8192 && dataLen <= kInitialBufSize) {
            std::vector<char> shrunk(kInitialBufSize);
            if (dataLen > 0) std::memcpy(shrunk.data(), buf.data(), dataLen);
            buf.swap(shrunk);
        }
        if (req.body.capacity() > 8192) {
            std::string().swap(req.body);
        }
    }
}

} // namespace xaline::http
