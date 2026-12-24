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

std::string_view HttpServer::cachedDateHeaderView() {
    thread_local int64_t lastSec = -1;
    thread_local std::string cached;
    int64_t nowSec = util::nowEpochSec();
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
        if (mOpts.maxConnections > 0 &&
            mConnScope.active.load(std::memory_order_relaxed) >= mOpts.maxConnections) {
            client.close();
            continue;
        }
        mConnScope.spawn(handleConnection(std::move(client)));
    }
}

namespace {

void resolveClientIpInto(const Request& req, bool trustProxy, std::string& out) {
    if (trustProxy) {
        if (auto cf = req.header("cf-connecting-ip"); cf && !cf->empty()) {
            auto t = util::trimView(*cf);
            if (util::isValidIpAddress(t)) { out.assign(t.data(), t.size()); return; }
        }
        if (auto xff = req.header("x-forwarded-for"); xff && !xff->empty()) {
            auto comma = xff->find(',');
            std::string_view first = (comma == std::string_view::npos) ? *xff : xff->substr(0, comma);
            auto trimmed = util::trimView(first);
            if (util::isValidIpAddress(trimmed)) { out.assign(trimmed.data(), trimmed.size()); return; }
        }
        if (auto realIp = req.header("x-real-ip"); realIp && !realIp->empty()) {
            auto t = util::trimView(*realIp);
            if (util::isValidIpAddress(t)) { out.assign(t.data(), t.size()); return; }
        }
    }
    out.assign(req.remoteIp.data(), req.remoteIp.size());
}

void resolveServerOriginInto(const Request& req, bool trustProxy, std::string& out) {
    std::string_view proto = "http";
    if (trustProxy) {
        if (auto xfp = req.header("x-forwarded-proto"); xfp && !xfp->empty()) {
            auto comma = xfp->find(',');
            std::string_view first = util::trimView((comma == std::string_view::npos) ? *xfp : xfp->substr(0, comma));
            if (util::iequals(first, "https")) proto = "https";
            else if (util::iequals(first, "http")) proto = "http";
        }
    }
    std::string_view host = "localhost";
    auto tryHost = [&](std::string_view candidate) {
        auto trimmed = util::trimView(candidate);
        if (util::isValidHostHeader(trimmed)) {
            host = trimmed;
            return true;
        }
        return false;
    };
    if (trustProxy) {
        bool set = false;
        if (auto xfh = req.header("x-forwarded-host"); xfh && !xfh->empty()) {
            auto comma = xfh->find(',');
            set = tryHost((comma == std::string_view::npos) ? *xfh : xfh->substr(0, comma));
        }
        if (!set) {
            if (auto h = req.header("host"); h && !h->empty()) tryHost(*h);
        }
    } else if (auto h = req.header("host"); h && !h->empty()) {
        tryHost(*h);
    }
    out.clear();
    out.reserve(proto.size() + 3 + host.size());
    out.append(proto.data(), proto.size());
    out.append("://", 3);
    out.append(host.data(), host.size());
}

} // namespace

coro::Task<void> HttpServer::handleConnection(runtime::TcpSocket sock) {
    constexpr std::size_t kInitialBufSize = 2048;
    std::vector<char> buf(kInitialBufSize);
    std::size_t dataLen = 0;
    Request req;
    req.headers.reserve(16);
    req.query.pairs.reserve(8);
    std::string hdrWire;
    hdrWire.reserve(512);

    auto sendQuickError = [&](int code, std::string_view msg) -> coro::Task<void> {
        Response r = Response::json(
            "{\"errno\":" + std::to_string(code) + ",\"errmsg\":\"" + std::string(msg) + "\"}", code
        );
        r.serializeHeadersInto(hdrWire, false, cachedDateHeaderView());
        auto bv = r.bodyView();
        co_await sock.sendvAll(hdrWire.data(), hdrWire.size(), bv.data(), bv.size());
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
            runtime::IoResult rr{};
#ifdef _WIN32
            rr = co_await sock.recvDirect(buf.data() + dataLen, buf.size() - dataLen, timeoutMs);
#else
            if (!sock.tryRecvNow(buf.data() + dataLen, buf.size() - dataLen, rr)) {
                rr = co_await sock.recv(buf.data() + dataLen, buf.size() - dataLen, timeoutMs);
            }
#endif
            if (rr.error != 0 || rr.bytes == 0) {
                co_return;
            }
            dataLen += rr.bytes;
        }

        req.rawMethod.assign(methodPtr, methodLen);
        req.method.assign(methodPtr, methodLen);
        req.rawTarget.assign(targetPtr, targetLen);
        req.path.clear();
        req.queryString.clear();
        req.body.clear();
        req.minorVersion = minorVer;
        req.remoteIp.assign(sock.peerIp().data(), sock.peerIp().size());
        req.headers.resize(numHeaders);

        bool hasContentLength = false;
        std::size_t contentLength = 0;
        bool hasTransferEncoding = false;
        bool isChunked = false;
        bool connClose = (minorVer == 0);
        bool connKeepAlive = false;

        for (std::size_t i = 0; i < numHeaders; ++i) {
            std::string_view k(rawHeaders[i].name, rawHeaders[i].name_len);
            std::string_view v(rawHeaders[i].value, rawHeaders[i].value_len);
            req.headers[i].name.assign(k.data(), k.size());
            req.headers[i].value.assign(v.data(), v.size());

            if (util::iequals(k, "content-length")) {
                auto trimmedLen = util::trimView(v);
                if (!util::isDigitsOnly(trimmedLen)) {
                    co_await sendQuickError(400, "Invalid Content-Length");
                    co_return;
                }
                auto parsedLen = util::parseInt64(trimmedLen);
                if (!parsedLen || *parsedLen < 0) {
                    co_await sendQuickError(400, "Invalid Content-Length");
                    co_return;
                }
                std::size_t nextLen = static_cast<std::size_t>(*parsedLen);
                if (hasContentLength && nextLen != contentLength) {
                    co_await sendQuickError(400, "Conflicting Content-Length");
                    co_return;
                }
                hasContentLength = true;
                contentLength = nextLen;
            } else if (util::iequals(k, "transfer-encoding")) {
                hasTransferEncoding = true;
                if (util::icontains(v, "chunked")) {
                    isChunked = true;
                }
            } else if (util::iequals(k, "connection")) {
                if (util::icontains(v, "close")) connClose = true;
                if (util::icontains(v, "keep-alive")) connKeepAlive = true;
            }
        }
        // RFC 9112 §6.3: reject requests carrying both Transfer-Encoding and Content-Length (request smuggling)
        if (hasTransferEncoding && hasContentLength) {
            co_await sendQuickError(400, "Ambiguous Transfer-Encoding and Content-Length");
            co_return;
        }
        if (hasTransferEncoding && !isChunked) {
            co_await sendQuickError(400, "Unsupported Transfer-Encoding");
            co_return;
        }
        req.keepAlive = !connClose && (minorVer >= 1 || connKeepAlive);

        // Read body if present
        std::size_t consumedTotal = static_cast<std::size_t>(headerBytes);
        if (isChunked) {
            phr_chunked_decoder decoder{};
            decoder.consume_trailer = 1;
            std::string chunkBuf(buf.data() + headerBytes, dataLen - static_cast<std::size_t>(headerBytes));
            std::size_t decodedTotal = 0;
            const std::size_t maxChunkRawBytes = mOpts.maxBodyBytes + 65536;

            while (true) {
                std::size_t chunkLen = chunkBuf.size() - decodedTotal;
                ssize_t ret = phr_decode_chunked(&decoder, chunkBuf.data() + decodedTotal, &chunkLen);
                if (ret == -1) {
                    co_await sendQuickError(400, "Malformed chunked body");
                    co_return;
                }
                decodedTotal += chunkLen;
                if (decodedTotal > mOpts.maxBodyBytes || chunkBuf.size() > maxChunkRawBytes) {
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
                if (chunkBuf.size() > maxChunkRawBytes) {
                    co_await sendQuickError(413, "Payload Too Large");
                    co_return;
                }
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
                runtime::IoResult rr{};
#ifdef _WIN32
                rr = co_await sock.recvDirect(buf.data() + dataLen, needed - dataLen, mOpts.readTimeoutSec * 1000);
#else
                if (!sock.tryRecvNow(buf.data() + dataLen, needed - dataLen, rr)) {
                    rr = co_await sock.recv(buf.data() + dataLen, needed - dataLen, mOpts.readTimeoutSec * 1000);
                }
#endif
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

        // Split path & query string (reusing req.path / req.queryString / req.query capacities!)
        if (auto qpos = req.rawTarget.find('?'); qpos != std::string::npos) {
            util::urlDecodeInto(std::string_view(req.rawTarget).substr(0, qpos), req.path, false);
            req.queryString.assign(req.rawTarget.data() + qpos + 1, req.rawTarget.size() - qpos - 1);
            util::parseQueryStringInto(req.queryString, req.query);
        } else {
            util::urlDecodeInto(req.rawTarget, req.path, false);
            req.query.pairs.clear();
        }

        // Waline POST ?method=GET|PUT|DELETE override
        if (req.rawMethod == "POST") {
            if (auto m = req.query.get("method")) {
                if (util::iequals(*m, "GET")) req.method = "GET";
                else if (util::iequals(*m, "PUT")) req.method = "PUT";
                else if (util::iequals(*m, "DELETE")) req.method = "DELETE";
            }
        }

        resolveClientIpInto(req, mOpts.trustProxy, req.clientIp);
        resolveServerOriginInto(req, mOpts.trustProxy, req.serverOrigin);

        // Dispatch request (check zero-coro-alloc fast sync path first, e.g., PublicReadCache hits!)
        Response resp;
        bool isHead = (req.method == "HEAD");
        if (req.method == "OPTIONS") {
            resp = Response::noContent();
        } else {
            try {
                if (isHead) req.method = "GET";
                if (mFastSyncHandler) {
                    if (auto fastResp = mFastSyncHandler(req)) {
                        resp = std::move(*fastResp);
                    } else {
                        resp = co_await mHandler(req);
                    }
                } else {
                    resp = co_await mHandler(req);
                }
            } catch (const std::exception& ex) {
                log::error("Unhandled exception for {} {}: {}", req.rawMethod, req.path, ex.what());
                resp = Response::json("{\"errno\":500,\"errmsg\":\"Internal Server Error\"}", 500);
            } catch (...) {
                log::error("Unknown exception for {} {}", req.rawMethod, req.path);
                resp = Response::json("{\"errno\":500,\"errmsg\":\"Internal Server Error\"}", 500);
            }
        }

        // Serialize headers directly into reusable hdrWire (with CORS & security headers inlined, zero extra Header allocs!)
        resp.serializeHeadersInto(hdrWire, req.keepAlive, cachedDateHeaderView());
        // Insert CORS headers right before final "\r\n"
        if (hdrWire.size() >= 2) {
            hdrWire.resize(hdrWire.size() - 2);
            appendCorsHeadersRaw(req, hdrWire);
            hdrWire += "\r\n";
        }
        auto bv = resp.bodyView();
        const char* bodyPtr = isHead ? nullptr : bv.data();
        const std::size_t bodyLen = isHead ? 0 : bv.size();
        int sendErr = 0;
#ifdef _WIN32
        const std::size_t totalToSend = hdrWire.size() + bodyLen;
        auto sr = co_await sock.sendvDirect(hdrWire.data(), hdrWire.size(), bodyPtr, bodyLen);
        if (sr.error != 0) {
            sendErr = sr.error;
        } else if (sr.bytes == 0 && totalToSend > 0) {
            sendErr = WSAECONNRESET;
        } else if (sr.bytes < totalToSend) {
            std::size_t sent = sr.bytes;
            const char* p1 = hdrWire.data();
            std::size_t rem1 = hdrWire.size();
            const char* p2 = bodyPtr;
            std::size_t rem2 = bodyLen;
            std::size_t take1 = std::min(rem1, sent);
            p1 += take1; rem1 -= take1; sent -= take1;
            std::size_t take2 = std::min(rem2, sent);
            p2 += take2; rem2 -= take2;
            sendErr = co_await sock.sendvAll(p1, rem1, p2, rem2);
        }
#else
        std::size_t sentNow = 0;
        int fastSend = sock.trySendvNow(hdrWire.data(), hdrWire.size(), bodyPtr, bodyLen, sentNow);
        if (fastSend == -1) {
            const char* p1 = hdrWire.data();
            std::size_t rem1 = hdrWire.size();
            const char* p2 = bodyPtr;
            std::size_t rem2 = bodyLen;
            std::size_t take1 = std::min(rem1, sentNow);
            p1 += take1; rem1 -= take1; sentNow -= take1;
            std::size_t take2 = std::min(rem2, sentNow);
            p2 += take2; rem2 -= take2;
            sendErr = co_await sock.sendvAll(p1, rem1, p2, rem2);
        } else {
            sendErr = fastSend;
        }
#endif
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
