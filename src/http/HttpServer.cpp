#include "http/HttpServer.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <mutex>

#include <picohttpparser.h>

#include "util/Gzip.h"
#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::http {

HttpServer::HttpServer(runtime::IoContext& io, ServerOptions opts, RequestHandler handler)
    : mIo(io), mOpts(std::move(opts)), mHandler(std::move(handler)) {}

HttpServer::~HttpServer() {
    stop();
}

int HttpServer::start() {
    int err = 0;
    if (!mOpts.unixSocketPath.empty()) {
        err = mListener.openUnix(mIo);
        if (err != 0) return err;
        err = mListener.listenUnix(mOpts.unixSocketPath, mOpts.unixSocketMode);
        if (err != 0) return err;
    } else {
        err = mListener.openTcpV4(mIo);
        if (err != 0) return err;
        err = mListener.listen(mOpts.bindHost, mOpts.port);
        if (err != 0) return err;
    }

    mRunning.store(true, std::memory_order_release);
    mConnScope.spawn(acceptLoop());
    return 0;
}

void HttpServer::registerActiveConn(ActiveConnNode& node) noexcept {
    node.prev = nullptr;
    node.next = mActiveConnsHead;
    if (mActiveConnsHead) mActiveConnsHead->prev = &node;
    mActiveConnsHead = &node;
    mActiveConnCount.fetch_add(1, std::memory_order_relaxed);
}

void HttpServer::unregisterActiveConn(ActiveConnNode& node) noexcept {
    if (node.prev) node.prev->next = node.next;
    else if (mActiveConnsHead == &node) mActiveConnsHead = node.next;
    if (node.next) node.next->prev = node.prev;
    node.prev = nullptr;
    node.next = nullptr;
    mActiveConnCount.fetch_sub(1, std::memory_order_relaxed);
}

void HttpServer::stopOnIoThread() noexcept {
    mListener.cancelIo();
    mListener.close();
    for (ActiveConnNode* cur = mActiveConnsHead; cur != nullptr; ) {
        ActiveConnNode* next = cur->next;
        if (cur->sock) cur->sock->cancelIo();
        cur = next;
    }
}

void HttpServer::stop() {
    bool wasRunning = mRunning.exchange(false, std::memory_order_acq_rel);
    if (!wasRunning) return;

    if (mIo.isOnIoThread()) {
        stopOnIoThread();
        return;
    }

    if (mIo.isRunning()) {
        // Dispatch socket cancel/close onto the I/O thread so TcpSocket state is never mutated cross-thread
        // (eliminates TSan data race on mListener) and drain all active connection coroutines (0 LSan leaks).
        mIo.postCallback([this] { stopOnIoThread(); });
        while (mIo.isRunning() && !mConnScope.waitIdleFor(std::chrono::milliseconds(20))) {
        }
    }

    if (!mIo.isRunning()) {
        // Event loop already stopped: safe to close listener directly on caller thread
        stopOnIoThread();
    }
}

void HttpServer::stopAsync(std::function<void()> onDrained) {
    bool wasRunning = mRunning.exchange(false, std::memory_order_acq_rel);
    if (!wasRunning) {
        mConnScope.notifyWhenIdle(std::move(onDrained));
        return;
    }
    if (mIo.isOnIoThread() || !mIo.isRunning()) {
        stopOnIoThread();
        mConnScope.notifyWhenIdle(std::move(onDrained));
        return;
    }
    mIo.postCallback([this, cb = std::move(onDrained)]() mutable {
        stopOnIoThread();
        mConnScope.notifyWhenIdle(std::move(cb));
    });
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
            mActiveConnCount.load(std::memory_order_relaxed) >= mOpts.maxConnections) {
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

// Thread-local fixed-capacity micro buffer pools on I/O thread: 0 heap allocs on active
// keep-alive bursts, 0 bytes pinned on idle connections, and genuinely noexcept return paths!
constexpr std::size_t kInitialBufSize = 2048;
constexpr std::size_t kMaxPooledBufs = 16;

struct ReadBufPool {
    std::array<std::vector<char>, kMaxPooledBufs> slots;
    std::size_t count = 0;
};

struct HdrWirePool {
    std::array<std::string, kMaxPooledBufs> slots;
    std::size_t count = 0;
};

ReadBufPool& threadReadBufPool() noexcept {
    thread_local ReadBufPool pool;
    return pool;
}

HdrWirePool& threadHdrWirePool() noexcept {
    thread_local HdrWirePool pool;
    return pool;
}

std::vector<char> borrowReadBuf() {
    auto& pool = threadReadBufPool();
    if (pool.count > 0) {
        auto b = std::move(pool.slots[--pool.count]);
        if (b.size() != kInitialBufSize) b.resize(kInitialBufSize);
        return b;
    }
    return std::vector<char>(kInitialBufSize);
}

void returnReadBuf(std::vector<char>&& b) noexcept {
    if (b.capacity() == 0 || b.capacity() > 4096) {
        std::vector<char>().swap(b);
        return;
    }
    auto& pool = threadReadBufPool();
    if (pool.count < kMaxPooledBufs) {
        pool.slots[pool.count++] = std::move(b);
    } else {
        std::vector<char>().swap(b);
    }
}

std::string borrowHdrWire() {
    auto& pool = threadHdrWirePool();
    if (pool.count > 0) {
        auto s = std::move(pool.slots[--pool.count]);
        s.clear();
        return s;
    }
    std::string s;
    s.reserve(512);
    return s;
}

void returnHdrWire(std::string&& s) noexcept {
    if (s.capacity() < 256 || s.capacity() > 4096) {
        std::string().swap(s);
        return;
    }
    auto& pool = threadHdrWirePool();
    if (pool.count < kMaxPooledBufs) {
        s.clear();
        pool.slots[pool.count++] = std::move(s);
    } else {
        std::string().swap(s);
    }
}

struct PooledReadBuf {
    std::vector<char> buf;
    ~PooledReadBuf() noexcept { returnReadBuf(std::move(buf)); }
    void ensure() {
        if (buf.empty()) buf = borrowReadBuf();
    }
    void release() noexcept {
        if (!buf.empty()) returnReadBuf(std::move(buf));
    }
};

struct PooledHdrWire {
    std::string str;
    bool acquired = false;
    ~PooledHdrWire() noexcept { release(); }
    void acquire() {
        if (!acquired) {
            str = borrowHdrWire();
            acquired = true;
        }
        str.clear();
    }
    void release() noexcept {
        if (acquired) {
            returnHdrWire(std::move(str));
            acquired = false;
        }
    }
};

struct ParsedHead {
    int headerBytes = -2; // >0 ok, -1 error, -2 incomplete
    bool hasContentLength = false;
    std::size_t contentLength = 0;
    bool hasTransferEncoding = false;
    bool isChunked = false;
    int errorCode = 0;
    const char* errorMsg = nullptr;
};

// Non-coroutine stack helper: keeps phr_header rawHeaders[100] (3,200 B!) purely on the CPU stack
// instead of baking 3.2 KiB into EVERY active connection's heap-allocated coroutine frame!
ParsedHead parseHttpHeadSync(
    const char* data,
    std::size_t dataLen,
    std::size_t prevLen,
    std::string_view peerIp,
    Request& req
) {
    ParsedHead res{};
    const char* methodPtr = nullptr;
    std::size_t methodLen = 0;
    const char* targetPtr = nullptr;
    std::size_t targetLen = 0;
    int minorVer = 1;
    phr_header rawHeaders[100];
    std::size_t numHeaders = 100;

    res.headerBytes = phr_parse_request(
        data, dataLen, &methodPtr, &methodLen,
        &targetPtr, &targetLen, &minorVer, rawHeaders, &numHeaders, prevLen
    );
    if (res.headerBytes == -2) return res;
    if (res.headerBytes == -1) {
        res.errorCode = 400;
        res.errorMsg = "Bad Request";
        return res;
    }

    req.rawMethod.assign(methodPtr, methodLen);
    req.method.assign(methodPtr, methodLen);
    req.rawTarget.assign(targetPtr, targetLen);
    req.path.clear();
    req.queryString.clear();
    req.body.clear();
    req.minorVersion = minorVer;
    req.remoteIp.assign(peerIp.data(), peerIp.size());
    req.headers.resize(numHeaders);

    bool connClose = (minorVer == 0);
    bool connKeepAlive = false;

    for (std::size_t i = 0; i < numHeaders; ++i) {
        if (!rawHeaders[i].name || rawHeaders[i].name_len == 0) {
            // RFC 9112 §5.2: reject obsolete header line folding (obs-fold) with 400 Bad Request
            res.errorCode = 400;
            res.errorMsg = "Obsolete header folding is not allowed";
            return res;
        }
        std::string_view k(rawHeaders[i].name, rawHeaders[i].name_len);
        std::string_view v(rawHeaders[i].value ? rawHeaders[i].value : "", rawHeaders[i].value_len);
        req.headers[i].name.assign(k.data(), k.size());
        req.headers[i].value.assign(v.data(), v.size());

        if (util::iequals(k, "content-length")) {
            auto trimmedLen = util::trimView(v);
            if (!util::isDigitsOnly(trimmedLen)) {
                res.errorCode = 400;
                res.errorMsg = "Invalid Content-Length";
                return res;
            }
            auto parsedLen = util::parseInt64(trimmedLen);
            if (!parsedLen || *parsedLen < 0) {
                res.errorCode = 400;
                res.errorMsg = "Invalid Content-Length";
                return res;
            }
            std::size_t nextLen = static_cast<std::size_t>(*parsedLen);
            if (res.hasContentLength && nextLen != res.contentLength) {
                res.errorCode = 400;
                res.errorMsg = "Conflicting Content-Length";
                return res;
            }
            res.hasContentLength = true;
            res.contentLength = nextLen;
        } else if (util::iequals(k, "transfer-encoding")) {
            if (res.hasTransferEncoding) {
                res.errorCode = 400;
                res.errorMsg = "Duplicate Transfer-Encoding";
                return res;
            }
            res.hasTransferEncoding = true;
            if (util::iequals(util::trimView(v), "chunked")) {
                res.isChunked = true;
            }
        } else if (util::iequals(k, "connection")) {
            if (util::icontains(v, "close")) connClose = true;
            if (util::icontains(v, "keep-alive")) connKeepAlive = true;
        }
    }
    // RFC 9112 §6.3: reject requests carrying both Transfer-Encoding and Content-Length (request smuggling)
    if (res.hasTransferEncoding && res.hasContentLength) {
        res.errorCode = 400;
        res.errorMsg = "Ambiguous Transfer-Encoding and Content-Length";
        return res;
    }
    if (res.hasTransferEncoding && !res.isChunked) {
        res.errorCode = 400;
        res.errorMsg = "Unsupported Transfer-Encoding";
        return res;
    }
    req.keepAlive = !connClose && (minorVer >= 1 || connKeepAlive);
    return res;
}

// Separate sub-coroutine so chunked decoder + 4 KiB read scratch are NEVER allocated in normal GET coroutine frames!
struct ChunkedReadResult {
    int errorCode = 0; // 0 ok, -1 io closed/error, 400/413 HTTP error
    const char* errorMsg = nullptr;
};

coro::Task<ChunkedReadResult> readChunkedBody(
    runtime::TcpSocket& sock,
    std::vector<char>& buf,
    std::size_t& dataLen,
    std::size_t headerBytes,
    std::size_t maxBodyBytes,
    int readTimeoutMs,
    std::string& outBody
) {
    phr_chunked_decoder decoder{};
    decoder.consume_trailer = 1;
    std::string chunkBuf(buf.data() + headerBytes, dataLen - headerBytes);
    std::size_t decodedTotal = 0;
    const std::size_t maxChunkRawBytes = maxBodyBytes + 65536;

    while (true) {
        std::size_t chunkLen = chunkBuf.size() - decodedTotal;
        ssize_t ret = phr_decode_chunked(&decoder, chunkBuf.data() + decodedTotal, &chunkLen);
        if (ret == -1) {
            co_return ChunkedReadResult{400, "Malformed chunked body"};
        }
        decodedTotal += chunkLen;
        if (decodedTotal > maxBodyBytes || chunkBuf.size() > maxChunkRawBytes) {
            co_return ChunkedReadResult{413, "Payload Too Large"};
        }
        if (ret >= 0) {
            std::size_t leftover = static_cast<std::size_t>(ret);
            outBody.assign(chunkBuf.data(), decodedTotal);
            if (leftover > 0) {
                if (buf.size() < leftover) buf.resize(leftover);
                std::memmove(buf.data(), chunkBuf.data() + decodedTotal, leftover);
                dataLen = leftover;
            } else {
                dataLen = 0;
            }
            co_return ChunkedReadResult{0, nullptr};
        }
        // ret == -2: need more bytes
        chunkBuf.resize(decodedTotal);
        std::size_t oldSz = chunkBuf.size();
        chunkBuf.resize(oldSz + 4096);
        auto rr = co_await sock.recv(chunkBuf.data() + oldSz, 4096, readTimeoutMs);
        if (rr.error != 0 || rr.bytes == 0) {
            co_return ChunkedReadResult{-1, nullptr};
        }
        chunkBuf.resize(oldSz + rr.bytes);
        if (chunkBuf.size() > maxChunkRawBytes) {
            co_return ChunkedReadResult{413, "Payload Too Large"};
        }
    }
}

bool isCompressibleContentType(const Response& resp) noexcept {
    std::string_view ct;
    if (resp.contentType) {
        ct = resp.contentType;
    } else {
        for (const auto& h : resp.headers) {
            if (util::iequals(h.name, "content-type")) {
                ct = h.value;
                break;
            }
        }
    }
    return util::icontains(ct, "application/json") ||
           util::icontains(ct, "text/") ||
           util::icontains(ct, "xml") ||
           util::icontains(ct, "javascript");
}

} // namespace

coro::Task<void> HttpServer::handleConnection(runtime::TcpSocket sock) {
    struct ConnRegGuard {
        HttpServer* server;
        ActiveConnNode node{};
        ConnRegGuard(HttpServer* s, runtime::TcpSocket* sk) noexcept : server(s) {
            node.sock = sk;
            server->registerActiveConn(node);
        }
        ~ConnRegGuard() noexcept {
            server->unregisterActiveConn(node);
        }
    } connReg(this, &sock);

    if (!mRunning.load(std::memory_order_acquire) || mIo.isStopping()) {
        co_return;
    }

    PooledReadBuf readBuf;
    std::size_t dataLen = 0;
#ifndef _WIN32
    std::size_t handledCount = 0;
#endif
    Request req;
    PooledHdrWire hdrWire;

    auto sendQuickError = [&](int code, std::string_view msg) -> coro::Task<void> {
        Response r = Response::json(
            "{\"errno\":" + std::to_string(code) + ",\"errmsg\":\"" + std::string(msg) + "\"}", code
        );
        hdrWire.acquire();
        r.serializeHeadersInto(hdrWire.str, false, cachedDateHeaderView());
        auto bv = r.bodyView();
        co_await sock.sendvAll(hdrWire.str.data(), hdrWire.str.size(), bv.data(), bv.size());
        hdrWire.release();
    };

    while (mRunning.load(std::memory_order_acquire) && !mIo.isStopping()) {
        std::size_t prevLen = 0;
        ParsedHead head{};

        // Parse headers (may already have pipelined data in readBuf.buf)
        while (true) {
            if (dataLen > 0) {
                head = parseHttpHeadSync(readBuf.buf.data(), dataLen, prevLen, sock.peerIp(), req);
                if (head.errorCode != 0) {
                    co_await sendQuickError(head.errorCode, head.errorMsg);
                    co_return;
                }
                if (head.headerBytes > 0) break;
            }

            if (dataLen >= mOpts.maxHeaderBytes) {
                co_await sendQuickError(431, "Request Header Fields Too Large");
                co_return;
            }

            prevLen = dataLen;
            int timeoutMs = (dataLen == 0) ? (mOpts.idleTimeoutSec * 1000) : (mOpts.readTimeoutSec * 1000);
            runtime::IoResult rr{};
#ifdef _WIN32
            readBuf.ensure();
            if (dataLen == readBuf.buf.size()) {
                readBuf.buf.resize(std::min(readBuf.buf.size() * 2, mOpts.maxHeaderBytes));
            }
            rr = co_await sock.recvDirect(readBuf.buf.data() + dataLen, readBuf.buf.size() - dataLen, timeoutMs);
#else
            if (dataLen == 0 && handledCount > 0) {
                readBuf.ensure();
                if (!sock.tryRecvNow(readBuf.buf.data(), readBuf.buf.size(), rr)) {
                    // Keep-alive connection went idle: release 2 KiB read buffer back to pool before suspending!
                    readBuf.release();
                    int waitErr = co_await sock.waitReadable(timeoutMs);
                    if (waitErr != 0) co_return;
                    readBuf.ensure();
                    rr = co_await sock.recv(readBuf.buf.data(), readBuf.buf.size(), mOpts.readTimeoutSec * 1000);
                }
            } else {
                readBuf.ensure();
                if (dataLen == readBuf.buf.size()) {
                    readBuf.buf.resize(std::min(readBuf.buf.size() * 2, mOpts.maxHeaderBytes));
                }
                if (!sock.tryRecvNow(readBuf.buf.data() + dataLen, readBuf.buf.size() - dataLen, rr)) {
                    rr = co_await sock.recv(readBuf.buf.data() + dataLen, readBuf.buf.size() - dataLen, timeoutMs);
                }
            }
#endif
            if (rr.error != 0 || rr.bytes == 0) {
                co_return;
            }
            dataLen += rr.bytes;
        }

        // Read body if present (allow larger payload up to maxDbBodyBytes exclusively for /api/db bulk imports)
        const bool isDbRoute = req.rawTarget == "/api/db" || req.rawTarget.starts_with("/api/db?") ||
                               req.rawTarget == "/db" || req.rawTarget.starts_with("/db?");
        const std::size_t effectiveMaxBody = isDbRoute ? mOpts.maxDbBodyBytes : mOpts.maxBodyBytes;
        std::size_t consumedTotal = static_cast<std::size_t>(head.headerBytes);
        if (head.isChunked) {
            auto cr = co_await readChunkedBody(
                sock, readBuf.buf, dataLen, static_cast<std::size_t>(head.headerBytes),
                effectiveMaxBody, mOpts.readTimeoutSec * 1000, req.body
            );
            if (cr.errorCode == -1) co_return;
            if (cr.errorCode != 0) {
                co_await sendQuickError(cr.errorCode, cr.errorMsg);
                co_return;
            }
            consumedTotal = 0; // already shifted
        } else if (head.hasContentLength && head.contentLength > 0) {
            if (head.contentLength > effectiveMaxBody) {
                co_await sendQuickError(413, "Payload Too Large");
                co_return;
            }
            std::size_t needed = static_cast<std::size_t>(head.headerBytes) + head.contentLength;
            if (readBuf.buf.size() < needed) {
                readBuf.buf.resize(needed);
            }
            while (dataLen < needed) {
                runtime::IoResult rr{};
#ifdef _WIN32
                rr = co_await sock.recvDirect(
                    readBuf.buf.data() + dataLen, needed - dataLen, mOpts.readTimeoutSec * 1000
                );
#else
                if (!sock.tryRecvNow(readBuf.buf.data() + dataLen, needed - dataLen, rr)) {
                    rr = co_await sock.recv(
                        readBuf.buf.data() + dataLen, needed - dataLen, mOpts.readTimeoutSec * 1000
                    );
                }
#endif
                if (rr.error != 0 || rr.bytes == 0) co_return;
                dataLen += rr.bytes;
            }
            req.body.assign(readBuf.buf.data() + head.headerBytes, head.contentLength);
            consumedTotal = needed;
        }

        // Shift any remaining pipelined bytes to front of buffer
        if (consumedTotal > 0) {
            std::size_t leftover = dataLen - consumedTotal;
            if (leftover > 0) {
                std::memmove(readBuf.buf.data(), readBuf.buf.data() + consumedTotal, leftover);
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

        // Dispatch request (check zero-coro-alloc fast sync path first, e.g., PublicReadCache / 304 hits!)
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

        // Dynamic Gzip for large non-cached compressible responses (e.g. /api/db export, /api/comment/rss, /ui)
        if (mOpts.enableGzip && !isHead && resp.status == 200 &&
            !resp.hasHeader("content-encoding") && resp.bodyView().size() >= 512 &&
            isCompressibleContentType(resp) &&
            util::acceptsGzipEncoding(req.header("accept-encoding").value_or(""))) {
            if (auto gz = util::gzipCompress(resp.bodyView(), true)) {
                resp.sharedBody.reset();
                resp.body = std::move(*gz);
                resp.contentEncoding = "gzip";
                resp.varyAcceptEncoding = true;
            }
        }

        // Serialize headers directly into pooled hdrWire (with CORS & security headers inlined, zero extra allocs!)
        hdrWire.acquire();
        resp.serializeHeadersInto(hdrWire.str, req.keepAlive, cachedDateHeaderView());
        // Insert CORS headers right before final "\r\n"
        if (hdrWire.str.size() >= 2) {
            hdrWire.str.resize(hdrWire.str.size() - 2);
            appendCorsHeadersRaw(req, hdrWire.str);
            hdrWire.str += "\r\n";
        }
        auto bv = resp.bodyView();
        const bool suppressBody = isHead || resp.status == 304;
        const char* bodyPtr = suppressBody ? nullptr : bv.data();
        const std::size_t bodyLen = suppressBody ? 0 : bv.size();
        int sendErr = 0;
#ifdef _WIN32
        const std::size_t totalToSend = hdrWire.str.size() + bodyLen;
        auto sr = co_await sock.sendvDirect(hdrWire.str.data(), hdrWire.str.size(), bodyPtr, bodyLen);
        if (sr.error != 0) {
            sendErr = sr.error;
        } else if (sr.bytes == 0 && totalToSend > 0) {
            sendErr = WSAECONNRESET;
        } else if (sr.bytes < totalToSend) {
            std::size_t sent = sr.bytes;
            const char* p1 = hdrWire.str.data();
            std::size_t rem1 = hdrWire.str.size();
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
        int fastSend = sock.trySendvNow(hdrWire.str.data(), hdrWire.str.size(), bodyPtr, bodyLen, sentNow);
        if (fastSend == -1) {
            const char* p1 = hdrWire.str.data();
            std::size_t rem1 = hdrWire.str.size();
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
        hdrWire.release();
#ifndef _WIN32
        ++handledCount;
#endif
        if (sendErr != 0 || !req.keepAlive) {
            co_return;
        }

        // Reclaim buffer memory after large requests so idle keep-alive connections stay tiny
        if (readBuf.buf.size() > 8192 && dataLen <= kInitialBufSize) {
            std::vector<char> shrunk(kInitialBufSize);
            if (dataLen > 0) std::memcpy(shrunk.data(), readBuf.buf.data(), dataLen);
            readBuf.buf.swap(shrunk);
        }
        if (req.body.capacity() > 8192) {
            std::string().swap(req.body);
        }
    }
}

} // namespace xaline::http
