#pragma once

#include <charconv>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "util/StringUtil.h"

namespace xaline::http {

struct Header {
    std::string name;
    std::string value;
};

struct Request {
    std::string method;       // Effective HTTP method (after ?method= override)
    std::string rawMethod;    // Original HTTP method
    std::string rawTarget;    // Full request-target (e.g. /api/comment?path=/&page=1)
    std::string path;         // Path without query string (e.g. /api/comment)
    std::string queryString;  // Raw query string without '?'
    util::QueryParams query;
    int minorVersion = 1;
    std::vector<Header> headers;
    std::string body;

    std::string remoteIp;     // Socket peer IP
    std::string clientIp;     // Resolved client IP (CF-Connecting-IP / X-Forwarded-For / remoteIp)
    std::string serverOrigin; // e.g. http://localhost:8360
    bool keepAlive = true;

    std::optional<std::string_view> header(std::string_view name) const noexcept {
        for (const auto& h : headers) {
            if (util::iequals(h.name, name)) return h.value;
        }
        return std::nullopt;
    }

    std::string headerStr(std::string_view name) const {
        if (auto v = header(name)) return std::string(*v);
        return {};
    }
};

struct Response {
    int status = 200;
    const char* contentType = nullptr; // Static Content-Type fast path (zero heap allocs on cache hits)
    std::vector<Header> headers;
    std::string body;
    std::shared_ptr<const std::string> sharedBody; // Zero-copy body for PublicReadCache hits

    std::string_view bodyView() const noexcept {
        return sharedBody ? std::string_view(*sharedBody) : std::string_view(body);
    }

    void reset() noexcept {
        status = 200;
        contentType = nullptr;
        headers.clear();
        body.clear();
        sharedBody.reset();
    }

    void addHeader(std::string_view name, std::string_view value) {
        if (util::iequals(name, "content-type")) contentType = nullptr;
        headers.push_back({std::string(name), std::string(value)});
    }

    void setHeader(std::string name, std::string value) {
        if (util::iequals(name, "content-type")) contentType = nullptr;
        for (auto& h : headers) {
            if (util::iequals(h.name, name)) {
                h.value = std::move(value);
                return;
            }
        }
        headers.push_back({std::move(name), std::move(value)});
    }

    bool hasHeader(std::string_view name) const noexcept {
        if (contentType && util::iequals(name, "content-type")) return true;
        for (const auto& h : headers) {
            if (util::iequals(h.name, name)) return true;
        }
        return false;
    }

    static const char* reasonPhrase(int code) noexcept {
        switch (code) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        default:  return "OK";
        }
    }

    static Response json(std::string jsonBody, int code = 200) {
        Response r;
        r.status = code;
        r.contentType = "application/json; charset=utf-8";
        r.body = std::move(jsonBody);
        return r;
    }

    static Response jsonShared(std::shared_ptr<const std::string> sharedJsonBody, int code = 200) {
        Response r;
        r.status = code;
        r.contentType = "application/json; charset=utf-8";
        r.sharedBody = std::move(sharedJsonBody);
        return r;
    }

    static Response html(std::string htmlBody, int code = 200) {
        Response r;
        r.status = code;
        r.contentType = "text/html; charset=utf-8";
        r.body = std::move(htmlBody);
        return r;
    }

    static Response xml(std::string xmlBody, int code = 200) {
        Response r;
        r.status = code;
        r.contentType = "application/rss+xml; charset=utf-8";
        r.body = std::move(xmlBody);
        return r;
    }

    static Response redirect(std::string location, int code = 302) {
        Response r;
        r.status = code;
        r.headers.push_back({"Location", std::move(location)});
        return r;
    }

    static Response noContent() {
        Response r;
        r.status = 204;
        return r;
    }

    void serializeHeadersInto(std::string& out, bool keepAlive, std::string_view dateHeader) const {
        out.clear();
        std::size_t need = 256 + headers.size() * 48;
        if (out.capacity() < need) out.reserve(need);
        out += "HTTP/1.1 ";
        char numBuf[32];
        auto [pCode, ecCode] = std::to_chars(numBuf, numBuf + sizeof(numBuf), status);
        if (ecCode == std::errc{}) out.append(numBuf, static_cast<std::size_t>(pCode - numBuf));
        out.push_back(' ');
        out += reasonPhrase(status);
        out += "\r\n";

        if (contentType) {
            out += "Content-Type: ";
            out += contentType;
            out += "\r\n";
        }

        bool hasServer = false;
        bool hasWalineVer = false;
        bool hasNoSniff = false;
        for (const auto& h : headers) {
            if (util::iequals(h.name, "content-length") || util::iequals(h.name, "connection") ||
                util::iequals(h.name, "date")) {
                continue;
            }
            if (util::iequals(h.name, "server")) hasServer = true;
            else if (util::iequals(h.name, "x-waline-version")) hasWalineVer = true;
            else if (util::iequals(h.name, "x-content-type-options")) hasNoSniff = true;
            out += h.name;
            out += ": ";
            out += h.value;
            out += "\r\n";
        }
        if (!hasServer) out += "Server: xaline/" XALINE_VERSION "\r\n";
        if (!hasWalineVer) out += "X-Waline-Version: 1.45.0\r\n";
        if (!hasNoSniff) out += "X-Content-Type-Options: nosniff\r\n";
        out += "Date: ";
        out += dateHeader;
        out += "\r\nContent-Length: ";
        auto [pCl, ecCl] = std::to_chars(numBuf, numBuf + sizeof(numBuf), bodyView().size());
        if (ecCl == std::errc{}) out.append(numBuf, static_cast<std::size_t>(pCl - numBuf));
        out += "\r\nConnection: ";
        out += keepAlive ? "keep-alive" : "close";
        out += "\r\n\r\n";
    }

    std::string serializeHeaders(bool keepAlive, std::string_view dateHeader) const {
        std::string out;
        serializeHeadersInto(out, keepAlive, dateHeader);
        return out;
    }
};

} // namespace xaline::http
