#pragma once

#include <functional>
#include <string>
#include <string_view>

#include "http/HttpTypes.h"
#include "runtime/Task.h"

namespace xaline::http {

using RequestHandler = std::function<coro::Task<Response>(const Request&)>;

// Writes CORS headers directly into serialized HTTP header buffer (zero std::vector<Header> allocations!)
inline void appendCorsHeadersRaw(const Request& req, std::string& out) {
    if (auto origin = req.header("origin"); origin && !origin->empty() && util::isSafeHeaderValue(*origin)) {
        auto parsed = util::parseHttpUrl(*origin);
        if (parsed && parsed->userinfo.empty()) {
            out += "Access-Control-Allow-Origin: ";
            out += parsed->origin();
            out += "\r\nVary: Origin\r\nAccess-Control-Allow-Credentials: true\r\n";
        } else {
            out += "Access-Control-Allow-Origin: *\r\n";
        }
    } else {
        out += "Access-Control-Allow-Origin: *\r\n";
    }
    out += "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS, HEAD\r\n";
    if (auto reqHeaders = req.header("access-control-request-headers");
        reqHeaders && !reqHeaders->empty() && reqHeaders->size() <= 512 && util::isSafeHeaderValue(*reqHeaders)) {
        out += "Access-Control-Allow-Headers: ";
        out += *reqHeaders;
        out += "\r\n";
    } else {
        out += "Access-Control-Allow-Headers: Authorization, Content-Type, X-Requested-With\r\n";
    }
    out += "Access-Control-Max-Age: 86400\r\n";
}

// Applies standard CORS headers matching @koa/cors & hono/cors used by Waline
inline void applyCorsHeaders(const Request& req, Response& resp) {
    if (auto origin = req.header("origin"); origin && !origin->empty() && util::isSafeHeaderValue(*origin)) {
        auto parsed = util::parseHttpUrl(*origin);
        if (parsed && parsed->userinfo.empty()) {
            resp.setHeader("Access-Control-Allow-Origin", parsed->origin());
            resp.setHeader("Vary", "Origin");
            resp.setHeader("Access-Control-Allow-Credentials", "true");
        } else {
            resp.setHeader("Access-Control-Allow-Origin", "*");
        }
    } else {
        resp.setHeader("Access-Control-Allow-Origin", "*");
    }
    resp.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, HEAD");
    if (auto reqHeaders = req.header("access-control-request-headers");
        reqHeaders && !reqHeaders->empty() && reqHeaders->size() <= 512 && util::isSafeHeaderValue(*reqHeaders)) {
        resp.setHeader("Access-Control-Allow-Headers", std::string(*reqHeaders));
    } else {
        resp.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Requested-With");
    }
    resp.setHeader("Access-Control-Max-Age", "86400");
}

} // namespace xaline::http
