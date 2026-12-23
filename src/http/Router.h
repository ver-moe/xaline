#pragma once

#include <functional>
#include <string>
#include <string_view>

#include "http/HttpTypes.h"
#include "runtime/Task.h"

namespace xaline::http {

using RequestHandler = std::function<coro::Task<Response>(const Request&)>;

// Applies standard CORS headers matching @koa/cors & hono/cors used by Waline
inline void applyCorsHeaders(const Request& req, Response& resp) {
    if (auto origin = req.header("origin"); origin && !origin->empty()) {
        resp.setHeader("Access-Control-Allow-Origin", std::string(*origin));
        resp.setHeader("Vary", "Origin");
    } else {
        resp.setHeader("Access-Control-Allow-Origin", "*");
    }
    resp.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, HEAD");
    if (auto reqHeaders = req.header("access-control-request-headers"); reqHeaders && !reqHeaders->empty()) {
        resp.setHeader("Access-Control-Allow-Headers", std::string(*reqHeaders));
    } else {
        resp.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Requested-With");
    }
    resp.setHeader("Access-Control-Allow-Credentials", "true");
    resp.setHeader("Access-Control-Max-Age", "86400");
}

} // namespace xaline::http
