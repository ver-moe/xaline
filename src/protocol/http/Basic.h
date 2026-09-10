#pragma once

#include <charconv>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace xaline::protocol::http {

    struct Header {
        std::string_view name;
        std::string_view value;
    };

    struct Message {
        int                   minor_version = 0; // HTTP/1.minor_version
        std::vector<Header>   headers;
        std::span<const char> body;
    };

    struct Request : public Message {
        std::string_view method;
        std::string_view path;
    };

    struct Response : public Message {
        int              status_code = 403;
        std::string_view status_msg;

        std::vector<uint8_t> serializeHeaders() const {
            std::vector<uint8_t> buf;
            buf.reserve(64 + headers.size() * 64);
            auto append = [&buf](std::string_view s) { buf.insert(buf.end(), s.begin(), s.end()); };
            append("HTTP/1.1 ");
            char num_buf[32];
            auto [ptr1, ec1] = std::to_chars(num_buf, num_buf + sizeof(num_buf), status_code);
            append({num_buf, (size_t)(ptr1 - num_buf)});
            append(" ");
            append(status_msg);
            append("\r\n");
            for (const auto &h : headers) {
                append(h.name);
                append(": ");
                append(h.value);
                append("\r\n");
            }
            append("Content-Length: ");
            auto [ptr2, ec2] = std::to_chars(num_buf, num_buf + sizeof(num_buf), body.size());
            append({num_buf, (size_t)(ptr2 - num_buf)});
            append("\r\n\r\n");
            return buf;
        }
    };

} // namespace xaline::protocol::http