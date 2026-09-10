#pragma once

#include <span>
#include <system_error>
#include <vector>
#include "coroutine/Task.h"
#include "support/Expected.h"

namespace xaline {

    class IStorage {
    public:
        virtual ~IStorage() = default;

        virtual coro::Task<Expected<void, std::error_code>> put(std::string_view key, std::span<const uint8_t> val) = 0;

        virtual coro::Task<Expected<std::vector<uint8_t>, std::error_code>> get(std::string_view key) = 0;

        virtual coro::Task<Expected<void, std::error_code>> remove(std::string_view key) = 0;
    };

} // namespace xaline