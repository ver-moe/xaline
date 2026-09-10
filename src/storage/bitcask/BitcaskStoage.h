#pragma once

#include <chrono>
#include <map>
#include <unordered_map>
#include "../Storage.h"
#include "Basic.h"
#include "support/Expected.h"

namespace xaline::bitcask {

    /*
        ## Bitcask 存储


    */

    class BitcaskStoage : public IStorage {
        using PageID = uint32_t;

        std::map<WalineKey, IndexEntry> m_key_dir;
        uint64_t                        m_current_write_offset = 0; // 当前文件追加的写指针

        // URL -> page id
        std::unordered_map<std::string, PageID> mPageIDMap;

        // PageID -> Page Views
        std::vector<uint32_t> mPageViews;

    public:
        virtual coro::Task<Expected<void, std::error_code>> put(const WalineKey &key, std::span<const uint8_t> value) {
            RecordHeader hdr;
            hdr.timestamp = std::chrono::steady_clock::now().time_since_epoch().count();
            hdr.type = 0x00; // PUT
            hdr.key_size = sizeof(WalineKey);
            hdr.value_size = static_cast<uint32_t>(value.size());
            // hdr.crc32   = 计算 Header + Key + Value 的 CRC32 (暂时略过实现)

            std::span<const uint8_t> views[] = {
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(&hdr), sizeof(hdr)),
                std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(&key), sizeof(WalineKey)),
                value
            };

            uint64_t write_pos = m_current_write_offset;
            // CO_CHECK(co_await m_file.write_v(write_pos, views));

            size_t total_size = sizeof(hdr) + sizeof(WalineKey) + value.size();
            m_current_write_offset += total_size;

            // 注意：存入内存索引的是 Value 的实际偏移量，避开 Header 和 Key，方便 GET 时极速读取
            m_key_dir[key] = {
                .file_offset = write_pos + sizeof(hdr) + sizeof(WalineKey),
                .value_size = static_cast<uint32_t>(value.size())
            };

            co_return {};
        }

        virtual coro::Task<Expected<std::vector<uint8_t>, std::error_code>> get(const WalineKey &key) {
            auto it = m_key_dir.find(key);
            if (it == m_key_dir.end()) co_return {unexpected, std::make_error_code(std::errc::not_a_directory)};

            std::vector<uint8_t> val_buf(it->second.value_size);

            // 纯异步读取：依靠底层 IOCP 直接把磁盘数据 DMA 进 val_buf！
            // CO_CHECK(co_await m_file.read_at(it->second.file_offset, val_buf));

            co_return val_buf;
        }

        virtual coro::Task<Expected<void, std::error_code>> remove(const WalineKey &key) {
            m_key_dir.erase(key);
            co_return {};
        }
    };

} // namespace xaline::bitcask