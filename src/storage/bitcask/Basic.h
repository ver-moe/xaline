#pragma once

#include "support/Endian.h"
#include <cstring>

namespace xaline::bitcask {

#pragma pack(push, 1)
    struct RecordHeader {
        endian::ulittle32_t crc32;      // 4 Bytes: Header及数据的校验和（防掉电截断的绝对核心）
        endian::ulittle64_t timestamp;  // 8 Bytes: 写入时间戳（用于冷热数据分离或过期清理）
        uint8_t             type;       // 1 Byte : 0x00=正常写入(PUT)，0x01=删除标记(Tombstone)
        endian::ulittle16_t key_size;   // 2 Bytes: Key 的长度 (最大 64KB)
        endian::ulittle32_t value_size; // 4 Bytes: Value 的长度 (最大 4GB)
    };

    struct WalineKey {
        uint8_t          type;
        endian::ubig32_t page_id;     // 页面ID
        endian::ubig32_t root_id;     // 根评论的ID
        endian::ubig64_t timestamp;   // 时间戳
        endian::ubig32_t sequence_id; // ID

        auto operator<=>(const WalineKey &other) const noexcept {
            auto res = std::memcmp(this, &other, sizeof(WalineKey));
            if (res < 0)
                return std::strong_ordering::less;
            else if (res > 0)
                return std::strong_ordering::greater;
            else
                return std::strong_ordering::equal;
        }
    };
#pragma pack(pop)

    struct IndexEntry {
        uint64_t file_offset; // 这条数据在磁盘文件中的绝对起始位置
        uint32_t value_size;  // 长度
    };

} // namespace xaline::bitcask