#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace xaline::util {

// Native ip2region XDB v2 (IPv4) & v3 (IPv4/IPv6) reader.
// Uses vector-index caching (~512 KiB RAM) + pread/seek binary search: O(log N), microsecond latency,
// ultra-low memory footprint suitable for 128 MB VPSes.
class Ip2Region {
    struct XdbFile {
        std::string path;
        uint16_t version = 0; // 2 = IPv4, 3 = IPv4/IPv6
        uint16_t ipVersion = 4; // 4 or 6
        std::vector<uint8_t> vectorIndex; // 512 KiB
        std::vector<uint8_t> fullContent; // used if file <= 16 MiB? No, keep vector index + file seek to save RAM!
        std::FILE* fp = nullptr;
        std::mutex ioMutex;

        ~XdbFile();
    };

    std::unique_ptr<XdbFile> mV4;
    std::unique_ptr<XdbFile> mV6;

public:
    Ip2Region() = default;
    ~Ip2Region() = default;

    bool loadV4(const std::string& path);
    bool loadV6(const std::string& path);

    bool hasAny() const noexcept { return mV4 != nullptr || mV6 != nullptr; }

    // Formats region string matching Waline's think.ip2region(ip, { depth })
    // depth = 1 for public visitors (subdivision or country), depth = 3 for admins (subdivision + city + isp)
    std::string lookup(std::string_view ip, int depth = 1) const;

private:
    static std::unique_ptr<XdbFile> openXdb(const std::string& path, uint16_t expectedIpVersion);
    static std::string searchV4(XdbFile& db, uint32_t ipHostOrder);
    static std::string searchV6(XdbFile& db, const uint8_t ipBytes[16]);
    static std::string formatXdbRecord(std::string_view raw, int depth);
};

} // namespace xaline::util
