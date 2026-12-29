#include "util/Ip2Region.h"

#include <array>
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include "util/Log.h"
#include "util/StringUtil.h"

namespace xaline::util {

namespace {

constexpr std::size_t kHeaderLength = 256;
constexpr std::size_t kVectorIndexRows = 256;
constexpr std::size_t kVectorIndexCols = 256;
constexpr std::size_t kVectorIndexSize = 8;
constexpr std::size_t kVectorIndexBytes = kVectorIndexRows * kVectorIndexCols * kVectorIndexSize; // 524,288 bytes

inline uint16_t readU16LE(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t readU32LE(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool readAt(std::FILE* fp, uint64_t offset, void* dst, std::size_t len) {
#ifdef _WIN32
    if (_fseeki64(fp, static_cast<__int64>(offset), SEEK_SET) != 0) return false;
#else
    if (fseeko(fp, static_cast<off_t>(offset), SEEK_SET) != 0) return false;
#endif
    return std::fread(dst, 1, len, fp) == len;
}

} // namespace

Ip2Region::XdbFile::~XdbFile() {
    if (fp) {
        std::fclose(fp);
        fp = nullptr;
    }
}

std::unique_ptr<Ip2Region::XdbFile> Ip2Region::openXdb(const std::string& path, uint16_t expectedIpVersion) {
    if (path.empty()) return nullptr;
    auto closeFile = [](std::FILE* f) noexcept {
        if (f) std::fclose(f);
    };
    std::unique_ptr<std::FILE, decltype(closeFile)> fp(std::fopen(path.c_str(), "rb"), closeFile);
    if (!fp) {
        log::warn("Failed to open ip2region XDB file: {}", path);
        return nullptr;
    }

    uint8_t header[kHeaderLength]{};
    if (std::fread(header, 1, kHeaderLength, fp.get()) != kHeaderLength) {
        log::warn("Invalid ip2region XDB header in {}", path);
        return nullptr;
    }

    uint16_t version = readU16LE(header + 0);
    uint16_t indexPolicy = readU16LE(header + 2);
    if ((version != 2 && version != 3) || indexPolicy != 1) {
        log::warn("Unsupported ip2region XDB format (version={}, policy={}) in {}", version, indexPolicy, path);
        return nullptr;
    }

    auto db = std::make_unique<XdbFile>();
    db->path = path;
    db->version = version;
    db->ipVersion = (version == 3) ? readU16LE(header + 16) : 4;
    if (db->ipVersion != 4 && db->ipVersion != 6) {
        db->ipVersion = expectedIpVersion;
    }
    db->vectorIndex.resize(kVectorIndexBytes);
    if (std::fread(db->vectorIndex.data(), 1, kVectorIndexBytes, fp.get()) != kVectorIndexBytes) {
        log::warn("Truncated ip2region vector index in {}", path);
        return nullptr;
    }
    db->fp = fp.release();
    log::info("Loaded ip2region XDB (v{}, IPv{}) from {} (512 KiB vector index)", db->version, db->ipVersion, path);
    return db;
}

bool Ip2Region::loadV4(const std::string& path) {
    mV4 = openXdb(path, 4);
    return mV4 != nullptr;
}

bool Ip2Region::loadV6(const std::string& path) {
    mV6 = openXdb(path, 6);
    return mV6 != nullptr;
}

std::string Ip2Region::searchV4(XdbFile& db, uint32_t ip) {
    uint32_t il0 = (ip >> 24) & 0xFFu;
    uint32_t il1 = (ip >> 16) & 0xFFu;
    std::size_t idx = (il0 * kVectorIndexCols + il1) * kVectorIndexSize;
    uint32_t sPtr = readU32LE(db.vectorIndex.data() + idx);
    uint32_t ePtr = readU32LE(db.vectorIndex.data() + idx + 4);
    if (sPtr == 0 || ePtr < sPtr) return {};

    constexpr uint32_t kSegSize = 14; // 4 start + 4 end + 2 len + 4 ptr
    int64_t l = 0;
    int64_t h = static_cast<int64_t>((ePtr - sPtr) / kSegSize);

    std::lock_guard lock(db.ioMutex);
    uint8_t seg[kSegSize];
    while (l <= h) {
        int64_t m = (l + h) >> 1;
        uint64_t pos = static_cast<uint64_t>(sPtr) + static_cast<uint64_t>(m) * kSegSize;
        if (!readAt(db.fp, pos, seg, kSegSize)) return {};
        uint32_t sip = readU32LE(seg);
        if (ip < sip) {
            h = m - 1;
        } else {
            uint32_t eip = readU32LE(seg + 4);
            if (ip > eip) {
                l = m + 1;
            } else {
                uint16_t dataLen = readU16LE(seg + 8);
                uint32_t dataPtr = readU32LE(seg + 10);
                if (dataLen == 0 || dataLen > 4096) return {};
                std::string out(dataLen, '\0');
                if (!readAt(db.fp, dataPtr, out.data(), dataLen)) return {};
                return out;
            }
        }
    }
    return {};
}

std::string Ip2Region::searchV6(XdbFile& db, const uint8_t ipBytes[16]) {
    std::size_t idx = (static_cast<std::size_t>(ipBytes[0]) * kVectorIndexCols + ipBytes[1]) * kVectorIndexSize;
    uint32_t sPtr = readU32LE(db.vectorIndex.data() + idx);
    uint32_t ePtr = readU32LE(db.vectorIndex.data() + idx + 4);
    if (sPtr == 0 || ePtr < sPtr) return {};

    constexpr uint32_t kSegSize = 38; // 16 start + 16 end + 2 len + 4 ptr
    int64_t l = 0;
    int64_t h = static_cast<int64_t>((ePtr - sPtr) / kSegSize);

    std::lock_guard lock(db.ioMutex);
    uint8_t seg[kSegSize];
    while (l <= h) {
        int64_t m = (l + h) >> 1;
        uint64_t pos = static_cast<uint64_t>(sPtr) + static_cast<uint64_t>(m) * kSegSize;
        if (!readAt(db.fp, pos, seg, kSegSize)) return {};
        int cmpStart = std::memcmp(ipBytes, seg, 16);
        if (cmpStart < 0) {
            h = m - 1;
        } else {
            int cmpEnd = std::memcmp(ipBytes, seg + 16, 16);
            if (cmpEnd > 0) {
                l = m + 1;
            } else {
                uint16_t dataLen = readU16LE(seg + 32);
                uint32_t dataPtr = readU32LE(seg + 34);
                if (dataLen == 0 || dataLen > 4096) return {};
                std::string out(dataLen, '\0');
                if (!readAt(db.fp, dataPtr, out.data(), dataLen)) return {};
                return out;
            }
        }
    }
    return {};
}

std::string Ip2Region::formatXdbRecord(std::string_view raw, int depth) {
    if (raw.empty() || depth <= 0) return {};
    // Standard ip2region XDB record: country|region|province|city|isp  OR  country|province|city|isp|code
    auto parts = split(raw, '|', true, false);
    auto clean = [](std::string_view s) -> std::string_view {
        if (s.empty() || s == "0") return {};
        return s;
    };

    std::string_view country, province, city, isp;
    if (parts.size() >= 5 && clean(parts[1]).empty() && !clean(parts[2]).empty()) {
        // Legacy 5-field format: country|0|province|city|isp
        country = clean(parts[0]);
        province = clean(parts[2]);
        city = clean(parts[3]);
        isp = clean(parts[4]);
    } else {
        // Modern XDB fields: country_name|region_name|city_name|isp|country_code
        if (parts.size() > 0) country = clean(parts[0]);
        if (parts.size() > 1) province = clean(parts[1]);
        if (parts.size() > 2) city = clean(parts[2]);
        if (parts.size() > 3) isp = clean(parts[3]);
    }

    std::vector<std::string_view> addr;
    auto pushUnique = [&](std::string_view v) {
        if (v.empty()) return;
        for (auto existing : addr) {
            if (existing == v) return;
        }
        addr.push_back(v);
    };

    pushUnique(!province.empty() ? province : country);
    pushUnique(city);
    pushUnique(isp);

    std::string out;
    int take = std::min<int>(depth, static_cast<int>(addr.size()));
    for (int i = 0; i < take; ++i) {
        if (i > 0) out.push_back(' ');
        out.append(addr[static_cast<std::size_t>(i)]);
    }
    return out;
}

std::string Ip2Region::lookup(std::string_view ip, int depth) const {
    if (ip.empty() || (!mV4 && !mV6)) return {};

    std::string ipStr(trimView(ip));
    // Handle IPv4-mapped IPv6 "::ffff:1.2.3.4"
    if (ipStr.starts_with("::ffff:") || ipStr.starts_with("::FFFF:")) {
        ipStr = ipStr.substr(7);
    }

    in_addr v4{};
    if (inet_pton(AF_INET, ipStr.c_str(), &v4) == 1) {
        if (!mV4) return {};
        uint32_t hostIp = ntohl(v4.s_addr);
        return formatXdbRecord(searchV4(*mV4, hostIp), depth);
    }

    in6_addr v6{};
    if (inet_pton(AF_INET6, ipStr.c_str(), &v6) == 1) {
        if (!mV6) return {};
        return formatXdbRecord(searchV6(*mV6, v6.s6_addr), depth);
    }

    return {};
}

} // namespace xaline::util
