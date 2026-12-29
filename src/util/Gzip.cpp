#include "util/Gzip.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>

#include "util/StringUtil.h"

namespace xaline::util {

namespace {

constexpr std::array<uint32_t, 256> makeCrc32Table() noexcept {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        t[i] = c;
    }
    return t;
}

constexpr auto kCrc32Table = makeCrc32Table();
static_assert(kCrc32Table[0] == 0x00000000u && kCrc32Table[1] == 0x77073096u, "CRC32 table verification");

constexpr uint16_t reverseBits(uint16_t v, int n) noexcept {
    uint16_t r = 0;
    for (int i = 0; i < n; ++i) {
        r = static_cast<uint16_t>((r << 1) | (v & 1u));
        v >>= 1;
    }
    return r;
}
static_assert(reverseBits(0b10110u, 5) == 0b01101u, "reverseBits verification");

struct FixedLitTable {
    std::array<uint16_t, 288> code{};
    std::array<uint8_t, 288> len{};
};

constexpr FixedLitTable makeFixedLitTable() noexcept {
    FixedLitTable t{};
    for (int i = 0; i <= 143; ++i) {
        t.len[static_cast<std::size_t>(i)] = 8;
        t.code[static_cast<std::size_t>(i)] = reverseBits(static_cast<uint16_t>(0x30 + i), 8);
    }
    for (int i = 144; i <= 255; ++i) {
        t.len[static_cast<std::size_t>(i)] = 9;
        t.code[static_cast<std::size_t>(i)] = reverseBits(static_cast<uint16_t>(0x190 + (i - 144)), 9);
    }
    for (int i = 256; i <= 279; ++i) {
        t.len[static_cast<std::size_t>(i)] = 7;
        t.code[static_cast<std::size_t>(i)] = reverseBits(static_cast<uint16_t>(i - 256), 7);
    }
    for (int i = 280; i <= 287; ++i) {
        t.len[static_cast<std::size_t>(i)] = 8;
        t.code[static_cast<std::size_t>(i)] = reverseBits(static_cast<uint16_t>(0xC0 + (i - 280)), 8);
    }
    return t;
}

constexpr auto kFixedLit = makeFixedLitTable();

constexpr std::array<uint8_t, 30> makeFixedDistCodes() noexcept {
    std::array<uint8_t, 30> t{};
    for (int i = 0; i < 30; ++i) {
        t[static_cast<std::size_t>(i)] = static_cast<uint8_t>(reverseBits(static_cast<uint16_t>(i), 5));
    }
    return t;
}

constexpr auto kFixedDistCode = makeFixedDistCodes();

constexpr std::array<uint16_t, 29> kLenBase = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
};
constexpr std::array<uint8_t, 29> kLenExtra = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};

constexpr std::array<uint16_t, 30> kDistBase = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
};
constexpr std::array<uint8_t, 30> kDistExtra = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
};

class BitWriter {
    std::string& mOut;
    uint64_t mBits = 0;
    int mCount = 0;

public:
    explicit BitWriter(std::string& out) noexcept : mOut(out) {}

    void writeBits(uint32_t val, int n) {
        mBits |= (static_cast<uint64_t>(val) << mCount);
        mCount += n;
        while (mCount >= 8) {
            mOut.push_back(static_cast<char>(mBits & 0xFFu));
            mBits >>= 8;
            mCount -= 8;
        }
    }

    void flushByte() {
        if (mCount > 0) {
            mOut.push_back(static_cast<char>(mBits & 0xFFu));
            mBits = 0;
            mCount = 0;
        }
    }
};

inline void writeLe32(std::string& out, uint32_t v) {
    out.push_back(static_cast<char>(v & 0xFFu));
    out.push_back(static_cast<char>((v >> 8) & 0xFFu));
    out.push_back(static_cast<char>((v >> 16) & 0xFFu));
    out.push_back(static_cast<char>((v >> 24) & 0xFFu));
}

inline uint32_t hash3(const uint8_t* p) noexcept {
    uint32_t v = static_cast<uint32_t>(p[0]) |
                 (static_cast<uint32_t>(p[1]) << 8) |
                 (static_cast<uint32_t>(p[2]) << 16);
    return ((v * 2654435761u) >> 20) & 0xFFFu; // 4096 buckets
}

void emitLength(BitWriter& bw, std::size_t len) {
    // len in [3, 258]
    if (len == 258) {
        bw.writeBits(kFixedLit.code[285], kFixedLit.len[285]);
        return;
    }
    std::size_t idx = 0;
    while (idx + 1 < 28 && len >= kLenBase[idx + 1]) {
        ++idx;
    }
    std::size_t sym = 257 + idx;
    bw.writeBits(kFixedLit.code[sym], kFixedLit.len[sym]);
    if (kLenExtra[idx] > 0) {
        bw.writeBits(static_cast<uint32_t>(len - kLenBase[idx]), kLenExtra[idx]);
    }
}

void emitDistance(BitWriter& bw, std::size_t dist) {
    // dist in [1, 32768]
    std::size_t idx = 0;
    while (idx + 1 < 30 && dist >= kDistBase[idx + 1]) {
        ++idx;
    }
    bw.writeBits(kFixedDistCode[idx], 5);
    if (kDistExtra[idx] > 0) {
        bw.writeBits(static_cast<uint32_t>(dist - kDistBase[idx]), kDistExtra[idx]);
    }
}

// -----------------------------------------------------------------------------
// RFC 1951 Inflate Decoder (for stored, fixed, and dynamic Huffman blocks)
// -----------------------------------------------------------------------------
class BitReader {
    const uint8_t* mData;
    std::size_t mLen;
    std::size_t mPos = 0;
    uint64_t mBits = 0;
    int mCount = 0;

public:
    BitReader(const uint8_t* data, std::size_t len) noexcept : mData(data), mLen(len) {}

    bool ensure(int n) noexcept {
        while (mCount < n) {
            if (mPos >= mLen) return false;
            mBits |= (static_cast<uint64_t>(mData[mPos++]) << mCount);
            mCount += 8;
        }
        return true;
    }

    bool readBits(int n, uint32_t& out) noexcept {
        if (n == 0) {
            out = 0;
            return true;
        }
        if (!ensure(n)) return false;
        out = static_cast<uint32_t>(mBits & ((1ULL << n) - 1ULL));
        mBits >>= n;
        mCount -= n;
        return true;
    }

    void alignByte() noexcept {
        int drop = mCount & 7;
        mBits >>= drop;
        mCount -= drop;
    }

    bool readAlignedBytes(uint8_t* dst, std::size_t n) noexcept {
        alignByte();
        std::size_t i = 0;
        while (i < n && mCount >= 8) {
            dst[i++] = static_cast<uint8_t>(mBits & 0xFFu);
            mBits >>= 8;
            mCount -= 8;
        }
        if (i < n) {
            std::size_t rem = n - i;
            if (mPos + rem > mLen) return false;
            std::memcpy(dst + i, mData + mPos, rem);
            mPos += rem;
        }
        return true;
    }

    std::size_t bytesConsumedAligned() const noexcept {
        return mPos - static_cast<std::size_t>(mCount / 8);
    }
};

struct HuffTable {
    static constexpr int kMaxBits = 15;
    std::array<uint16_t, kMaxBits + 1> count{};
    std::array<uint16_t, 288> symbols{};
    int maxBits = 0;

    bool build(const uint8_t* lengths, std::size_t numSyms) noexcept {
        count.fill(0);
        maxBits = 0;
        for (std::size_t i = 0; i < numSyms; ++i) {
            if (lengths[i] > kMaxBits) return false;
            if (lengths[i] > 0) {
                ++count[lengths[i]];
                if (lengths[i] > maxBits) maxBits = lengths[i];
            }
        }
        if (maxBits == 0) return true;

        int left = 1;
        for (int len = 1; len <= kMaxBits; ++len) {
            left <<= 1;
            left -= count[static_cast<std::size_t>(len)];
            if (left < 0) return false; // oversubscribed
        }

        std::array<uint16_t, kMaxBits + 1> offs{};
        for (int len = 1; len < kMaxBits; ++len) {
            const auto uLen = static_cast<std::size_t>(len);
            offs[uLen + 1u] = static_cast<uint16_t>(offs[uLen] + count[uLen]);
        }
        for (std::size_t sym = 0; sym < numSyms; ++sym) {
            uint8_t l = lengths[sym];
            if (l > 0) {
                symbols[offs[l]++] = static_cast<uint16_t>(sym);
            }
        }
        return true;
    }

    bool decode(BitReader& br, uint16_t& symOut) const noexcept {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int len = 1; len <= maxBits; ++len) {
            uint32_t bit = 0;
            if (!br.readBits(1, bit)) return false;
            code |= static_cast<int>(bit);
            int c = count[static_cast<std::size_t>(len)];
            if (code - c < first) {
                symOut = symbols[static_cast<std::size_t>(index) + static_cast<std::size_t>(code - first)];
                return true;
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        return false;
    }
};

bool inflateHuffmanBlock(
    BitReader& br,
    const HuffTable& litTable,
    const HuffTable& distTable,
    std::string& out,
    std::size_t maxOutBytes
) {
    while (true) {
        uint16_t sym = 0;
        if (!litTable.decode(br, sym)) return false;
        if (sym < 256) {
            if (out.size() >= maxOutBytes) return false;
            out.push_back(static_cast<char>(sym));
        } else if (sym == 256) {
            return true;
        } else {
            if (sym > 285) return false;
            std::size_t lIdx = static_cast<std::size_t>(sym - 257);
            uint32_t extra = 0;
            if (!br.readBits(kLenExtra[lIdx], extra)) return false;
            std::size_t length = static_cast<std::size_t>(kLenBase[lIdx]) + static_cast<std::size_t>(extra);

            uint16_t dSym = 0;
            if (!distTable.decode(br, dSym) || dSym >= 30) return false;
            uint32_t dExtra = 0;
            if (!br.readBits(kDistExtra[dSym], dExtra)) return false;
            std::size_t dist = static_cast<std::size_t>(kDistBase[dSym]) + static_cast<std::size_t>(dExtra);

            if (dist == 0 || dist > out.size() || out.size() + length > maxOutBytes) {
                return false;
            }
            std::size_t src = out.size() - dist;
            for (std::size_t i = 0; i < length; ++i) {
                out.push_back(out[src + i]);
            }
        }
    }
}

uint32_t readLe32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

} // namespace

uint32_t crc32(const void* data, std::size_t len) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    uint32_t c = 0xFFFFFFFFu;
    for (std::size_t i = 0; i < len; ++i) {
        c = kCrc32Table[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

std::optional<std::string> gzipCompress(std::string_view input, bool onlyIfSmaller) {
    const auto* data = reinterpret_cast<const uint8_t*>(input.data());
    const std::size_t n = input.size();

    std::string out;
    out.reserve(std::min<std::size_t>(n + 32, (n / 2) + 64));

    // RFC 1952 10-byte Gzip header
    static constexpr unsigned char kGzipHeader[10] = {
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff
    };
    out.append(reinterpret_cast<const char*>(kGzipHeader), 10);

    // 2-way 4096-bucket L1-resident hash table (32 KiB per active thread, lazily heap-allocated to keep static TLS near 0 on musl)
    struct Bucket {
        uint32_t p0 = 0;
        uint32_t p1 = 0;
    };
    thread_local std::unique_ptr<std::array<Bucket, 4096>> tablePtr;
    if (!tablePtr) {
        tablePtr = std::make_unique<std::array<Bucket, 4096>>();
    }
    auto& table = *tablePtr;

    BitWriter bw(out);
    // BFINAL=1 (bit 0), BTYPE=01 fixed Huffman (bits 1..2 = 01) -> 0b011 = 3
    bw.writeBits(0x3u, 3);

    std::size_t pos = 0;
    while (pos < n) {
        std::size_t bestLen = 0;
        std::size_t bestDist = 0;

        if (pos + 3 <= n) {
            uint32_t h = hash3(data + pos);
            Bucket& b = table[h];
            const uint32_t cands[2] = {b.p0, b.p1};
            b.p1 = b.p0;
            b.p0 = static_cast<uint32_t>(pos);

            const std::size_t maxMatch = std::min<std::size_t>(258, n - pos);
            for (uint32_t cand : cands) {
                if (cand >= pos) continue;
                std::size_t dist = pos - cand;
                if (dist > 32768) continue;
                if (data[cand] != data[pos] || data[cand + 1] != data[pos + 1] || data[cand + 2] != data[pos + 2]) {
                    continue;
                }
                std::size_t mlen = 3;
                while (mlen < maxMatch && data[cand + mlen] == data[pos + mlen]) {
                    ++mlen;
                }
                if (mlen > bestLen) {
                    bestLen = mlen;
                    bestDist = dist;
                    if (bestLen == maxMatch) break;
                }
            }
        }

        if (bestLen >= 3) {
            emitLength(bw, bestLen);
            emitDistance(bw, bestDist);
            // Index intermediate positions for better ratio on repetitive JSON keys
            std::size_t endPos = pos + bestLen;
            std::size_t step = (bestLen > 16) ? 2 : 1;
            for (std::size_t i = pos + 1; i + 3 <= n && i < endPos; i += step) {
                Bucket& b = table[hash3(data + i)];
                b.p1 = b.p0;
                b.p0 = static_cast<uint32_t>(i);
            }
            pos = endPos;
        } else {
            uint8_t lit = data[pos++];
            bw.writeBits(kFixedLit.code[lit], kFixedLit.len[lit]);
        }

        if (onlyIfSmaller && out.size() + 10 >= n) {
            return std::nullopt;
        }
    }

    // End-of-block symbol 256
    bw.writeBits(kFixedLit.code[256], kFixedLit.len[256]);
    bw.flushByte();

    writeLe32(out, crc32(data, n));
    writeLe32(out, static_cast<uint32_t>(n & 0xFFFFFFFFu));

    if (onlyIfSmaller && out.size() >= n) {
        return std::nullopt;
    }
    return out;
}

std::optional<std::string> gzipDecompress(std::string_view gzipData, std::size_t maxOutBytes) {
    if (gzipData.size() < 18) return std::nullopt;
    const auto* raw = reinterpret_cast<const uint8_t*>(gzipData.data());
    const std::size_t totalLen = gzipData.size();

    static const HuffTable kDecFixedLit = []() {
        std::array<uint8_t, 288> lens{};
        for (int i = 0; i <= 143; ++i) lens[static_cast<std::size_t>(i)] = 8;
        for (int i = 144; i <= 255; ++i) lens[static_cast<std::size_t>(i)] = 9;
        for (int i = 256; i <= 279; ++i) lens[static_cast<std::size_t>(i)] = 7;
        for (int i = 280; i <= 287; ++i) lens[static_cast<std::size_t>(i)] = 8;
        HuffTable t;
        t.build(lens.data(), lens.size());
        return t;
    }();
    static const HuffTable kDecFixedDist = []() {
        std::array<uint8_t, 32> lens{};
        lens.fill(5);
        HuffTable t;
        t.build(lens.data(), lens.size());
        return t;
    }();

    std::string out;
    out.reserve(std::min<std::size_t>(totalLen * 3, maxOutBytes));

    // Support both single-member and valid RFC 1952 concatenated multi-member gzip streams,
    // while strictly rejecting any unconsumed trailing garbage bytes.
    std::size_t memberStart = 0;
    while (memberStart < totalLen) {
        if (totalLen - memberStart < 18) return std::nullopt;
        if (raw[memberStart] != 0x1fu || raw[memberStart + 1] != 0x8bu || raw[memberStart + 2] != 0x08u) {
            return std::nullopt;
        }

        uint8_t flg = raw[memberStart + 3];
        if (flg & 0xE0u) return std::nullopt; // reserved flags
        std::size_t pos = memberStart + 10;

        if (flg & 0x04u) { // FEXTRA
            if (pos + 2 > totalLen) return std::nullopt;
            uint16_t xlen = static_cast<uint16_t>(raw[pos] | (raw[pos + 1] << 8));
            pos += 2 + static_cast<std::size_t>(xlen);
            if (pos > totalLen) return std::nullopt;
        }
        if (flg & 0x08u) { // FNAME
            while (pos < totalLen && raw[pos] != 0) ++pos;
            if (pos >= totalLen) return std::nullopt;
            ++pos;
        }
        if (flg & 0x10u) { // FCOMMENT
            while (pos < totalLen && raw[pos] != 0) ++pos;
            if (pos >= totalLen) return std::nullopt;
            ++pos;
        }
        if (flg & 0x02u) { // FHCRC
            if (pos + 2 > totalLen) return std::nullopt;
            pos += 2;
        }
        if (pos + 8 > totalLen) return std::nullopt;

        const std::size_t memberOutStart = out.size();
        BitReader br(raw + pos, totalLen - pos - 8);

        while (true) {
            uint32_t bfinal = 0, btype = 0;
            if (!br.readBits(1, bfinal) || !br.readBits(2, btype)) return std::nullopt;

            if (btype == 0) {
                uint8_t hdr[4]{};
                if (!br.readAlignedBytes(hdr, 4)) return std::nullopt;
                uint16_t len = static_cast<uint16_t>(hdr[0] | (hdr[1] << 8));
                uint16_t nlen = static_cast<uint16_t>(hdr[2] | (hdr[3] << 8));
                if (static_cast<uint16_t>(len ^ 0xFFFFu) != nlen) return std::nullopt;
                if (out.size() + len > maxOutBytes) return std::nullopt;
                std::size_t oldSz = out.size();
                out.resize(oldSz + len);
                if (len > 0 && !br.readAlignedBytes(reinterpret_cast<uint8_t*>(out.data() + oldSz), len)) {
                    return std::nullopt;
                }
            } else if (btype == 1) {
                if (!inflateHuffmanBlock(br, kDecFixedLit, kDecFixedDist, out, maxOutBytes)) {
                    return std::nullopt;
                }
            } else if (btype == 2) {
                uint32_t hlit = 0, hdist = 0, hclen = 0;
                if (!br.readBits(5, hlit) || !br.readBits(5, hdist) || !br.readBits(4, hclen)) {
                    return std::nullopt;
                }
                hlit += 257;
                hdist += 1;
                hclen += 4;
                if (hlit > 286 || hdist > 30) return std::nullopt;

                static constexpr uint8_t kClOrder[19] = {
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
                };
                std::array<uint8_t, 19> clLens{};
                for (uint32_t i = 0; i < hclen; ++i) {
                    uint32_t v = 0;
                    if (!br.readBits(3, v)) return std::nullopt;
                    clLens[kClOrder[i]] = static_cast<uint8_t>(v);
                }
                HuffTable clTable;
                if (!clTable.build(clLens.data(), clLens.size())) return std::nullopt;

                std::array<uint8_t, 320> allLens{};
                std::size_t total = static_cast<std::size_t>(hlit) + static_cast<std::size_t>(hdist);
                std::size_t idx = 0;
                while (idx < total) {
                    uint16_t sym = 0;
                    if (!clTable.decode(br, sym)) return std::nullopt;
                    if (sym < 16) {
                        allLens[idx++] = static_cast<uint8_t>(sym);
                    } else if (sym == 16) {
                        if (idx == 0) return std::nullopt;
                        uint32_t rep = 0;
                        if (!br.readBits(2, rep)) return std::nullopt;
                        rep += 3;
                        uint8_t prev = allLens[idx - 1];
                        if (idx + rep > total) return std::nullopt;
                        for (uint32_t r = 0; r < rep; ++r) allLens[idx++] = prev;
                    } else if (sym == 17) {
                        uint32_t rep = 0;
                        if (!br.readBits(3, rep)) return std::nullopt;
                        rep += 3;
                        if (idx + rep > total) return std::nullopt;
                        for (uint32_t r = 0; r < rep; ++r) allLens[idx++] = 0;
                    } else if (sym == 18) {
                        uint32_t rep = 0;
                        if (!br.readBits(7, rep)) return std::nullopt;
                        rep += 11;
                        if (idx + rep > total) return std::nullopt;
                        for (uint32_t r = 0; r < rep; ++r) allLens[idx++] = 0;
                    } else {
                        return std::nullopt;
                    }
                }
                HuffTable litTable, distTable;
                if (!litTable.build(allLens.data(), hlit) ||
                    !distTable.build(allLens.data() + hlit, hdist)) {
                    return std::nullopt;
                }
                if (!inflateHuffmanBlock(br, litTable, distTable, out, maxOutBytes)) {
                    return std::nullopt;
                }
            } else {
                return std::nullopt;
            }

            if (bfinal) break;
        }

        br.alignByte();
        std::size_t deflatedBytes = br.bytesConsumedAligned();
        std::size_t trailerPos = pos + deflatedBytes;
        if (trailerPos + 8 > totalLen) return std::nullopt;

        const uint8_t* trailer = raw + trailerPos;
        uint32_t expectedCrc = readLe32(trailer);
        uint32_t expectedSize = readLe32(trailer + 4);
        const std::size_t memberOutLen = out.size() - memberOutStart;
        if (crc32(out.data() + memberOutStart, memberOutLen) != expectedCrc) return std::nullopt;
        if (static_cast<uint32_t>(memberOutLen & 0xFFFFFFFFu) != expectedSize) return std::nullopt;

        memberStart = trailerPos + 8;
    }
    return out;
}

bool acceptsGzipEncoding(std::string_view acceptEncoding) noexcept {
    std::size_t i = 0;
    const std::size_t n = acceptEncoding.size();
    while (i < n) {
        std::size_t comma = acceptEncoding.find(',', i);
        std::string_view part = (comma == std::string_view::npos)
            ? acceptEncoding.substr(i)
            : acceptEncoding.substr(i, comma - i);
        i = (comma == std::string_view::npos) ? n : comma + 1;

        std::size_t semi = part.find(';');
        std::string_view enc = trimView(semi == std::string_view::npos ? part : part.substr(0, semi));
        if (!iequals(enc, "gzip") && !iequals(enc, "x-gzip")) continue;

        if (semi == std::string_view::npos) return true;
        // Check optional q=... parameter; reject q=0 / q=0.0 / q=0.000
        std::string_view params = part.substr(semi + 1);
        auto qPos = params.find("q=");
        if (qPos == std::string_view::npos) qPos = params.find("Q=");
        if (qPos == std::string_view::npos) return true;
        std::string_view qVal = trimView(params.substr(qPos + 2));
        if (auto nextSemi = qVal.find(';'); nextSemi != std::string_view::npos) {
            qVal = trimView(qVal.substr(0, nextSemi));
        }
        bool nonZero = false;
        for (char c : qVal) {
            if (c >= '1' && c <= '9') {
                nonZero = true;
                break;
            }
        }
        if (nonZero) return true;
    }
    return false;
}

bool ifNoneMatchMatches(std::string_view ifNoneMatch, std::string_view etag) noexcept {
    if (ifNoneMatch.empty() || etag.empty()) return false;
    auto stripWeak = [](std::string_view s) noexcept -> std::string_view {
        s = trimView(s);
        if (s.size() >= 2 && (s[0] == 'W' || s[0] == 'w') && s[1] == '/') {
            s.remove_prefix(2);
        }
        return s;
    };
    std::string_view target = stripWeak(etag);
    std::size_t i = 0;
    const std::size_t n = ifNoneMatch.size();
    while (i < n) {
        std::size_t comma = ifNoneMatch.find(',', i);
        std::string_view token = trimView(
            comma == std::string_view::npos ? ifNoneMatch.substr(i) : ifNoneMatch.substr(i, comma - i)
        );
        i = (comma == std::string_view::npos) ? n : comma + 1;
        if (token == "*") return true;
        if (stripWeak(token) == target) return true;
    }
    return false;
}

std::size_t formatWeakEtag(char out[32], uint64_t generation, std::string_view body) noexcept {
    // 64-bit FNV-1a digest of body
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : body) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    static constexpr char kHex[] = "0123456789abcdef";
    char* p = out;
    *p++ = 'W';
    *p++ = '/';
    *p++ = '"';

    // Compact hex generation (at least 1 digit, max 12 digits to keep total <= 31 bytes)
    char genBuf[16];
    int gLen = 0;
    uint64_t g = generation;
    do {
        genBuf[gLen++] = kHex[g & 0xFu];
        g >>= 4;
    } while (g != 0 && gLen < 12);
    for (int i = gLen - 1; i >= 0; --i) {
        *p++ = genBuf[i];
    }
    *p++ = '-';
    // 12 hex digits (48 bits) of FNV-1a digest: collision probability < 3e-15, total <= 3 + 12 + 1 + 12 + 1 = 29 bytes!
    for (int shift = 44; shift >= 0; shift -= 4) {
        *p++ = kHex[(h >> shift) & 0xFu];
    }
    *p++ = '"';
    *p = '\0';
    return static_cast<std::size_t>(p - out);
}

} // namespace xaline::util
