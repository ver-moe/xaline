#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace xaline::util {

// IEEE 802.3 CRC-32 used by Gzip (RFC 1952)
uint32_t crc32(const void* data, std::size_t len) noexcept;

// Zero-dependency RFC 1952/1951 Gzip compressor (LZ77 + Fixed Huffman).
// If onlyIfSmaller is true and compressed output is >= input size, returns std::nullopt.
std::optional<std::string> gzipCompress(std::string_view input, bool onlyIfSmaller = true);

// Full RFC 1952/1951 Gzip decompressor (stored, fixed, and dynamic Huffman blocks) with CRC32/ISIZE checks.
std::optional<std::string> gzipDecompress(std::string_view gzipData, std::size_t maxOutBytes = 16u * 1024u * 1024u);

// Parse HTTP Accept-Encoding header and return true iff gzip is accepted with q > 0.
bool acceptsGzipEncoding(std::string_view acceptEncoding) noexcept;

// RFC 9110 §13.1.2 weak ETag comparison against If-None-Match header value (supports "*" and lists).
bool ifNoneMatchMatches(std::string_view ifNoneMatch, std::string_view etag) noexcept;

// Format a compact weak ETag `W/"<genHex>-<fnv1a64Hex>"` into a stack buffer (zero heap allocs).
// Returns written byte count (always <= 31).
std::size_t formatWeakEtag(char out[32], uint64_t generation, std::string_view body) noexcept;

} // namespace xaline::util
