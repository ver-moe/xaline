#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>

#include "http/HttpTypes.h"
#include "util/Gzip.h"
#include "util/StringUtil.h"

namespace xaline::waline {

// Strongly-consistent, zero-copy bounded cache for anonymous public GET responses.
// Stores demand-driven pre-compressed Gzip payloads (4-5x higher cache density, 0 per-request
// compression CPU) and generation-bound weak ETags for zero-alloc I/O-thread 304 short-circuits.
struct PublicReadCache {
    struct Stats {
        std::size_t entries = 0;
        std::size_t bytes = 0;
        std::size_t maxBytes = 0;
        uint64_t generation = 0;
    };

    struct Entry {
        std::shared_ptr<const std::string> rawBody;  // Populated on demand for non-gzip clients or <256B
        std::shared_ptr<const std::string> gzipBody; // Populated on demand for gzip clients (4-5x smaller!)
        char etag[32]{};
        uint8_t etagLen = 0;
        bool deprecated = false;
        bool gzipTried = false;

        std::size_t payloadBytes() const noexcept {
            return (rawBody ? rawBody->size() : 0u) + (gzipBody ? gzipBody->size() : 0u);
        }
        std::string_view etagView() const noexcept {
            return std::string_view(etag, etagLen);
        }
    };

    mutable std::shared_mutex mutex;
    std::atomic<uint64_t> generation{0};
    std::atomic<std::size_t> maxBytes{0};
    std::size_t totalBytes = 0;
    std::deque<std::string> evictQueue;
    std::unordered_map<std::string, Entry, util::TransparentSvHash, std::equal_to<>> map;

    void setMaxBytes(std::size_t bytes) {
        std::unique_lock lock(mutex);
        maxBytes.store(bytes, std::memory_order_release);
    }

    Stats stats() const {
        std::shared_lock lock(mutex);
        return Stats{
            map.size(),
            totalBytes,
            maxBytes.load(std::memory_order_relaxed),
            generation.load(std::memory_order_relaxed)
        };
    }

    std::optional<http::Response> get(
        std::string_view key,
        uint64_t currentGen,
        bool enableGzip = true,
        bool clientAcceptsGzip = false,
        std::string_view ifNoneMatch = ""
    ) {
        const std::size_t limitBytes = maxBytes.load(std::memory_order_acquire);
        if (limitBytes == 0 || generation.load(std::memory_order_acquire) != currentGen) {
            return std::nullopt;
        }
        std::shared_ptr<const std::string> rawCopy;
        std::shared_ptr<const std::string> gzCopy;
        char etagLocal[32]{};
        uint8_t etagLenLocal = 0;
        bool depLocal = false;
        bool needPromoteGzip = false;
        {
            std::shared_lock lock(mutex);
            if (generation.load(std::memory_order_relaxed) != currentGen) {
                return std::nullopt;
            }
            auto it = map.find(key);
            if (it == map.end()) return std::nullopt;
            const Entry& e = it->second;
            std::string_view ev = e.etagView();
            if (!ifNoneMatch.empty() && util::ifNoneMatchMatches(ifNoneMatch, ev)) {
                return http::Response::notModified(ev, true, e.deprecated);
            }
            if (clientAcceptsGzip) {
                if (e.gzipBody) {
                    http::Response r = http::Response::jsonGzipShared(e.gzipBody, ev, 200);
                    r.deprecatedHeader = e.deprecated;
                    return r;
                }
                if (!enableGzip || e.gzipTried || !e.rawBody || e.rawBody->size() < 256) {
                    if (e.rawBody) {
                        http::Response r = http::Response::jsonShared(e.rawBody, 200);
                        r.setEtag(ev);
                        r.varyAcceptEncoding = true;
                        r.deprecatedHeader = e.deprecated;
                        return r;
                    }
                    return std::nullopt;
                }
                // Lazy one-time gzip promotion outside shared_lock
                rawCopy = e.rawBody;
                needPromoteGzip = true;
            } else {
                if (e.rawBody) {
                    http::Response r = http::Response::jsonShared(e.rawBody, 200);
                    r.setEtag(ev);
                    r.varyAcceptEncoding = true;
                    r.deprecatedHeader = e.deprecated;
                    return r;
                }
                // Lazy one-time raw promotion from gzip-only entry outside shared_lock
                gzCopy = e.gzipBody;
            }
            etagLenLocal = e.etagLen;
            if (etagLenLocal > 0) std::memcpy(etagLocal, e.etag, etagLenLocal);
            depLocal = e.deprecated;
        }

        std::string_view evLocal(etagLocal, etagLenLocal);
        if (needPromoteGzip && rawCopy) {
            std::shared_ptr<const std::string> newGz;
            if (auto gz = util::gzipCompress(*rawCopy, true); gz && gz->size() * 100 <= rawCopy->size() * 88) {
                newGz = std::make_shared<const std::string>(std::move(*gz));
            }
            {
                std::unique_lock lock(mutex);
                if (generation.load(std::memory_order_relaxed) == currentGen) {
                    if (auto it = map.find(key); it != map.end()) {
                        it->second.gzipTried = true;
                        if (newGz && !it->second.gzipBody &&
                            totalBytes + newGz->size() <= limitBytes) {
                            totalBytes += newGz->size();
                            it->second.gzipBody = newGz;
                        }
                    }
                }
            }
            if (newGz) {
                http::Response r = http::Response::jsonGzipShared(std::move(newGz), evLocal, 200);
                r.deprecatedHeader = depLocal;
                return r;
            }
            http::Response r = http::Response::jsonShared(std::move(rawCopy), 200);
            r.setEtag(evLocal);
            r.varyAcceptEncoding = true;
            r.deprecatedHeader = depLocal;
            return r;
        }

        if (gzCopy) {
            if (auto plain = util::gzipDecompress(*gzCopy)) {
                auto newRaw = std::make_shared<const std::string>(std::move(*plain));
                {
                    std::unique_lock lock(mutex);
                    if (generation.load(std::memory_order_relaxed) == currentGen) {
                        if (auto it = map.find(key); it != map.end() && !it->second.rawBody) {
                            if (newRaw->size() <= limitBytes / 2 && totalBytes + newRaw->size() <= limitBytes) {
                                totalBytes += newRaw->size();
                                it->second.rawBody = newRaw;
                            }
                        }
                    }
                }
                http::Response r = http::Response::jsonShared(std::move(newRaw), 200);
                r.setEtag(evLocal);
                r.varyAcceptEncoding = true;
                r.deprecatedHeader = depLocal;
                return r;
            }
        }
        return std::nullopt;
    }

    void putAndDecorate(
        const std::string& key,
        uint64_t snapGen,
        uint64_t nowGen,
        http::Response& resp,
        bool deprecated,
        bool enableGzip,
        bool clientAcceptsGzip,
        std::string_view ifNoneMatch
    ) {
        if (resp.status != 200) return;
        std::string_view bv = resp.bodyView();
        if (!deprecated && !bv.starts_with("{\"errno\":0,")) return;

        char etagBuf[32]{};
        std::size_t etagLen = util::formatWeakEtag(etagBuf, nowGen, bv);
        std::string_view etagSv(etagBuf, etagLen);

        std::shared_ptr<const std::string> gzPtr;
        std::shared_ptr<const std::string> rawPtr;
        bool gzipTried = false;
        if (enableGzip && clientAcceptsGzip && bv.size() >= 256) {
            gzipTried = true;
            if (auto gz = util::gzipCompress(bv, true); gz && gz->size() * 100 <= bv.size() * 88) {
                gzPtr = std::make_shared<const std::string>(std::move(*gz));
            }
        }
        if (!gzPtr) {
            rawPtr = resp.sharedBody
                ? resp.sharedBody
                : std::make_shared<const std::string>(bv.data(), bv.size());
        }

        const std::size_t limitBytes = maxBytes.load(std::memory_order_acquire);
        if (limitBytes > 0 && snapGen == nowGen) {
            std::size_t storedPayload = gzPtr ? gzPtr->size() : rawPtr->size();
            std::size_t entrySize = key.size() + storedPayload;
            if (entrySize > 0 && entrySize <= limitBytes / 2) {
                std::unique_lock lock(mutex);
                uint64_t curGen = generation.load(std::memory_order_relaxed);
                if (snapGen >= curGen) {
                    if (snapGen > curGen) {
                        map.clear();
                        evictQueue.clear();
                        totalBytes = 0;
                        generation.store(snapGen, std::memory_order_release);
                    }
                    auto initEntry = [&](Entry& e) {
                        e.rawBody = rawPtr;
                        e.gzipBody = gzPtr;
                        e.etagLen = static_cast<uint8_t>(etagLen);
                        std::memcpy(e.etag, etagBuf, etagLen + 1);
                        e.deprecated = deprecated;
                        e.gzipTried = gzipTried;
                    };
                    if (auto it = map.find(key); it != map.end()) {
                        totalBytes -= (it->first.size() + it->second.payloadBytes());
                        initEntry(it->second);
                        totalBytes += entrySize;
                        std::size_t scanned = 0;
                        const std::size_t qSize = evictQueue.size();
                        while (scanned < qSize && !evictQueue.empty() && totalBytes > limitBytes) {
                            ++scanned;
                            std::string oldest = std::move(evictQueue.front());
                            evictQueue.pop_front();
                            if (oldest == key) {
                                evictQueue.push_back(std::move(oldest));
                                continue;
                            }
                            if (auto it2 = map.find(oldest); it2 != map.end()) {
                                totalBytes -= (it2->first.size() + it2->second.payloadBytes());
                                map.erase(it2);
                            }
                        }
                    } else {
                        while (!evictQueue.empty() && (totalBytes + entrySize > limitBytes || map.size() >= 128)) {
                            auto it2 = map.find(evictQueue.front());
                            if (it2 != map.end()) {
                                totalBytes -= (it2->first.size() + it2->second.payloadBytes());
                                map.erase(it2);
                            }
                            evictQueue.pop_front();
                        }
                        Entry e{};
                        initEntry(e);
                        evictQueue.push_back(key);
                        map.emplace(key, std::move(e));
                        totalBytes += entrySize;
                    }
                }
            }
        }

        if (!ifNoneMatch.empty() && util::ifNoneMatchMatches(ifNoneMatch, etagSv)) {
            resp = http::Response::notModified(etagSv, true, deprecated);
            return;
        }
        if (clientAcceptsGzip && gzPtr) {
            resp = http::Response::jsonGzipShared(std::move(gzPtr), etagSv, 200);
            resp.deprecatedHeader = deprecated;
            return;
        }
        resp.setEtag(etagSv);
        resp.varyAcceptEncoding = true;
        if (deprecated) resp.deprecatedHeader = true;
    }

    void clear() {
        std::unique_lock lock(mutex);
        map.clear();
        evictQueue.clear();
        totalBytes = 0;
    }
};

} // namespace xaline::waline
