# xaline Architecture & Engineering Reference

> Detailed internal reference for maintainers and AI agents working on `xaline` (`v0.1.0` finalized at commit `451c7cd`; subsequent commits belong to the next version). For concise operational rules and build commands, see [`AGENTS.md`](../AGENTS.md).

---

## 1. Repository & Module Map

```text
xaline/
├── AGENTS.md                        # Always-on agent rules, invariants & commands
├── CMakeLists.txt                   # C++20 build, optional XALINE_PORTABLE_LINUX, mimalloc/yyjson/sqlite3/OpenSSL
├── CMakePresets.json                # Windows (clang-cl/MSVC + ../xaline-deps) & Linux (GCC) presets
├── .env.example                     # Complete environment variable template
├── .github/workflows/
│   ├── ci.yml                       # Push/PR CI: Linux amd64/arm64 (ubuntu-24.04) + Windows x64 MSVC
│   └── release.yml                  # On Release `published`: build, test, package & upload 6 assets
├── external/
│   ├── md4c/                        # Submodule: C Markdown parser (static)
│   └── picohttpparser/              # Submodule: zero-copy HTTP/1.1 parser (static)
├── packaging/
│   ├── ubuntu/
│   │   ├── build_ubuntu.sh          # Generic amd64/arm64 .deb + .tar.gz builder (ldd lib bundling)
│   │   ├── build_ubuntu_amd64.sh    # Wrapper calling build_ubuntu.sh <ver> amd64
│   │   ├── xaline.env               # Default /etc/xaline/xaline.env
│   │   └── xaline.service           # Hardened systemd service unit
│   └── windows/
│       └── vcpkg.json               # Pinned CI vcpkg manifest (openssl, sqlite3, yyjson, mimalloc)
├── docs/
│   ├── GUIDE.md                     # Deployment, build-from-source & VPS tuning guide
│   └── ARCHITECTURE.md              # This file
├── src/
│   ├── main.cpp                     # CLI (--env, --version), signal handling, graceful shutdown
│   ├── config/Config.{h,cpp}        # .env + env loader, Linux cgroup v2/v1 CPU/RAM auto-tuning
│   ├── runtime/
│   │   ├── Task.h                   # C++20 coroutine Task<T> + FireAndForget + offload()
│   │   ├── IoContext.{h,cpp}        # Windows IOCP / Linux epoll (EPOLLET) + eventfd + timer wheel
│   │   ├── TcpSocket.{h,cpp}        # Async accept/read/write with timeouts, TCP_NODELAY, SO_REUSEADDR
│   │   ├── ThreadPool.h             # Bounded worker pool for DB writes & blocking/HTTP work
│   │   └── HttpClient.{h,cpp}       # Sync HTTP/HTTPS client (OpenSSL TLS) for OAuth/Akismet/Webhooks/Notify
│   ├── http/
│   │   ├── HttpTypes.h              # Request/Response structs, headers, CORS, keep-alive
│   │   └── HttpServer.{h,cpp}       # Coroutine HTTP/1.1 server on picohttpparser, proxy headers, idle reclaim
│   ├── db/
│   │   ├── Database.h               # CommentRow, UserRow, patches, page result types
│   │   └── SqliteStore.{h,cpp}      # SQLite WAL store, read pool, stmt LRU, Group Commit, /api/db import/export
│   ├── markdown/MarkdownRenderer.{h,cpp} # md4c renderer + XSS sanitizer + emoji/sub/sup/spoiler/TeX + LRU cache
│   ├── util/
│   │   ├── Crypto.{h,cpp}           # OpenSSL SHA256/MD5/HMAC, HS256 JWT, bcrypt/phpass/PBKDF2, TOTP 2FA
│   │   ├── Ip2Region.{h,cpp}        # Native ip2region v2/v3 .xdb reader (IPv4 & IPv6)
│   │   ├── Json.h                   # RAII yyjson read/write wrappers
│   │   ├── Locale.{h,cpp}           # All 14 official Waline locales + mail templates
│   │   ├── Log.h                    # Compact std::format leveled logger
│   │   ├── StringUtil.{h,cpp}       # URL/HTML/XML escaping, ISO-8601/RFC-1123 time, template renderer
│   │   └── UserAgent.{h,cpp}        # Lightweight UA browser/OS parser
│   └── waline/
│       ├── WalineService.{h,cpp}    # Core router, PublicReadCache, async Group Commit queues, formatters
│       ├── CommentHandlers.cpp      # GET/POST/PUT/DELETE /api/comment, /api/comment/rss
│       ├── CounterHandlers.cpp      # GET/POST /api/article (time + reaction0..N)
│       ├── UserAuthHandlers.cpp     # /api/user, /api/token, /api/token/2fa, /api/verification, /api/oauth
│       ├── DbHandlers.cpp           # Admin /api/db export/import/update/clear
│       ├── Anchor.{h,cpp}           # Waline v1.45 text/image anchor validation & normalization
│       ├── Avatar.{h,cpp}           # Gravatar/Libravatar/QQ/custom template + AVATAR_PROXY
│       ├── Notify.{h,cpp}           # Async SMTP/Resend/Discord/TG/Lark/ServerChan/PushPlus/Qmsg/WeCom/Webhook
│       ├── Pages.{h,cpp}            # Demo `/` HTML, `/ui/*` Admin HTML, RSS 2.0 XML renderer
│       ├── PowService.{h,cpp}       # Waline v1.45 SHA-256 Proof-of-Work challenge & replay guard
│       └── Security.{h,cpp}         # SECURE_DOMAINS, OAuth redirect validation, Akismet, Captcha, IP/word filters
└── test/
    ├── test_crypto.cpp              # Crypto, JWT, bcrypt/phpass/PBKDF2, TOTP unit tests
    ├── test_markdown.cpp            # Markdown, XSS, emoji, spoiler, TeX, LRU cache tests
    ├── test_sqlite.cpp              # SQLite WAL, popularity sort, sticky, anchors, counters, import/export
    ├── test_http_e2e.cpp            # Full HTTP API E2E (auth, 2FA, comments, likes, PoW, counters, RSS, DB)
    ├── test_waline_issues.cpp       # 67 real Waline issues + migration + email sync + security & concurrency E2E tests
    └── bench_server.cpp             # Standalone load-test server harness
```

---

## 2. Concurrency, Storage & Low-Footprint Architecture

### Event Loop & Threading
- **Windows**: `IOCP` (`CreateIoCompletionPort`, `AcceptEx`, `WSARecv`/`WSASend`) with direct zero-coroutine-allocation `DirectRecvAwaiter` / `DirectSendvAwaiter` and intrusive indexed min-heap `IoTimerNode` timers (zero heap allocs & zero dead-timer buildup on keep-alive traffic).
- **Linux**: Edge-triggered `epoll` (`EPOLLET`) + `eventfd` cross-thread wakeup + immediate non-blocking `tryRecvNow`/`trySendvNow` fast paths + intrusive `IoTimerNode` timers.
- **Zero-alloc public cache fast path**: `HttpServer::setFastSyncHandler` invokes `WalineService::tryFastPublicCacheHit` directly on the I/O thread (both 1-core and multi-core), reusing keep-alive request buffers (`req.headers`, `req.query`, `req.path`, `req.serverOrigin`), static `Response::contentType`, `std::to_chars` header serialization, and `std::shared_ptr<const std::string>` bodies — achieving **0 heap / coroutine allocations per cached GET request**.
- **Single-core inline fast path**: When `mPool.threadCount() <= 1` (auto-selected on 1-vCPU hosts/cgroups), pure `GET` routes (`isFastInlineReadRoute` in `WalineService.cpp`) execute inline on the `epoll` thread, avoiding `ThreadPool` futex + `eventfd` ping-pong. Disk writes (`POST`/`PUT`/`DELETE`) **always** offload to the worker thread so slow-SSD WAL flushes never stall concurrent readers.
- **Coroutine Group Commit**: Under concurrent write bursts, `handleArticlePostAsync` (`POST /api/article`) and `handleCommentPostAsync` (`POST /api/comment`) suspend client coroutines, coalesce queued operations into a single `BEGIN IMMEDIATE ... COMMIT` SQLite WAL transaction (`changeCountersBatch` / `addCommentsBatch`), then resume all waiting coroutines via `mIo.post(...)`.

### SQLite WAL Store (`src/db/SqliteStore.cpp`)
- **Connections**: 1 writer connection (`mWriteConn`, guarded by `mWriteMutex`) + `dbReaders` pooled read-only connections (`ReadLease` + `mReadPoolCv`), opened with `sqlite3_config(SQLITE_CONFIG_MEMSTATUS, 0)` (eliminates global malloc mutex contention), `SQLITE_OPEN_NOMUTEX`, and `PRAGMA query_only=ON` on readers. In-memory DB (`:memory:`) shares `mWriteConn`.
- **PRAGMAs (file DB)**:
  - `journal_mode=WAL`, `synchronous=NORMAL`
  - `wal_autocheckpoint=256` (~1 MiB WAL cap) + `journal_size_limit=2097152` (<= 2 MiB)
  - `temp_store=MEMORY`, `cache_size=-<sqliteCacheKb>`, `mmap_size=0` (strictly bounds RSS on tiny VPS)
- **Statement cache & zero-reprepare discipline**: Per-connection persistent statement cache (`SQLITE_PREPARE_PERSISTENT`, `kMaxCachedStmts = 48`). Paginated queries emit validated integer literal `LIMIT <1..100> OFFSET ?` (never `LIMIT ?`, which forces SQLite to reprepare on every execution). `listCommentThreadBundle` executes counts + roots + replies + users + author level counts inside a single `BEGIN DEFERRED ... COMMIT` WAL snapshot (1 file lock instead of 6).
- **`drainStmt()` rule**: Every `INSERT/UPDATE ... RETURNING *` statement MUST step until `SQLITE_DONE` so SQLite fires `sqlite3_wal_hook` and auto-checkpoints the WAL.
- **Tables** (compatible with official `assets/waline.sqlite.sql`, configurable prefix `wl_`):
  - `wl_Comment`: `id`, `user_id`, `comment`, `anchor`, `insertedAt`, `ip`, `link`, `mail`, `nick`, `rid`, `pid`, `sticky`, `status`, `like`, `ua`, `url`, `createdAt`, `updatedAt`.
  - `wl_Counter`: `id`, `time`, `reaction0`..`reaction8` (plus dynamic `ALTER TABLE` columns capped at 64 total columns), `url` (unique index `idx_wl_counter_url_uniq` with legacy fallback), `createdAt`, `updatedAt`.
  - `wl_Users`: `id`, `display_name`, `email`, `password`, `type`, `label`, OAuth provider columns (`github`, `twitter`, `facebook`, `google`, `weibo`, `qq`, `oidc`, `huawei`, plus dynamic OAuth columns), `2fa`, `avatar`, `url`, `createdAt`, `updatedAt`.
  - Lean high-value indexes: `(url, rid, status)` (covering count + reply lookup), partial ordered `idx_wl_comment_roots_desc` on `(url, stickyExpr DESC, insertedAt DESC, id DESC) WHERE rid IS NULL/''/0` (eliminates temp B-tree sort and full-page scan on default pagination), `(insertedAt)`, `(ip, insertedAt)`, `(LOWER(TRIM(COALESCE(mail,''))))`, `(url, mail)`, `(url, user_id)`, covering `(user_id, status)`, `Users(email)`, `Users(LOWER(email))`, `UNIQUE Counter(url)`.

### Caching, Formatting & Idle Memory Reclamation
- **`PublicReadCache`** (`WalineService.h`): Bounded byte-budget cache (75% comments, 25% counters; auto-sized to `256 KiB` on <=128 MiB RAM) using `std::shared_mutex`, heterogeneous `std::string_view` lookup, and `std::shared_ptr<const std::string>` zero-copy bodies. Tagged by monotonic atomic write generations (`mCommentGen`, `mCounterGen`) — zero stale reads.
- **`MarkdownRenderer`**: `std::shared_mutex` + heterogeneous `string_view` cache (`withRendered()` zero-copy callback; auto-sized to `128` entries on <=128 MiB RAM).
- **`UserAgent` & `Crypto`**: Thread-local 128-slot direct-mapped UA formatter cache (`parseUserAgentCached`), OpenSSL 3 thread-local `EVP_MAC_CTX` reuse (eliminates per-call HMAC provider fetch), stack-buffer base64url JWT decoding, and stack-buffer MD5 avatar hashing.
- **Idle reclamation** (`maybeReclaimIdleMemory`): After 1.5s of inactivity, runs a passive WAL checkpoint + `sqlite3_db_release_memory()` on all connections + `mi_collect(true)` on both I/O and worker threads.

### cgroup Auto-Tuning (`src/config/Config.cpp`)
Reads Linux cgroup v2 (`/sys/fs/cgroup/cpu.max`, `cpuset.cpus.effective`, `memory.max`) and v1 fallbacks:
- 1 vCPU -> `workerThreads=1`, `dbReaders=1`
- <=128 MiB RAM -> `sqliteCacheKb=1024`, `readCacheMaxBytes=256 KiB`, `mdCacheCapacity=128`
- All parameters remain explicitly overridable via `XALINE_*` env vars.

---

## 3. Verified Performance & Profiling Baselines

### Post-`v0.1.0` CPU Sampling `perf` Optimization (Windows x64 MSVC)
Profiled with 2 kHz stack-sampling profiler across cached, uncached, JWT-authenticated, and WAL write workloads:
- **Uncached 4-Worker `GET /api/comment (p=10)`**: `5,844 -> 9,898 -> 14,576 req/s` (**+149.4% / 2.49x**), avg latency `2,733 -> 1,095 us` (eliminated 12.5% SQLite `MEMSTATUS` mutex, 14.3% `sqlite3Reprepare`, temp B-tree sorts, and 3.5% `UserAgent` substring scanning).
- **Uncached 4-Worker `GET /api/comment (JWT auth)`**: `14,435 req/s` (`< 1%` overhead vs unauthenticated thanks to OpenSSL 3 `EVP_MAC_CTX` reuse + stack base64url decode).
- **Cached Keep-Alive `GET /api/article` & `GET /api/comment`**: Eliminated `22.8%` `TimerHandle` heap push/compaction churn and all per-request heap/coroutine allocations (`RtlAllocateHeap`/`operator new` dropped to `0%`, `85.8%` of active CPU is now inside OS socket I/O); pure Release `bench_server` steady Private memory is **3.14 MiB idle / 5.59 MiB after 42,400 requests**.

### Low-End Linux VPS Benchmark Baseline (`v0.1.0`)

Measured under strict Linux cgroup v2 limits on WSL2 ext4 (`/dev/sdd`):
- **Quota**: `cpuset.cpus=0`, `cpu.max=100000 100000` (1 vCPU), `memory.max=32MiB`, `swap.max=0`, `io.max="8:48 rbps=10485760 wbps=5242880 riops=500 wiops=250"` (10 MB/s R, 5 MB/s W, 500 RIOPS, 250 WIOPS).

| Workload | Throughput (v0.1.0) | Notes |
| --- | --- | --- |
| `GET /api/comment` (public thread read) | **33,300 req/s** | 4.85x over pre-opt baseline |
| `POST /api/article` (counter increment) | **2,190 req/s** | 2.86x via coroutine Group Commit |
| `POST /api/comment` (disk WAL write) | **484 req/s** | 2.27x via Group Commit + `drainStmt()` |
| Mixed 80% Read / 20% Write | **4,610 req/s** | +84% |
| Peak cgroup memory (`memory.peak`) | **15.12 MiB** | Down from 32.05 MiB (`memory.events max=0`) |
| On-disk WAL peak | **~1.1 MiB** | Down from 63 MiB after `drainStmt()` fix |

---

## 4. Test & Regression Coverage (5/5 CTest, 67 Real-World Issue & Security E2E Checks)

`test/test_waline_issues.cpp` covers 67 historical Waline bugs, GHSAs, real-world regressions, and security/concurrency stress suites:
- **Reproduced & fixed from official Waline history (`e749b33`)**: `#4189` emoji `<img>` allowlist, `#4044` anonymous duplicate-check IP scoping, `#3006` DB import `status:null`, `#1313` audit approval reply notification user lookup, `#4091` `sticky=""` SQL sort normalization, `#1493` unpin `sticky=""/null`, `#3023` `self.rawComment` mail template var, `#2144` `postUrl` missing `/`, `#249` display math `<span class="wl-tex wl-tex-display">`, `#1649` deprecated `/comment` reply starting with code fence.
- **Migration import E2E (`8464d3b`, `MIGRATION-E2E`)**: Duplicate `Counter.url` additive upsert, PG lowercase columns (`createdat`/`updatedat`/`insertedat`/`objectid`), LeanCloud Date unwrapping + metadata stripping, different first-admin vs imported admin, `PUT /api/db?table=Users` with `null`s, empty-email OAuth user lookup, and `restoreCommentRelationships`.
- **Profile email change & `owner=mine` E2E (`e004c63`, `PROFILE-EMAIL-SYNC`)**: Syncing logged-in (with/without `mail`), unlinked legacy, and orphaned-`user_id` approved comments on `PUT /api/user`; excluding `waiting`/`spam` spoofed rows and other users' comments; `owner=mine` preservation; `PublicReadCache` invalidation; stale-tab `POST /api/comment`; DB export, RSS, `LEVELS`, case-insensitive login, and OAuth-only admin binding first email safely.
- **Security & concurrent stress suites (`SEC-ACCT-01..05`, `SEC-CMT-01`, `SEC-PRIV-01`, `SEC-HTTP-01`)**:
  - Account takeover & privilege escalation: `?state=` auth restricted to `/oauth`, password-change `pv` JWT revocation, scoped 1h single-use password-reset tokens, guest `label`/`2fa` tampering blocks, admin `type` whitelist & self-demotion guard, `banned`/`verify:*` session & OAuth blocking, single-use TOTP login replay guard, brute-force `429` rate limiting.
  - Comment data integrity & anti-impersonation: non-admin numeric `like` rejection, spam-edit & audit/forbidden-word bypass prevention, `pid`/`rid` cross-page/hidden/zero validation, `DELETE /api/comment/0` guard, guest two-step email-swap hijack prevention, anonymous author/registered email impersonation forced to `waiting`, public counter column allowlist + 64-column cap, `DISALLOW_IP_LIST` on likes/counters, concurrent multi-thread stress.
  - Privacy & HTTP transport hardening: `@qq.com` privacy default (Libravatar MD5 instead of plaintext QQ), raw 2FA secret omission, `verify:` token sanitization, `orig` author/admin-only visibility, safe `link`/`avatar` output filtering, `Cache-Control: no-store` & `X-Content-Type-Options: nosniff` & `X-Frame-Options: SAMEORIGIN`, HTTP smuggling (`TE`+`CL`, conflicting `CL`) rejection, `LIKE` wildcard escaping, and `~~~` fenced code / URL `~` Markdown preservation.

---

## 5. Cutting the Next Release (`v0.1.1+` / `v0.2.0+`)

1. Bump version in:
   - `CMakeLists.txt` -> `project(xaline VERSION X.Y.Z LANGUAGES C CXX)`
   - `packaging/windows/vcpkg.json` -> `"version-semver": "X.Y.Z"`
   - `docs/GUIDE.md` example filenames (optional)
2. Verify 0 warnings + 5/5 CTest on Linux GCC, Windows MSVC, and Windows `clang-cl`, then push to `master` and wait for `.github/workflows/ci.yml` to pass all 3 platforms (`Linux amd64`, `Linux arm64`, `Windows x64 MSVC`).
3. Create and publish Release `vX.Y.Z` on GitHub -> `.github/workflows/release.yml` automatically builds, tests, generates `SHA256SUMS.txt`, and uploads all 6 release artifacts.
