# xaline Architecture & Engineering Reference

> Detailed internal reference for maintainers and AI agents working on `xaline` (`v0.1.0` frozen at commit `451c7cd`; `v0.2.0` Physical-Limit Multi-Service VPS Edition on `master`). For concise operational rules and build commands, see [`AGENTS.md`](../AGENTS.md).

---

## 1. Repository & Module Map

```text
xaline/
├── AGENTS.md                        # Always-on agent rules, invariants & commands
├── CMakeLists.txt                   # C++20 build, /W4 /WX & -Wshadow -Werror, Release LTO, sanitizers & fuzzer options
├── CMakePresets.json                # Windows (clang-cl/MSVC + ../xaline-deps) & Linux (GCC + ASan/UBSan + TSan) presets
├── .env.example                     # Complete environment variable template
├── .github/workflows/
│   ├── ci.yml                       # Push/PR CI: Ubuntu amd64/arm64 (-Werror), ASan/UBSan+TSan, Alpine musl + FROM scratch Docker, Windows x64 MSVC (/WX)
│   └── release.yml                  # On Release `published`: build, test, package & upload 9 assets (incl. SPDX 2.3 SBOM + SHA256SUMS.txt)
├── external/
│   ├── md4c/                        # Submodule: C Markdown parser (static)
│   └── picohttpparser/              # Submodule: zero-copy HTTP/1.1 parser (static)
├── packaging/
│   ├── docker/
│   │   └── Dockerfile               # Multi-stage Alpine musl -> FROM scratch micro-container (~8.5 MiB, non-root)
│   ├── linux/
│   │   └── build_musl_static.sh     # Zero-dep Alpine musl 100% static single-binary builder (amd64/arm64)
│   ├── ubuntu/
│   │   ├── build_ubuntu.sh          # Generic amd64/arm64 .deb + .tar.gz builder (ldd lib bundling, ~ pre-release sort)
│   │   ├── build_ubuntu_amd64.sh    # Wrapper calling build_ubuntu.sh <ver> amd64
│   │   ├── xaline.env               # Default /etc/xaline/xaline.env
│   │   └── xaline.service           # Hardened systemd service unit (with RuntimeDirectory=xaline for UDS)
│   └── windows/
│       └── vcpkg.json               # Pinned CI vcpkg manifest (openssl, sqlite3, yyjson, mimalloc)
├── scripts/
│   └── install.sh                   # Hardened POSIX sh universal Linux installer / upgrader / safe uninstaller
├── docs/
│   ├── GUIDE.md                     # Deployment (musl static, .deb, FROM scratch Docker, UDS Nginx) & VPS tuning
│   └── ARCHITECTURE.md              # This file
├── src/
│   ├── main.cpp                     # CLI (--unix, --profile, --io-engine, --no-sandbox), signals, Landlock, tickless run
│   ├── config/Config.{h,cpp}        # .env + env loader, XALINE_PROFILE=eco|auto|max, cgroup v2/v1 auto-tuning
│   ├── runtime/
│   │   ├── Task.h                   # C++20 coroutine Task<T> + FireAndForget + offload()
│   │   ├── IoContext.{h,cpp}        # Windows IOCP / Linux io_uring (UAPI) -> epoll fallback + 0-Hz tickless timers
│   │   ├── TcpSocket.{h,cpp}        # Async TCP (TFO/NODELAY) & AF_UNIX stream sockets, zero-buffer keep-alive idle wait
│   │   ├── ThreadPool.h             # Bounded worker pool (512 KiB POSIX pthread stack vs 8 MiB glibc default)
│   │   └── HttpClient.{h,cpp}       # Sync HTTP/HTTPS client (OpenSSL TLS peer+host verification)
│   ├── http/
│   │   ├── HttpTypes.h              # Request/Response structs, inline ETag/Content-Encoding/Vary, 304 Not Modified
│   │   └── HttpServer.{h,cpp}       # Coroutine HTTP/1.1 server on picohttpparser, slim coro frames, pooled I/O buffers, dynamic gzip
│   ├── db/
│   │   ├── Database.h               # CommentRow, UserRow, patches, page result types
│   │   ├── SqliteStore.h            # Public SQLite WAL store & MemoryStats API
│   │   ├── SqliteStoreInternal.h    # Header-only internal SQLite statement/bind/row/pagination helpers
│   │   ├── SqliteStore.cpp          # Connection pool, ReadLease, WriteTxnGuard, schema init, idle reclaim & memoryStats()
│   │   ├── SqliteCommentRepo.cpp    # Comment CRUD, thread bundle snapshot, Group Commit batch insert, RSS & admin queries
│   │   ├── SqliteCounterRepo.cpp    # Counter queries & Group Commit batch increment/decrement
│   │   ├── SqliteUserRepo.cpp       # User account CRUD, case-insensitive email/OAuth lookups & email-sync updates
│   │   └── SqliteMigration.cpp      # /api/db export, single-row & atomic single-txn bulk import, relationship reconstruction
│   ├── markdown/MarkdownRenderer.{h,cpp} # md4c renderer + XSS sanitizer + lossless PUA escape + O(N) emoji/sub/sup/spoiler/TeX + LRU cache
│   ├── util/
│   │   ├── Crypto.{h,cpp}           # OpenSSL SHA256/MD5/HMAC, HS256 JWT, bcrypt/phpass/PBKDF2, TOTP 2FA, OPENSSL_cleanse
│   │   ├── Gzip.{h,cpp}             # Zero-dep RFC 1951/1952 multi-member Gzip compressor/decompressor, Accept-Encoding & ETag helpers
│   │   ├── Sandbox.{h,cpp}          # Zero-cost Linux Landlock (ABI v1..v3) + PR_SET_NO_NEW_PRIVS self-sandbox (applied pre-ThreadPool)
│   │   ├── SelfManage.{h,cpp}       # CLI upgrade/rollback/doctor/backup/import, systemd & OpenRC, SemVer 2.0, SHA-256 & Tar Slip-safe ustar
│   │   ├── Ip2Region.{h,cpp}        # Native ip2region v2/v3 .xdb reader (IPv4 & IPv6)
│   │   ├── Json.h                   # RAII yyjson read/write wrappers (checked uint64 bounds)
│   │   ├── Locale.{h,cpp}           # All 14 official Waline locales + mail templates
│   │   ├── Log.h                    # Compact std::format leveled logger
│   │   ├── StringUtil.{h,cpp}       # URL/HTML/XML escaping, ISO-8601/RFC-1123/steady_clock time, transparent hash, template renderer
│   │   └── UserAgent.{h,cpp}        # Thread-local 128-slot cached UA browser/OS parser (scoped lifetime-safe API)
│   └── waline/
│       ├── PublicReadCache.h        # Demand-driven pre-gzipped PublicReadCache + generation-bound ETag/304 & live stats
│       ├── WalineService.{h,cpp}    # Core router, PublicReadCache integration, tickless monotonic idle reclaim, Group Commit
│       ├── CommentHandlers.cpp      # GET/POST/PUT/DELETE /api/comment, /api/comment/rss
│       ├── CounterHandlers.cpp      # GET/POST /api/article (time + reaction0..N)
│       ├── UserAuthHandlers.cpp     # /api/user, /api/token, /api/token/2fa, /api/verification, /api/oauth
│       ├── DbHandlers.cpp           # Admin /api/db export/import/update/clear
│       ├── Anchor.{h,cpp}           # Waline v1.45 text/image anchor validation & normalization
│       ├── Avatar.{h,cpp}           # Gravatar/Libravatar/QQ/custom template + AVATAR_PROXY
│       ├── Notify.{h,cpp}           # Async SMTP (shared SSL_CTX + strict STARTTLS)/Resend/Discord/TG/Lark/ServerChan/PushPlus/Qmsg/WeCom/Webhook
│       ├── Pages.{h,cpp}            # Demo `/` HTML, `/ui/*` Admin HTML, RSS 2.0 XML renderer
│       ├── PowService.{h,cpp}       # Waline v1.45 SHA-256 Proof-of-Work challenge & replay guard
│       └── Security.{h,cpp}         # Pimpl-isolated <regex> (explicit /.../ only), SECURE_DOMAINS, OAuth redirect, Akismet, Captcha, monotonic AuthRateLimiter
└── test/
    ├── test_crypto.cpp              # Crypto, JWT, bcrypt/phpass/PBKDF2, TOTP, PoW, multi-member Gzip & ETag unit tests
    ├── test_markdown.cpp            # Markdown, XSS, emoji, spoiler, TeX, LRU cache tests
    ├── test_sqlite.cpp              # SQLite WAL, popularity sort, sticky, anchors, counters, import/export
    ├── test_http_e2e.cpp            # Full HTTP API E2E (auth, 2FA, comments, likes, PoW, counters, RSS, DB)
    ├── test_waline_issues.cpp       # 78 real Waline issues + migration + email sync + security + v0.2.0 + CppCon hardening E2E tests
    ├── fuzz_parsers.cpp             # Optional LibFuzzer harness (XALINE_BUILD_FUZZER=ON) for HTTP/Gzip/Markdown/ustar/JSON parsers
    └── bench_server.cpp             # Standalone load-test harness (warm-up + 3-sample median RPS + p50/p95/p99 + RSS/Private)
```

---

## 2. Concurrency, Storage & Physical-Limit Footprint Architecture

### Event Loop, Tickless Sleep & Transport
- **Windows**: `IOCP` (`CreateIoCompletionPort`, `AcceptEx`, `WSARecv`/`WSASend`) with verified `SetFileCompletionNotificationModes` (`mSkipCompletionOnSuccess` handles non-IFS LSPs safely), direct zero-coroutine-allocation `DirectRecvAwaiter` / `DirectSendvAwaiter`, intrusive indexed min-heap `IoTimerNode` timers, and `INFINITE` wait when idle.
- **Linux**: Zero-dependency raw UAPI **`io_uring`** backend (`<linux/io_uring.h>`, `IORING_OP_POLL_ADD`/`IORING_OP_POLL_REMOVE` + `IORING_ENTER_EXT_ARG`, generation-tagged `user_data`, 256-entry SQ + `IORING_SETUP_CQSIZE=1024` + userspace `pendingSqes` overflow queue + `EBUSY` CQ reaping, single-writer submission on the I/O thread) with automatic runtime fallback to edge-triggered **`epoll` (`EPOLLET`)** on restricted OpenVZ/LXC/Docker seccomp kernels (`XALINE_IO_ENGINE=auto|io_uring|epoll`).
- **Structured Zero-Leak Shutdown & Concurrency Hardening**:
  - `TrackedScope` tracks live connection/offload coroutines via `mutex + condition_variable` (no atomic `notify_all` UAF) plus an intrusive orphan list; `HttpServer` tracks active sockets via intrusive `ActiveConnNode` and drains connections on the I/O thread (`postCallback` -> `stopOnIoThread`) strictly before `ThreadPool::stop()` and `~WalineService()` via RAII `ShutdownGuard`.
  - Cross-thread `IoTimerNode` cancellation synchronizes against `mFiringTimer` (`mTimerDoneCv`) so callbacks never race with owner destruction; all timeouts, idle reclaim, rate limits, and OAuth cache expiry use monotonic `steady_clock`.
  - `ThreadPool::start()` is deferred until **after** `applyProcessSandbox()` in `main.cpp`, ensuring every worker thread inherits Linux `PR_SET_NO_NEW_PRIVS` + Landlock rules.
- **0-Hz Tickless Idle**: When no timers are armed, `IoContext::processTimersAndNextTimeoutMs()` returns `kInfiniteTimeout` (`INFINITE` / `-1` / blocking `io_uring_enter`). `WalineService` arms a single intrusive `IoTimerNode` only when traffic arrives; once idle memory is reclaimed after 1.5s of quiet, the timer is disarmed completely (**0 wakeups/day, 0.00% CPU when idle**).
- **UNIX Domain Socket (`AF_UNIX`) & TCP Fast Path**: Supports `UNIX_SOCKET=/run/xaline/xaline.sock` (or `HOST=unix:/path`, safe `S_ISSOCK` stale-file cleanup, `chmod`, automatic `unlink` on shutdown) for zero-TCP-overhead local Nginx/Caddy proxying, plus `TCP_FASTOPEN` and `TCP_NODELAY` on Linux TCP listeners.
- **Slim Connection Coroutine Frames & Buffer Pooling**:
  - `phr_header rawHeaders[100]` (`3.2 KiB`) lives in a non-coroutine stack helper (`parseHttpHeadSync`), and chunked decoding (`4 KiB` scratch + `phr_chunked_decoder`) lives in a separate sub-coroutine (`readChunkedBody`) — removing **7.2+ KiB** from every normal keep-alive connection's coroutine frame.
  - Thread-local 16-slot read buffer (`2 KiB`) and header-wire (`512 B`) pools eliminate per-request heap allocations while releasing `hdrWire` after every send and releasing `readBuf` before suspending on idle Linux keep-alive sockets (`TcpSocket::waitReadable`).
- **Narrow Worker Stacks**: POSIX `ThreadPool` spawns workers via `pthread_create` with `512 KiB` stack size (vs glibc's `8 MiB` default).
- **Single-core inline fast path & Group Commit**: When `mPool.threadCount() <= 1` (default in `eco` profile), pure `GET` routes (`isFastInlineReadRoute`) execute inline on the I/O loop while disk writes (`POST`/`PUT`/`DELETE`) always offload to the worker thread via adaptive coroutine Group Commit (`changeCountersBatch` / `addCommentsBatch`).

### Pre-Gzipped Demand-Driven `PublicReadCache` & Zero-Alloc `ETag`/`304`
- **Zero-dependency RFC 1951/1952 Gzip (`src/util/Gzip.{h,cpp}`)**: Pure C++20 LZ77 (L1-resident 32 KiB 2-way hash table without per-call `memset`) + Fixed Huffman + IEEE CRC-32 compressor and full inflate decoder — zero external `zlib` dependency across MSVC, `clang-cl`, Ubuntu, and Alpine `musl`.
- **Demand-Driven Representation (`PublicReadCache`)**:
  - Gzip-capable clients (`Accept-Encoding: gzip`, 99% of browsers/CDNs) store **only** the compact pre-gzipped payload (`gzipBody`, typically **80–88% smaller** -> 5–8x higher cache density inside 256 KiB RAM) and serve it zero-copy on the I/O thread with **0% per-request compression CPU**.
  - Raw non-gzip clients store **only** `rawBody` (zero compression/decompression overhead). Mixed traffic lazily promotes the missing representation once within `maxBytes`.
  - Every cached entry carries a stack-formatted generation-bound weak `ETag` (`W/"<genHex>-<fnv1a48Hex>"`). Matching `If-None-Match` short-circuits directly on the I/O thread to **`304 Not Modified`** (0 bytes body, 0 heap allocs), and any DB write bumps `mCommentGen`/`mCounterGen` immediately so stale `304`s are impossible.
  - Non-cached large responses (`>= 512 B` JSON/HTML/RSS XML, e.g., `/api/comment/rss` and `/api/db` export) are dynamically gzipped in `HttpServer` when accepted.

### SQLite WAL Store (`src/db/SqliteStore.cpp`, `Sqlite*Repo.cpp`, `SqliteMigration.cpp`)
- **Modular 5-TU Split & Memory Diet**: Split cleanly into connection/schema core (`SqliteStore.cpp`), comment/counter/user repositories (`SqliteCommentRepo.cpp`, `SqliteCounterRepo.cpp`, `SqliteUserRepo.cpp`), and migration engine (`SqliteMigration.cpp`) sharing `SqliteStoreInternal.h`. Opens 1 writer (`mWriteConn`) + `dbReaders` pre-sized pooled readers with `SQLITE_CONFIG_MEMSTATUS=0`, `SQLITE_OPEN_NOMUTEX`, `PRAGMA query_only=ON` on readers, `PRAGMA mmap_size=0`, `wal_autocheckpoint=256`, `journal_size_limit=2097152`, and shrunk per-connection Lookaside (`sqlite3_db_config(..., SQLITE_DBCONFIG_LOOKASIDE, nullptr, 512, 32)` = **16 KiB** vs default 120 KiB). `SqliteStore::memoryStats()` reports domain-attributed cache/statement/lookaside bytes to `xaline doctor`.
- **Statement cache & zero-reprepare discipline**: Per-connection persistent statement cache (`SQLITE_PREPARE_PERSISTENT`, `kMaxCachedStmts = 64`, transparent `std::string_view` lookup, `inUse` eviction guard, `sqlite3_clear_bindings` on release). Paginated queries use `int64_t` `safePageOffset` + `sqlite3_bind_int64` and emit validated integer literal `LIMIT <1..100> OFFSET ?` (never `LIMIT ?`, which forces SQLite to reprepare on every execution). `WriteTxnGuard` + `stepDoneOrThrow` check every `BEGIN IMMEDIATE`/`COMMIT`/DML step. `listCommentThreadBundle` executes counts + roots + replies + users + author level counts inside a single `BEGIN DEFERRED ... COMMIT` WAL snapshot. Table column metadata (`mCommentColMap`/`mCounterColMap`/`mUserColMap`) is cached in memory (zero per-row `PRAGMA table_info`), `updateRowJson` uses O(log N) PK `WHERE "id" = ?`, and `POST /api/db?mode=bulk` (plus `/ui/migration` auto-acceleration) imports full Waline backups + relationship reconstruction atomically inside one `BEGIN IMMEDIATE ... COMMIT` transaction (**~4.5 ms for 250 rows, ~44–54 ms for 2,000 rows**).
- **`drainStmt()` rule**: Every `INSERT/UPDATE ... RETURNING *` statement MUST step until `SQLITE_DONE` so SQLite fires `sqlite3_wal_hook` and auto-checkpoints the WAL.
- **Idle reclamation**: Event-driven one-shot reclaim runs `wal_checkpoint(PASSIVE)` + `sqlite3_db_release_memory()` + `PRAGMA shrink_memory` + `mi_collect(true)` (`mi_option_purge_delay=10`, `mi_option_purge_decommits=1`) or glibc `malloc_trim(0)`.

### Resource Profiles (`XALINE_PROFILE`) & Kernel Self-Sandbox
- **`eco` (default, multi-service VPS)**: `workers=1`, `readers=1`, `sqliteCacheKb=512`, `readCacheKb=256`, `mdCache=96`, `maxConnections=1024`.
- **`auto`**: Legacy Linux cgroup v2/v1 CPU & RAM scaling (`Config.cpp`).
- **`max`**: Dedicated high-core host (`workers=2..8`, `sqliteCacheKb=8192`, `readCacheKb=2048`, `mdCache=512`, `maxConnections=4096`).
- **Linux Landlock + `PR_SET_NO_NEW_PRIVS` (`src/util/Sandbox.{h,cpp}`)**: Applied in `main.cpp` immediately after opening the DB and listener socket and **before** `ThreadPool::start()` so worker threads inherit all restrictions; limits filesystem access at the kernel level to the SQLite DB directory, optional UDS directory, and read-only system CA/DNS/timezone paths with 0 RAM / 0 CPU overhead (graceful degradation on kernels `< 5.13`).
- **Pimpl-Isolated `<regex>` Option B (`src/waline/Security.{h,cpp}`)**: `<regex>` is completely removed from headers (`CompiledSecurityRules` uses a Pimpl) and compiled only for explicit `/pattern/` rules (plain `FORBIDDEN_WORDS` and `SECURE_DOMAINS` use fast literal matching); pattern length (`<= 256`) and scan input (`<= 32 KiB`) are bounded, and regex routes are kept off the I/O thread.

---

## 3. Verified Performance, Compression & Footprint Baselines

### `v0.2.0` Physical-Limit Measurements (Linux 6.6 x86_64 GCC 15.2 Release + Full LTO + `io_uring`)
- **Stripped binary size**:
  - Dynamic Linux Release (GCC 15.2 LTO + `--gc-sections`): **1.7 MiB**
  - **100% Static Alpine `musl` Single Binary** (zero shared libs, embedded OpenSSL 3.3 + SQLite 3.48 + libstdc++): **8.3 MiB** (**3.7 MiB** `.tar.gz`, `~8.5 MiB` `FROM scratch` Docker image)
  - **Static `musl` Live Eco Idle (`--profile eco --unix ...`, `io_uring` + `landlock-v3`)**: **`VmRSS = 6.55 MiB` (`6,708 KiB`) | `RssAnon = 0.71 MiB` (`724 KiB`)** | `Threads = 2` | `0-Hz` idle (`voluntary_ctxt_switches` delta = `0`)
- **Eco Profile (`--profile eco --unix ...`) Live Memory, Sandbox, Tickless Idle & Gzip Interop**:
  - Active stack: `profile=eco | io=io_uring | workers=1 | readers=1 | cache=512KiB | readCache=256KiB | gzip=on | sandbox=landlock-v3`
  - Startup Idle: `VmRSS = 12.38 MiB` | **`RssAnon = 2.03 MiB` (`2,076 KiB`)** | `VmStk = 132 KiB` | `Threads = 2`
  - **0-Hz Tickless Sleep**: `voluntary_ctxt_switches` delta over 3s idle = **`0`** (startup) and **`0`** (2s post-traffic reclaim)
  - 500 Simultaneous Keep-Alive `AF_UNIX` Connections: `RssAnon = 3.76 MiB` (`+1.73 MiB` total incl. SQLite + cache)
  - Pre-Gzipped Comment Thread over `AF_UNIX` (verified with Python `gzip.decompress` + `ETag`/`304`): **`4,381 B` -> `566 B` (`-87.1%` bandwidth / `7.7x` smaller)**
- **Standalone `bench_server` Throughput (Linux `io_uring`, 16 keep-alive clients, 0 errors)**:
  - `GET /api/article`: **67,345 req/s** (`avg 216 us`, `p95 270 us`)
  - `GET /api/comment (raw)`: **62,675 req/s** (`avg 237 us`, `p95 322 us`)
  - `GET /api/comment (pre-gzip)`: **71,432 req/s** (`avg 222 us`, `p95 292 us` — faster than raw!)
  - `GET /api/comment (304 Not Modified)`: **74,784 req/s** (`avg 212 us`, `p95 294 us`, 0 bytes body)
  - `POST /api/article (WAL Group Commit)`: **33,568 req/s** (`avg 220 us`, `p95 366 us`)
  - Memory (4 workers + 4 readers): Idle (seeded) `RssAnon = 2.75 MiB` (`VmRSS = 12.71 MiB`), After Load `RssAnon = 6.25 MiB` (`VmRSS = 16.97 MiB`).

### `v0.2.0` Physical-Limit Measurements (Windows x64 MSVC Release + Full LTO)
- **Executable size (`xaline.exe`, MSVC LTO + `/Gw /Gy /OPT:REF,ICF`)**: **1.24 MiB** (`1,300,480` bytes).
- **Eco Profile (`--profile eco`) Live Memory & Gzip Interop**:
  - Startup Idle RSS: **9.32 MiB** | **Private: 2.43 MiB**
  - 500 Simultaneous Live Keep-Alive Connections: RSS **14.45 MiB** | Private **7.14 MiB**
  - 2.5s After Close (Tickless One-Shot Reclaim): RSS **10.66 MiB** | Private **3.31 MiB** (**-3.83 MiB** decommitted back to OS)
  - Pre-Gzipped Comment Thread (15 comments, independently verified with `.NET GZipStream`): **`5,251 B` -> `649 B` (`-87.6%` bandwidth / `8.1x` smaller)**
- **Standalone `bench_server.exe` Throughput (16 keep-alive clients, 0 errors)**:
  - `GET /api/comment (raw)`: **12,544 req/s** (avg `1,252 us`, p95 `2,118 us`)
  - `GET /api/comment (pre-gzip)`: **13,414 req/s** (avg `1,168 us`, p95 `1,777 us` — faster than raw due to 8x smaller socket writes!)
  - `GET /api/comment (304 Not Modified)`: **13,522 req/s** (avg `1,166 us`, 0 bytes body)
  - `POST /api/article (WAL Group Commit)`: **6,025 req/s**

### Post-`v0.1.0` CPU Sampling `perf` Optimization (Windows x64 MSVC)
- **Uncached 4-Worker `GET /api/comment (p=10)`**: `5,844 -> 14,576 req/s` (**+149.4% / 2.49x**), avg latency `2,733 -> 1,095 us`.
- **Uncached 4-Worker `GET /api/comment (JWT auth)`**: `14,435 req/s` (`< 1%` overhead vs unauthenticated).

### Low-End Linux VPS Benchmark Baseline (`v0.1.0`, cgroup v2 `1 vCPU / 32 MiB RAM / 10MB/s R / 5MB/s W`)
| Workload | Throughput (v0.1.0) | Notes |
| --- | --- | --- |
| `GET /api/comment` (public thread read) | **33,300 req/s** | 4.85x over pre-opt baseline |
| `POST /api/article` (counter increment) | **2,190 req/s** | 2.86x via coroutine Group Commit |
| `POST /api/comment` (disk WAL write) | **484 req/s** | 2.27x via Group Commit + `drainStmt()` |
| Mixed 80% Read / 20% Write | **4,610 req/s** | +84% |
| Peak cgroup memory (`memory.peak`) | **15.12 MiB** | `memory.events max=0`, WAL peak `~1.1 MiB` |

---

## 4. Test, Sanitizer & Regression Coverage (5/5 CTest, 78 E2E Checks, Zero ASan/UBSan/LSan/TSan Errors)

`test/test_waline_issues.cpp` covers 78 historical Waline bugs, GHSAs, migration/profile regressions, security suites, v0.2.0 physical-limit suites, and CppCon hardening checks:
- **Official Waline history (`e749b33`)**: `#4189` emoji `<img>` allowlist, `#4044` anonymous duplicate-check IP scoping, `#3006` DB import `status:null`, `#1313` audit approval reply notification user lookup, `#4091` `sticky=""` SQL sort normalization, `#1493` unpin `sticky=""/null`, `#3023` `self.rawComment` mail template var, `#2144` `postUrl` missing `/`, `#249` display math `<span class="wl-tex wl-tex-display">`, `#1649` deprecated `/comment` reply starting with code fence.
- **Migration import & Profile Email Sync (`MIGRATION-E2E`, `BULK-IMPORT-E2E`, `PROFILE-EMAIL-SYNC`)**: Duplicate `Counter.url` additive upsert, PG lowercase columns, LeanCloud Date unwrapping + metadata stripping, different first-admin vs imported admin, empty-email OAuth lookup, `restoreCommentRelationships`, atomic single-transaction 250-row bulk import (`POST /api/db?mode=bulk`) + UTF-8 BOM + out-of-order reply reconstruction + table array batch + `/ui/migration` accelerator hook, complete own-comment email sync, `owner=mine` preservation, and cache invalidation.
- **Security & concurrent stress (`SEC-ACCT-01..05`, `SEC-CMT-01`, `SEC-PRIV-01`, `SEC-HTTP-01`)**: `?state=` `/oauth`-only auth, password-change `pv` JWT revocation, scoped 1h password-reset tokens, guest `label`/`2fa` blocks, admin `type` whitelist & self-demotion guard, `banned`/`verify:*` blocking, single-use TOTP replay guard, brute-force `429`, non-admin numeric `like` & spam-edit blocks, `pid`/`rid` validation, `DELETE /api/comment/0` guard, anti-impersonation, `@qq.com` privacy default, raw 2FA secret omission, `orig` author/admin-only visibility, HTTP smuggling (`TE`+`CL`, dup `CL`) rejection, `LIKE` wildcard escaping, and 8-thread concurrent stress.
- **v0.2.0 Physical-Limit & CppCon Hardening suites (`PERF-V020-01..03`, `AUDIT-HARDENING-01..06` + `test_crypto` Gzip/Json suite)**: RFC 1951/1952 multi-member Gzip roundtrip + trailing-garbage rejection + CRC-32 check, pre-gzipped `PublicReadCache` serving + overwrite-eviction cap + non-gzip fallback + `ETag`/`If-None-Match` `304` + write invalidation strong consistency + dynamic gzip RSS, `eco`/`max` profiles + tickless 0-Hz `IoContext` wake/stop + idle memory reclaim, POSIX `AF_UNIX` + Linux `io_uring`/`epoll` dual-engine E2E, HTTP obs-fold & malformed/composite `Transfer-Encoding` `400` rejection, `HttpClient` truncated `Content-Length` rejection, huge `page` + 25-digit `user_id` non-UB safety, 64 KiB PUA Markdown DoS + CommonMark §4.5/§6.1 fence/backtick resilience + Option B literal/regex `FORBIDDEN_WORDS` & case-insensitive `SECURE_DOMAINS`, monotonic `AuthRateLimiter` + idle keep-alive zero-leak shutdown, and Linux worker-thread `NO_NEW_PRIVS`/Landlock inheritance verification.
- **Static & Dynamic Gates**: Compiled with `/W4 /WX` (MSVC & `clang-cl`) and `-Wall -Wextra -Wshadow -Werror` + `_GLIBCXX_ASSERTIONS` (GCC/Clang); verified clean under WSL `linux-asan-ubsan` (`detect_leaks=1`, 0 leaks), `linux-tsan` (`halt_on_error=1`, 0 data races), and LLVM `clang-tidy`; pinned `yyjson 0.12.0` commit SHA (`8b4a38dc994a110abaec8a400615567bd996105f`); optional LibFuzzer target (`XALINE_BUILD_FUZZER=ON`).

---

## 5. Cutting a Release (`v0.2.0+`)

1. Ensure version matches in `CMakeLists.txt` (`project(xaline VERSION X.Y.Z ...)`) and `packaging/windows/vcpkg.json` (`"version-semver": "X.Y.Z"`).
2. Verify 0 warnings + 5/5 CTest across Windows MSVC (`/W4 /WX`), Windows `clang-cl` (`/W4 /WX`), Linux Ubuntu GCC (`amd64`/`arm64`, `-Werror`), `linux-asan-ubsan` + `linux-tsan`, and Alpine `musl` static (`amd64`/`arm64`) + `FROM scratch` Docker build in `.github/workflows/ci.yml`.
3. Create and publish Release `vX.Y.Z` on GitHub -> `.github/workflows/release.yml` automatically builds, tests, generates unified `SHA256SUMS.txt` and SPDX 2.3 SBOM (`xaline-<ver>.spdx.json`), and uploads all 9 release artifacts.
