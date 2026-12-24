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
    ├── test_waline_issues.cpp       # 59 real Waline GitHub issues + migration + profile email sync E2E tests
    └── bench_server.cpp             # Standalone load-test server harness
```

---

## 2. Concurrency, Storage & Low-Footprint Architecture

### Event Loop & Threading
- **Windows**: `IOCP` (`CreateIoCompletionPort`, `AcceptEx`, `WSARecv`/`WSASend`).
- **Linux**: Edge-triggered `epoll` (`EPOLLET`) + `eventfd` cross-thread wakeup + non-blocking sockets.
- **Single-core inline fast path**: When `mPool.threadCount() <= 1` (auto-selected on 1-vCPU hosts/cgroups), pure `GET` routes (`isFastInlineReadRoute` in `WalineService.cpp`) execute inline on the `epoll` thread, avoiding `ThreadPool` futex + `eventfd` ping-pong. Disk writes (`POST`/`PUT`/`DELETE`) **always** offload to the worker thread so slow-SSD WAL flushes never stall concurrent readers.
- **Coroutine Group Commit**: Under concurrent write bursts, `handleArticlePostAsync` (`POST /api/article`) and `handleCommentPostAsync` (`POST /api/comment`) suspend client coroutines, coalesce queued operations into a single `BEGIN IMMEDIATE ... COMMIT` SQLite WAL transaction (`changeCountersBatch` / `addCommentsBatch`), then resume all waiting coroutines via `mIo.post(...)`.

### SQLite WAL Store (`src/db/SqliteStore.cpp`)
- **Connections**: 1 writer connection (`mWriteConn`, guarded by `mWriteMutex`) + `dbReaders` pooled read-only connections (`ReadLease` + `mReadPoolCv`), all opened with `SQLITE_OPEN_NOMUTEX` since exclusive ownership is enforced by our locks. In-memory DB (`:memory:`) shares `mWriteConn`.
- **PRAGMAs (file DB)**:
  - `journal_mode=WAL`, `synchronous=NORMAL`
  - `wal_autocheckpoint=256` (~1 MiB WAL cap) + `journal_size_limit=2097152` (<= 2 MiB)
  - `temp_store=MEMORY`, `cache_size=-<sqliteCacheKb>`, `mmap_size=0` (strictly bounds RSS on tiny VPS)
- **Statement cache**: Per-connection LRU map (`kMaxCachedStmts = 48`) automatically reset & bindings cleared via `CachedStmt`.
- **`drainStmt()` rule**: Every `INSERT/UPDATE ... RETURNING *` statement MUST step until `SQLITE_DONE` so SQLite fires `sqlite3_wal_hook` and auto-checkpoints the WAL.
- **Tables** (compatible with official `assets/waline.sqlite.sql`, configurable prefix `wl_`):
  - `wl_Comment`: `id`, `user_id`, `comment`, `anchor`, `insertedAt`, `ip`, `link`, `mail`, `nick`, `rid`, `pid`, `sticky`, `status`, `like`, `ua`, `url`, `createdAt`, `updatedAt`.
  - `wl_Counter`: `id`, `time`, `reaction0`..`reaction8` (plus dynamic `ALTER TABLE` columns for custom counters), `url` (unique index `idx_wl_counter_url_uniq` with legacy fallback), `createdAt`, `updatedAt`.
  - `wl_Users`: `id`, `display_name`, `email`, `password`, `type`, `label`, OAuth provider columns (`github`, `twitter`, `facebook`, `google`, `weibo`, `qq`, `oidc`, `huawei`, plus dynamic OAuth columns), `2fa`, `avatar`, `url`, `createdAt`, `updatedAt`.
  - Indexes: `(url, rid, status)`, `(rid, url, status)`, `(insertedAt)`, `(ip, insertedAt)`, `(mail)`, `(user_id)`, `Users(email)`, `Users(LOWER(email))`, `UNIQUE Counter(url)`.

### Caching & Idle Memory Reclamation
- **`PublicReadCache`** (`WalineService.h`): Bounded byte-budget LRU (75% comments, 25% counters; auto-sized to `256 KiB` on <=128 MiB RAM) for anonymous `GET /api/comment` and `GET /api/article`. Tagged by monotonic atomic write generations (`mCommentGen`, `mCounterGen`) — zero stale reads.
- **`MarkdownRenderer`**: Bounded LRU cache (auto-sized to `128` entries on <=128 MiB RAM).
- **Idle reclamation** (`maybeReclaimIdleMemory`): After 1.5s of inactivity, runs a passive WAL checkpoint + `sqlite3_db_release_memory()` on all connections + `mi_collect(true)` on both I/O and worker threads.

### cgroup Auto-Tuning (`src/config/Config.cpp`)
Reads Linux cgroup v2 (`/sys/fs/cgroup/cpu.max`, `cpuset.cpus.effective`, `memory.max`) and v1 fallbacks:
- 1 vCPU -> `workerThreads=1`, `dbReaders=1`
- <=128 MiB RAM -> `sqliteCacheKb=1024`, `readCacheMaxBytes=256 KiB`, `mdCacheCapacity=128`
- All parameters remain explicitly overridable via `XALINE_*` env vars.

---

## 3. Verified Low-End Linux VPS Benchmark Baseline (`v0.1.0`)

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

## 4. Test & Regression Coverage (5/5 CTest, 59 Real-World Issue E2E Checks)

`test/test_waline_issues.cpp` covers 59 historical Waline bugs, GHSAs, and real-world user regressions, including:
- **Reproduced & fixed from official Waline history (`e749b33`)**: `#4189` emoji `<img>` allowlist, `#4044` anonymous duplicate-check IP scoping, `#3006` DB import `status:null`, `#1313` audit approval reply notification user lookup, `#4091` `sticky=""` SQL sort normalization, `#1493` unpin `sticky=""/null`, `#3023` `self.rawComment` mail template var, `#2144` `postUrl` missing `/`, `#249` display math `<span class="wl-tex wl-tex-display">`, `#1649` deprecated `/comment` reply starting with code fence.
- **Migration import E2E (`8464d3b`, `MIGRATION-E2E`)**: Duplicate `Counter.url` additive upsert, PG lowercase columns (`createdat`/`updatedat`/`insertedat`/`objectid`), LeanCloud Date unwrapping + metadata stripping, different first-admin vs imported admin, `PUT /api/db?table=Users` with `null`s, empty-email OAuth user lookup, and `restoreCommentRelationships`.
- **Profile email change & `owner=mine` E2E (`e004c63`, `PROFILE-EMAIL-SYNC`)**: Syncing logged-in (with/without `mail`), unlinked legacy, and orphaned-`user_id` approved comments on `PUT /api/user`; excluding `waiting`/`spam` spoofed rows and other users' comments; `owner=mine` preservation; `PublicReadCache` invalidation; stale-tab `POST /api/comment`; DB export, RSS, `LEVELS`, case-insensitive login, and OAuth-only admin binding first email safely.

---

## 5. Cutting the Next Release (`v0.1.1+` / `v0.2.0+`)

1. Bump version in:
   - `CMakeLists.txt` -> `project(xaline VERSION X.Y.Z LANGUAGES C CXX)`
   - `packaging/windows/vcpkg.json` -> `"version-semver": "X.Y.Z"`
   - `docs/GUIDE.md` example filenames (optional)
2. Verify 0 warnings + 5/5 CTest on Linux GCC, Windows MSVC, and Windows `clang-cl`, then push to `master` and wait for `.github/workflows/ci.yml` to pass all 3 platforms (`Linux amd64`, `Linux arm64`, `Windows x64 MSVC`).
3. Create and publish Release `vX.Y.Z` on GitHub -> `.github/workflows/release.yml` automatically builds, tests, generates `SHA256SUMS.txt`, and uploads all 6 release artifacts.
