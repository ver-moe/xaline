# xaline

High-performance, ultra-low-footprint **C++20** rewrite of the [Waline](https://waline.js.org) comment server, targeting protocol compatibility with **Waline `@waline/vercel@1.45.0` / `@waline/core@0.2.0` / `@waline/api@1.3.0` / `@waline/client@3.18.0`**.

Designed to run effortlessly even on minimal low-end VPS instances (e.g., 1 vCPU / 128 MB RAM).

## Highlights

- **Native C++20 Coroutines + Windows IOCP** (`GetQueuedCompletionStatusEx`, cached `AcceptEx`, zero-copy `WSASend` scatter-gather, `TCP_NODELAY`, HTTP/1.1 Keep-Alive, pipelining, chunked transfer-encoding, idle & slow-read timeouts). Cleanly decoupled `runtime/` layer ready for Linux `epoll` / `io_uring` porting.
- **Ultra-low memory & zero bloat**: Built only on `mimalloc`, `picohttpparser`, `yyjson`, `sqlite3` (WAL mode + pooled readers + bounded cache), `md4c`, and `OpenSSL`.
- **100% Waline v1.45.0 Protocol Compatibility**:
  - Full modern `/api/*` and legacy deprecated `/*` routes + `POST ?method=GET|PUT|DELETE` override + CORS + `X-Waline-Version: 1.45.0`.
  - **Comments**: paginated threads, nested replies & `reply_user`, batch `?ids=`, `popularity` ordering (`like_desc`), `sticky`, selection/image **anchors** (`?type=anchors` with UTF-16 offset validation), `recent`, `count`, admin `list` (`spamCount`/`waitingCount`), atomic `like`/`unlike`, cascade delete, RSS 2.0 (`/api/comment/rss`).
  - **Proof-of-Work**: `/api/pow` (HMAC-SHA256 v1 challenge with bounded replay protection).
  - **Article Counters & Reactions**: atomic SQLite `UPSERT` (`inc`/`desc`, dynamic custom reaction columns).
  - **Users & Auth**: atomic first-user `administrator` registration, email verification (`/api/verification`), password reset (`/api/user/password`), HS256 JWT (`/api/token`), RFC 6238 TOTP 2FA (`/api/token/2fa`), OAuth (`/api/oauth` with strict open-redirect protection), public top commenters leaderboard, drop-in password hash compatibility with **bcrypt (`$2a$/$2b$/$2y$`)**, **phpass (`$P$/$H$`)**, and **`$waline$` PBKDF2-SHA256** (with automatic login upgrade to bcrypt).
  - **Database Admin**: `/api/db` export, import, update, clear — 100% schema-compatible with official `waline.sqlite` (`wl_Comment`, `wl_Counter`, `wl_Users`).
  - **Markdown & XSS Security**: `md4c` GFM + spoiler/sub/sup/emoji + strict HTML escaping, safe URL allowlist, `rel="ugc nofollow noreferrer noopener"`, lazy images, and bounded LRU render cache.
  - **Built-in Extras**: native `ip2region` XDB v2/v3 binary reader (~512 KiB vector index), zero-regex User-Agent parser, 14-language Waline i18n, `SECURE_DOMAINS`, `FORBIDDEN_WORDS`, `IPQPS`, Turnstile/reCAPTCHA, Akismet, Webhooks, Resend, native SMTP/SMTPS, Discord, Telegram, Lark (HMAC), ServerChan, PushPlus, Qmsg, WeCom, plus `/` demo page and `/ui/` admin dashboard.

## Build (Windows, clang-cl / MSVC + vcpkg)

```powershell
# 1. Install dependencies (in ../xaline-deps)
cd ../xaline-deps
vcpkg install --triplet=x64-windows

# 2. Configure & Build (from VS2022 x64 Developer Prompt)
cd ../xaline
cmake --preset clang-cl-release
cmake --build --preset clang-cl-release

# 3. Run Unit & E2E Tests
ctest --test-dir build/clang-cl-release --output-on-failure

# 4. Run HTTP Benchmark & RSS Memory Report
.\build\clang-cl-release\bin\bench_server.exe
```

## Run

Copy `.env.example` to `.env`, set `JWT_TOKEN`, and start:

```powershell
.\build\clang-cl-release\bin\xaline.exe --host 0.0.0.0 --port 8360 --db .\waline.sqlite
```
