---
description: Project conventions, build/test workflows, invariants, and maintenance rules for xaline
---

# xaline Agent Playbook

## 1. Ownership & Non-Negotiable Rules
- **Full AI ownership**: Architecture, feature work, bug fixes, tests, commits, CI/CD, and packaging are maintained end-to-end by the agent.
- **GPG-sign all git commits**: Every future commit MUST be GPG-signed (`commit.gpgsign=true`, `user.signingkey=8E4E97F0A4870AD4` configured in local `.git/config`; verify via `git log --show-signature -n 2`).
- **Do NOT touch `README.md`**: Reserved for the user. Put deployment/user docs in `docs/GUIDE.md` and engineering notes in `docs/ARCHITECTURE.md`.
- **`v0.1.0` is formally released & frozen**: Tag `v0.1.0` (`451c7cd`) is published on GitHub (`ver-moe/xaline`) with 6 release assets (`amd64`/`arm64` `.deb` & `.tar.gz`, Windows `x64` `.zip`, `SHA256SUMS.txt`). **Never force-update `v0.1.0`.** All future changes target the next version (remember to bump `project(xaline VERSION ...)` in `CMakeLists.txt` and `version-semver` in `packaging/windows/vcpkg.json` when cutting the next release).
- **Core product goals**: Ultra-high performance, ultra-low memory/disk footprint (must run effortlessly on 1 vCPU / 32–128 MiB RAM / cramped multi-service VPS), zero compiler warnings across Linux GCC + Alpine `musl` static + Windows MSVC + Windows `clang-cl`, and full protocol compatibility with **Waline `@waline/vercel@1.45.0` / `@waline/core@0.2.0` / `@waline/api@1.3.0` / `@waline/client@3.18.0`**.
- **Do not kill user's local server**: Before building `build/clang-cl-release` on Windows, check `Get-Process xaline`; if `build/clang-cl-release/bin/xaline.exe` is running, build only the 5 test targets on `clang-cl-release` and do full builds on `msvc-release` + Linux.

## 2. Workspace & Local Toolchain Map
- **Repository**: `d:\documents\code\C-C++cmake\xaline` (remote `origin`: `git@valloside:ver-moe/xaline.git`, public repo `ver-moe/xaline`, default branch `master`).
- **Local Windows vcpkg deps**: `d:\documents\code\C-C++cmake\xaline-deps` (uses `..\vcpkg`, triplet `x64-windows`). Keep `CMakePresets.json` compatible with `../xaline-deps`.
- **Official Waline reference repo**: `D:\documents\code\WEB\waline` (`packages/core`, `packages/server`, `packages/admin`, `packages/client`, `assets/`). Always cross-check protocol/UI behavior here before implementing fixes.
- **Host shell**: Windows PowerShell 5.1 (no `&&`/`||`; use `;` or `cmd /c`). When piping here-strings into WSL bash/python, strip UTF-8 BOM + CRLF (`sed '1s/^\xef\xbb\xbf//; s/\r$//'`).
- **WSL2 Linux**: Ubuntu 26.04 LTS, GCC 15.2, CMake 4.2, Ninja, `dpkg-deb` at `/mnt/d/documents/code/C-C++cmake/xaline`.
- **Submodules**: `external/md4c` and `external/picohttpparser` (both public GitHub repos; CI must use `submodules: recursive`).

## 3. Build, Test & Release Commands
Run all 3 toolchains with **0 warnings** and **5/5 CTest** passing (`test_crypto`, `test_markdown`, `test_sqlite`, `test_http_e2e`, `test_waline_issues`) before every commit; add an E2E regression test in `test/test_waline_issues.cpp` for every bug fix.

```powershell
# Linux (WSL) portable build + 5/5 CTest + Ubuntu amd64 .deb/.tar.gz
wsl bash -lc "cd /mnt/d/documents/code/C-C++cmake/xaline && bash packaging/ubuntu/build_ubuntu_amd64.sh 0.1.0"

# Windows MSVC full build + 5/5 CTest
cmd /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cmake --build build\msvc-release -j && ctest --test-dir build\msvc-release --output-on-failure'

# Windows clang-cl test targets + 5/5 CTest (safe even when xaline.exe is running)
cmd /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cmake --build build\clang-cl-release --target test_sqlite test_crypto test_markdown test_http_e2e test_waline_issues -j && ctest --test-dir build\clang-cl-release --output-on-failure'

# Linux (WSL) Sanitizer verification (ASan+UBSan+LSan & TSan)
wsl bash -lc "cd /mnt/d/documents/code/C-C++cmake/xaline && cmake --preset linux-asan-ubsan && cmake --build --preset linux-asan-ubsan -j 4 && ctest --preset linux-asan-ubsan"
wsl bash -lc "cd /mnt/d/documents/code/C-C++cmake/xaline && cmake --preset linux-tsan && cmake --build --preset linux-tsan -j 4 && ctest --preset linux-tsan"
```

- **GitHub Actions**:
  - `.github/workflows/ci.yml`: Runs on `push`/`pull_request` to `master`/`main` across `ubuntu-24.04` (`amd64`, `-Werror`), `ubuntu-24.04-arm` (`arm64`, `-Werror`), `linux-sanitizers` (ASan+UBSan+LSan & TSan), Alpine `3.21` static `musl` (`amd64`/`arm64`) + `FROM scratch` Docker verification, and `windows-latest` (`x64` MSVC `/WX`).
  - `.github/workflows/release.yml`: Triggers **only on `release: types: [published]`** (creating/publishing a GitHub Release in UI), builds Ubuntu `amd64`/`arm64`, static `musl` `amd64`/`arm64`, and Windows `x64`, generates unified `SHA256SUMS.txt` and SPDX 2.3 SBOM (`xaline-<ver>.spdx.json`), and uploads all 9 assets via `gh release upload --repo "$GH_REPO" --clobber`.

## 4. Critical Engineering Invariants (Never Regress)
1. **Always `drainStmt()` on SQLite `RETURNING`**: Every `INSERT/UPDATE ... RETURNING *` MUST step to `SQLITE_DONE` via `drainStmt(sg.stmt)` before reset; otherwise `sqlite3_wal_hook` / `wal_autocheckpoint` never triggers and the WAL grows unbounded.
2. **Cache generation discipline**: Bump `mCommentGen` / `mCounterGen` **only on writes** (after `COMMIT`), never on reads (`getUserBy*` etc.). `PublicReadCache` caches anonymous public `GET` only when pre- and post-read generations match.
3. **Low-end multi-service VPS & zero-alloc hot-path performance design**:
   - Preserve `XALINE_PROFILE=eco|auto|max` (default `eco` for multi-service VPS: 1 worker, 1 reader, 512 KiB SQLite cache, 256 KiB pre-gzipped read cache), Linux cgroup v2/v1 scaling (`auto`), POSIX 512 KiB worker stacks (`ThreadPool.h`), 0-Hz tickless idle sleep (`kInfiniteTimeout` + one-shot intrusive `IoTimerNode` reclaim in `WalineService`), single-core inline pure-read fast path (`isFastInlineReadRoute` — disk writes always offload to worker), async coroutine Group Commit, `SQLITE_CONFIG_MEMSTATUS=0`, `SQLITE_OPEN_NOMUTEX`, 16 KiB SQLite Lookaside (`SQLITE_DBCONFIG_LOOKASIDE`), `PRAGMA query_only=ON`, `PRAGMA mmap_size=0`, `wal_autocheckpoint=256`, `PRAGMA shrink_memory`, and `mi_collect(true)`/`malloc_trim(0)`.
   - **Never bind `LIMIT ?` in cached SQLite statements**: SQLite auto-reprepares any statement with a bound `LIMIT ?` parameter on every execution (`reprepare=100%`). Always validate `pageSize`/`count` (`1..100`) and emit `LIMIT <int> OFFSET ?`, using `SQLITE_PREPARE_PERSISTENT` and single-snapshot `listCommentThreadBundle`.
   - **Slim coro frames, pre-gzipped cache, `ETag`/`304`, `AF_UNIX`, `io_uring`, `Landlock`**: Keep `phr_header rawHeaders[100]` out of coroutine frames (`parseHttpHeadSync`), keep chunked decoding in a separate sub-coroutine (`readChunkedBody`), pool read/header-wire buffers (`waitReadable` releases read buffer on idle Linux keep-alive), keep demand-driven zero-dep pre-gzipped `PublicReadCache` (`src/waline/PublicReadCache.h`) + generation-bound `ETag`/`304` on I/O thread, preserve `AF_UNIX` listener + Linux UAPI `io_uring` (`IORING_SETUP_CQSIZE=1024`, overflow `pendingSqes`, `EBUSY` CQ reaping, automatic `epoll` fallback) + zero-cost `Landlock` self-sandbox **applied before `ThreadPool::start()`** + Release LTO (`--gc-sections` / `/OPT:REF,ICF`) + static `musl` / `FROM scratch` Docker build.
   - **CppCon safety & concurrency invariants**: Use monotonic `steady_clock` for all rate limits, timeouts, idle reclaim, and OAuth TTL; keep `<regex>` Pimpl-isolated inside `Security.cpp` and compiled only for explicit `/.../` rules (off I/O thread); drain `HttpServer` (`mConnScope`) & `ThreadPool` via `ShutdownGuard` strictly before `~WalineService()`; keep `SetFileCompletionNotificationModes` checked on Windows IOCP; check every SQLite `BEGIN IMMEDIATE`/`COMMIT`/write step and use `int64_t` `safePageOffset`; keep `src/db/` modular (`SqliteStore`, `SqliteCommentRepo`, `SqliteCounterRepo`, `SqliteUserRepo`, `SqliteMigration`).
4. **Waline DB migration (`/api/db`) safety**:
   - `wl_Counter.url` uses `ON CONFLICT("url") DO UPDATE` additive merge when unique index exists (handles duplicate URLs in official Waline exports).
   - `importRowJson` / `updateRowJson` map columns case-insensitively with deduplication, ignore non-OAuth metadata (`ACL`, `mailMd5`, `emailVerified`, `username`, etc.), skip JSON `null` on `NOT NULL` columns, and unwrap LeanCloud `{"__type":"Date","iso":...}`.
   - `GET /api/user?email=` (empty email for OAuth-only users) returns `200` empty data.
5. **Account, comment & privacy security invariants**:
   - **Account security**: `?state=<jwt>` auth is restricted to `/oauth` only; JWTs carry `exp` (`XALINE_JWT_TTL`) + `pv` (password-version HMAC so password changes revoke old tokens); password-reset links use 1-hour single-use `purpose="reset"` tokens; `banned`/`verify:*` accounts are excluded on session/OAuth/password-reset; brute-force `AuthRateLimiter` (`429`) + single-use `TotpReplayGuard` + constant-time `dummyVerifyPassword`; guests cannot self-assign `label` or set unverified `2fa`; admins cannot self-demote or assign non-whitelisted `type`.
   - **Comment integrity & anti-impersonation**: Logged-in `POST /api/comment` unconditionally binds canonical `ctx.user` `email`/`displayName`/`url`; anonymous `mail` matching `AUTHOR_EMAIL` or an active registered account is forced to `waiting`; `updateUser` syncs `wl_Comment` by `user_id` for all users and unlinked legacy email **only for `administrator` accounts** (prevents two-step guest email-swap hijack); non-admins cannot set numeric `like` (`403`), cannot edit `spam` comments (`403`), and edits re-apply forbidden words / Akismet / `audit`; `pid`/`rid` validated non-zero & same-page & visible; `DELETE /api/comment/0` rejected; public `POST /api/article` restricted to `time`/`reaction0..31` or existing columns; `DISALLOW_IP_LIST` enforced on likes & counters; HTTP smuggling (`TE`+`CL`, conflicting `CL`) rejected with `400`.
   - **Privacy**: Private `@qq.com` email does NOT leak plaintext QQ number in avatar URLs by default (`XALINE_QQ_AVATAR_FROM_MAIL=false`); raw 2FA secrets never returned in user JSON (`"2fa": true` for self only); `verify:<token>:<exp>` sanitized to `"verify"` (admin) / `"guest"` (public); `orig` restricted to admin or comment author; `Cache-Control: no-store` on sensitive endpoints; SMTP TLS verifies peer cert + hostname.
   - `listCommentsForAdmin` (`owner=mine`) matches `CAST(user_id AS TEXT) = ?` OR unlinked/orphaned approved case-insensitive email; `wl_Users.email` lookups & uniqueness checks are case-insensitive (`LOWER("email") = LOWER(?)`).
6. **CI/Packaging pitfalls already solved**:
   - `ubuntu-24.04` / `ubuntu-24.04-arm` lack `libyyjson-dev` in apt -> CI builds `yyjson 0.12.0` statically (`-DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON`) pinned to verified commit `7871d321ff4cd8068c1f777c97975dc2fb640ab3`.
   - `packaging/ubuntu/build_ubuntu.sh` resolves shared runtime libs (`libmimalloc.so.*`, `libyyjson.so.*`) via `ldd` and bundles them under `/usr/lib/xaline` (`.deb`) and `lib/` (`.tar.gz`) matching `INSTALL_RPATH "$ORIGIN/../lib/xaline:$ORIGIN/lib"`.
   - `windows-latest` uses Visual Studio's bundled `ninja.exe` (via `$env:VSINSTALLDIR`) and bundled git-less `vcpkg`, which **requires** `"builtin-baseline"` in `packaging/windows/vcpkg.json`.

## 5. Deeper Documentation
- Read `docs/ARCHITECTURE.md` for full module map, concurrency/storage architecture, verified perf/benchmark baselines, and the 77-case regression & security test catalog.
- Read `docs/GUIDE.md` for end-user installation, Nginx proxy, security knobs, and environment tuning docs.
