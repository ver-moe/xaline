---
description: Project conventions, build/test workflows, invariants, and maintenance rules for xaline
---

# xaline Agent Playbook

## 1. Ownership & Non-Negotiable Rules
- **Full AI ownership**: Architecture, feature work, bug fixes, tests, commits, CI/CD, and packaging are maintained end-to-end by the agent.
- **Do NOT touch `README.md`**: Reserved for the user. Put deployment/user docs in `docs/GUIDE.md` and engineering notes in `docs/ARCHITECTURE.md`.
- **`v0.1.0` is formally released & frozen**: Tag `v0.1.0` (`451c7cd`) is published on GitHub (`ver-moe/xaline`) with 6 release assets (`amd64`/`arm64` `.deb` & `.tar.gz`, Windows `x64` `.zip`, `SHA256SUMS.txt`). **Never force-update `v0.1.0`.** All future changes target the next version (remember to bump `project(xaline VERSION ...)` in `CMakeLists.txt` and `version-semver` in `packaging/windows/vcpkg.json` when cutting the next release).
- **Core product goals**: Ultra-high performance, ultra-low memory/disk footprint (must run effortlessly on 1 vCPU / 32–128 MiB RAM / slow-SSD VPS), zero compiler warnings across Linux GCC + Windows MSVC + Windows `clang-cl`, and full protocol compatibility with **Waline `@waline/vercel@1.45.0` / `@waline/core@0.2.0` / `@waline/api@1.3.0` / `@waline/client@3.18.0`**.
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
```

- **GitHub Actions**:
  - `.github/workflows/ci.yml`: Runs on `push`/`pull_request` to `master`/`main` across `ubuntu-24.04` (`amd64`), `ubuntu-24.04-arm` (`arm64`), and `windows-latest` (`x64` MSVC).
  - `.github/workflows/release.yml`: Triggers **only on `release: types: [published]`** (creating/publishing a GitHub Release in UI), builds all 3 platforms, generates unified `SHA256SUMS.txt`, and uploads all 6 assets via `gh release upload --repo "$GH_REPO" --clobber`.

## 4. Critical Engineering Invariants (Never Regress)
1. **Always `drainStmt()` on SQLite `RETURNING`**: Every `INSERT/UPDATE ... RETURNING *` MUST step to `SQLITE_DONE` via `drainStmt(sg.stmt)` before reset; otherwise `sqlite3_wal_hook` / `wal_autocheckpoint` never triggers and the WAL grows unbounded.
2. **Cache generation discipline**: Bump `mCommentGen` / `mCounterGen` **only on writes** (after `COMMIT`), never on reads (`getUserBy*` etc.). `PublicReadCache` caches anonymous public `GET` only when pre- and post-read generations match.
3. **Low-end VPS performance design**: Preserve Linux cgroup v2/v1 CPU/RAM auto-tuning (`Config.cpp`), single-core inline pure-read fast path (`isFastInlineReadRoute` — disk writes always offload to worker), async coroutine Group Commit (`handleArticlePostAsync`, `handleCommentPostAsync`), `SQLITE_OPEN_NOMUTEX`, `PRAGMA mmap_size=0`, `wal_autocheckpoint=256`, and idle memory reclamation (`mi_collect(true)` + `sqlite3_db_release_memory()`).
4. **Waline DB migration (`/api/db`) safety**:
   - `wl_Counter.url` uses `ON CONFLICT("url") DO UPDATE` additive merge when unique index exists (handles duplicate URLs in official Waline exports).
   - `importRowJson` / `updateRowJson` map columns case-insensitively with deduplication, ignore non-OAuth metadata (`ACL`, `mailMd5`, `emailVerified`, `username`, etc.), skip JSON `null` on `NOT NULL` columns, and unwrap LeanCloud `{"__type":"Date","iso":...}`.
   - `GET /api/user?email=` (empty email for OAuth-only users) returns `200` empty data.
5. **User profile email change & `owner=mine` consistency**:
   - `SqliteStore::updateUser` atomically syncs `wl_Comment` (`mail`/`nick`/`link`) for `CAST(user_id AS TEXT) = id` AND (for active accounts with non-empty old email) unlinked/orphaned non-`waiting`/non-`spam` comments matching `LOWER(TRIM(mail))`.
   - `listCommentsForAdmin` (`owner=mine`) matches `CAST(user_id AS TEXT) = ?` OR unlinked/orphaned case-insensitive email (never leaks other registered users' comments or anonymous comments to an OAuth-only admin with empty email).
   - Logged-in `POST /api/comment` stores canonical `ctx.user` `email`/`displayName`/`url` into `wl_Comment`.
   - `wl_Users.email` lookups & uniqueness checks are case-insensitive (`LOWER("email") = LOWER(?)` with expression index).
6. **CI/Packaging pitfalls already solved**:
   - `ubuntu-24.04` / `ubuntu-24.04-arm` lack `libyyjson-dev` in apt -> CI builds `yyjson 0.12.0` statically (`-DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON`).
   - `packaging/ubuntu/build_ubuntu.sh` resolves shared runtime libs (`libmimalloc.so.*`, `libyyjson.so.*`) via `ldd` and bundles them under `/usr/lib/xaline` (`.deb`) and `lib/` (`.tar.gz`) matching `INSTALL_RPATH "$ORIGIN/../lib/xaline:$ORIGIN/lib"`.
   - `windows-latest` uses Visual Studio's bundled `ninja.exe` (via `$env:VSINSTALLDIR`) and bundled git-less `vcpkg`, which **requires** `"builtin-baseline"` in `packaging/windows/vcpkg.json`.

## 5. Deeper Documentation
- Read `docs/ARCHITECTURE.md` for full module map, concurrency/storage architecture, verified low-end VPS benchmark baselines, and the 59-case regression test catalog.
- Read `docs/GUIDE.md` for end-user installation, Nginx proxy, and environment tuning docs.
