# xaline Guide & Deployment Reference

High-performance, ultra-low-footprint **C++20** rewrite of the [Waline](https://waline.js.org) comment server, targeting protocol compatibility with **Waline `@waline/vercel@1.45.0` / `@waline/core@0.2.0` / `@waline/api@1.3.0` / `@waline/client@3.18.0`**.

Designed for **cramped multi-service VPS hosts** (e.g., 1 vCPU / 32–512 MiB RAM running many co-located services): defaults to **`XALINE_PROFILE=eco`**, **0-Hz tickless idle sleep**, **pre-gzipped `ETag`/`304` zero-copy caching**, **UNIX Domain Socket** IPC, **Linux `io_uring`** (with automatic `epoll` fallback), and **zero-cost Landlock self-sandboxing**.

---

## Quick Deploy on Linux

### Option A: One-Line Universal Linux Install / Upgrade / Uninstall (Recommended)

Installs the **100% static `musl` single binary** by default (zero glibc/OpenSSL/SQLite mismatches; runs on Debian, Ubuntu, Alpine, CentOS/Rocky, Arch; **`6.55 MiB` idle RSS**), verifies `SHA256SUMS.txt`, creates an unprivileged `xaline` user + random 256-bit `JWT_TOKEN`, installs a hardened `systemd` (or Alpine OpenRC) unit, and probes `/healthz`:

```bash
# Install latest stable release
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ver-moe/xaline/master/scripts/install.sh | sudo sh

# Install preview release (e.g. v0.2.0-preview.2), optionally with UNIX Domain Socket or HTTPS mirror
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ver-moe/xaline/master/scripts/install.sh | sudo sh -s -- --pre --uds
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ver-moe/xaline/master/scripts/install.sh | sudo sh -s -- --mirror https://your-gh-proxy.example.com

# Prefer Ubuntu/Debian .deb package tracking?
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ver-moe/xaline/master/scripts/install.sh | sudo sh -s -- --deb
```

### Day-2 Lifecycle: Upgrade, Rollback, Diagnose, Backup & Uninstall

Once installed, **you never need to touch install scripts again for upgrades**:

```bash
# 1. One-command self-upgrade (verifies SHA-256, smoke-tests binary, swaps atomically, restarts & auto-rolls back on /healthz failure!)
sudo xaline upgrade              # Stable follows stable; preview builds follow newer previews & stable
sudo xaline upgrade --check      # Check for updates without modifying anything
sudo xaline upgrade --pre        # Opt into preview releases from stable
sudo xaline upgrade --mirror https://your-gh-proxy.example.com

# 2. Instant rollback to previous binary (.bak)
sudo xaline rollback

# 3. Built-in health, memory & config diagnostics (kernel io_uring/Landlock, JWT, SQLite quick_check + live cache/stmt budget, systemd/OpenRC, /healthz)
sudo xaline doctor

# 4. Atomic offline SQLite JSON backup & import (same ~4.5 ms single-transaction engine)
sudo xaline backup /tmp/waline-backup.json
sudo xaline import /tmp/waline-backup.json

# 5. Safe uninstall (removes binary & service, PRESERVES /etc/xaline & /var/lib/xaline/waline.sqlite!)
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ver-moe/xaline/master/scripts/install.sh | sudo sh -s -- --uninstall

# 6. Complete purge (permanently deletes config, SQLite database & xaline user — requires --yes when piped)
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ver-moe/xaline/master/scripts/install.sh | sudo sh -s -- --uninstall --purge --yes
```

### Option B: Manual Static `musl` Single Binary / Windows `.zip`

Zero glibc or shared-library dependencies (`statically linked`, runs on Debian 10+, Ubuntu 18.04–26.04, CentOS 7, Alpine, Arch, OpenWrt):

```bash
tar -xzf xaline-0.2.0-linux-amd64-musl.tar.gz
cd xaline-0.2.0-linux-amd64-musl
cp xaline.env .env
# Edit .env (set JWT_TOKEN, SITE_NAME, SITE_URL, SERVER_URL)
./xaline --env .env
```

On **Windows**, simply download and extract `xaline-<ver>-windows-x64.zip` from GitHub Releases and run `xaline.exe` (you can also run `xaline.exe doctor`, `xaline.exe upgrade --check`, `xaline.exe backup`, and `xaline.exe import`).

### Option C: Manual Ubuntu / Debian `.deb` Package (Includes Hardened `systemd` Unit)

```bash
# 1. Install package (auto-creates 'xaline' user, /var/lib/xaline, /etc/xaline/xaline.env, and random JWT_TOKEN)
sudo apt-get update
sudo apt-get install -y ./xaline_0.2.0_amd64.deb

# 2. Edit configuration (set SITE_NAME, SITE_URL, SERVER_URL, optional SMTP/notifications)
sudo nano /etc/xaline/xaline.env

# 3. Enable and start service
sudo systemctl enable --now xaline
sudo systemctl status xaline
```

Verify locally:
```bash
curl -s http://127.0.0.1:8360/healthz
curl -i -H "Accept-Encoding: gzip" --compressed http://127.0.0.1:8360/api/article?path=/
```

Visit `/ui/register` (via your reverse proxy or exposed port) to register the **first user**, who automatically becomes the `administrator`.

### Option D: Ultra-Micro `FROM scratch` Docker Container (`~8.5 MiB`, `6.55 MiB` idle RSS)

```bash
# Build minimal non-root FROM scratch container (static musl + LTO + CA certs)
docker build -f packaging/docker/Dockerfile -t xaline:latest .

# Run with persistent SQLite volume
docker run -d --name xaline --restart unless-stopped \
  -p 127.0.0.1:8360:8360 \
  -v xaline_data:/data \
  -e JWT_TOKEN="replace-with-random-64-hex-secret" \
  -e SITE_NAME="My Blog" \
  -e SITE_URL="https://blog.example.com" \
  -e SERVER_URL="https://comments.example.com" \
  xaline:latest
```

---

## Nginx Reverse Proxy Examples

### Co-located VPS via UNIX Domain Socket (Lowest Latency & Zero Port Overhead)

Set `UNIX_SOCKET=/run/xaline/xaline.sock` (or `--unix /run/xaline/xaline.sock`) and `UNIX_SOCKET_MODE=0660`, then proxy directly without TCP loopback/conntrack overhead:

```nginx
server {
    listen 443 ssl http2;
    server_name comments.example.com;

    location / {
        proxy_pass http://unix:/run/xaline/xaline.sock:;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $http_host;
        # Let xaline serve its pre-gzipped cache directly (zero Nginx gzip CPU!)
        gzip off;
    }
}
```

### Standard Localhost TCP Reverse Proxy

```nginx
server {
    listen 443 ssl http2;
    server_name comments.example.com;

    location / {
        proxy_pass http://127.0.0.1:8360;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $http_host;
        gzip off;
    }
}
```

---

## Build from Source

### Linux Dynamic / Portable (Ubuntu / Debian)

```bash
sudo apt-get update && sudo apt-get install -y g++ cmake ninja-build pkg-config libssl-dev libsqlite3-dev libyyjson-dev libmimalloc-dev
cmake --preset linux-gcc-release
cmake --build --preset linux-gcc-release
ctest --test-dir build/linux-gcc-release --output-on-failure
```

To build Ubuntu `.deb` + `.tar.gz` packages in `dist/`:
```bash
bash packaging/ubuntu/build_ubuntu_amd64.sh 0.2.0
```

To run the Linux sanitizer test suites (ASan + UBSan + LSan and TSan):
```bash
cmake --preset linux-asan-ubsan && cmake --build --preset linux-asan-ubsan && ctest --preset linux-asan-ubsan
cmake --preset linux-tsan && cmake --build --preset linux-tsan && ctest --preset linux-tsan
```

### Linux Fully Static `musl` Single Binary (Alpine)

```bash
docker run --rm -v "$PWD:/work" -w /work alpine:3.21 sh packaging/linux/build_musl_static.sh 0.2.0
```

### Windows (MSVC / `clang-cl` + vcpkg)

```powershell
cd ../xaline-deps
vcpkg install --triplet=x64-windows
cd ../xaline
cmake --preset msvc-release
cmake --build --preset msvc-release
ctest --test-dir build/msvc-release --output-on-failure
```

---

## Multi-Service VPS Tuning & Knobs

`xaline` defaults to **`XALINE_PROFILE=eco`** so co-located services on a small VPS always have abundant free RAM and zero idle CPU overhead:

- `XALINE_PROFILE`: `eco` (default, 1 worker / 1 reader / 512 KiB SQLite cache / 256 KiB pre-gzipped read cache / 96 MD cache / 1024 max conns) | `auto` (Linux cgroup v2/v1 CPU & RAM scaling) | `max` (dedicated multi-core hosts)
- `UNIX_SOCKET` / `HOST=unix:/path`: Listen on POSIX `AF_UNIX` stream socket (`UNIX_SOCKET_MODE=0660`)
- `XALINE_IO_ENGINE`: Linux event loop — `auto` (probes `io_uring` with automatic fallback to `epoll` on restricted LXC/OpenVZ/Docker kernels) | `io_uring` | `epoll`
- `XALINE_GZIP`: Built-in zero-dependency pre-gzipped `PublicReadCache` + `ETag`/`304 Not Modified` + dynamic gzip for RSS/DB exports (default: `true`)
- `XALINE_SANDBOX`: Zero-cost Linux `Landlock` + `PR_SET_NO_NEW_PRIVS` filesystem self-sandbox after startup (default: `true`; disable via `false` or `--no-sandbox`)
- Individual overrides (always take precedence over profile): `XALINE_THREADS`, `XALINE_DB_READERS`, `XALINE_SQLITE_CACHE_KB` (min `256`), `XALINE_READ_CACHE_KB`, `XALINE_MD_CACHE`, `XALINE_MAX_CONNS`.

## Security & Privacy Options

- `XALINE_JWT_TTL`: Session JWT lifetime in seconds (default: `2592000` / 30 days; `0` disables expiry). Password changes automatically revoke previously issued session tokens.
- `XALINE_AUTH_RATE_LIMIT`: Built-in brute-force rate limiter on login, registration, password reset, and 2FA endpoints (default: `true`).
- `XALINE_QQ_AVATAR_FROM_MAIL`: Whether to derive `q1.qlogo.cn` avatar URLs from private `@qq.com` email addresses (default: `false` to prevent leaking commenters' QQ numbers; uses Libravatar MD5 instead).
