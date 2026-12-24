# xaline Guide & Deployment Reference

High-performance, ultra-low-footprint **C++20** rewrite of the [Waline](https://waline.js.org) comment server, targeting protocol compatibility with **Waline `@waline/vercel@1.45.0` / `@waline/core@0.2.0` / `@waline/api@1.3.0` / `@waline/client@3.18.0`**.

Designed to run effortlessly even on minimal low-end VPS instances (e.g. 1 vCPU / 128 MB RAM).

## Quick Deploy on Ubuntu (amd64, Ubuntu 24.04 LTS / 26.04 LTS)

### Option A: `.deb` Package (Recommended — includes `systemd` service)

```bash
# 1. Install package (auto-creates 'xaline' user, /var/lib/xaline, /etc/xaline/xaline.env, and random JWT_TOKEN)
sudo apt-get update
sudo apt-get install -y ./xaline_0.1.0_amd64.deb

# 2. Edit configuration (set SITE_NAME, SITE_URL, SERVER_URL, optional SMTP/notifications)
sudo nano /etc/xaline/xaline.env

# 3. Enable and start service
sudo systemctl enable --now xaline
sudo systemctl status xaline
```

Verify locally:
```bash
curl http://127.0.0.1:8360/api/article?path=/
```

Visit `/ui/register` (via your reverse proxy or exposed port) to register the **first user**, who automatically becomes the `administrator`.

### Option B: Portable `.tar.gz` Archive (No root required)

```bash
tar -xzf xaline-0.1.0-ubuntu-amd64.tar.gz
cd xaline-0.1.0-ubuntu-amd64
cp xaline.env .env
# Edit .env (set JWT_TOKEN, HOST, PORT, SQLITE_PATH)
./xaline --env .env
```

### Nginx Reverse Proxy Example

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
    }
}
```

## Build from Source

### Linux (GCC / Clang — Ubuntu / Debian)

```bash
sudo apt-get update && sudo apt-get install -y g++ cmake ninja-build pkg-config libssl-dev libsqlite3-dev libyyjson-dev libmimalloc-dev
cmake --preset linux-gcc-release
cmake --build --preset linux-gcc-release
ctest --test-dir build/linux-gcc-release --output-on-failure
```

To build release Ubuntu `amd64` packages (`.deb` + `.tar.gz` in `dist/`):
```bash
bash packaging/ubuntu/build_ubuntu_amd64.sh
```

### Windows (clang-cl / MSVC + vcpkg)

```powershell
cd ../xaline-deps
vcpkg install --triplet=x64-windows
cd ../xaline
cmake --preset clang-cl-release
cmake --build --preset clang-cl-release
ctest --test-dir build/clang-cl-release --output-on-failure
```

## Low-End VPS Tuning

`xaline` automatically detects Linux cgroup v2/v1 CPU and memory quotas (`cpu.max`, `cpuset.cpus`, `memory.max`) and scales workers, SQLite readers, page cache, and bounded read cache automatically. You can override any knob via environment variables (see `.env.example`):

- `XALINE_THREADS`: Worker thread count (auto: `1` on 1 vCPU, `2` on 2 vCPU, `4` on 4+ vCPU)
- `XALINE_DB_READERS`: SQLite WAL read pool size (auto: `1` on 1 vCPU)
- `XALINE_SQLITE_CACHE_KB`: SQLite page cache per connection in KiB (auto: `1024` on <=128 MiB RAM)
- `XALINE_READ_CACHE_KB`: Strongly-consistent bounded public GET cache in KiB (auto: `256` on <=128 MiB RAM, `0` disables)
- `XALINE_MD_CACHE`: Bounded LRU Markdown render cache entries (auto: `128` on <=128 MiB RAM)
- `XALINE_MAX_CONNS`: Maximum concurrent TCP connections (default: `2048`)

## Security & Privacy Options

- `XALINE_JWT_TTL`: Session JWT lifetime in seconds (default: `2592000` / 30 days; `0` disables expiry). Password changes automatically revoke previously issued session tokens.
- `XALINE_AUTH_RATE_LIMIT`: Built-in brute-force rate limiter on login, registration, password reset, and 2FA endpoints (default: `true`).
- `XALINE_QQ_AVATAR_FROM_MAIL`: Whether to derive `q1.qlogo.cn` avatar URLs from private `@qq.com` email addresses (default: `false` to prevent leaking commenters' QQ numbers; uses Libravatar MD5 instead).
