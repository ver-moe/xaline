#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
VERSION="${1:-0.2.0}"
VERSION="${VERSION#[vV]}"
ARCH="${2:-$(dpkg --print-architecture)}"
BUILD_DIR="$ROOT_DIR/build/ubuntu-${ARCH}-release"
DIST_DIR="$ROOT_DIR/dist"
STAGE_BASE="$(mktemp -d /tmp/xaline-pkg-XXXXXX)"
trap 'rm -rf "$STAGE_BASE"' EXIT

echo "=== [1/5] Configuring & building xaline v${VERSION} (Ubuntu ${ARCH}, portable Linux) ==="
cmake -S "$ROOT_DIR" -B "$BUILD_DIR" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER=gcc \
    -DCMAKE_CXX_COMPILER=g++ \
    -DXALINE_PORTABLE_LINUX=ON \
    -DXALINE_VERSION_STRING="${VERSION}"
cmake --build "$BUILD_DIR"

echo "=== [2/5] Running full CTest suite (5/5) ==="
ctest --test-dir "$BUILD_DIR" --output-on-failure

BIN_SRC="$BUILD_DIR/bin/xaline"
BIN_STRIPPED="$STAGE_BASE/xaline"
cp "$BIN_SRC" "$BIN_STRIPPED"
strip --strip-unneeded "$BIN_STRIPPED"
chmod 0755 "$BIN_STRIPPED"

echo "=== [3/5] Verifying ELF dependencies, RPATH, and GLIBC max symbol ==="
"$BIN_STRIPPED" --version
readelf -d "$BIN_STRIPPED" | grep -E '(NEEDED|RUNPATH|RPATH)' || true
MAX_GLIBC="$(objdump -T "$BIN_STRIPPED" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -n 1 || true)"
GLIBC_MIN="${MAX_GLIBC#GLIBC_}"
echo "Max GLIBC symbol required by xaline: ${MAX_GLIBC:-unknown}"

# Locate private bundled runtime libs (libmimalloc.so.* and libyyjson.so.*) if linked dynamically
resolve_lib_path() {
    local soname="$1"
    [ -z "$soname" ] && return 0
    ldd "$BIN_STRIPPED" | awk -v lib="$soname" '$1 == lib && $2 == "=>" && $3 != "not" { print $3; exit }'
}

MIMALLOC_SONAME="$(readelf -d "$BIN_STRIPPED" | sed -n 's/.*Shared library: \[\(libmimalloc\.so[^]]*\)\].*/\1/p' | head -n 1)"
YYJSON_SONAME="$(readelf -d "$BIN_STRIPPED" | sed -n 's/.*Shared library: \[\(libyyjson\.so[^]]*\)\].*/\1/p' | head -n 1)"
MIMALLOC_PATH="$(resolve_lib_path "$MIMALLOC_SONAME")"
YYJSON_PATH="$(resolve_lib_path "$YYJSON_SONAME")"

if [ -n "$MIMALLOC_SONAME" ] && [ -z "$MIMALLOC_PATH" ]; then
    echo "ERROR: Could not resolve runtime path for $MIMALLOC_SONAME" >&2
    exit 1
fi
if [ -n "$YYJSON_SONAME" ] && [ -z "$YYJSON_PATH" ]; then
    echo "ERROR: Could not resolve runtime path for $YYJSON_SONAME" >&2
    exit 1
fi

mkdir -p "$DIST_DIR"

# -----------------------------------------------------------------------------
# Package 1: Debian / Ubuntu .deb package (xaline_<ver>_<arch>.deb)
# -----------------------------------------------------------------------------
echo "=== [4/5] Assembling Ubuntu ${ARCH} .deb package ==="
DEB_ROOT="$STAGE_BASE/deb"
mkdir -p \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/usr/bin" \
    "$DEB_ROOT/usr/lib/xaline" \
    "$DEB_ROOT/etc/xaline" \
    "$DEB_ROOT/lib/systemd/system" \
    "$DEB_ROOT/usr/share/doc/xaline"

install -m 0755 "$BIN_STRIPPED" "$DEB_ROOT/usr/bin/xaline"
if [ -n "$MIMALLOC_SONAME" ] && [ -e "$MIMALLOC_PATH" ]; then
    cp -L "$MIMALLOC_PATH" "$DEB_ROOT/usr/lib/xaline/$MIMALLOC_SONAME"
    chmod 0644 "$DEB_ROOT/usr/lib/xaline/$MIMALLOC_SONAME"
fi
if [ -n "$YYJSON_SONAME" ] && [ -e "$YYJSON_PATH" ]; then
    cp -L "$YYJSON_PATH" "$DEB_ROOT/usr/lib/xaline/$YYJSON_SONAME"
    chmod 0644 "$DEB_ROOT/usr/lib/xaline/$YYJSON_SONAME"
fi

tr -d '\r' < "$SCRIPT_DIR/xaline.env" > "$DEB_ROOT/etc/xaline/xaline.env"
chmod 0640 "$DEB_ROOT/etc/xaline/xaline.env"

tr -d '\r' < "$SCRIPT_DIR/xaline.service" > "$DEB_ROOT/lib/systemd/system/xaline.service"
chmod 0644 "$DEB_ROOT/lib/systemd/system/xaline.service"

tr -d '\r' < "$ROOT_DIR/docs/GUIDE.md" > "$DEB_ROOT/usr/share/doc/xaline/GUIDE.md"
tr -d '\r' < "$ROOT_DIR/.env.example" > "$DEB_ROOT/usr/share/doc/xaline/env.example"
chmod 0644 "$DEB_ROOT/usr/share/doc/xaline/GUIDE.md" "$DEB_ROOT/usr/share/doc/xaline/env.example"

INSTALLED_SIZE_KB="$(du -sk "$DEB_ROOT" | awk '{print $1}')"

# Convert SemVer pre-release hyphen (0.2.0-preview.1) to Debian tilde (0.2.0~preview.1 < 0.2.0) for clean apt/dpkg upgrades
DEB_VERSION="${VERSION/-/\~}"

cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: xaline
Version: ${DEB_VERSION}
Section: web
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE_KB}
Depends: libc6 (>= ${GLIBC_MIN:-2.38}), libssl3t64 | libssl3, libsqlite3-0 (>= 3.35.0)
Maintainer: xaline <xaline@local>
Description: Ultra-fast, ultra-low-footprint C++20 Waline comment server
 Native C++20 rewrite of the Waline comment server (protocol v1.45.0),
 built on epoll coroutines, SQLite WAL with adaptive Group Commit,
 cgroup v2 CPU/RAM auto-tuning, and mimalloc. Designed to run smoothly
 on minimal low-end VPS instances (1 vCPU / 32-128 MiB RAM).
EOF

cat > "$DEB_ROOT/DEBIAN/conffiles" <<EOF
/etc/xaline/xaline.env
EOF

cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
    if ! getent group xaline >/dev/null 2>&1; then
        addgroup --system xaline >/dev/null 2>&1 || groupadd --system xaline
    fi
    if ! getent passwd xaline >/dev/null 2>&1; then
        adduser --system --ingroup xaline --home /var/lib/xaline --no-create-home \
            --shell /usr/sbin/nologin xaline >/dev/null 2>&1 || \
            useradd --system --gid xaline --home-dir /var/lib/xaline --no-create-home \
            --shell /usr/sbin/nologin xaline
    fi

    install -d -o xaline -g xaline -m 0750 /var/lib/xaline
    if [ -f /etc/xaline/xaline.env ]; then
        if grep -q '^JWT_TOKEN=CHANGE_ME_ON_FIRST_INSTALL$' /etc/xaline/xaline.env; then
            RAND_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
            sed -i "s/^JWT_TOKEN=CHANGE_ME_ON_FIRST_INSTALL$/JWT_TOKEN=${RAND_SECRET}/" /etc/xaline/xaline.env
        fi
        chown root:xaline /etc/xaline/xaline.env
        chmod 0640 /etc/xaline/xaline.env
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
        if systemctl is-active --quiet xaline.service 2>/dev/null; then
            systemctl restart xaline.service || true
        fi
    fi

    echo "xaline installed. Edit /etc/xaline/xaline.env, then run:"
    echo "  sudo systemctl enable --now xaline"
fi
exit 0
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/postinst"

cat > "$DEB_ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop xaline.service 2>/dev/null || true
        systemctl disable xaline.service 2>/dev/null || true
    fi
fi
exit 0
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/prerm"

cat > "$DEB_ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
    rm -rf /etc/xaline /var/lib/xaline
fi
exit 0
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/postrm"

DEB_OUT="$DIST_DIR/xaline_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_OUT"

# -----------------------------------------------------------------------------
# Package 2: Portable Ubuntu tarball (xaline-<ver>-ubuntu-<arch>.tar.gz)
# -----------------------------------------------------------------------------
echo "=== [5/5] Assembling portable Ubuntu ${ARCH} .tar.gz archive ==="
TAR_NAME="xaline-${VERSION}-ubuntu-${ARCH}"
TAR_ROOT="$STAGE_BASE/$TAR_NAME"
mkdir -p "$TAR_ROOT/lib"

install -m 0755 "$BIN_STRIPPED" "$TAR_ROOT/xaline"
if [ -n "$MIMALLOC_SONAME" ] && [ -e "$MIMALLOC_PATH" ]; then
    cp -L "$MIMALLOC_PATH" "$TAR_ROOT/lib/$MIMALLOC_SONAME"
    chmod 0644 "$TAR_ROOT/lib/$MIMALLOC_SONAME"
fi
if [ -n "$YYJSON_SONAME" ] && [ -e "$YYJSON_PATH" ]; then
    cp -L "$YYJSON_PATH" "$TAR_ROOT/lib/$YYJSON_SONAME"
    chmod 0644 "$TAR_ROOT/lib/$YYJSON_SONAME"
fi
tr -d '\r' < "$SCRIPT_DIR/xaline.env" | sed 's|^SQLITE_PATH=/var/lib/xaline/waline.sqlite$|SQLITE_PATH=./waline.sqlite|' > "$TAR_ROOT/xaline.env"
tr -d '\r' < "$SCRIPT_DIR/xaline.service" > "$TAR_ROOT/xaline.service"
tr -d '\r' < "$ROOT_DIR/.env.example" > "$TAR_ROOT/.env.example"
tr -d '\r' < "$ROOT_DIR/docs/GUIDE.md" > "$TAR_ROOT/GUIDE.md"

TAR_OUT="$DIST_DIR/${TAR_NAME}.tar.gz"
tar -C "$STAGE_BASE" --owner=0 --group=0 -czf "$TAR_OUT" "$TAR_NAME"

(cd "$DIST_DIR" && sha256sum "xaline_${VERSION}_${ARCH}.deb" "${TAR_NAME}.tar.gz" > SHA256SUMS.txt)

echo "=== Release artifacts created in $DIST_DIR ==="
ls -lh "$DIST_DIR"
cat "$DIST_DIR/SHA256SUMS.txt"
