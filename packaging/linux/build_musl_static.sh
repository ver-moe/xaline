#!/bin/sh
set -eu

# Build a 100% statically-linked Alpine musl single-binary release for xaline (amd64 / arm64).
# Zero glibc / shared-library dependencies; runs on any Linux kernel (Debian/Ubuntu/CentOS/Alpine/OpenWrt).
# Usage: sh packaging/linux/build_musl_static.sh [version] [arch]

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT_DIR="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)"
VERSION="${1:-0.2.0}"
VERSION="${VERSION#v}"
VERSION="${VERSION#V}"

UNAME_M="$(uname -m)"
DEFAULT_ARCH="$UNAME_M"
case "$UNAME_M" in
    x86_64)  DEFAULT_ARCH="amd64" ;;
    aarch64) DEFAULT_ARCH="arm64" ;;
esac
ARCH="${2:-$DEFAULT_ARCH}"
YYJSON_VERSION="${YYJSON_VERSION:-0.12.0}"
YYJSON_COMMIT="${YYJSON_COMMIT:-7871d321ff4cd8068c1f777c97975dc2fb640ab3}"
BUILD_DIR="$ROOT_DIR/build/musl-${ARCH}-release"
DIST_DIR="$ROOT_DIR/dist"
STAGE_BASE="$(mktemp -d /tmp/xaline-musl-pkg-XXXXXX)"
trap 'rm -rf "$STAGE_BASE"' EXIT

if command -v apk >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
    echo "=== [1/5] Installing Alpine musl static build dependencies ==="
    apk add --no-cache \
        build-base \
        cmake \
        ninja \
        pkgconf \
        git \
        binutils \
        ca-certificates \
        linux-headers \
        openssl-dev \
        openssl-libs-static \
        sqlite-dev \
        sqlite-static
fi

echo "=== [2/5] Preparing static yyjson ${YYJSON_VERSION} (${YYJSON_COMMIT}) ==="
YYJSON_PREFIX="${YYJSON_CACHE_DIR:-/tmp/yyjson-musl-install}"
if [ ! -f "$YYJSON_PREFIX/lib/libyyjson.a" ] && [ ! -f "$YYJSON_PREFIX/lib64/libyyjson.a" ]; then
    rm -rf /tmp/yyjson-src /tmp/yyjson-build
    git init /tmp/yyjson-src
    git -C /tmp/yyjson-src remote add origin https://github.com/ibireme/yyjson.git
    git -C /tmp/yyjson-src fetch --depth 1 origin "${YYJSON_COMMIT}"
    git -C /tmp/yyjson-src checkout --detach FETCH_HEAD
    test "$(git -C /tmp/yyjson-src rev-parse HEAD)" = "${YYJSON_COMMIT}"
    cmake -S /tmp/yyjson-src -B /tmp/yyjson-build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=OFF \
        -DCMAKE_INSTALL_PREFIX="$YYJSON_PREFIX"
    cmake --build /tmp/yyjson-build
    cmake --install /tmp/yyjson-build
    rm -rf /tmp/yyjson-src /tmp/yyjson-build
fi

echo "=== [3/5] Configuring & building static musl xaline v${VERSION} (${ARCH}, LTO=ON) ==="
cmake -S "$ROOT_DIR" -B "$BUILD_DIR" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$YYJSON_PREFIX" \
    -DXALINE_STATIC_LINUX=ON \
    -DXALINE_ENABLE_LTO=ON \
    -DXALINE_VERSION_STRING="${VERSION}"
cmake --build "$BUILD_DIR"

echo "=== [4/5] Running full CTest suite (5/5) ==="
ctest --test-dir "$BUILD_DIR" --output-on-failure

BIN_SRC="$BUILD_DIR/bin/xaline"
BIN_STRIPPED="$STAGE_BASE/xaline"
cp "$BIN_SRC" "$BIN_STRIPPED"
strip --strip-all "$BIN_STRIPPED"
chmod 0755 "$BIN_STRIPPED"

echo "=== [5/5] Verifying static ELF binary & assembling musl tarball ==="
"$BIN_STRIPPED" --version
ls -lh "$BIN_STRIPPED"
if readelf -l "$BIN_STRIPPED" | grep -q 'INTERP'; then
    echo "ERROR: Expected a fully static ELF binary, but PT_INTERP was found!" >&2
    readelf -d "$BIN_STRIPPED" || true
    exit 1
fi
echo "Verified: 100% statically linked ELF binary (zero dynamic shared library dependencies)."

mkdir -p "$DIST_DIR"
TAR_NAME="xaline-${VERSION}-linux-${ARCH}-musl"
TAR_ROOT="$STAGE_BASE/$TAR_NAME"
mkdir -p "$TAR_ROOT"

cp "$BIN_STRIPPED" "$TAR_ROOT/xaline"
chmod 0755 "$TAR_ROOT/xaline"
tr -d '\r' < "$ROOT_DIR/packaging/ubuntu/xaline.env" | \
    sed 's|^SQLITE_PATH=/var/lib/xaline/waline.sqlite$|SQLITE_PATH=./waline.sqlite|' > "$TAR_ROOT/xaline.env"
tr -d '\r' < "$ROOT_DIR/packaging/ubuntu/xaline.service" | \
    sed 's|^ExecStart=/usr/bin/xaline|ExecStart=/usr/local/bin/xaline|' > "$TAR_ROOT/xaline.service"
tr -d '\r' < "$ROOT_DIR/scripts/install.sh" > "$TAR_ROOT/install.sh"
chmod 0755 "$TAR_ROOT/install.sh"
tr -d '\r' < "$ROOT_DIR/.env.example" > "$TAR_ROOT/.env.example"
tr -d '\r' < "$ROOT_DIR/docs/GUIDE.md" > "$TAR_ROOT/GUIDE.md"

TAR_OUT="$DIST_DIR/${TAR_NAME}.tar.gz"
tar -C "$STAGE_BASE" --numeric-owner -czf "$TAR_OUT" "$TAR_NAME"
ls -lh "$TAR_OUT"
