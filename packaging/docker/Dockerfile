# syntax=docker/dockerfile:1
# Ultra-micro FROM scratch container for xaline (~8.5 MiB total image, ~3.7 MiB compressed, non-root, static musl + LTO)
# Build from repository root:
#   docker build -f packaging/docker/Dockerfile -t xaline:latest .

FROM alpine:3.21 AS builder

ARG YYJSON_VERSION=0.12.0
ARG YYJSON_COMMIT=7871d321ff4cd8068c1f777c97975dc2fb640ab3

RUN apk add --no-cache \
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

RUN git init /tmp/yyjson-src \
    && git -C /tmp/yyjson-src remote add origin https://github.com/ibireme/yyjson.git \
    && git -C /tmp/yyjson-src fetch --depth 1 origin "${YYJSON_COMMIT}" \
    && git -C /tmp/yyjson-src checkout --detach FETCH_HEAD \
    && test "$(git -C /tmp/yyjson-src rev-parse HEAD)" = "${YYJSON_COMMIT}" \
    && cmake -S /tmp/yyjson-src -B /tmp/yyjson-build -G Ninja \
         -DCMAKE_BUILD_TYPE=Release \
         -DBUILD_SHARED_LIBS=OFF \
         -DCMAKE_INSTALL_PREFIX=/usr/local \
    && cmake --build /tmp/yyjson-build \
    && cmake --install /tmp/yyjson-build \
    && rm -rf /tmp/yyjson-src /tmp/yyjson-build

WORKDIR /src
COPY . .

RUN cmake -S /src -B /src/build-musl -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DXALINE_STATIC_LINUX=ON \
        -DXALINE_ENABLE_LTO=ON \
    && cmake --build /src/build-musl \
    && ctest --test-dir /src/build-musl --output-on-failure \
    && strip --strip-all /src/build-musl/bin/xaline \
    && ! readelf -l /src/build-musl/bin/xaline | grep -q 'INTERP' \
    && mkdir -p /empty-data

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chmod=0755 /src/build-musl/bin/xaline /xaline
COPY --from=builder --chown=65532:65532 /empty-data /data

ENV HOST=0.0.0.0 \
    PORT=8360 \
    SQLITE_PATH=/data/waline.sqlite \
    XALINE_PROFILE=eco \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

EXPOSE 8360
VOLUME ["/data"]
USER 65532:65532

ENTRYPOINT ["/xaline"]
