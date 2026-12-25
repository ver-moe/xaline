#!/bin/sh
# xaline Universal Linux Installer, Upgrader & Uninstaller (POSIX sh)
#
# Usage:
#   Install (default 100% static musl binary, works on any Linux distro):
#     curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/ver-moe/xaline/master/scripts/install.sh | sudo sh
#   Install preview / specific version / mirror / UDS / Ubuntu .deb:
#     curl -fsSL .../install.sh | sudo sh -s -- --pre
#     curl -fsSL .../install.sh | sudo sh -s -- --version v0.2.0-preview.2 --uds
#     curl -fsSL .../install.sh | sudo sh -s -- --deb
#     curl -fsSL .../install.sh | sudo sh -s -- --mirror https://gh-proxy.example.com
#   Upgrade (preserves /etc/xaline/xaline.env & /var/lib/xaline/waline.sqlite; or simply run `sudo xaline upgrade`):
#     curl -fsSL .../install.sh | sudo sh -s -- --upgrade
#   Uninstall (preserves config & SQLite database by default!):
#     curl -fsSL .../install.sh | sudo sh -s -- --uninstall
#   Complete purge (permanently deletes config, database & xaline user):
#     curl -fsSL .../install.sh | sudo sh -s -- --uninstall --purge --yes

set -eu

# ---------------------------------------------------------------------------
# Hardened execution environment (immune to untrusted PATH / umask)
# ---------------------------------------------------------------------------
PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
export PATH
umask 022

# Fixed FHS paths (never user-controllable to prevent path traversal / destructive rm)
REPO_OWNER='ver-moe'
REPO_NAME='xaline'
API_BASE="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}"
DL_BASE="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download"

BIN_PATH='/usr/local/bin/xaline'
BIN_BAK_PATH='/usr/local/bin/xaline.bak'
BIN_NEW_PATH='/usr/local/bin/xaline.new'
DEB_BIN_PATH='/usr/bin/xaline'
CONFIG_DIR='/etc/xaline'
CONFIG_FILE='/etc/xaline/xaline.env'
DATA_DIR='/var/lib/xaline'
RUNTIME_DIR='/run/xaline'
SYSTEMD_UNIT='/etc/systemd/system/xaline.service'
OPENRC_INIT='/etc/init.d/xaline'
SVC_USER='xaline'
SVC_GROUP='xaline'

TMP_DIR=''

# ---------------------------------------------------------------------------
# Logging & Cleanup
# ---------------------------------------------------------------------------
log_info() {
    printf '[INFO ] %s\n' "$1"
}

log_warn() {
    printf '[WARN ] %s\n' "$1" >&2
}

log_err() {
    printf '[ERROR] %s\n' "$1" >&2
}

die() {
    log_err "$1"
    exit 1
}

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR"
    fi
}

trap cleanup EXIT INT TERM HUP

# ---------------------------------------------------------------------------
# Strict Input Validation (zero injection / path traversal)
# ---------------------------------------------------------------------------
validate_semver() {
    # Strict SemVer 2.0 tag: optional leading v/V, major.minor.patch, optional -prerelease
    case "$1" in
        ''|*[!0-9A-Za-z._-]*|*..*|.*|*.|-*|*-)
            return 1
            ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^[vV]?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$'
}

validate_port() {
    case "$1" in
        ''|*[!0-9]*)
            return 1
            ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

validate_https_mirror() {
    case "$1" in
        https://*)
            ;;
        *)
            return 1
            ;;
    esac
    # Reject whitespace, quotes, control chars, shell metacharacters, or userinfo (@)
    case "$1" in
        *[[:space:]]*|*\'*|*\"*|*\`*|*\$*|*\;*|*\|*|*\&*|*\<*|*\>*|*\\*|*\(*|*\)*|*\{*|*\}*|*@*)
            return 1
            ;;
    esac
    printf '%s\n' "$1" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
}

validate_unix_socket_path() {
    case "$1" in
        /*)
            ;;
        *)
            return 1
            ;;
    esac
    case "$1" in
        *[!A-Za-z0-9/_.-]*|*/../*|*/..|*/./*|*/.)
            return 1
            ;;
    esac
    # Only allow under /run/xaline or /tmp/xaline-* to match systemd hardening & Landlock
    case "$1" in
        /run/xaline/*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

# ---------------------------------------------------------------------------
# Platform & Tooling Helpers
# ---------------------------------------------------------------------------
require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        die "This script must be run as root (try: sudo sh ...)."
    fi
}

detect_arch() {
    uname_m="$(uname -m)"
    case "$uname_m" in
        x86_64|amd64)
            printf '%s\n' 'amd64'
            ;;
        aarch64|arm64)
            printf '%s\n' 'arm64'
            ;;
        *)
            die "Unsupported CPU architecture: ${uname_m} (supported: amd64, arm64)."
            ;;
    esac
}

detect_init_system() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        printf '%s\n' 'systemd'
    elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
        printf '%s\n' 'openrc'
    else
        printf '%s\n' 'none'
    fi
}

is_dpkg_installed() {
    # shellcheck disable=SC2016
    command -v dpkg-query >/dev/null 2>&1 && \
        dpkg-query -W -f='${Status}\n' xaline 2>/dev/null | grep -q 'install ok installed'
}

http_download() {
    url="$1"
    out_file="$2"
    case "$url" in
        https://*)
            ;;
        *)
            die "Refused non-HTTPS download URL: ${url}"
            ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 --proto-redir '=https' \
            --connect-timeout 15 --max-time 180 \
            -fsSL -A 'xaline-installer/1.0' -o "$out_file" -- "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget --https-only --secure-protocol=TLSv1_2 \
            --timeout=30 --tries=2 \
            -U 'xaline-installer/1.0' -qO "$out_file" -- "$url"
    else
        die "Neither 'curl' nor 'wget' is available; please install curl first."
    fi
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$file" | awk '{ print tolower($1) }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -- "$file" | awk '{ print tolower($1) }'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r -- "$file" | awk '{ print tolower($1) }'
    else
        die "No SHA-256 tool found (need sha256sum, shasum, or openssl)."
    fi
}

verify_sha256_against_sums() {
    target_file="$1"
    expected_name="$2"
    sums_file="$3"

    expected_hash="$(
        awk -v name="$expected_name" '
            NF >= 2 {
                f = $2
                sub(/^\*/, "", f)
                sub(/^\.\//, "", f)
                if (f == name) {
                    print tolower($1)
                    exit
                }
            }
        ' "$sums_file"
    )"

    if [ -z "$expected_hash" ]; then
        die "SHA256SUMS.txt does not contain an entry for '${expected_name}'."
    fi
    if ! printf '%s\n' "$expected_hash" | grep -Eq '^[0-9a-f]{64}$'; then
        die "Malformed SHA-256 entry in SHA256SUMS.txt for '${expected_name}'."
    fi

    actual_hash="$(compute_sha256 "$target_file")"
    if [ "$actual_hash" != "$expected_hash" ]; then
        die "SECURITY ERROR: SHA-256 mismatch for '${expected_name}' (expected ${expected_hash}, got ${actual_hash})."
    fi
    log_info "SHA-256 verified (${expected_name}): ${actual_hash}"
}

verify_tar_archive_safe() {
    archive="$1"
    expected_member="$2"
    entries_file="${TMP_DIR}/tar-entries.txt"
    tar -tzf "$archive" > "$entries_file"

    found_member=0
    while IFS= read -r entry; do
        case "$entry" in
            /*|*\\*|..|../*|*/../*|*/..)
                die "SECURITY ERROR: Unsafe path detected in archive (Tar Slip blocked): ${entry}"
                ;;
        esac
        clean_entry="${entry#./}"
        if [ "$clean_entry" = "$expected_member" ]; then
            found_member=1
        fi
    done < "$entries_file"

    if [ "$found_member" -ne 1 ]; then
        die "SECURITY ERROR: Expected binary member '${expected_member}' missing from archive."
    fi
}

resolve_release_tag() {
    include_pre="$1"
    requested_ver="$2"

    if [ -n "$requested_ver" ]; then
        ver_clean="${requested_ver#[vV]}"
        printf 'v%s\n' "$ver_clean"
        return 0
    fi

    meta_file="${TMP_DIR}/release-meta.json"
    if [ "$include_pre" -eq 1 ]; then
        http_download "${API_BASE}/releases?per_page=15" "$meta_file"
        # Extract the first non-draft tag_name using pure POSIX awk (no GNU sed \n extensions, zero eval)
        tag="$(
            awk '
                BEGIN { buf = "" }
                { buf = buf " " $0 }
                END {
                    n = split(buf, parts, /"tag_name"[[:space:]]*:[[:space:]]*"/)
                    for (i = 2; i <= n; i++) {
                        chunk = parts[i]
                        q = index(chunk, "\"")
                        if (q <= 1) continue
                        candidate = substr(chunk, 1, q - 1)
                        # Check draft flag within this release block
                        if (chunk ~ /"draft"[[:space:]]*:[[:space:]]*true/) continue
                        print candidate
                        exit
                    }
                }
            ' "$meta_file"
        )"
    else
        http_download "${API_BASE}/releases/latest" "$meta_file"
        tag="$(
            awk '
                BEGIN { buf = "" }
                { buf = buf " " $0 }
                END {
                    n = split(buf, parts, /"tag_name"[[:space:]]*:[[:space:]]*"/)
                    if (n >= 2) {
                        q = index(parts[2], "\"")
                        if (q > 1) print substr(parts[2], 1, q - 1)
                    }
                }
            ' "$meta_file"
        )"
    fi

    if [ -z "$tag" ] || ! validate_semver "$tag"; then
        die "Could not resolve a valid SemVer release tag from GitHub (try --pre if only preview releases exist, or --version v0.2.0-preview.2)."
    fi
    printf '%s\n' "$tag"
}

apply_mirror() {
    url="$1"
    mirror="$2"
    if [ -z "$mirror" ]; then
        printf '%s\n' "$url"
        return 0
    fi
    mirror_trimmed="${mirror%/}"
    printf '%s/%s\n' "$mirror_trimmed" "$url"
}

generate_random_hex64() {
    if [ -r /dev/urandom ]; then
        if command -v od >/dev/null 2>&1; then
            token="$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n\r\t')"
            if printf '%s\n' "$token" | grep -Eq '^[0-9a-f]{64}$'; then
                printf '%s\n' "$token"
                return 0
            fi
        fi
        if command -v openssl >/dev/null 2>&1; then
            token="$(openssl rand -hex 32 2>/dev/null | tr -d '\n\r')"
            if printf '%s\n' "$token" | grep -Eq '^[0-9a-f]{64}$'; then
                printf '%s\n' "$token"
                return 0
            fi
        fi
    fi
    die "Unable to generate cryptographically secure JWT_TOKEN from /dev/urandom."
}

ensure_service_user_and_dirs() {
    if ! getent group "$SVC_GROUP" >/dev/null 2>&1; then
        if command -v addgroup >/dev/null 2>&1; then
            addgroup --system "$SVC_GROUP" >/dev/null 2>&1 || addgroup -S "$SVC_GROUP"
        elif command -v groupadd >/dev/null 2>&1; then
            groupadd --system "$SVC_GROUP"
        else
            die "Cannot create system group '${SVC_GROUP}' (neither addgroup nor groupadd found)."
        fi
    fi

    if ! getent passwd "$SVC_USER" >/dev/null 2>&1; then
        nologin_shell='/usr/sbin/nologin'
        [ -x "$nologin_shell" ] || nologin_shell='/sbin/nologin'
        [ -x "$nologin_shell" ] || nologin_shell='/bin/false'
        if command -v useradd >/dev/null 2>&1; then
            useradd --system --gid "$SVC_GROUP" --home-dir "$DATA_DIR" \
                --no-create-home --shell "$nologin_shell" "$SVC_USER"
        elif command -v adduser >/dev/null 2>&1; then
            adduser -S -D -H -h "$DATA_DIR" -s "$nologin_shell" -G "$SVC_GROUP" "$SVC_USER"
        else
            die "Cannot create system user '${SVC_USER}' (neither useradd nor adduser found)."
        fi
    fi

    install -d -o root -g "$SVC_GROUP" -m 0750 "$CONFIG_DIR"
    install -d -o "$SVC_USER" -g "$SVC_GROUP" -m 0750 "$DATA_DIR"
}

write_default_env_if_missing() {
    port="$1"
    unix_sock="$2"

    if [ -e "$CONFIG_FILE" ]; then
        if [ -L "$CONFIG_FILE" ]; then
            die "SECURITY ERROR: ${CONFIG_FILE} is a symlink; refusing to modify."
        fi
        log_info "Preserving existing configuration: ${CONFIG_FILE}"
        return 0
    fi

    jwt_secret="$(generate_random_hex64)"
    tmp_env="${CONFIG_FILE}.tmp.$$"
    # Stage under umask 077 + atomic rename so JWT_TOKEN is NEVER world-readable (zero TOCTOU window)
    (
        umask 077
        cat > "$tmp_env" <<EOF
# xaline configuration (${CONFIG_FILE})
# After editing, reload with: sudo systemctl restart xaline

HOST=127.0.0.1
PORT=${port}
TRUST_PROXY=true
LOG_LEVEL=info

SQLITE_PATH=${DATA_DIR}/waline.sqlite
SQLITE_PREFIX=wl_

# Auto-generated cryptographically secure JWT secret
JWT_TOKEN=${jwt_secret}
SITE_NAME=My Blog
SITE_URL=https://blog.example.com
SERVER_URL=https://comments.example.com

# Multi-service VPS eco defaults (~6.5 MiB idle RSS, 0-Hz tickless sleep, Landlock sandbox)
XALINE_PROFILE=eco
XALINE_IO_ENGINE=auto
XALINE_GZIP=true
XALINE_SANDBOX=true
IPQPS=60
LIKE_INC_MAX=1
EOF
        if [ -n "$unix_sock" ]; then
            printf '\nUNIX_SOCKET=%s\nUNIX_SOCKET_MODE=0660\n' "$unix_sock" >> "$tmp_env"
        fi
    )
    chown "root:${SVC_GROUP}" "$tmp_env"
    chmod 0640 "$tmp_env"
    mv -f "$tmp_env" "$CONFIG_FILE"
    log_info "Created ${CONFIG_FILE} (mode 0640, random 256-bit JWT_TOKEN generated)."
}

install_service_unit() {
    init_sys="$1"
    exec_bin="$2"

    if [ "$init_sys" = 'systemd' ]; then
        tmp_unit="${SYSTEMD_UNIT}.tmp.$$"
        cat > "$tmp_unit" <<EOF
[Unit]
Description=xaline - Ultra-fast C++20 Waline Comment Server
Documentation=https://github.com/ver-moe/xaline
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SVC_USER}
Group=${SVC_GROUP}
WorkingDirectory=${DATA_DIR}
RuntimeDirectory=xaline
RuntimeDirectoryMode=0755
EnvironmentFile=-${CONFIG_FILE}
ExecStart=${exec_bin} --env ${CONFIG_FILE}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

# Hardening (multi-service VPS friendly)
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF
        chmod 0644 "$tmp_unit"
        mv -f "$tmp_unit" "$SYSTEMD_UNIT"
        systemctl daemon-reload
        systemctl enable xaline.service >/dev/null 2>&1 || true
    elif [ "$init_sys" = 'openrc' ]; then
        tmp_rc="${OPENRC_INIT}.tmp.$$"
        cat > "$tmp_rc" <<EOF
#!/sbin/openrc-run

name="xaline"
description="xaline - Ultra-fast C++20 Waline Comment Server"
command="${exec_bin}"
command_args="--env ${CONFIG_FILE}"
command_user="${SVC_USER}:${SVC_GROUP}"
command_background="yes"
pidfile="/run/xaline/xaline.pid"
directory="${DATA_DIR}"

depend() {
    need net
}

start_pre() {
    checkpath --directory --owner ${SVC_USER}:${SVC_GROUP} --mode 0755 /run/xaline
}
EOF
        chmod 0755 "$tmp_rc"
        mv -f "$tmp_rc" "$OPENRC_INIT"
        rc-update add xaline default >/dev/null 2>&1 || true
    fi
}

read_env_value() {
    key="$1"
    [ -f "$CONFIG_FILE" ] || return 0
    awk -F= -v k="$key" '
        /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
        {
            lhs = $1
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", lhs)
            if (lhs == k) {
                val = substr($0, index($0, "=") + 1)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                gsub(/^["'\'']|["'\'']$/, "", val)
                print val
            }
        }
    ' "$CONFIG_FILE" | tail -n 1
}

probe_healthz() {
    uds_path="$(read_env_value UNIX_SOCKET)"
    cfg_port="$(read_env_value PORT)"
    cfg_host="$(read_env_value HOST)"
    [ -n "$cfg_port" ] || cfg_port='8360'
    case "$cfg_host" in
        ''|'0.0.0.0'|'*') cfg_host='127.0.0.1' ;;
    esac

    if [ -n "$uds_path" ]; then
        if command -v curl >/dev/null 2>&1; then
            curl --unix-socket "$uds_path" -fsS --max-time 2 'http://localhost/healthz' 2>/dev/null | grep -q '"ok":true'
            return $?
        fi
        [ -S "$uds_path" ]
        return $?
    fi

    if command -v curl >/dev/null 2>&1; then
        curl -fsS --max-time 2 "http://${cfg_host}:${cfg_port}/healthz" 2>/dev/null | grep -q '"ok":true'
        return $?
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- --timeout=2 "http://${cfg_host}:${cfg_port}/healthz" 2>/dev/null | grep -q '"ok":true'
        return $?
    fi
    return 0
}

restart_and_verify_service() {
    init_sys="$1"
    is_upgrade="$2"

    if [ "$init_sys" = 'systemd' ]; then
        systemctl restart xaline.service || return 1
        i=0
        while [ "$i" -lt 10 ]; do
            sleep 1
            if systemctl is-active --quiet xaline.service && probe_healthz; then
                log_info "xaline.service is active and passed /healthz check."
                return 0
            fi
            i=$((i + 1))
        done
        return 1
    elif [ "$init_sys" = 'openrc' ]; then
        rc-service xaline restart || return 1
        i=0
        while [ "$i" -lt 10 ]; do
            sleep 1
            if rc-service xaline status >/dev/null 2>&1 && probe_healthz; then
                log_info "OpenRC xaline service is running and passed /healthz check."
                return 0
            fi
            i=$((i + 1))
        done
        return 1
    else
        [ "$is_upgrade" -eq 0 ] && log_warn "No systemd/OpenRC detected; start manually with: ${BIN_PATH} --env ${CONFIG_FILE}"
        return 0
    fi
}

# ---------------------------------------------------------------------------
# Uninstall Flow (preserves config & SQLite database unless --purge is given!)
# ---------------------------------------------------------------------------
do_uninstall() {
    purge="$1"
    assume_yes="$2"
    init_sys="$(detect_init_system)"

    if [ "$purge" -eq 1 ]; then
        if [ "$assume_yes" -ne 1 ]; then
            if [ ! -t 0 ]; then
                die "Refusing to --purge non-interactively without --yes (protects ${DATA_DIR}/waline.sqlite from accidental deletion)."
            fi
            printf 'WARNING: --purge will PERMANENTLY delete %s, %s, and user %s!\n' "$CONFIG_DIR" "$DATA_DIR" "$SVC_USER"
            printf "Type 'DELETE' to confirm: "
            IFS= read -r answer || answer=''
            if [ "$answer" != 'DELETE' ]; then
                die "Purge aborted by user."
            fi
        fi
    fi

    log_info "Stopping and disabling xaline service..."
    if [ "$init_sys" = 'systemd' ]; then
        systemctl stop xaline.service 2>/dev/null || true
        systemctl disable xaline.service 2>/dev/null || true
        if [ -f "$SYSTEMD_UNIT" ]; then
            rm -f -- "$SYSTEMD_UNIT"
        fi
        systemctl daemon-reload 2>/dev/null || true
    elif [ "$init_sys" = 'openrc' ]; then
        rc-service xaline stop 2>/dev/null || true
        rc-update del xaline default 2>/dev/null || true
        if [ -f "$OPENRC_INIT" ]; then
            rm -f -- "$OPENRC_INIT"
        fi
    fi

    if is_dpkg_installed; then
        if [ "$purge" -eq 1 ]; then
            log_info "Purging dpkg package xaline..."
            dpkg --purge xaline || true
        else
            log_info "Removing dpkg package xaline (preserving config & data)..."
            dpkg -r xaline || true
        fi
    fi

    rm -f -- "$BIN_PATH" "$BIN_BAK_PATH" "$BIN_NEW_PATH"

    if [ "$purge" -eq 1 ]; then
        log_info "Purging ${CONFIG_DIR}, ${DATA_DIR}, ${RUNTIME_DIR}, and system user ${SVC_USER}..."
        rm -rf -- "$CONFIG_DIR" "$DATA_DIR" "$RUNTIME_DIR"
        if getent passwd "$SVC_USER" >/dev/null 2>&1; then
            if command -v userdel >/dev/null 2>&1; then
                userdel "$SVC_USER" 2>/dev/null || true
            elif command -v deluser >/dev/null 2>&1; then
                deluser "$SVC_USER" 2>/dev/null || true
            fi
        fi
        if getent group "$SVC_GROUP" >/dev/null 2>&1; then
            if command -v groupdel >/dev/null 2>&1; then
                groupdel "$SVC_GROUP" 2>/dev/null || true
            elif command -v delgroup >/dev/null 2>&1; then
                delgroup "$SVC_GROUP" 2>/dev/null || true
            fi
        fi
        log_info "xaline has been completely uninstalled and purged."
    else
        log_info "xaline binary and service removed."
        log_info "Config preserved at: ${CONFIG_DIR}"
        log_info "Database preserved at: ${DATA_DIR}"
        log_info "To permanently delete config & database later, re-run with: --uninstall --purge --yes"
    fi
}

# ---------------------------------------------------------------------------
# Install / Upgrade Flow
# ---------------------------------------------------------------------------
do_install_or_upgrade() {
    use_deb="$1"
    include_pre="$2"
    req_version="$3"
    mirror="$4"
    port="$5"
    unix_sock="$6"
    no_start="$7"

    arch="$(detect_arch)"
    init_sys="$(detect_init_system)"

    if [ "$use_deb" -eq 0 ] && is_dpkg_installed; then
        die "xaline is currently installed via dpkg (${DEB_BIN_PATH}). Upgrade with '--deb' (or 'sudo xaline upgrade'), or remove the .deb first via 'sudo dpkg -r xaline' before switching to the static musl binary."
    fi
    if [ "$use_deb" -eq 1 ] && ! command -v dpkg >/dev/null 2>&1; then
        die "--deb requested, but 'dpkg' is not installed on this system."
    fi

    TMP_DIR="$(mktemp -d /tmp/xaline-install.XXXXXX)"
    chmod 0700 "$TMP_DIR"

    tag="$(resolve_release_tag "$include_pre" "$req_version")"
    ver="${tag#[vV]}"
    mode_label='musl-static'
    if [ "$use_deb" -eq 1 ]; then
        mode_label='deb'
    fi
    log_info "Target release: ${tag} (arch=${arch}, mode=${mode_label})"

    sums_file="${TMP_DIR}/SHA256SUMS.txt"
    sums_url="$(apply_mirror "${DL_BASE}/${tag}/SHA256SUMS.txt" "$mirror")"
    log_info "Downloading SHA256SUMS.txt..."
    http_download "$sums_url" "$sums_file"

    if [ "$use_deb" -eq 1 ]; then
        asset_name="xaline_${ver}_${arch}.deb"
        deb_file="${TMP_DIR}/${asset_name}"
        asset_url="$(apply_mirror "${DL_BASE}/${tag}/${asset_name}" "$mirror")"
        log_info "Downloading ${asset_name}..."
        http_download "$asset_url" "$deb_file"
        verify_sha256_against_sums "$deb_file" "$asset_name" "$sums_file"

        log_info "Installing ${asset_name} via dpkg..."
        dpkg -i "$deb_file"
        if [ "$no_start" -eq 0 ] && [ "$init_sys" = 'systemd' ]; then
            systemctl enable --now xaline.service >/dev/null 2>&1 || true
            restart_and_verify_service "$init_sys" 1 || log_warn "Service started; check logs with: journalctl -u xaline -n 30"
        fi
        log_info "Done! Future upgrades only need: sudo xaline upgrade"
        return 0
    fi

    # Default: 100% static musl single binary (zero libc/OpenSSL/SQLite dependency mismatch!)
    asset_dir="xaline-${ver}-linux-${arch}-musl"
    asset_name="${asset_dir}.tar.gz"
    expected_member="${asset_dir}/xaline"
    archive_file="${TMP_DIR}/${asset_name}"
    asset_url="$(apply_mirror "${DL_BASE}/${tag}/${asset_name}" "$mirror")"
    log_info "Downloading ${asset_name}..."
    http_download "$asset_url" "$archive_file"
    verify_sha256_against_sums "$archive_file" "$asset_name" "$sums_file"
    verify_tar_archive_safe "$archive_file" "$expected_member"

    extract_dir="${TMP_DIR}/extract"
    mkdir -p "$extract_dir"
    chmod 0700 "$extract_dir"
    # Extract ONLY the verified binary member (zero stray files written from archive)
    tar -xzf "$archive_file" -C "$extract_dir" -- "$expected_member"

    expected_bin="${extract_dir}/${expected_member}"
    if [ ! -d "${extract_dir}/${asset_dir}" ] || [ -L "${extract_dir}/${asset_dir}" ] || \
       [ ! -f "$expected_bin" ] || [ -L "$expected_bin" ]; then
        die "SECURITY ERROR: Expected regular binary '${expected_bin}' not found in archive."
    fi

    if [ -L "$BIN_PATH" ] || [ -L "$BIN_NEW_PATH" ] || [ -L "$BIN_BAK_PATH" ]; then
        die "SECURITY ERROR: Refusing to overwrite symlink at ${BIN_PATH} / .new / .bak."
    fi

    chmod 0755 "$expected_bin"
    log_info "Running smoke test on downloaded binary..."
    "$expected_bin" --version

    ensure_service_user_and_dirs
    write_default_env_if_missing "$port" "$unix_sock"

    is_upgrade=0
    if [ -f "$BIN_PATH" ] && [ ! -L "$BIN_PATH" ]; then
        is_upgrade=1
        install -m 0755 -o root -g root "$BIN_PATH" "$BIN_BAK_PATH"
    fi

    install -m 0755 -o root -g root "$expected_bin" "$BIN_NEW_PATH"
    mv -f "$BIN_NEW_PATH" "$BIN_PATH"
    log_info "Installed ${BIN_PATH} (${tag})."

    install_service_unit "$init_sys" "$BIN_PATH"

    if [ "$no_start" -eq 0 ]; then
        if ! restart_and_verify_service "$init_sys" "$is_upgrade"; then
            if [ "$is_upgrade" -eq 1 ] && [ -f "$BIN_BAK_PATH" ]; then
                log_err "New version failed /healthz check; rolling back to ${BIN_BAK_PATH}..."
                install -m 0755 -o root -g root "$BIN_BAK_PATH" "$BIN_NEW_PATH"
                mv -f "$BIN_NEW_PATH" "$BIN_PATH"
                restart_and_verify_service "$init_sys" 0 || true
                die "Upgrade failed health check and was rolled back safely."
            fi
            die "xaline service failed to pass /healthz check (inspect: journalctl -u xaline -n 30)."
        fi
    fi

    printf '\n============================================================\n'
    printf 'xaline %s installed successfully!\n' "$tag"
    printf '  Binary  : %s\n' "$BIN_PATH"
    printf '  Config  : %s\n' "$CONFIG_FILE"
    printf '  Data    : %s/waline.sqlite\n' "$DATA_DIR"
    printf '  Upgrade : sudo xaline upgrade\n'
    printf '  Rollback: sudo xaline rollback\n'
    printf '  Diagnose: sudo xaline doctor\n'
    printf '============================================================\n'
}

print_help() {
    cat <<'EOF'
xaline Universal Linux Installer / Upgrader / Uninstaller

Usage:
  sudo sh install.sh [options]

Options:
  --pre                   Allow installing/upgrading to pre-release (preview) versions
  --version <tag>         Install a specific SemVer release (e.g. v0.2.0-preview.2)
  --deb                   Install Ubuntu/Debian .deb package instead of static musl binary
  --mirror <https://...>  HTTPS mirror prefix for GitHub downloads (or env GITHUB_PROXY)
  --port <1-65535>        Initial listen port when creating xaline.env (default: 8360)
  --uds                   Enable UNIX domain socket (/run/xaline/xaline.sock) on first install
  --unix-socket <path>    Custom UNIX socket under /run/xaline/ on first install
  --upgrade               Upgrade existing installation (preserves config & database)
  --no-start              Install files without starting/restarting the service
  --uninstall             Uninstall xaline (preserves /etc/xaline & /var/lib/xaline)
  --purge                 With --uninstall: permanently delete config, database & user
  -y, --yes               Skip interactive confirmation for --uninstall --purge
  -h, --help              Show this help message
EOF
}

main() {
    mode='install'
    use_deb=0
    include_pre=0
    req_version="${XALINE_VERSION:-}"
    mirror="${GITHUB_PROXY:-}"
    port='8360'
    unix_sock=''
    no_start=0
    purge=0
    assume_yes=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --pre)
                include_pre=1
                ;;
            --deb)
                use_deb=1
                ;;
            --upgrade)
                mode='install'
                ;;
            --uninstall)
                mode='uninstall'
                ;;
            --purge)
                purge=1
                ;;
            -y|--yes)
                assume_yes=1
                ;;
            --no-start)
                no_start=1
                ;;
            --uds)
                unix_sock="${RUNTIME_DIR}/xaline.sock"
                ;;
            --unix-socket)
                [ "$#" -ge 2 ] || die "--unix-socket requires a path argument."
                shift
                unix_sock="$1"
                ;;
            --version)
                [ "$#" -ge 2 ] || die "--version requires a SemVer argument."
                shift
                req_version="$1"
                ;;
            --mirror)
                [ "$#" -ge 2 ] || die "--mirror requires an https:// URL argument."
                shift
                mirror="$1"
                ;;
            --port)
                [ "$#" -ge 2 ] || die "--port requires a port number."
                shift
                port="$1"
                ;;
            -h|--help)
                print_help
                exit 0
                ;;
            *)
                die "Unknown option: $1 (run with --help)"
                ;;
        esac
        shift
    done

    if [ "$purge" -eq 1 ] && [ "$mode" != 'uninstall' ]; then
        die "--purge can only be used together with --uninstall."
    fi
    if [ -n "$req_version" ] && ! validate_semver "$req_version"; then
        die "Invalid --version '${req_version}' (must be valid SemVer like v0.2.0 or v0.2.0-preview.2)."
    fi
    if ! validate_port "$port"; then
        die "Invalid --port '${port}' (must be 1..65535)."
    fi
    if [ -n "$mirror" ] && ! validate_https_mirror "$mirror"; then
        die "Invalid --mirror '${mirror}' (must be a clean https:// URL)."
    fi
    if [ -n "$unix_sock" ] && ! validate_unix_socket_path "$unix_sock"; then
        die "Invalid --unix-socket '${unix_sock}' (must be a clean path under /run/xaline/)."
    fi

    require_root

    if [ "$mode" = 'uninstall' ]; then
        do_uninstall "$purge" "$assume_yes"
    else
        do_install_or_upgrade "$use_deb" "$include_pre" "$req_version" "$mirror" "$port" "$unix_sock" "$no_start"
    fi
}

main "$@"
