#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"

XRAY_RS_BIN="${XRAY_RS_BIN:-$ROOT/target/release/xray-rs}"
XRAY_GO_BIN="${XRAY_GO_BIN:-$ROOT/.cache/xray-upstream/xray}"
DOCKER_IMAGE="${DOCKER_IMAGE:-}"

if [[ ! -x "$XRAY_RS_BIN" ]]; then
    echo "Missing executable xray-rs binary at $XRAY_RS_BIN" >&2
    echo "Build it first (e.g. cargo build --release -p xray-bin) or set XRAY_RS_BIN." >&2
    exit 1
fi

if [[ ! -x "$XRAY_GO_BIN" ]]; then
    echo "Missing executable Go xray binary at $XRAY_GO_BIN" >&2
    echo "Run scripts/fetch-upstream.sh first or set XRAY_GO_BIN." >&2
    exit 1
fi

XRAY_RS_BIN="$(readlink -f "$XRAY_RS_BIN")"
XRAY_GO_BIN="$(readlink -f "$XRAY_GO_BIN")"

mounts=(
    -v "$ROOT:/work:ro"
    -v "$XRAY_RS_BIN:/bin-rs/xray-rs:ro"
    -v "$XRAY_GO_BIN:/bin-go/xray:ro"
)

if [[ -d /nix/store ]]; then
    # NixOS hosts dynamically link xray-rs and CLI tools against /nix/store.
    mounts+=(-v /nix/store:/nix/store:ro)
    IMAGE="${DOCKER_IMAGE:-debian:bookworm-slim}"
    IP_BIN="$(readlink "$(command -v ip)" || command -v ip)"
    IPT_BIN="$(readlink "$(command -v iptables)" || command -v iptables)"
    IP6T_BIN="$(readlink "$(command -v ip6tables)" || command -v ip6tables)"
    PY_BIN="$(readlink -f "$(command -v python3)")"
    TOOL_BIN_DIR="$(dirname "$IP_BIN"):$(dirname "$IPT_BIN"):$(dirname "$IP6T_BIN"):$(dirname "$PY_BIN")"
    exec docker run --rm --privileged \
        --sysctl net.ipv6.conf.all.disable_ipv6=0 \
        --sysctl net.ipv6.conf.default.disable_ipv6=0 \
        "${mounts[@]}" \
        -e "XRAY_RS_BIN=/bin-rs/xray-rs" \
        -e "XRAY_GO_BIN=/bin-go/xray" \
        -e "IP_BIN=$IP_BIN" \
        -e "IPT_BIN=$IPT_BIN" \
        -e "IP6T_BIN=$IP6T_BIN" \
        -e "PATH=$TOOL_BIN_DIR:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        "$IMAGE" \
        "$PY_BIN" /work/scripts/privileged_tests.py "$@"
else
    IMAGE="${DOCKER_IMAGE:-alpine:3}"
    exec docker run --rm --privileged \
        --sysctl net.ipv6.conf.all.disable_ipv6=0 \
        --sysctl net.ipv6.conf.default.disable_ipv6=0 \
        "${mounts[@]}" \
        -e "XRAY_RS_BIN=/bin-rs/xray-rs" \
        -e "XRAY_GO_BIN=/bin-go/xray" \
        "$IMAGE" \
        sh -eu -c '
            if ! command -v ip >/dev/null 2>&1 || ! command -v iptables >/dev/null 2>&1 || ! command -v ip6tables >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
                apk add --no-cache iproute2 iptables ip6tables python3 >/dev/null
            fi
            exec python3 /work/scripts/privileged_tests.py "$@"
        ' -- "$@"
fi
