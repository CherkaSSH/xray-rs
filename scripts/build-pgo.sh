#!/usr/bin/env bash
# Unified PGO build script for xray-rs across 3 optimization modes:
#
#   --mode low-mem   Smallest binary & RAM: opt-level="z" globally (release-tiny),
#                    current_thread Tokio runtime, 16 KiB relay buffers, 256-entry DNS cache,
#                    build-std + panic=immediate-abort + force-unwind-tables=no + lld --icf=safe.
#                    (On --router, also strips Debug fmt impls via -Z fmt-debug=none.)
#
#   --mode balanced  Middle ground: opt-level="z" with opt-level=3 hot crypto/TLS/WS/relay crates
#                    (release), multi-thread (auto current_thread on 1-core CPUs), 64 KiB buffers,
#                    build-std + panic=immediate-abort + force-unwind-tables=no + lld --icf=safe.
#
#   --mode fastest   Max throughput & lowest latency (host only; disallowed with --router):
#                    opt-level=3 globally (release-fast), -C target-cpu=native, multi-thread,
#                    64 KiB buffers, build-std + panic=immediate-abort + force-unwind-tables=no.
#
# Usage:
#   scripts/build-pgo.sh [--mode low-mem|balanced|fastest] [--router] [--target <triple>]
#                        [--portable] [--no-pgo] [--train <script>] [--out <path>]
set -euo pipefail

MODE="balanced"
IS_ROUTER=0
PORTABLE=0
TARGET=""
USE_PGO=1
TRAIN_SCRIPT="scripts/pgo-train.py"
OUT_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --router) IS_ROUTER=1; shift ;;
    --portable) PORTABLE=1; shift ;;
    --target) TARGET="$2"; shift 2 ;;
    --no-pgo) USE_PGO=0; shift ;;
    --train) TRAIN_SCRIPT="$2"; shift 2 ;;
    --out) OUT_PATH="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,22p' "$0"
      exit 0
      ;;
    *) echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$MODE" in
  low-mem|balanced|fastest) ;;
  *) echo "error: --mode must be one of: low-mem, balanced, fastest (got '$MODE')" >&2; exit 2 ;;
esac

if [[ "$IS_ROUTER" -eq 1 && "$MODE" == "fastest" ]]; then
  echo "error: --mode fastest is not supported for --router; use --mode low-mem or --mode balanced" >&2
  exit 2
fi

HOST_TRIPLE=$(rustc -vV | awk '/^host:/{print $2}')
BUILD_TARGET="${TARGET:-$HOST_TRIPLE}"
IS_CROSS=0
if [[ "$BUILD_TARGET" != "$HOST_TRIPLE" ]]; then
  IS_CROSS=1
  if [[ "$USE_PGO" -eq 1 ]]; then
    echo "note: cross-compiling for $BUILD_TARGET; disabling host PGO training (pass --no-pgo to silence)" >&2
    USE_PGO=0
  fi
fi

# Profile & Cargo feature selection
CARGO_FEATURES=()
CARGO_PROFILE="release"
TARGET_SUBDIR="release"

if [[ "$IS_ROUTER" -eq 1 ]]; then
  case "$MODE" in
    low-mem)
      CARGO_PROFILE="release-tiny"
      TARGET_SUBDIR="release-tiny"
      CARGO_FEATURES=(--no-default-features --features "router,low-mem")
      ;;
    balanced)
      CARGO_PROFILE="release"
      TARGET_SUBDIR="release"
      CARGO_FEATURES=(--no-default-features --features "router")
      ;;
  esac
else
  case "$MODE" in
    low-mem)
      CARGO_PROFILE="release-tiny"
      TARGET_SUBDIR="release-tiny"
      CARGO_FEATURES=(--features "low-mem")
      ;;
    balanced)
      CARGO_PROFILE="release"
      TARGET_SUBDIR="release"
      CARGO_FEATURES=()
      ;;
    fastest)
      CARGO_PROFILE="release-fast"
      TARGET_SUBDIR="release-fast"
      CARGO_FEATURES=()
      ;;
  esac
fi

# Rustc & linker flags per mode
FINAL_FLAGS=(
  -C force-unwind-tables=no
  -C panic=immediate-abort
  -Z location-detail=none
  -Z unstable-options
  -C linker-flavor=gnu-lld-cc
  -C link-arg=-Wl,--as-needed
)
INSTR_FLAGS=()

if [[ "$IS_ROUTER" -eq 0 && "$IS_CROSS" -eq 0 && "$PORTABLE" -eq 0 ]]; then
  FINAL_FLAGS+=(-C target-cpu=native)
  INSTR_FLAGS+=(-C target-cpu=native)
fi

if [[ "$MODE" != "fastest" ]]; then
  FINAL_FLAGS+=(-C link-arg=-Wl,--icf=safe)
fi

if [[ "$IS_ROUTER" -eq 1 && "$MODE" == "low-mem" ]]; then
  FINAL_FLAGS+=(-Z fmt-debug=none)
fi

FLAVOR_TAG="host"
if [[ "$IS_ROUTER" -eq 1 ]]; then
  FLAVOR_TAG="router"
fi

if [[ -z "$OUT_PATH" ]]; then
  OUT_PATH="target/release/xray-rs-${FLAVOR_TAG}-${MODE}"
fi

BUILT_BIN="target/$BUILD_TARGET/$TARGET_SUBDIR/xray-rs"

if [[ "$USE_PGO" -eq 1 ]]; then
  SYSROOT=$(rustc --print sysroot)
  PROFDATA=$(find "$SYSROOT" -name llvm-profdata 2>/dev/null | head -n 1 || true)
  if [[ -z "$PROFDATA" ]]; then
    echo "error: llvm-profdata not found in rustc sysroot; run 'rustup component add llvm-tools'" >&2
    exit 1
  fi
  PGO_DIR="$PWD/target/pgo-data/${FLAVOR_TAG}-${MODE}"
  rm -rf "$PGO_DIR/raw" "$PGO_DIR/merged.profdata"
  mkdir -p "$PGO_DIR/raw"

  echo "==> [$FLAVOR_TAG/$MODE PGO 1/3] Building instrumented binary ($CARGO_PROFILE)..."
  RUSTFLAGS="${INSTR_FLAGS[*]} -C profile-generate=$PGO_DIR/raw" \
    cargo build --profile "$CARGO_PROFILE" -p xray-bin \
    --target "$BUILD_TARGET" "${CARGO_FEATURES[@]}"

  echo "==> [$FLAVOR_TAG/$MODE PGO 2/3] Collecting multi-protocol PGO profile..."
  python3 "$TRAIN_SCRIPT" "$BUILT_BIN"
  "$PROFDATA" merge -o "$PGO_DIR/merged.profdata" "$PGO_DIR/raw"/*.profraw

  echo "==> [$FLAVOR_TAG/$MODE PGO 3/3] Building final PGO binary ($CARGO_PROFILE)..."
  RUSTFLAGS="${FINAL_FLAGS[*]} -C profile-use=$PGO_DIR/merged.profdata" \
    cargo build --profile "$CARGO_PROFILE" -p xray-bin \
    --target "$BUILD_TARGET" "${CARGO_FEATURES[@]}" \
    -Z build-std=std,panic_abort
else
  echo "==> [$FLAVOR_TAG/$MODE] Building binary without PGO ($CARGO_PROFILE, target=$BUILD_TARGET)..."
  RUSTFLAGS="${FINAL_FLAGS[*]}" \
    cargo build --profile "$CARGO_PROFILE" -p xray-bin \
    --target "$BUILD_TARGET" "${CARGO_FEATURES[@]}" \
    -Z build-std=std,panic_abort
fi

mkdir -p "$(dirname "$OUT_PATH")"
cp -f "$BUILT_BIN" "$OUT_PATH"

RAW_SZ=$(stat -c '%s' "$OUT_PATH")
GZ_SZ=$(gzip -9 -c "$OUT_PATH" | wc -c)
XZ_SZ=$(xz -9 -c "$OUT_PATH" 2>/dev/null | wc -c || echo 0)
printf "\nBuilt [%s / %s]: %s\n  Raw ELF:  %10d bytes (%.2f MiB)\n  gzip -9:  %10d bytes (%.2f MiB)\n  xz -9:    %10d bytes (%.2f MiB, ~OpenWrt SquashFS)\n" \
  "$FLAVOR_TAG" "$MODE" "$OUT_PATH" \
  "$RAW_SZ" "$(awk "BEGIN{print $RAW_SZ/1048576}")" \
  "$GZ_SZ" "$(awk "BEGIN{print $GZ_SZ/1048576}")" \
  "$XZ_SZ" "$(awk "BEGIN{print $XZ_SZ/1048576}")"
