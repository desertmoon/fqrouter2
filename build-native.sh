#!/bin/bash
#
# Cross-compile the native transports (REALITY today, Hysteria2 later) into
# entry/libs/arm64-v8a/libfqreality.so. hvigor packages everything under
# entry/libs/<abi>/ automatically, so no build-profile change is needed.
#
# Requires picotls and picoquic built for OHOS aarch64. Point PICOTLS_BUILD at the
# directory holding libpicotls.a; see native-tests/README.md for the patch picotls
# needs (ptls_set_client_hello_hook) and the full build recipe.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DEVECO="${DEVECO:-/Applications/DevEco-Studio.app/Contents}"
NDK="$DEVECO/sdk/default/openharmony/native"
CC="$NDK/llvm/bin/aarch64-unknown-linux-ohos-clang"
SYS="$NDK/sysroot"

PICOTLS_SRC="${PICOTLS_SRC:-/tmp/qs/picotls}"
PICOTLS_BUILD="${PICOTLS_BUILD:-/tmp/qs/build}"
OUT="$ROOT/entry/libs/arm64-v8a/libfqreality.so"
OBJ="$(mktemp -d)"
trap 'rm -rf "$OBJ"' EXIT

if [ ! -x "$CC" ]; then
  echo "OHOS clang not found at $CC" >&2
  exit 1
fi
if [ ! -f "$PICOTLS_BUILD/libpicotls.a" ]; then
  echo "libpicotls.a not found at $PICOTLS_BUILD (set PICOTLS_BUILD)" >&2
  exit 1
fi

FLAGS=(--sysroot="$SYS" -target aarch64-linux-ohos -O2 -fPIC -D_GNU_SOURCE
       -DPTLS_WITHOUT_OPENSSL -DPICOQUIC_WITHOUT_OPENSSL
       -I"$PICOTLS_SRC/include" -I"$PICOTLS_SRC/deps/cifra/src"
       -I"$PICOTLS_SRC/deps/micro-ecc" -I"$ROOT/entry/src/main/cpp")

echo "compiling reality_core.c"
"$CC" "${FLAGS[@]}" -c -o "$OBJ/reality_core.o" "$ROOT/entry/src/main/cpp/reality_core.c"
echo "compiling napi_reality.c"
"$CC" "${FLAGS[@]}" -c -o "$OBJ/napi_reality.o" "$ROOT/entry/src/main/cpp/napi_reality.c"

mkdir -p "$(dirname "$OUT")"
echo "linking $OUT"
# OHOS ships its log API in libhilog_ndk.z, there is no -llog.
"$CC" --sysroot="$SYS" -target aarch64-linux-ohos -shared -fPIC -o "$OUT" \
  "$OBJ/napi_reality.o" "$OBJ/reality_core.o" "$PICOTLS_BUILD/libpicotls.a" \
  -lace_napi.z -lhilog_ndk.z -lm -Wl,-z,max-page-size=16384

echo "built $OUT ($(stat -f%z "$OUT" 2>/dev/null || stat -c%s "$OUT") bytes)"
