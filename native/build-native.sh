#!/bin/sh
# Builds entry/libs/arm64-v8a/libfqreality.so for OHOS aarch64.
#
# macOS port of build-native.ps1; the two must stay in step. The third-party
# sources are vendored under native/third_party in their pristine upstream
# state. The local modifications REALITY and Hysteria2 depend on live in
# native/patches and are applied to a scratch copy under native/build/src, so
# the vendored trees stay byte-identical to upstream and a patch that stops
# applying is a loud failure instead of silent drift.
#
#   native/build-native.sh            # incremental
#   native/build-native.sh --clean    # rebuild everything
set -eu

Clean=no
if [ "${1:-}" = "--clean" ]; then
    Clean=yes
fi

Root=$(cd "$(dirname "$0")/.." && pwd)
ThirdParty="$Root/native/third_party"
Patches="$Root/native/patches"
BuildDir="$Root/native/build"
SrcDir="$BuildDir/src"
Cpp="$Root/entry/src/main/cpp"
Out="$Root/entry/libs/arm64-v8a/libfqreality.so"
LibPicotls="$BuildDir/libpicotls.a"
LibQuicly="$BuildDir/libquicly.a"

# DevEco ships the native SDK inside the app bundle on macOS.
if [ -n "${OHOS_NDK:-}" ]; then
    Ndk=$OHOS_NDK
elif [ -d /Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native ]; then
    Ndk=/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/native
else
    Ndk=''
fi
if [ -z "$Ndk" ] || [ ! -x "$Ndk/llvm/bin/clang" ]; then
    echo "OHOS clang not found (set OHOS_NDK to the DevEco native SDK directory)" >&2
    exit 1
fi
Clang="$Ndk/llvm/bin/clang"
Ar="$Ndk/llvm/bin/llvm-ar"
Sys="$Ndk/sysroot"

if [ "$Clean" = yes ]; then
    rm -f "$BuildDir"/*.o "$LibPicotls" "$LibQuicly"
    rm -rf "$SrcDir"
fi
mkdir -p "$BuildDir"

# Stage a patched copy of the vendored sources. git apply is used purely as a
# patch tool here; it does not need a repository.
if [ ! -f "$SrcDir/picotls/lib/picotls.c" ]; then
    echo 'staging third_party into build/src'
    mkdir -p "$SrcDir"
    cp -R "$ThirdParty/picotls" "$SrcDir/picotls"
    cp -R "$ThirdParty/quicly" "$SrcDir/quicly"
    for p in \
        picotls:picotls-client-hello-hook-header.patch \
        picotls:picotls-client-hello-hook.patch \
        quicly:quicly-keepalive-header.patch \
        quicly:quicly-keepalive.patch
    do
        dir=${p%%:*}
        patch=${p#*:}
        echo "  patch $patch"
        ( cd "$SrcDir/$dir" && git apply --whitespace=nowarn "$Patches/$patch" ) \
            || { echo "failed to apply $patch" >&2; exit 1; }
    done
fi

PicotlsSrc="$SrcDir/picotls"
QuicSrc="$SrcDir/quicly"

Common="-target aarch64-linux-ohos --sysroot=$Sys
 -D__MUSL__ -D_GNU_SOURCE -DPTLS_WITHOUT_OPENSSL -DPICOQUIC_WITHOUT_OPENSSL
 -O2 -fPIC -DNDEBUG -fvisibility=hidden
 -Wno-unused-function -Wno-unused-variable -Wno-unused-parameter -Wno-sign-compare
 -I$QuicSrc/include -I$QuicSrc/deps/klib
 -I$PicotlsSrc/include -I$PicotlsSrc/deps/cifra/src -I$PicotlsSrc/deps/cifra/src/ext
 -I$PicotlsSrc/deps/micro-ecc -I$Cpp"

# picotls + minicrypto (same file list as picotls' own CMakeLists.txt).
# The object names keep lib/cifra/* and deps/cifra/src/* apart: both trees have
# a chacha20.c and deps/cifra/src/chacha20.c defines none of the
# ptls_minicrypto_* symbols, so a collision silently drops the cipher suite.
PicotlsSources="
 $PicotlsSrc/lib/picotls.c:pt_picotls.o
 $PicotlsSrc/lib/cifra.c:pt_cifra.o
 $PicotlsSrc/lib/cifra/x25519.c:pt_cf_x25519.o
 $PicotlsSrc/lib/cifra/chacha20.c:pt_cf_chacha20.o
 $PicotlsSrc/lib/cifra/aes128.c:pt_cf_aes128.o
 $PicotlsSrc/lib/cifra/aes256.c:pt_cf_aes256.o
 $PicotlsSrc/lib/cifra/random.c:pt_cf_random.o
 $PicotlsSrc/lib/minicrypto-pem.c:pt_minicrypto_pem.o
 $PicotlsSrc/lib/uecc.c:pt_uecc.o
 $PicotlsSrc/lib/pembase64.c:pt_pembase64.o
 $PicotlsSrc/lib/asn1.c:pt_asn1.o
 $PicotlsSrc/lib/hpke.c:pt_hpke.o
 $PicotlsSrc/deps/micro-ecc/uECC.c:cf_uECC.o
 $PicotlsSrc/deps/cifra/src/aes.c:cf_aes.o
 $PicotlsSrc/deps/cifra/src/blockwise.c:cf_blockwise.o
 $PicotlsSrc/deps/cifra/src/chacha20.c:cf_chacha20.o
 $PicotlsSrc/deps/cifra/src/chash.c:cf_chash.o
 $PicotlsSrc/deps/cifra/src/curve25519.c:cf_curve25519.o
 $PicotlsSrc/deps/cifra/src/drbg.c:cf_drbg.o
 $PicotlsSrc/deps/cifra/src/hmac.c:cf_hmac.o
 $PicotlsSrc/deps/cifra/src/gcm.c:cf_gcm.o
 $PicotlsSrc/deps/cifra/src/gf128.c:cf_gf128.o
 $PicotlsSrc/deps/cifra/src/modes.c:cf_modes.o
 $PicotlsSrc/deps/cifra/src/poly1305.c:cf_poly1305.o
 $PicotlsSrc/deps/cifra/src/sha256.c:cf_sha256.o
 $PicotlsSrc/deps/cifra/src/sha512.c:cf_sha512.o"

if [ ! -f "$LibPicotls" ]; then
    echo 'compiling picotls'
    objs=''
    for entry in $PicotlsSources; do
        src=${entry%:*}
        obj="$BuildDir/${entry##*:}"
        echo "  CC  ${entry##*:}"
        # shellcheck disable=SC2086
        $Clang $Common -c "$src" -o "$obj" || { echo "failed to compile $src" >&2; exit 1; }
        objs="$objs $obj"
    done
    # shellcheck disable=SC2086
    $Ar rcs "$LibPicotls" $objs || { echo 'llvm-ar failed (picotls)' >&2; exit 1; }
fi

# quicly (the library sources; tests and the command line tools are not needed)
QuicSources="
 $QuicSrc/lib/quicly.c:q_quicly.o
 $QuicSrc/lib/defaults.c:q_defaults.o
 $QuicSrc/lib/frame.c:q_frame.o
 $QuicSrc/lib/sendstate.c:q_sendstate.o
 $QuicSrc/lib/recvstate.c:q_recvstate.o
 $QuicSrc/lib/ranges.c:q_ranges.o
 $QuicSrc/lib/bplus_ranges.c:q_bplus_ranges.o
 $QuicSrc/lib/rate.c:q_rate.o
 $QuicSrc/lib/loss.c:q_loss.o
 $QuicSrc/lib/streambuf.c:q_streambuf.o
 $QuicSrc/lib/local_cid.c:q_local_cid.o
 $QuicSrc/lib/remote_cid.c:q_remote_cid.o
 $QuicSrc/lib/sentmap.c:q_sentmap.o
 $QuicSrc/lib/cc-pico.c:q_cc-pico.o
 $QuicSrc/lib/cc-cubic.c:q_cc-cubic.o"

if [ ! -f "$LibQuicly" ]; then
    echo 'compiling quicly'
    objs=''
    for entry in $QuicSources; do
        src=${entry%:*}
        obj="$BuildDir/${entry##*:}"
        echo "  CC  ${entry##*:}"
        # shellcheck disable=SC2086
        $Clang $Common -c "$src" -o "$obj" || { echo "failed to compile $src" >&2; exit 1; }
        objs="$objs $obj"
    done
    # shellcheck disable=SC2086
    $Ar rcs "$LibQuicly" $objs || { echo 'llvm-ar failed (quicly)' >&2; exit 1; }
    echo "  AR  $LibQuicly ($(wc -c < "$LibQuicly" | tr -d ' ') bytes)"
fi

AppSources='reality_core.c napi_reality.c hy2_client.c hy2_h3.c vmess_client.c doh_client.c'
for s in $AppSources; do
    obj="$BuildDir/$(basename "$s" .c).o"
    echo "compiling $s"
    # shellcheck disable=SC2086
    $Clang $Common -c "$Cpp/$s" -o "$obj" || { echo "$s failed" >&2; exit 1; }
done

echo "linking $Out"
mkdir -p "$(dirname "$Out")"
# OHOS ships its log API in libhilog_ndk.z, there is no -llog.
$Clang -target aarch64-linux-ohos "--sysroot=$Sys" -shared -fPIC -o "$Out" \
    "$BuildDir/napi_reality.o" "$BuildDir/reality_core.o" "$BuildDir/hy2_client.o" \
    "$BuildDir/hy2_h3.o" "$BuildDir/vmess_client.o" "$BuildDir/doh_client.o" \
    "$LibQuicly" "$LibPicotls" \
    -lace_napi.z -lhilog_ndk.z -lm -Wl,-z,max-page-size=16384 \
    || { echo 'link failed' >&2; exit 1; }

echo "built $Out ($(wc -c < "$Out" | tr -d ' ') bytes)"
