#!/bin/sh
# Full build: native .so + hvigor assembleHap.
#
#   native/build-all.sh              # incremental
#   native/build-all.sh --clean      # force native rebuild too
#
# macOS port of build-all.ps1; the two must stay in step. Tool locations come
# from the environment so the script is not tied to one machine. On macOS the
# SDK, node, ohpm and hvigor all live inside the DevEco Studio app bundle, so
# DEVECO_HOME defaults to that bundle rather than to a command-line-tools
# directory.
set -eu

Clean=no
if [ "${1:-}" = "--clean" ]; then
    Clean=yes
fi

Root=$(cd "$(dirname "$0")/.." && pwd)

if [ -z "${DEVECO_HOME:-}" ]; then
    if [ -d /Applications/DevEco-Studio.app/Contents ]; then
        DEVECO_HOME=/Applications/DevEco-Studio.app/Contents
    else
        echo "DEVECO_HOME is not set and DevEco Studio was not found in /Applications" >&2
        exit 1
    fi
fi
if [ ! -d "$DEVECO_HOME/sdk" ]; then
    echo "DEVECO_HOME does not look like a DevEco install: $DEVECO_HOME" >&2
    exit 1
fi

if [ "$Clean" = yes ]; then
    "$Root/native/build-native.sh" --clean
else
    "$Root/native/build-native.sh"
fi

# hvigor and ohpm both insist on writing under $HOME, which is not always
# writable; keep their state next to the build instead.
: "${HVIGOR_USER_HOME:=$Root/../hvigor-home}"
: "${npm_config_cache:=$Root/../npm-cache}"
export HVIGOR_USER_HOME npm_config_cache

export DEVECO_SDK_HOME="$DEVECO_HOME/sdk"
export NODE_HOME="$DEVECO_HOME/tools/node"
export PATH="$NODE_HOME/bin:$DEVECO_HOME/tools/ohpm/bin:$PATH"

# hvigor shells out to java; a JDK 17 must be on PATH or the build dies with
# "spawn java ENOENT" long before it reports anything useful. Homebrew's
# openjdk@17 is keg-only, so it is not on PATH by default.
if [ -z "${JAVA_HOME:-}" ]; then
    for candidate in \
        /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home \
        /usr/local/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home \
        "$DEVECO_HOME/jbr"
    do
        if [ -x "$candidate/bin/java" ]; then
            JAVA_HOME=$candidate
            break
        fi
    done
fi
if [ -z "${JAVA_HOME:-}" ]; then
    echo "JAVA_HOME is not set and no JDK 17 was found" >&2
    exit 1
fi
export JAVA_HOME
PATH="$JAVA_HOME/bin:$PATH"
export PATH

cd "$Root"
# hvigor prints warnings on stderr and still exits 0. Judge the build by its own
# banner instead of by the exit code, exactly like the PowerShell version.
Log=$(mktemp)
trap 'rm -f "$Log"' EXIT
set +e
"$DEVECO_HOME/tools/hvigor/bin/hvigorw" assembleHap --mode module -p product=default --no-daemon 2>&1 | tee "$Log"
Status=$?
set -e

if grep -q 'BUILD FAILED' "$Log"; then
    echo 'hvigor assembleHap failed' >&2
    exit 1
fi
if ! grep -q 'BUILD SUCCESSFUL' "$Log"; then
    echo 'hvigor produced neither BUILD SUCCESSFUL nor BUILD FAILED' >&2
    exit 1
fi
if [ "$Status" -ne 0 ]; then
    # The banner says success, so a non-zero exit came from something the
    # pipeline reported after it; surface it rather than hiding it.
    echo "hvigor exited $Status despite a successful banner" >&2
fi

Hap="$Root/entry/build/default/outputs/default/entry-default-signed.hap"
if [ ! -f "$Hap" ]; then
    Hap="$Root/entry/build/default/outputs/default/entry-default-unsigned.hap"
fi
if [ -f "$Hap" ]; then
    echo "hap: $Hap ($(wc -c < "$Hap" | tr -d ' ') bytes)"
    echo "sha256: $(shasum -a 256 "$Hap" | cut -d' ' -f1)"
fi
