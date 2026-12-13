#!/usr/bin/env bash
# Builds the HEY3-W09 temporary-root binary (arm64, static, Android 24+ API).
#
#   ./build.sh                      # -> out/uid0
#   ./build.sh /tmp/uid0            # custom output path
#
# The NDK is looked up in ANDROID_NDK_HOME, then in ../android-ndk-r27c.
# The PT_TLS alignment patch is applied automatically: bionic refuses to start
# a static executable whose PT_TLS p_align is below 64.
set -euo pipefail

repo="$(cd "$(dirname "$0")" && pwd)"
ndk="${ANDROID_NDK_HOME:-$repo/../android-ndk-r27c}"
out="${1:-$repo/out/uid0}"

case "$(uname -s)" in
    Linux)   host=linux-x86_64 ;;
    Darwin)  host=darwin-x86_64 ;;
    MINGW*|MSYS*|CYGWIN*) host=windows-x86_64 ;;
    *) echo "unsupported host: $(uname -s)" >&2; exit 1 ;;
esac

cc="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android24-clang"
[ -x "$cc" ] || cc="$cc.exe"
[ -x "$cc" ] || { echo "compiler wrapper not found under $ndk" >&2; exit 1; }

mkdir -p "$(dirname "$out")"
"$cc" -O2 -g -Wall -fno-pie -static \
    -o "$out" "$repo/src/tlsfix.c" "$repo/src/uid0.c" -pthread

python3 "$repo/scripts/patch_tls.py" "$out"
ls -l "$out"
