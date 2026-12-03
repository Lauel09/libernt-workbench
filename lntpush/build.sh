#!/bin/sh
# Build lntpush.exe for amd64 and arm64 with the RosBE llvm-mingw toolchain.
set -e
here=$(cd "$(dirname "$0")" && pwd)
bin=$HOME/.local/opt/rosbe/llvm-mingw/bin
for pair in amd64:x86_64 arm64:aarch64; do
    arch=${pair%%:*}
    mkdir -p "$here/build/$arch"
    "$bin/${pair#*:}-w64-mingw32-clang" -O2 -Wall -Wextra -static -o "$here/build/$arch/lntpush.exe" \
        "$here/lntpush.c" -lws2_32
    echo "built $here/build/$arch/lntpush.exe"
done
