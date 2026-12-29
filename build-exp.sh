#!/usr/bin/env bash
# Build the static aarch64 LaudaRoot Wacom exploit for the exact avr kernel.
# Source: exploit/exp.c (upstream onlymykazari/LaudaRoot-exploit).
# Output: app/src/main/assets/exp (or $OUT if set).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

SRC="exploit/exp.c"
SRC_SHA="8a72dac030e713bd73b421ed8b4dbf5c05dc287365ae7200283cc03b75a59fa9"
EXPECTED_EXP_SHA="50e37f3d021ac79f85fdc896f5682b7e3528403f7059793b78de67721ea40104"
OUT="${OUT:-app/src/main/assets/exp}"
CLANG="${CLANG:-clang}"
READELF="${LLVM_READELF:-llvm-readelf}"
NM="${LLVM_NM:-llvm-nm}"

for tool in "$CLANG" "$READELF" "$NM" sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' not found on PATH" >&2
        exit 1
    fi
done
if [ ! -f "$SRC" ]; then
    echo "error: source not found: $SRC" >&2
    exit 1
fi
actual_src="$(sha256sum "$SRC" | cut -d' ' -f1)"
if [ "$actual_src" != "$SRC_SHA" ]; then
    echo "error: exp.c SHA-256 mismatch: got $actual_src expected $SRC_SHA" >&2
    exit 1
fi

TMP_BASE="${TMPDIR:-/tmp}"
mkdir -p "$TMP_BASE"
WORK="$(mktemp -d "$TMP_BASE/avr-exp-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "[1/4] clang static aarch64 build"
"$CLANG" --target=aarch64-linux-musl -static -O1 -ffreestanding -nostdlib \
    -fno-pic -fno-stack-protector -fno-builtin \
    -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
    -o "$WORK/exp" "$SRC"

echo "[2/4] ELF invariant checks"
HDR="$("$READELF" -h "$WORK/exp")"
echo "$HDR" | grep -q 'Class:.*ELF64'
echo "$HDR" | grep -q 'Type:.*EXEC (Executable file)'
echo "$HDR" | grep -q 'Machine:.*AArch64'
PH="$("$READELF" -lW "$WORK/exp")"
echo "$PH" | grep -q 'GNU_STACK'
if echo "$PH" | grep -Eq 'INTERP|DYNAMIC'; then
    echo "error: unexpected INTERP/DYNAMIC program header" >&2
    exit 1
fi
if echo "$PH" | grep -E 'GNU_STACK' | grep -q 'RWE'; then
    echo "error: executable GNU_STACK" >&2
    exit 1
fi
if echo "$PH" | grep -E 'LOAD' | grep -q ' RWE '; then
    echo "error: writable+executable LOAD segment" >&2
    exit 1
fi
DYN="$("$READELF" -d "$WORK/exp" 2>&1 || true)"
if echo "$DYN" | grep -q 'NEEDED'; then
    echo "error: dynamic dependency present" >&2
    exit 1
fi
if [ -n "$("$NM" -u "$WORK/exp" 2>/dev/null || true)" ]; then
    echo "error: undefined symbols present" >&2
    exit 1
fi
REL="$("$READELF" -r "$WORK/exp" 2>&1 || true)"
if ! echo "$REL" | grep -q 'There are no relocations'; then
    echo "error: unexpected relocations" >&2
    exit 1
fi
ENTRY="$(echo "$HDR" | sed -n 's/^ *Entry point address: *//p' | tr 'A-F' 'a-f' | sed 's/^0x//; s/^0*//')"
START="$("$NM" -n "$WORK/exp" | awk '$3 == "_start" { print $1; exit }' | tr 'A-F' 'a-f' | sed 's/^0x//; s/^0*//')"
if [ -z "$ENTRY" ] || [ "$ENTRY" != "$START" ]; then
    echo "error: entry $ENTRY != _start $START" >&2
    exit 1
fi
ENTRY="0x$ENTRY"
echo "entry=$ENTRY size=$(stat -c %s "$WORK/exp")"

echo "[3/4] deterministic rebuild check"
"$CLANG" --target=aarch64-linux-musl -static -O1 -ffreestanding -nostdlib \
    -fno-pic -fno-stack-protector -fno-builtin \
    -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
    -o "$WORK/exp2" "$SRC"
if ! cmp -s "$WORK/exp" "$WORK/exp2"; then
    echo "error: rebuild is not byte-identical" >&2
    exit 1
fi
SHA="$(sha256sum "$WORK/exp" | cut -d' ' -f1)"
echo "sha256=$SHA"

echo "[4/4] install asset"
mkdir -p "$(dirname "$OUT")"
cp "$WORK/exp" "$OUT"
chmod 0644 "$OUT"
echo "OK -> $OUT"
if [ "$SHA" != "$EXPECTED_EXP_SHA" ]; then
    cat >&2 <<EOF
NOTE: the rebuilt binary differs from the release-pinned asset
      expected: $EXPECTED_EXP_SHA
      got:      $SHA
      This is normal with a different clang/lld version. The wrapper pins
      EXPECTED_EXP_SHA in app/src/main/java/com/motoavr/temproot/MainActivity.java
      and EXP_SHA in build-wacom-apk.sh; update both if you intend to ship
      this rebuilt binary.
EOF
fi
