#!/usr/bin/env bash
# Fetch the Shizuku API jars used to compile the wrapper APKs.
#
# They are not committed to this repository; output goes to deps/shizuku/
# (gitignored). Each extracted classes.jar / artifact is pinned by SHA-256.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/deps/shizuku}"
TMP_BASE="${TMPDIR:-/tmp}"
mkdir -p "$TMP_BASE"
TMP="$(mktemp -d "$TMP_BASE/avr-shizuku.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

for tool in curl unzip sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' not found on PATH" >&2
        exit 1
    fi
done

verify() {
    file="$1"
    expected="$2"
    actual="$(sha256sum "$file" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        echo "error: SHA-256 mismatch for $file: got $actual expected $expected" >&2
        exit 1
    fi
}

# Format: artifact|url|expected SHA-256 of extracted classes.jar
AARS="
api|https://repo1.maven.org/maven2/dev/rikka/shizuku/api/13.1.5/api-13.1.5.aar|4315fcd853f487321548be5a997749fe43105fa29aaaa6f6e7a8cdc958a38357
provider|https://repo1.maven.org/maven2/dev/rikka/shizuku/provider/13.1.5/provider-13.1.5.aar|35aee86b938cb8d06b315c9d73c30f41ec7cfdc10009a5de83733bc5c4db5051
aidl|https://repo1.maven.org/maven2/dev/rikka/shizuku/aidl/13.1.5/aidl-13.1.5.aar|584945c98f21b0c4e3ccdb74b51528f89852174c30bb2a4786c43a8ca456e496
shared|https://repo1.maven.org/maven2/dev/rikka/shizuku/shared/13.1.5/shared-13.1.5.aar|8557b8c715d374f8da18e148ca5b971d1c7435e91447e6d4f7664403c7328760
"

printf '%s\n' "$AARS" | while IFS='|' read -r name url expected; do
    [ -n "$name" ] || continue
    echo "[fetch] Shizuku $name 13.1.5"
    curl -fsSL --retry 3 --max-time 60 "$url" -o "$TMP/$name.aar"
    unzip -p "$TMP/$name.aar" classes.jar > "$TMP/$name.jar"
    verify "$TMP/$name.jar" "$expected"
    cp "$TMP/$name.jar" "$OUT/$name.jar"
done

echo "[fetch] androidx.annotation 1.3.0"
curl -fsSL --retry 3 --max-time 60 \
    "https://dl.google.com/dl/android/maven2/androidx/annotation/annotation/1.3.0/annotation-1.3.0.jar" \
    -o "$TMP/annotation.jar"
verify "$TMP/annotation.jar" "97dc45afefe3a1e421da42b8b6e9f90491477c45fc6178203e3a5e8a05ee8553"
cp "$TMP/annotation.jar" "$OUT/annotation.jar"

echo "OK -> Shizuku API jars ready in $OUT"
