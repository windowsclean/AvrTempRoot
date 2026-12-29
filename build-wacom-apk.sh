#!/usr/bin/env bash
# Build Avr Temp Root 3.0-wacom (Shizuku wrapper for the LaudaRoot Wacom chain).
#
# Requirements:
#   - JDK: javac, jar, keytool
#   - Android SDK build-tools: aapt2, d8, apksigner
#   - Android SDK platform android.jar, API 33+ (ANDROID_HOME / ANDROID_SDK_ROOT / ANDROID_JAR)
#   - zip, unzip, sha256sum
#   - Shizuku API jars: run `bash fetch-shizuku.sh` first, or set SHIZUKU_LIBS_DIR
#
# Signing:
#   By default a local key is generated at keystore/avrroot.keystore (gitignored).
#   Override with KEYSTORE / KEY_ALIAS / KEYSTORE_PASS / KEY_PASS.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

find_android_jar() {
    if [ -n "${ANDROID_JAR:-}" ]; then
        echo "$ANDROID_JAR"
        return 0
    fi
    for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
               "$HOME/Android/Sdk" "$HOME/Library/Android/sdk"; do
        [ -n "$sdk" ] || continue
        for api in 36 35 34 33; do
            if [ -f "$sdk/platforms/android-$api/android.jar" ]; then
                echo "$sdk/platforms/android-$api/android.jar"
                return 0
            fi
        done
    done
    return 1
}

if ! SDK_JAR="$(find_android_jar)"; then
    echo "error: android.jar not found; set ANDROID_HOME, ANDROID_SDK_ROOT or ANDROID_JAR" >&2
    exit 1
fi
if [ ! -f "$SDK_JAR" ]; then
    echo "error: android.jar not found: $SDK_JAR" >&2
    exit 1
fi

LIBS_DIR="${SHIZUKU_LIBS_DIR:-$HERE/deps/shizuku}"
STORE="${KEYSTORE:-$HERE/keystore/avrroot.keystore}"
KEY_ALIAS="${KEY_ALIAS:-avrroot}"
STORE_PASS="${KEYSTORE_PASS:-android}"
KEY_PASS="${KEY_PASS:-$STORE_PASS}"
VERSION_CODE=7
VERSION_NAME=3.0-wacom
PKG=com.motoavr.temproot
OUT="$HERE/dist/AvrTempRoot-wacom.apk"

EXP_SHA="50e37f3d021ac79f85fdc896f5682b7e3528403f7059793b78de67721ea40104"
STAGE_SHA="cd46c73353710da45a0a3887cc899d3398669b649603e1456da57d65020f9b34"
SRC_SHA="8a72dac030e713bd73b421ed8b4dbf5c05dc287365ae7200283cc03b75a59fa9"

for tool in javac jar keytool aapt2 d8 apksigner zip unzip sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' not found on PATH" >&2
        exit 1
    fi
done
if [ ! -d "$LIBS_DIR" ]; then
    echo "error: Shizuku API jars not found in $LIBS_DIR" >&2
    echo "       run: bash fetch-shizuku.sh" >&2
    exit 1
fi
for j in api.jar aidl.jar shared.jar provider.jar annotation.jar; do
    if [ ! -f "$LIBS_DIR/$j" ]; then
        echo "error: Shizuku jar not found: $LIBS_DIR/$j (run: bash fetch-shizuku.sh)" >&2
        exit 1
    fi
done

if [ ! -f "$STORE" ]; then
    echo "[signing] generating local keystore at $STORE (alias $KEY_ALIAS)"
    mkdir -p "$(dirname "$STORE")"
    keytool -genkeypair -noprompt -keystore "$STORE" \
        -storepass "$STORE_PASS" -keypass "$KEY_PASS" -alias "$KEY_ALIAS" \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=AvrTempRoot, O=Local build, C=US"
fi

check_sha() {
    file="$1"
    expected="$2"
    if [ ! -f "$file" ]; then
        echo "error: missing file: $file" >&2
        exit 1
    fi
    actual="$(sha256sum "$file" | cut -d' ' -f1)"
    if [ "$actual" != "$expected" ]; then
        echo "error: SHA-256 mismatch for $file: got $actual expected $expected" >&2
        exit 1
    fi
    echo "OK sha256 $file = $actual"
}

echo "[0/7] asset and source pin checks"
check_sha "exploit/exp.c" "$SRC_SHA"
check_sha "app/src/main/assets/exp" "$EXP_SHA"
check_sha "app/src/main/assets/ksu_stage.sh" "$STAGE_SHA"
grep -q "EXPECTED_EXP_SHA =" app/src/main/java/com/motoavr/temproot/MainActivity.java
grep -q "$EXP_SHA" app/src/main/java/com/motoavr/temproot/MainActivity.java
grep -q "$STAGE_SHA" app/src/main/java/com/motoavr/temproot/MainActivity.java
SH_BIN=sh
[ -x /system/bin/sh ] && SH_BIN=/system/bin/sh
if "$SH_BIN" -n app/src/main/assets/ksu_stage.sh; then
    echo "OK ksu_stage.sh shell syntax"
else
    echo "error: ksu_stage.sh shell syntax check failed" >&2
    exit 1
fi

TMP_BASE="${TMPDIR:-/tmp}"
mkdir -p "$TMP_BASE"
WORK="$(mktemp -d "$TMP_BASE/avr-wacom-build.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

sed "0,/<manifest /s//<manifest package=\"$PKG\" /" \
    app/src/main/AndroidManifest.xml > "$WORK/AndroidManifest.xml"
if grep -q '\${' "$WORK/AndroidManifest.xml"; then
    echo "error: unresolved manifest placeholder remains" >&2
    exit 1
fi
grep -q 'package="com.motoavr.temproot"' "$WORK/AndroidManifest.xml"
grep -q 'android:authorities="com.motoavr.temproot.shizuku"' "$WORK/AndroidManifest.xml"
grep -q 'android:authorities="com.motoavr.temproot.logs"' "$WORK/AndroidManifest.xml"
grep -q 'android:label="Avr Wacom Root"' "$WORK/AndroidManifest.xml"
grep -q 'moe.shizuku.client.V3_SUPPORT' "$WORK/AndroidManifest.xml"

echo "[1/7] aapt2 link (v$VERSION_NAME, versionCode $VERSION_CODE)"
aapt2 link -o "$WORK/base.apk" \
    --manifest "$WORK/AndroidManifest.xml" \
    -I "$SDK_JAR" \
    --min-sdk-version 30 --target-sdk-version 36 \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME"

echo "[2/7] javac"
mkdir -p "$WORK/classes" "$WORK/dex"
find app/src/main/java -name '*.java' > "$WORK/sources.txt"
LIBS_CP="$LIBS_DIR/api.jar:$LIBS_DIR/aidl.jar:$LIBS_DIR/shared.jar:$LIBS_DIR/provider.jar:$LIBS_DIR/annotation.jar"
javac -source 11 -target 11 -encoding UTF-8 -nowarn -Xlint:-options \
    -classpath "$SDK_JAR:$LIBS_CP" \
    -d "$WORK/classes" @"$WORK/sources.txt"

echo "[3/7] d8 (app + Shizuku SDK)"
( cd "$WORK/classes" && jar cf "$WORK/app.jar" . )
d8 --lib "$SDK_JAR" --min-api 30 --output "$WORK/dex" \
    "$WORK/app.jar" \
    "$LIBS_DIR/api.jar" "$LIBS_DIR/aidl.jar" "$LIBS_DIR/shared.jar" \
    "$LIBS_DIR/provider.jar" "$LIBS_DIR/annotation.jar"

echo "[4/7] package APK"
cp "$WORK/base.apk" "$WORK/final-unsigned.apk"
( cd "$WORK/dex" && zip -q "$WORK/final-unsigned.apk" classes.dex )
( cd app/src/main && zip -q -r "$WORK/final-unsigned.apk" assets )

echo "[5/7] verify in-APK contents"
aapt2 dump xmltree "$WORK/final-unsigned.apk" --file AndroidManifest.xml > "$WORK/manifest.txt"
grep -q "versionCode(0x0101021b)=$VERSION_CODE" "$WORK/manifest.txt"
grep -q "versionName(0x0101021c)=\"$VERSION_NAME\"" "$WORK/manifest.txt"
grep -q 'com.motoavr.temproot.shizuku' "$WORK/manifest.txt"
grep -q 'com.motoavr.temproot.logs' "$WORK/manifest.txt"
grep -q 'Avr Wacom Root' "$WORK/manifest.txt"
if grep -q '\${' "$WORK/manifest.txt"; then
    echo "error: built manifest still contains a placeholder" >&2
    exit 1
fi
unzip -p "$WORK/final-unsigned.apk" classes.dex > "$WORK/classes.dex"
grep -aq 'rikka/shizuku/Shizuku' "$WORK/classes.dex"
grep -aq 'com/motoavr/temproot/LogProvider' "$WORK/classes.dex"
grep -aq 'LaudaRoot Wacom flow' "$WORK/classes.dex"
grep -aq '.avr_wacom_attempt' "$WORK/classes.dex"
grep -aq 'ksu_stage.sh' "$WORK/classes.dex"
grep -aq "$EXP_SHA" "$WORK/classes.dex"
grep -aq "$STAGE_SHA" "$WORK/classes.dex"
unzip -p "$WORK/final-unsigned.apk" assets/exp > "$WORK/exp.inapk"
unzip -p "$WORK/final-unsigned.apk" assets/ksu_stage.sh > "$WORK/ksu_stage.inapk"
check_sha "$WORK/exp.inapk" "$EXP_SHA"
check_sha "$WORK/ksu_stage.inapk" "$STAGE_SHA"
if unzip -l "$WORK/final-unsigned.apk" | grep -Eq 'assets/(timer|timer-avr\.conf)'; then
    echo "error: APK unexpectedly contains timer assets" >&2
    exit 1
fi

echo "[6/7] sign"
mkdir -p "$HERE/dist"
apksigner sign --ks "$STORE" --ks-key-alias "$KEY_ALIAS" \
    --ks-pass "pass:$STORE_PASS" --key-pass "pass:$KEY_PASS" \
    --v2-signing-enabled true --v3-signing-enabled true \
    --out "$OUT" "$WORK/final-unsigned.apk"
apksigner verify --verbose --print-certs "$OUT" > "$WORK/sig.txt"
head -16 "$WORK/sig.txt"
grep -q 'Verifies' "$WORK/sig.txt"
if [ -n "${EXPECTED_CERT_SHA:-}" ]; then
    grep -q "certificate SHA-256 digest: $EXPECTED_CERT_SHA" "$WORK/sig.txt" || {
        echo "error: signer certificate SHA-256 does not match EXPECTED_CERT_SHA" >&2
        exit 1
    }
fi

echo "[7/7] final badging and hashes"
aapt2 dump badging "$OUT" > "$WORK/badging.txt"
grep -E '^(package:|application-label|sdkVersion|targetSdkVersion)' "$WORK/badging.txt" | sed -n '1,10p'
OUT_SHA="$(sha256sum "$OUT" | cut -d' ' -f1)"
OUT_SIZE="$(stat -c %s "$OUT")"
echo "OK -> $OUT"
echo "size=$OUT_SIZE sha256=$OUT_SHA"
