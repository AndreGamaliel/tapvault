#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"

if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
    JDK="$JAVA_HOME"
elif [ -x "/usr/lib/jvm/java-21-openjdk/bin/javac" ]; then
    JDK="/usr/lib/jvm/java-21-openjdk"
elif [ -x "/usr/lib/jvm/java-17-openjdk/bin/javac" ]; then
    JDK="/usr/lib/jvm/java-17-openjdk"
else
    JDK="$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")"
fi

SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [ -z "$SDK" ]; then
    if [ -d "/opt/android-sdk" ]; then
        SDK="/opt/android-sdk"
    elif [ -d "$HOME/Android/Sdk" ]; then
        SDK="$HOME/Android/Sdk"
    else
        echo "Error: Android SDK not found. Set ANDROID_HOME." >&2
        exit 1
    fi
fi

BUILD_TOOLS="$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -n 1)"
ANDROID_JAR="$(ls "$SDK"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)"

export JAVA_HOME="$JDK"
export PATH="$JDK/bin:$BUILD_TOOLS:$PATH"

OUT="$ROOT/build"
rm -rf "$OUT"
mkdir -p "$OUT/stub-classes" "$OUT/app-classes" "$OUT/res-compiled" "$OUT/dex" "$OUT/gen"

# 1. Compile resources first so R.java is generated for app classes
"$BUILD_TOOLS/aapt2" compile --dir "$ROOT/res" -o "$OUT/res-compiled/res.zip"
"$BUILD_TOOLS/aapt2" link \
    -I "$ANDROID_JAR" \
    --manifest "$ROOT/AndroidManifest.xml" \
    -A "$ROOT/assets" \
    --java "$OUT/gen" \
    -o "$OUT/unsigned.apk" \
    "$OUT/res-compiled/res.zip"

# 2. Compile compile-only Xposed stubs
find "$ROOT/stubs" -name '*.java' > "$OUT/stub-sources.txt"
"$JDK/bin/javac" --release 11 -cp "$ANDROID_JAR" -d "$OUT/stub-classes" @"$OUT/stub-sources.txt"

# 3. Compile TapVault Java sources + generated R.java
find "$ROOT/src" "$OUT/gen" -name '*.java' > "$OUT/app-sources.txt"
"$JDK/bin/javac" --release 11 -cp "$ANDROID_JAR:$OUT/stub-classes" -d "$OUT/app-classes" @"$OUT/app-sources.txt"

# 4. Convert only app classes to DEX (Xposed stubs excluded)
"$BUILD_TOOLS/d8" --release --min-api 33 --lib "$ANDROID_JAR" --output "$OUT/dex" \
    $(find "$OUT/app-classes" -name '*.class')

# 5. Pack classes.dex into APK
python3 -c '
import zipfile, sys
with zipfile.ZipFile(sys.argv[1], "a", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.write(sys.argv[2], "classes.dex")
' "$OUT/unsigned.apk" "$OUT/dex/classes.dex"

# 6. Zipalign
"$BUILD_TOOLS/zipalign" -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

# 7. Sign APK
KEYSTORE="${KEYSTORE_PATH:-$ROOT/tapvault-release.jks}"
KEY_ALIAS="${KEY_ALIAS:-tapvault}"
KEY_PASS="${KEY_PASS:-tapvault}"
APK_OUT="${APK_OUT:-$ROOT/TapVault-signed.apk}"

if [ ! -f "$KEYSTORE" ]; then
    "$JDK/bin/keytool" -genkeypair -v \
        -keystore "$KEYSTORE" \
        -alias "$KEY_ALIAS" \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass "$KEY_PASS" -keypass "$KEY_PASS" \
        -dname "CN=TapVault, O=LocalBuild, C=US"
fi

"$BUILD_TOOLS/apksigner" sign \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --ks "$KEYSTORE" \
    --ks-key-alias "$KEY_ALIAS" \
    --ks-pass "pass:$KEY_PASS" \
    --key-pass "pass:$KEY_PASS" \
    --out "$APK_OUT" \
    "$OUT/aligned.apk"

"$BUILD_TOOLS/apksigner" verify --verbose "$APK_OUT"
echo "SUCCESS: $APK_OUT"
