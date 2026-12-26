#!/bin/bash
# Build the untethered-persistence PoC APK (self-signed, debug keystore).
#
# Requires an Android SDK + NDK. Point these at your install, e.g.:
#   export ANDROID_SDK=$HOME/Android/Sdk
#   export ANDROID_NDK=$ANDROID_SDK/ndk/27.1.12297006
# The device runs 32-bit apps only, so the JNI lib is armeabi-v7a.
set -e
cd "$(dirname "$0")"

: "${ANDROID_SDK:?set ANDROID_SDK to your SDK root}"
: "${ANDROID_NDK:?set ANDROID_NDK to your NDK root}"
BT="${ANDROID_BUILD_TOOLS:-$ANDROID_SDK/build-tools/35.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$ANDROID_SDK/platforms/android-33/android.jar}"
# NDK clang host dir differs per OS (linux-x86_64 / darwin-x86_64 / windows-x86_64)
NDKBIN="$(dirname "$(find "$ANDROID_NDK/toolchains/llvm/prebuilt" -name 'armv7a-linux-androideabi21-clang*' | head -1)")"
CC="$NDKBIN/armv7a-linux-androideabi21-clang"
JAVAC="${JAVAC:-javac}"

echo "== [1] build libtimroot.so (armeabi-v7a JNI) =="
mkdir -p out/lib/armeabi-v7a
"$CC" -DBUILD_JNI -shared -fPIC -O2 -s -o out/lib/armeabi-v7a/libtimroot.so timroot32.c

echo "== [2] javac =="
rm -rf out/classes; mkdir -p out/classes
"$JAVAC" -source 8 -target 8 -classpath "$ANDROID_JAR" -d out/classes src/com/timr/boot/*.java

echo "== [3] d8 -> classes.dex =="
rm -rf out/dex; mkdir -p out/dex
"$BT/d8" --lib "$ANDROID_JAR" --min-api 21 --output out/dex out/classes/com/timr/boot/*.class

echo "== [4] aapt2 link -> base.apk =="
"$BT/aapt2" link -o out/base.apk -I "$ANDROID_JAR" \
  --manifest AndroidManifest.xml --min-sdk-version 21 --target-sdk-version 25

echo "== [5] insert dex + .so into apk =="
cp out/base.apk out/unsigned.apk
python3 -I - <<'PY'
import zipfile
apk="out/unsigned.apk"
z=zipfile.ZipFile(apk,"a",zipfile.ZIP_DEFLATED)
z.write("out/dex/classes.dex","classes.dex")
z.write("out/lib/armeabi-v7a/libtimroot.so","lib/armeabi-v7a/libtimroot.so")
z.close()
PY

echo "== [6] zipalign =="
rm -f out/aligned.apk
"$BT/zipalign" -f 4 out/unsigned.apk out/aligned.apk

echo "== [7] self-signed debug keystore (throwaway) =="
if [ ! -f timroot.ks ]; then
  keytool -genkeypair -keystore timroot.ks -storepass timroot -keypass timroot \
    -alias timroot -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=TimRoot"
fi

echo "== [8] apksigner sign =="
rm -f out/timroot.apk
"$BT/apksigner" sign --ks timroot.ks --ks-pass pass:timroot --key-pass pass:timroot \
  --min-sdk-version 21 --out out/timroot.apk out/aligned.apk
"$BT/apksigner" verify --min-sdk-version 21 out/timroot.apk && echo "SIGN OK"
echo "DONE: out/timroot.apk"
