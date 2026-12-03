#!/usr/bin/env bash
# Build the phone-exit demo APK from already-built jniLibs (../build-native.sh).
#   ANDROID_HOME=~/android-sdk ./build-apk.sh            # unit tests + debug APK
#   ANDROID_HOME=~/android-sdk ./build-apk.sh assembleRelease
set -euo pipefail
cd "$(dirname "$0")/android"
export JAVA_HOME=${JAVA_HOME:-$HOME/.local/jdk}
export ANDROID_HOME=${ANDROID_HOME:-$HOME/android-sdk}
GRADLE=${GRADLE:-$HOME/.cache/phone-exit-tools/gradle-8.7/bin/gradle}
TASK=${1:-assembleDebug}
"$GRADLE" --no-daemon --console=plain -PreleaseAbi=arm64-v8a,x86_64 \
    testDebugUnitTest "$TASK"
find app/build/outputs/apk -name '*.apk' -newermt '-2 hours' -print
