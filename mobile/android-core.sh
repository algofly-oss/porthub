#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
ndk=${ANDROID_NDK_HOME:-${ANDROID_HOME:?}/ndk/28.2.13676358}
case $(uname) in Darwin) host=darwin-x86_64;; Linux) host=linux-x86_64;; esac
export PATH="$ndk/toolchains/llvm/prebuilt/$host/bin:$PATH"
for abi in arm64-v8a x86_64; do
  case $abi in arm64-v8a) arch=aarch64;; *) arch=x86_64;; esac
  target=$arch-linux-android
  cc=${target}26-clang
  key=${arch}_linux_android
  upper=$(echo "$key" | tr '[:lower:]' '[:upper:]')
  export "CC_$key=$cc" "AR_$key=llvm-ar" "CARGO_TARGET_${upper}_LINKER=$cc"
  cargo build --locked -p porthub-mobile --target "$target" --profile mobile
  out=mobile/app/android/app/src/main/jniLibs/$abi
  mkdir -p "$out"
  "$cc" -shared -Wl,-z,max-page-size=16384,--exclude-libs,ALL -s mobile/android.c "${CARGO_TARGET_DIR:-target}/$target/mobile/libporthub_mobile.a" -llog -landroid -ldl -lm -o "$out/libphone.so"
done
