#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=15.0
case ${1:-iphoneos} in
  iphoneos) target=aarch64-apple-ios ;;
  iphonesimulator) if [ "$(uname -m)" = arm64 ]; then target=aarch64-apple-ios-sim; else target=x86_64-apple-ios; fi ;;
  *) exit 2 ;;
esac
rustup target add "$target"
cargo build --locked --target "$target" --profile mobile -p porthub-mobile
out=mobile/app/ios/Native/${1:-iphoneos}
mkdir -p "$out"
cp "${CARGO_TARGET_DIR:-target}/$target/mobile/libporthub_mobile.a" "$out/"
