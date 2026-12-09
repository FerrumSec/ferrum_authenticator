#!/usr/bin/env bash
# Regenerates the Swift and Kotlin bindings for the `ferrum-ffi` crate.
#
# Usage:
#   core/generate-bindings.sh
#
# Run this after any change to ffi's exported interface (any `#[uniffi::export]`
# item, or any type it exposes) and commit the result. See core/README.md.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$SCRIPT_DIR"
REPO_ROOT="$(cd "$CORE_DIR/.." && pwd)"

SWIFT_OUT_DIR="$REPO_ROOT/ios/Generated"
KOTLIN_OUT_DIR="$REPO_ROOT/android/app/src/main/kotlin/generated"

cd "$CORE_DIR"

echo "==> Building ferrum-ffi (cdylib)"
cargo build -p ferrum-ffi

# Locate the freshly built cdylib for the host platform. uniffi-bindgen reads
# UniFFI metadata embedded in this library (library mode: no .udl file, no
# build.rs) rather than parsing Rust source.
case "$(uname -s)" in
    Darwin) LIB_NAME="libferrum_ffi.dylib" ;;
    Linux)  LIB_NAME="libferrum_ffi.so" ;;
    *)      echo "Unsupported host platform for binding generation: $(uname -s)" >&2; exit 1 ;;
esac
LIB_PATH="$CORE_DIR/target/debug/$LIB_NAME"

if [[ ! -f "$LIB_PATH" ]]; then
    echo "Expected built library at $LIB_PATH but it does not exist." >&2
    exit 1
fi

echo "==> Generating Swift bindings -> $SWIFT_OUT_DIR"
rm -rf "$SWIFT_OUT_DIR"
mkdir -p "$SWIFT_OUT_DIR"
cargo run -p ferrum-ffi --bin uniffi-bindgen -- generate \
    --library "$LIB_PATH" \
    --language swift \
    --out-dir "$SWIFT_OUT_DIR"

echo "==> Generating Kotlin bindings -> $KOTLIN_OUT_DIR"
rm -rf "$KOTLIN_OUT_DIR"
mkdir -p "$KOTLIN_OUT_DIR"
cargo run -p ferrum-ffi --bin uniffi-bindgen -- generate \
    --library "$LIB_PATH" \
    --language kotlin \
    --out-dir "$KOTLIN_OUT_DIR"

echo "==> Done."
echo "    Swift:  $SWIFT_OUT_DIR"
echo "    Kotlin: $KOTLIN_OUT_DIR"
