#!/usr/bin/env bash
# Validate the release without uploading anything. Run from any directory.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Large fixed-capacity connection values can require substantial host test stack.
export RUST_MIN_STACK="${RUST_MIN_STACK:-16777216}"

cargo fmt --all -- --check
for features in heapless,curve25519 heapless alloc,curve25519 alloc; do
    echo "=== Validating $features ==="
    cargo test --locked --no-default-features --features "$features" --all-targets
    cargo test --locked --no-default-features --features "$features" --doc
    cargo clippy --locked --no-default-features --features "$features" --all-targets
    cargo doc --locked --no-default-features --features "$features" --no-deps
    cargo check --locked --lib --target thumbv7em-none-eabihf \
        --no-default-features --features "$features"
done

cargo package --locked --list
cargo publish --locked --dry-run
