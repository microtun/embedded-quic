#!/usr/bin/env bash
# Validate the release without uploading anything. Run from any directory.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Large fixed-capacity connection values can require substantial host test stack.
export RUST_MIN_STACK="${RUST_MIN_STACK:-16777216}"

cargo fmt --all -- --check
for feature_args in '' '--no-default-features' '--features alloc' '--no-default-features --features alloc'; do
    read -r -a flags <<< "$feature_args"
    echo "=== Validating ${feature_args:-default features} ==="
    cargo test --locked "${flags[@]}" --all-targets
    cargo test --locked "${flags[@]}" --doc
    cargo clippy --locked "${flags[@]}" --all-targets
    cargo doc --locked "${flags[@]}" --no-deps
    cargo check --locked --lib --target thumbv7em-none-eabihf "${flags[@]}"
done

cargo package --locked --list
cargo publish --locked --dry-run
