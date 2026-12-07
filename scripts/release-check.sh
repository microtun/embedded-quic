#!/usr/bin/env bash
# Validate the release locally without uploading anything. Run from any
# directory. The full feature-profile matrix in .github/workflows/ci.yml runs
# in CI, which the publish workflow requires; this checks the default and
# full algorithm builds with each logging backend.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Large fixed-capacity connection values can require substantial host test stack.
export RUST_MIN_STACK="${RUST_MIN_STACK:-16777216}"
export RUSTDOCFLAGS="${RUSTDOCFLAGS:--D warnings}"

cargo fmt --all -- --check
for feature_args in "" "--features all-algorithms,alloc,defmt" "--features all-algorithms,alloc,log"; do
    read -r -a flags <<< "$feature_args"
    echo "=== Validating ${feature_args:-default features} ==="
    cargo test --locked "${flags[@]}" --all-targets
    if [[ "$feature_args" == *all-algorithms* ]]; then
        cargo test --locked "${flags[@]}" --all-targets remaining_key_type_pairs -- --ignored
    fi
    cargo test --locked "${flags[@]}" --doc
    cargo clippy --locked "${flags[@]}" --all-targets -- -D warnings
    cargo doc --locked --no-deps "${flags[@]}"
    cargo check --locked --lib --target thumbv7em-none-eabihf "${flags[@]}"
done

cargo package --locked --list
cargo publish --locked --dry-run
