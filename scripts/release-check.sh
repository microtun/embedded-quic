#!/usr/bin/env bash
# Validate the release without uploading anything. Run from any directory.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Large fixed-capacity connection values can require substantial host test stack.
export RUST_MIN_STACK="${RUST_MIN_STACK:-16777216}"

cargo fmt --all -- --check
for feature_args in \
    '' \
    '--features alloc' \
    '--no-default-features --features x25519,ed25519,chacha20-poly1305' \
    '--no-default-features --features secp256r1,ecdsa-p256,chacha20-poly1305' \
    '--no-default-features --features x25519mlkem768,ed25519,chacha20-poly1305' \
    '--no-default-features --features x25519,ml-dsa-65,chacha20-poly1305' \
    '--no-default-features --features secp256r1,ml-dsa-87,chacha20-poly1305' \
    '--no-default-features --features x25519,ecdsa-p256,chacha20-poly1305' \
    '--no-default-features --features x25519,ecdsa-p384,chacha20-poly1305' \
    '--no-default-features --features secp384r1,ecdsa-p384,aes-256-gcm' \
    '--no-default-features --features secp384r1,ed25519,chacha20-poly1305' \
    '--no-default-features --features secp384r1,ml-dsa-87,chacha20-poly1305' \
    '--no-default-features --features secp384r1mlkem1024,ecdsa-p384,aes-256-gcm' \
    '--no-default-features --features secp256r1,ed25519,chacha20-poly1305' \
    '--features aes-256-gcm' \
    '--features ed25519,aes-256-gcm' \
    '--features ed25519' \
    '--features alloc,ml-dsa-87' \
    '--no-default-features --features ml-kem-768,ml-dsa-65,chacha20-poly1305' \
    '--no-default-features --features ml-kem-768,ed25519,aes-256-gcm' \
    '--no-default-features --features ml-kem-1024,ml-dsa-87,chacha20-poly1305' \
    '--no-default-features --features ml-kem-1024,ed25519,chacha20-poly1305' \
    '--no-default-features --features ml-kem-768,ml-kem-1024,ed25519,chacha20-poly1305' \
    '--features ml-kem-768,ml-kem-1024,ed25519,alloc' \
    '--no-default-features --features secp256r1mlkem768,ed25519,chacha20-poly1305' \
    '--no-default-features --features secp256r1mlkem768,ml-dsa-65,aes-256-gcm' \
    '--no-default-features --features secp384r1mlkem1024,ml-dsa-87,aes-256-gcm' \
    '--no-default-features --features secp384r1mlkem1024,ed25519,chacha20-poly1305' \
    '--features secp256r1mlkem768,secp384r1mlkem1024,ed25519,alloc' \
    '--all-features' \
    '--no-default-features --features x25519,ed25519,aes-128-gcm' \
    '--no-default-features --features x25519,ed25519,aes-256-gcm' \
    '--no-default-features --features x25519,ed25519,aes-256-gcm,aes-128-gcm' \
    '--features ed25519,aes-128-gcm'; do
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
