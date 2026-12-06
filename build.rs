use cfg_aliases::cfg_aliases;

fn main() {
    cfg_aliases! {
        // TLS_AES_256_GCM_SHA384 is the only suite that hashes with SHA-384.
        sha384: { feature = "aes-256-gcm" },
        cipher_suite: { any(
            feature = "aes-128-gcm",
            feature = "aes-256-gcm",
            feature = "chacha20-poly1305"
        ) },

        // Key exchange groups.
        curve25519: { any(feature = "x25519", feature = "x25519mlkem768") },
        nist_hybrid: { any(feature = "secp256r1mlkem768", feature = "secp384r1mlkem1024") },
        pure_mlkem: { any(feature = "ml-kem-768", feature = "ml-kem-1024") },
        mlkem: { any(feature = "x25519mlkem768", nist_hybrid, pure_mlkem) },
        key_exchange: { any(
            feature = "secp256r1",
            feature = "secp384r1",
            feature = "x25519",
            mlkem
        ) },

        // Signature schemes.
        ml_dsa: { any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87") },
        signature: { any(
            feature = "ecdsa-p256",
            feature = "ecdsa-p384",
            feature = "ed25519",
            ml_dsa
        ) },
    }
}
