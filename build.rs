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
        // The X25519 hybrid also uses the shared classical curve helpers.
        ecdh_helpers: { any(curve25519, feature = "secp256r1", feature = "secp384r1") },
        p256_kex: { any(feature = "secp256r1", feature = "secp256r1mlkem768") },
        p384_kex: { any(feature = "secp384r1", feature = "secp384r1mlkem1024") },
        mlkem768: { any(
            feature = "ml-kem-768",
            feature = "x25519mlkem768",
            feature = "secp256r1mlkem768"
        ) },
        mlkem1024: { any(feature = "ml-kem-1024", feature = "secp384r1mlkem1024") },
        hybrid_kex: { any(feature = "x25519mlkem768", nist_hybrid) },
        pure_mlkem: { any(feature = "ml-kem-768", feature = "ml-kem-1024") },
        mlkem: { any(hybrid_kex, pure_mlkem) },
        key_exchange: { any(
            feature = "secp256r1",
            feature = "secp384r1",
            feature = "x25519",
            mlkem
        ) },

        // Key exchanges that derive ephemeral material using HKDF.
        kex_hkdf_expand: { any(feature = "secp384r1", mlkem) },
        kex_hkdf_extract: { any(curve25519, kex_hkdf_expand) },

        // Groups supported by the rustls providers in the interoperability tests.
        // Unlike key_exchange, this excludes SecP384r1MLKEM1024.
        interop_key_exchange: { any(
            curve25519,
            pure_mlkem,
            feature = "secp256r1",
            feature = "secp384r1",
            feature = "secp256r1mlkem768"
        ) },

        // Signature schemes.
        ml_dsa: { any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87") },
        ecdsa: { any(feature = "ecdsa-p256", feature = "ecdsa-p384") },
        classical_signature: { any(ecdsa, feature = "ed25519") },
        signature: { any(classical_signature, ml_dsa) },
    }
}
