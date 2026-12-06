#!/usr/bin/env python3
"""Regenerate the deterministic standalone ML-KEM test fixtures with OpenSSL 3.5+.

Only public test seeds are used. Never use these seeds in a real handshake.
"""
import hashlib
import hmac
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def expand_label(prk, label, size):
    label = b"tls13 " + label
    info = size.to_bytes(2, "big") + bytes([len(label)]) + label + b"\x00"
    previous = b""
    output = b""
    for i in range(1, (size + 31) // 32 + 1):
        previous = hmac.new(prk, previous + info + bytes([i]), hashlib.sha256).digest()
        output += previous
    return output[:size]


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True)


def generate(variant, ek_len, ct_len):
    domain = f"mquic MLKEM{variant} ephemeral key v1".encode()
    client_prk = hmac.digest(domain, bytes([3]) * 32, "sha256")
    server_prk = hmac.digest(domain, bytes([7]) * 32, "sha256")
    key_seed = expand_label(client_prk, b"mlkem keygen", 64)
    enc_seed = expand_label(server_prk, b"mlkem encaps", 32)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        key = tmp / "key.pem"
        public_key = tmp / "public.der"
        ciphertext = tmp / "ciphertext"
        secret = tmp / "secret"
        decapsulated = tmp / "decapsulated"
        openssl("genpkey", "-algorithm", f"ML-KEM-{variant}", "-pkeyopt",
                "hexseed:" + key_seed.hex(), "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public_key)
        openssl("pkeyutl", "-encap", "-inkey", key, "-pkeyopt",
                "hexikme:" + enc_seed.hex(), "-out", ciphertext, "-secret", secret)
        openssl("pkeyutl", "-decap", "-inkey", key, "-in", ciphertext, "-out", decapsulated)
        # ML-KEM SPKI ends with a byte-aligned BIT STRING of the raw public key.
        ek = public_key.read_bytes()[-ek_len:]
        ct = ciphertext.read_bytes()
        ss = secret.read_bytes()
        assert len(ek) == ek_len and len(ct) == ct_len and len(ss) == 32
        assert ss == decapsulated.read_bytes()
        target = ROOT / "src" / "testdata" / f"ml-kem-{variant}-openssl.hex"
        target.write_text("\n".join(value.hex() for value in (ek, ct, ss)) + "\n")
        print(f"Verified OpenSSL encapsulation/decapsulation: {target.name}")


if __name__ == "__main__":
    for case in [(768, 1184, 1088), (1024, 1568, 1568)]:
        generate(*case)
