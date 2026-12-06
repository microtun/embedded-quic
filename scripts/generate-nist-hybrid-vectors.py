#!/usr/bin/env python3
"""Generate RFC 10024 NIST hybrid fixtures with OpenSSL 3.5+ and cryptography.
Public test seeds only; never use these keys in a real handshake.
"""
import hashlib
import hmac
from pathlib import Path
import subprocess
import tempfile

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]


def expand_label(prk, label, size, context=b""):
    label = b"tls13 " + label
    info = size.to_bytes(2, "big") + bytes([len(label)]) + label + bytes([len(context)]) + context
    previous = b""
    output = b""
    for i in range(1, (size + 31) // 32 + 1):
        previous = hmac.new(prk, previous + info + bytes([i]), hashlib.sha256).digest()
        output += previous
    return output[:size]


def scalar(seed, name, curve):
    prk = hmac.digest(f"mquic {name} ECDHE v1".encode(), seed, "sha256")
    for counter in range(16):
        candidate = int.from_bytes(expand_label(prk, b"ecdhe scalar", curve.key_size // 8, bytes([counter])), "big")
        if 0 < candidate < curve.group_order:
            return ec.derive_private_key(candidate, curve)
    raise ValueError("scalar sampling failed")


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True)


def generate(name, curve, variant, ek_len, ct_len):
    client_seed, server_seed = bytes([3]) * 32, bytes([7]) * 32
    c = scalar(client_seed, name, curve)
    s = scalar(server_seed, name, curve)
    client_point = c.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    server_point = s.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    ecdh = c.exchange(ec.ECDH(), s.public_key())
    assert ecdh == s.exchange(ec.ECDH(), c.public_key())
    domain = f"mquic {name} KEM v1".encode()
    key_seed = expand_label(hmac.digest(domain, client_seed, "sha256"), b"mlkem keygen", 64)
    enc_seed = expand_label(hmac.digest(domain, server_seed, "sha256"), b"mlkem encaps", 32)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        key, public, ct, ss, dec = [tmp / n for n in ("key.pem", "public.der", "ct", "ss", "dec")]
        openssl("genpkey", "-algorithm", f"ML-KEM-{variant}", "-pkeyopt", "hexseed:" + key_seed.hex(), "-out", key)
        openssl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public)
        openssl("pkeyutl", "-encap", "-inkey", key, "-pkeyopt", "hexikme:" + enc_seed.hex(), "-out", ct, "-secret", ss)
        openssl("pkeyutl", "-decap", "-inkey", key, "-in", ct, "-out", dec)
        ek = public.read_bytes()[-ek_len:]
        ciphertext, kem_secret = ct.read_bytes(), ss.read_bytes()
        assert len(ek) == ek_len and len(ciphertext) == ct_len
        assert len(kem_secret) == 32 and kem_secret == dec.read_bytes()
        offer, reply, shared = client_point + ek, server_point + ciphertext, ecdh + kem_secret
        target = ROOT / "src" / "testdata" / f"{name.lower()}-openssl.hex"
        target.write_text("\n".join(v.hex() for v in (offer, reply, shared)) + "\n")
        print(f"Verified {name}: {len(offer)}/{len(reply)}/{len(shared)} bytes")


if __name__ == "__main__":
    generate("SecP256r1MLKEM768", ec.SECP256R1(), 768, 1184, 1088)
    generate("SecP384r1MLKEM1024", ec.SECP384R1(), 1024, 1568, 1568)
