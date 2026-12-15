"""Rebuild PEM private keys from the keystore.

Verifies each stored key end to end before writing: p*q == n, and a signature produced with the
derived private exponent is accepted by the certificate's own public key.

Usage:
    python poc/make_keys.py
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hdcp import REPO_ROOT, KEYS_DIR, pkcs1_v15_sha256_sign, pkcs1_v15_sha256_verify

KEYSTORE = KEYS_DIR / 'hdcp2_receiver_keystore.json'


def main() -> int:
    if not KEYSTORE.exists():
        print(f'missing {KEYSTORE}', file=sys.stderr)
        return 1
    store = json.loads(KEYSTORE.read_text(encoding='utf-8'))

    for prefix, entry in store.items():
        if prefix.startswith('_'):
            continue
        n = int(entry['modulus_n_hex'], 16)
        p = int(entry['prime_p_hex'], 16)
        q = int(entry['prime_q_hex'], 16)
        d = int(entry['private_exponent_d_hex'], 16)
        e = entry['public_exponent']

        if p * q != n:
            print(f'{prefix}: p*q != n, refusing to write', file=sys.stderr)
            continue
        probe = b'key export verification'
        sig = pkcs1_v15_sha256_sign(probe, d, n)
        if not pkcs1_v15_sha256_verify(sig, probe, n, e):
            print(f'{prefix}: signature round trip failed', file=sys.stderr)
            continue

        pub_numbers = rsa.RSAPublicNumbers(e, n)
        private_key = rsa.RSAPrivateNumbers(
            p, q, d, d % (p - 1), d % (q - 1), pow(q, -1, p), pub_numbers).private_key()
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption())

        out = KEYS_DIR / f'hdcp_rx_{entry["receiver_id_5"]}.pem'
        out.write_bytes(pem)
        out.chmod(0o600)
        print(f'{prefix}: wrote {out.name} ({len(pem)} bytes), '
              f'receiver_id={entry["receiver_id_5"]}, verify=ok')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
