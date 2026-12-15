"""Self-check for the PoC: verifies every claim the repository makes, from the sample files.

Runs without the original firmware and without network access.

Usage:
    python poc/selfcheck.py
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.hazmat.primitives.asymmetric import rsa

from hdcp import (DCP_E, DCP_N, FACSIMILE_LC128, KEYS_DIR, REPO_ROOT,
                  iter_certificates, load_key, parse_certificate,
                  pkcs1_v15_sha256_sign, pkcs1_v15_sha256_verify)
from receiver import Receiver
from transmitter import AuthenticationFailed, Transmitter

KEYSTORE = KEYS_DIR / 'hdcp2_receiver_keystore.json'
SAMPLES = REPO_ROOT / 'samples'

checks: list[tuple[str, bool]] = []


def check(name: str, ok: bool) -> None:
    checks.append((name, bool(ok)))


def main() -> int:
    store = json.loads(KEYSTORE.read_text(encoding='utf-8'))
    lc128 = bytes.fromhex(store['_lc128']['value_hex'])

    # --- global constant ----------------------------------------------------
    check('LC128 is 16 bytes', len(lc128) == 16)
    check('LC128 differs from the specification facsimile', lc128 != FACSIMILE_LC128)

    for prefix, entry in store.items():
        if prefix.startswith('_'):
            continue
        rid = entry['receiver_id_5']
        n = int(entry['modulus_n_hex'], 16)
        p = int(entry['prime_p_hex'], 16)
        q = int(entry['prime_q_hex'], 16)
        d = int(entry['private_exponent_d_hex'], 16)

        # --- key arithmetic -------------------------------------------------
        check(f'{prefix}: modulus is 1024-bit', n.bit_length() == 1024)
        check(f'{prefix}: p*q equals n', p * q == n)
        check(f'{prefix}: p and q differ', p != q)
        lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
        check(f'{prefix}: d*e == 1 mod lambda', (d * entry['public_exponent']) % lam == 1)

        # --- certificate ----------------------------------------------------
        sample = SAMPLES / f'cert_{rid}.bin'
        check(f'{prefix}: certificate sample present', sample.exists())
        if not sample.exists():
            continue
        cert = parse_certificate(sample.read_bytes())
        check(f'{prefix}: certificate verifies under kpubdcp', cert.verify_dcp())
        check(f'{prefix}: certificate modulus matches stored key', cert.modulus == n)
        check(f'{prefix}: certificate exponent matches', cert.exponent == entry['public_exponent'])

        # --- PEM ------------------------------------------------------------
        pem = KEYS_DIR / f'hdcp_rx_{rid}.pem'
        check(f'{prefix}: PEM present', pem.exists())
        if pem.exists():
            key = load_key(rid)
            nums = key.private_numbers()
            check(f'{prefix}: PEM n matches certificate', nums.public_numbers.n == n)

        # --- signature round trip -------------------------------------------
        msg = b'poC selfcheck challenge'
        sig = pkcs1_v15_sha256_sign(msg, d, n)
        check(f'{prefix}: derived signature accepted by certificate key',
              pkcs1_v15_sha256_verify(sig, msg, n, entry['public_exponent']))

        # --- live session ---------------------------------------------------
        if sample.exists() and pem.exists():
            receiver = Receiver(load_key(rid), sample.read_bytes(), lc128)
            tx = Transmitter()
            session = tx.authenticate(receiver, expect_pd=cert.protocol_descriptor)
            payload = b'frame payload for the selfcheck vector'.ljust(64, b'\x00')
            riv, ct = tx.encrypt_pes(session, payload, stream_ctr=2)
            check(f'{prefix}: session completed and frame decrypted',
                  receiver.decrypt_pes(riv, 2, 0, ct) == payload)

    # --- forged certificate must be rejected --------------------------------
    fake = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    forged = (secrets.token_bytes(5)
              + fake.public_key().public_numbers().n.to_bytes(128, 'big')
              + b'\x01\x00\x01' + b'\x00\x00'
              + secrets.token_bytes(384))
    check('forged certificate rejected by kpubdcp',
          not parse_certificate(forged).verify_dcp())

    width = max(len(n) for n, _ in checks)
    failures = 0
    for name, ok in checks:
        print(f'{name:{width}s}  {"PASS" if ok else "FAIL"}')
        failures += 0 if ok else 1
    print(f'\n{len(checks)} checks, {failures} failures')
    return 0 if failures == 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
