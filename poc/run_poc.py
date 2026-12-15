"""End-to-end PoC: recovered key -> authenticated HDCP session -> decrypted frame.

Runs both halves of the protocol against each other using a real recovered key. The transmitter
enforces the same checks a monitor's source would: DCP certificate signature, SRM revocation,
H_prime, locality check, session key agreement.

Usage:
    python poc/run_poc.py                    # all keys in the keystore
    python poc/run_poc.py --key 19b2         # one identity
    python poc/run_poc.py --self-signed      # additionally show that a forged cert is rejected
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hdcp import (KEYS_DIR, REPO_ROOT, DCP_E, DCP_N, iter_certificates,
                  load_key, parse_certificate)
from receiver import Receiver
from transmitter import AuthenticationFailed, Transmitter

KEYSTORE = KEYS_DIR / 'hdcp2_receiver_keystore.json'


def load_keystore() -> dict:
    return json.loads(KEYSTORE.read_text(encoding='utf-8'))


def certificate_for(entry: dict) -> bytes:
    """Return the raw certrx for an identity.

    The certificate is public data: it ships in every affected monitor's firmware. The samples
    directory keeps the 522 bytes so the PoC runs without the original firmware present.
    """
    sample = REPO_ROOT / 'samples' / f'cert_{entry["receiver_id_5"]}.bin'
    if sample.exists():
        return sample.read_bytes()

    for source in entry.get('all_sources_checked', []):
        path = Path(source['path'])
        if not path.exists():
            continue
        for _offset, cert in iter_certificates(path.read_bytes()):
            if cert.receiver_id_hex == entry['receiver_id_5']:
                return cert.raw
    raise FileNotFoundError(
        f'no certificate for {entry["receiver_id_5"]}: sample missing and source image absent. '
        f'Run `python poc/extract_samples.py --from <firmware.bin>`.')


def run_identity(prefix: str, entry: dict, verbose: bool = True) -> bool:
    private_key = load_key(entry['receiver_id_5'])
    certificate = certificate_for(entry)
    lc128 = bytes.fromhex(load_keystore()['_lc128']['value_hex'])

    receiver = Receiver(private_key, certificate, lc128)
    transmitter = Transmitter()

    session = transmitter.authenticate(receiver, expect_pd=receiver.protocol_descriptor)
    plaintext = b'HDCP-protected frame payload (PoC test vector)'.ljust(96, b'\x00')
    riv, ciphertext = transmitter.encrypt_pes(session, plaintext, stream_ctr=4)
    recovered = receiver.decrypt_pes(riv, 4, 0, ciphertext)

    ok = recovered == plaintext
    if verbose:
        print(f'=== {prefix}  receiver_id={session.cert.receiver_id_hex}  '
              f'pd={session.cert.protocol_descriptor}')
        for line in session.transcript:
            print(f'    - {line}')
        print(f'    - frame decrypted: {ok}')
    return ok


def self_signed_demo() -> bool:
    """A forged certificate cannot pass: the DCP signature is not computable by an attacker."""
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    fake = _rsa.generate_private_key(public_exponent=65537, key_size=1024)
    cert = (secrets.token_bytes(5)
            + fake.public_key().public_numbers().n.to_bytes(128, 'big')
            + b'\x01\x00\x01' + b'\x00\x00'
            + secrets.token_bytes(384))          # signature cannot be produced
    parsed = parse_certificate(cert)
    rejected = not parsed.verify_dcp()
    print(f'self-signed certificate accepted by transmitter: {not rejected} '
          f'(DCP signature verify={parsed.verify_dcp()})')
    return rejected


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--key', help='identity prefix in the keystore, e.g. 19b2')
    ap.add_argument('--self-signed', action='store_true',
                    help='also demonstrate that a forged certificate is rejected')
    args = ap.parse_args()

    store = load_keystore()
    prefixes = [args.key] if args.key else [k for k in store if not k.startswith('_')]

    results = {}
    for prefix in prefixes:
        entry = store.get(prefix)
        if not entry:
            print(f'{prefix}: not in keystore', file=sys.stderr)
            continue
        try:
            results[prefix] = run_identity(prefix, entry)
        except Exception as exc:                     # noqa: BLE001 - report, do not crash
            print(f'{prefix}: {type(exc).__name__}: {exc}', file=sys.stderr)
            results[prefix] = False

    if args.self_signed:
        print()
        self_signed_demo()

    print()
    for prefix, ok in results.items():
        print(f'{prefix}: {"PASS" if ok else "FAIL"}')
    return 0 if all(results.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
