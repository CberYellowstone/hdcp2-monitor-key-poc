"""Scan a firmware image for HDCP 2.x receiver certificates and report exposures.

Usage:
    python poc/scan_firmware.py <image.bin> [more images ...]
    python poc/scan_firmware.py --from-factors <image.bin>

Without --from-factors the tool reports every DCP-signed certificate in the image.
With --from-factors it additionally reports whether the two prime factors of each certificate's
modulus are stored in the same image, which is the condition that turns a public certificate
into a usable private key.

Only public certificate data and booleans are printed; key values are never written to stdout.
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hdcp import iter_certificates


def find_factors(data: bytes, modulus: int):
    """Return the offsets of up to two 512-bit windows whose product equals the modulus."""
    hits = []
    for i in range(0, len(data) - 64):
        value = int.from_bytes(data[i:i + 64], 'big')
        if 1 < value < modulus and math.gcd(modulus, value) not in (1, modulus):
            hits.append(i)
            if len(hits) >= 2:
                break
    if len(hits) < 2:
        return hits, False
    p = int.from_bytes(data[hits[0]:hits[0] + 64], 'big')
    q = int.from_bytes(data[hits[1]:hits[1] + 64], 'big')
    return hits, p * q == modulus


def scan(path: Path, check_factors: bool) -> int:
    data = path.read_bytes()
    rows = list(iter_certificates(data))
    if not rows:
        print(f'{path.name}: no DCP-signed certificate')
        return 0
    print(f'{path.name}: {len(rows)} certificate(s), {len(data)} bytes')
    for offset, cert in rows:
        line = (f'  offset={offset:<9d} receiver_id={cert.receiver_id_hex} '
                f'cert_sha256={cert.sha256[:16]} pd={cert.protocol_descriptor} '
                f'modulus_bits={cert.modulus.bit_length()} e={cert.exponent}')
        print(line)
        if check_factors:
            offsets, complete = find_factors(data, cert.modulus)
            print(f'    factor windows={offsets} private_key_present={complete}')
    return len(rows)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('images', nargs='+', type=Path)
    ap.add_argument('--from-factors', action='store_true',
                    help='also check whether the private factors sit in the same image')
    args = ap.parse_args()

    total = 0
    for image in args.images:
        if not image.exists():
            print(f'{image}: not found', file=sys.stderr)
            continue
        total += scan(image, args.from_factors)
    return 0 if total else 1


if __name__ == '__main__':
    raise SystemExit(main())
