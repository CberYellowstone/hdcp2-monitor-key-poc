"""Extract the public certificate bytes for each identity into samples/.

Certificates are public data: DCP publishes the format and every affected monitor ships the same
522 bytes in its firmware. Storing them makes the PoC self-contained so a reader does not need to
re-download gigabytes of vendor firmware to run it.

Usage:
    python poc/extract_samples.py --from <image.bin> [--from <image2.bin> ...]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hdcp import REPO_ROOT, iter_certificates

SAMPLES = REPO_ROOT / 'samples'
KEYSTORE = REPO_ROOT / 'keys' / 'hdcp2_receiver_keystore.json'


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--from', dest='images', action='append', required=True, type=Path,
                    help='firmware image containing a DCP-signed certificate')
    ap.add_argument('--all', action='store_true',
                    help='write every certificate found, not just the first per identity')
    args = ap.parse_args()

    wanted = set()
    if KEYSTORE.exists():
        store = json.loads(KEYSTORE.read_text(encoding='utf-8'))
        wanted = {v['receiver_id_5'] for k, v in store.items() if not k.startswith('_')}

    SAMPLES.mkdir(exist_ok=True)
    written = {}
    for image in args.images:
        if not image.exists():
            print(f'{image}: not found', file=sys.stderr)
            continue
        for offset, cert in iter_certificates(image.read_bytes()):
            rid = cert.receiver_id_hex
            if wanted and rid not in wanted:
                continue
            if rid in written and not args.all:
                continue
            out = SAMPLES / f'cert_{rid}.bin'
            out.write_bytes(cert.raw)
            written[rid] = (out, offset, image.name)
            print(f'{rid}: wrote {out.name} ({len(cert.raw)} bytes) from {image.name}@{offset}')

    if not written:
        print('no certificates extracted', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
