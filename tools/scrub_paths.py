"""Remove local absolute paths from the evidence files before publishing.

The keystore records where each key came from. On disk those paths point at the analysis scratch
directory, which is meaningless to a reader and leaks the author's local layout. Replace them
with a stable description of the source (vendor, model, firmware version, image file name).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYSTORE = ROOT / 'keys' / 'hdcp2_receiver_keystore.json'


def scrub_keystore() -> None:
    store = json.loads(KEYSTORE.read_text(encoding='utf-8'))
    for prefix, entry in store.items():
        if prefix.startswith('_'):
            continue
        cleaned = []
        for src in entry.get('all_sources_checked', []):
            path = src.get('path', '')
            cleaned.append({
                'vendor': src.get('vendor'),
                'model': src.get('model'),
                'firmware': src.get('firmware'),
                'image_filename': Path(path).name if path else None,
            })
        entry['all_sources_checked'] = cleaned
        entry.pop('source_image_sha256', None) if False else None
    KEYSTORE.write_text(json.dumps(store, indent=2, ensure_ascii=False), encoding='utf-8')
    print('keystore scrubbed')


ABS = re.compile(r'[A-Za-z]:\\\\[^"\']{3,}')


def scrub_other() -> None:
    for path in list((ROOT / 'evidence').glob('*.json')) + list((ROOT / 'keys').glob('*.json')):
        text = path.read_text(encoding='utf-8')
        original = text
        if 'hdcp_check_20261215' in text or 'hdcp_corpus_20261215' in text:
            # only strip absolute prefixes, keep the tail so provenance stays readable
            text = text.replace('D:\\\\Temp\\\\hdcp_check_20261215\\\\', '')
            text = text.replace('D:\\\\Temp\\\\hdcp_corpus_20261215\\\\', '')
            text = text.replace('D:\\Temp\\hdcp_check_20261215\\', '')
            text = text.replace('D:\\Temp\\hdcp_corpus_20261215\\', '')
        if text != original:
            path.write_text(text, encoding='utf-8')
            print(f'{path.relative_to(ROOT)}: paths made relative')


if __name__ == '__main__':
    scrub_keystore()
    scrub_other()
