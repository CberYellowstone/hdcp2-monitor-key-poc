"""HDCP 2.x primitives: certificate parsing, DCP signature verification, key import.

Self-contained; depends only on the Python standard library and `cryptography`.
Paths are resolved relative to the repository root, so the PoC runs from a clean checkout.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

REPO_ROOT = Path(__file__).resolve().parent.parent
KEYS_DIR = REPO_ROOT / 'keys'

# Production DCP LLC public key, HDCP IIA 2.3, Appendix B, Table B.1.
DCP_N = int(
    'B0E9AA45F129BA0A1CBE175728EB2B4E'
    '8FD0C06AAD79980F8D438D4704B82BF4'
    '152156190140013BD09190629E89C227'
    '8ECFB6DBCE3F721050938C2329837B80'
    '64A759E861674CBCD858B8F1D4F82C37'
    '9816260E4EF94EEE24DECCD14B4BC506'
    '7AFB4965E6C00083481E8E422A53A0F5'
    '37292B5AF973C59AA1B5B5747C06DC7B'
    '7CDC6C6E826B4988D41B25E0EED179BD'
    '3985FA4F25EC701923C1B9A6D97E3EDA'
    '48A958E318141E9F307F4CA8AE532266'
    '2BBE24CB4766FC83CF5C2D1E3AABAB06'
    'BE05AA1A9B2DB7A654F3632B97BF93BE'
    'C1AF2139490CE93190CCC2BB3C02C4E2'
    'BDBD2F84639BD2DD783E90C6C5AC1677'
    '2E696C77FDED8A4D6A8CA3A9256C21FD'
    'B2940C84AA07292646F79B3A1987E09F'
    'EB30A8F564EB07F1E9DBF9AF2C8B697E'
    '2E67393FF3A6E5CDDA249BA27872F0A2'
    '27C3E025B4A1046A598027B5DAB4B453'
    '973B2899ACF496270F7F300C4AAFCB9E'
    'D87128243EBC3515BE13EBAF4301BD61'
    '2454349F733EB5109FC9FC80E84DE332'
    '968F88102325F3D33E6E6DBBDC2966EB',
    16,
)
DCP_E = 3

# Specification facsimile LC128 (Table D.1). Test-only value, never used in production.
FACSIMILE_LC128 = bytes.fromhex('93ce5a56a0a1f4f73c658a1bd2aef0f7')

SHA256_DIGEST_INFO = bytes.fromhex('3031300d060960864801650304020105000420')

CERT_LEN = 522
CERT_ID_LEN = 5
CERT_MOD_LEN = 128
CERT_EXP_LEN = 3
CERT_FLAGS_LEN = 2
CERT_SIG_LEN = 384


@dataclass(frozen=True)
class Certificate:
    """A parsed 522-byte HDCP 2.x receiver certificate (certrx)."""
    raw: bytes
    receiver_id: bytes
    modulus: int
    exponent: int
    flags: bytes
    signature: bytes

    @property
    def receiver_id_hex(self) -> str:
        return self.receiver_id.hex()

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    @property
    def protocol_descriptor(self) -> int:
        """High nibble of the 2-byte protocol/reserved field; 0 or 1 in practice."""
        return self.flags[0] >> 4

    def signed_body(self) -> bytes:
        return self.raw[:CERT_ID_LEN + CERT_MOD_LEN + CERT_EXP_LEN + CERT_FLAGS_LEN]

    def verify_under(self, n: int, e: int) -> bool:
        return pkcs1_v15_sha256_verify(self.signature, self.signed_body(), n, e)

    def verify_dcp(self) -> bool:
        return self.verify_under(DCP_N, DCP_E)


def pkcs1_v15_sha256_verify(signature: bytes, message: bytes, n: int, e: int) -> bool:
    """RSASSA-PKCS1-v1_5 with SHA-256, verified through integer arithmetic."""
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, 'big')
    if s >= n:
        return False
    encoded = pow(s, e, n).to_bytes(k, 'big')
    tail = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    pad = k - 3 - len(tail)
    if pad < 8:
        return False
    return encoded == b'\x00\x01' + b'\xff' * pad + b'\x00' + tail


def pkcs1_v15_sha256_sign(message: bytes, d: int, n: int) -> bytes:
    k = (n.bit_length() + 7) // 8
    tail = SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    pad = k - 3 - len(tail)
    encoded = b'\x00\x01' + b'\xff' * pad + b'\x00' + tail
    return pow(int.from_bytes(encoded, 'big'), d, n).to_bytes(k, 'big')


def parse_certificate(blob: bytes) -> Certificate:
    if len(blob) != CERT_LEN:
        raise ValueError(f'certificate must be {CERT_LEN} bytes, got {len(blob)}')
    off = 0
    receiver_id = blob[off:off + CERT_ID_LEN]
    off += CERT_ID_LEN
    modulus = int.from_bytes(blob[off:off + CERT_MOD_LEN], 'big')
    off += CERT_MOD_LEN
    exponent = int.from_bytes(blob[off:off + CERT_EXP_LEN], 'big')
    off += CERT_EXP_LEN
    flags = blob[off:off + CERT_FLAGS_LEN]
    off += CERT_FLAGS_LEN
    signature = blob[off:off + CERT_SIG_LEN]
    return Certificate(blob, receiver_id, modulus, exponent, flags, signature)


def iter_certificates(data: bytes):
    """Yield every candidate certificate whose DCP signature verifies.

    Candidates are located by the public exponent 0x010001. The 2-byte protocol/reserved field
    is 0x1000 in the specification example but 0x0000 in most vendor images, so matching on a
    fixed 5-byte pattern silently drops the 0x0000 variant; the signature check is what decides.
    """
    for m in re.finditer(b'\x01\x00\x01', data):
        start = m.start() - CERT_ID_LEN - CERT_MOD_LEN
        if start < 0 or start + CERT_LEN > len(data):
            continue
        cert = parse_certificate(data[start:start + CERT_LEN])
        if cert.verify_dcp():
            yield start, cert


def load_key(receiver_id_hex: str) -> rsa.RSAPrivateKey:
    pem = KEYS_DIR / f'hdcp_rx_{receiver_id_hex}.pem'
    if not pem.exists():
        raise FileNotFoundError(
            f'{pem} not found. Run `python poc/make_keys.py` to regenerate it from the keystore.')
    return serialization.load_pem_private_key(pem.read_bytes(), password=None)


def key_components(private_key: rsa.RSAPrivateKey) -> dict:
    nums = private_key.private_numbers()
    pub = nums.public_numbers
    return {
        'n': pub.n,
        'e': pub.e,
        'd': nums.d,
        'p': nums.p,
        'q': nums.q,
    }


def derive_private_exponent(p: int, q: int, e: int) -> int:
    import math
    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    return pow(e, -1, lam)
