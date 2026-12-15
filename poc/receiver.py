"""HDCP 2.x receiver, driven by a recovered private key.

This is the sink half of the protocol from HDCP IIA 2.3 section 2. It needs three things:

  * the receiver certificate (public, shipped inside monitor firmware)
  * the matching private key (recovered from that same firmware)
  * the global LC128 constant

The transmitter half lives in transmitter.py. Both are written from the specification so the
exchange can be exercised end to end without a display or an FPGA.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from hdcp import CERT_LEN, Certificate, parse_certificate

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


def aes_ctr_keystream(key: bytes, iv: bytes, nbytes: int) -> bytes:
    """AES-CTR with a 128-bit counter block, as HDCP defines it (figures 2.11 and 3.2).

    The library's CTR mode requires a 12-byte nonce while HDCP uses the full block as the
    counter, so counter mode is built from ECB.
    """
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    blocks = (nbytes + 15) // 16
    start = int.from_bytes(iv, 'big')
    counters = [((start + i) % (1 << 128)).to_bytes(16, 'big') for i in range(blocks)]
    return b''.join(ecb.update(c) for c in counters)[:nbytes]


def aes_ctr_xor(key: bytes, iv: bytes, data: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, aes_ctr_keystream(key, iv, len(data))))


def derive_dkey(km: bytes, rn: bytes, rtx: bytes, ctr: int, rrx: bytes,
                hdcp20: bool = True) -> bytes:
    """dkey_i per section 2.7: key = km XOR rn, IV = rtx || ctr for 2.0/2.1 devices."""
    rn_padded = b'\x00' * (len(km) - len(rn)) + rn
    key = bytes(a ^ b for a, b in zip(km, rn_padded))
    ctr_bytes = ctr.to_bytes(8, 'big')
    iv = rtx + (ctr_bytes if hdcp20 else bytes(a ^ b for a, b in zip(rrx, ctr_bytes)))
    return aes_ctr_keystream(key, iv, 16)


class Receiver:
    """The sink half. Each method consumes a transmitter message and returns the reply."""

    def __init__(self, private_key: rsa.RSAPrivateKey, certificate: bytes, lc128: bytes):
        if len(certificate) != CERT_LEN:
            raise ValueError(f'certificate must be {CERT_LEN} bytes')
        self.key = private_key
        self.certificate_bytes = certificate
        self.cert: Certificate = parse_certificate(certificate)
        self.lc128 = lc128
        self._km = self._rtx = self._rrx = self._rn = None
        self._kd = self._ks = None
        self._content_key = None

    @property
    def protocol_descriptor(self) -> int:
        return self.cert.protocol_descriptor

    @property
    def receiver_id(self) -> bytes:
        return self.cert.receiver_id

    # -- AKE -----------------------------------------------------------------
    def on_ake_no_stored_km(self, ekpub_km: bytes, rtx: bytes) -> bytes:
        """Decrypt the master key and return rrx. Needs the private key; nothing else can."""
        self._km = self.key.decrypt(ekpub_km, OAEP)
        self._rtx = rtx
        self._rrx = secrets.token_bytes(8)
        self._kd = (derive_dkey(self._km, b'\x00' * 8, rtx, 0, self._rrx)
                    + derive_dkey(self._km, b'\x00' * 8, rtx, 1, self._rrx))
        return self._rrx

    def h_prime(self, tx_version: int, rx_version: int,
                tx_caps: bytes, rx_caps: bytes) -> bytes:
        head = bytes([self._rtx[0]]) + self._rtx[1:]
        if self.protocol_descriptor == 1:
            head += bytes([rx_version]) + rx_caps + bytes([tx_version]) + tx_caps
        return hmac.new(self._kd, head, hashlib.sha256).digest()

    # -- locality ------------------------------------------------------------
    def l_prime(self, rn: bytes) -> bytes:
        rrx_padded = b'\x00' * (len(self._kd) - len(self._rrx)) + self._rrx
        key = bytes(a ^ b for a, b in zip(self._kd, rrx_padded))
        self._rn = rn
        return hmac.new(key, rn, hashlib.sha256).digest()

    # -- session key exchange ------------------------------------------------
    def on_ske(self, edkey_ks: bytes) -> bytes:
        dkey2 = derive_dkey(self._km, self._rn, self._rtx, 2, self._rrx)
        rrx_padded = b'\x00' * (len(dkey2) - len(self._rrx)) + self._rrx
        self._ks = bytes(a ^ b ^ c for a, b, c in zip(edkey_ks, dkey2, rrx_padded))
        self._content_key = bytes(a ^ b for a, b in zip(self._ks, self.lc128))
        return self._ks

    # -- content -------------------------------------------------------------
    def decrypt_pes(self, riv: bytes, stream_ctr: int, input_ctr: int, data: bytes) -> bytes:
        iv = (bytes(a ^ b for a, b in zip(riv, stream_ctr.to_bytes(4, 'big')))
              + input_ctr.to_bytes(8, 'big'))
        return aes_ctr_xor(self._content_key, iv, data)
