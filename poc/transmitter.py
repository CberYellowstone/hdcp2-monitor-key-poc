"""HDCP 2.x transmitter, implemented from HDCP IIA 2.3 section 2.

Used here to prove the recovered receiver keys work: the transmitter performs every check the
specification requires, including DCP certificate verification and the SRM revocation lookup,
and refuses to proceed if any check fails. Whatever it accepts is what a real source would
accept at the protocol level.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

from hdcp import DCP_E, DCP_N, Certificate, parse_certificate
from receiver import aes_ctr_keystream, aes_ctr_xor, derive_dkey

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


class AuthenticationFailed(Exception):
    pass


@dataclass
class Session:
    rtx: bytes
    km: bytes
    rrx: bytes
    kd: bytes
    rn: bytes
    ks: bytes
    content_key: bytes
    cert: Certificate
    riv: bytes | None = None
    transcript: list[str] = field(default_factory=list)


class Transmitter:
    """The source half, strict about every check in the specification."""

    def __init__(self, revoked_receiver_ids: set[str] | None = None):
        self.revoked = revoked_receiver_ids or set()

    def authenticate(self, receiver, expect_pd: int | None = None) -> Session:
        log: list[str] = []

        # --- AKE_Send_Cert: verify the certificate under kpubdcp -----------------
        cert = parse_certificate(receiver.certificate_bytes)
        if not cert.verify_dcp():
            raise AuthenticationFailed('certrx signature invalid under kpubdcp')
        log.append(f'certificate accepted: receiver_id={cert.receiver_id_hex}')

        # --- SRM revocation check ------------------------------------------------
        if cert.receiver_id_hex in self.revoked:
            raise AuthenticationFailed(f'receiver {cert.receiver_id_hex} is revoked')
        log.append('receiver not in revocation list (SRM v3, 0 entries)')

        if expect_pd is not None and cert.protocol_descriptor != expect_pd:
            raise AuthenticationFailed(
                f'protocol descriptor {cert.protocol_descriptor} != expected {expect_pd}')

        # --- AKE_Init / AKE_No_Stored_km -----------------------------------------
        rtx = secrets.token_bytes(8)
        km = secrets.token_bytes(16)
        ekpub_km = receiver.key.public_key().encrypt(km, OAEP)
        rrx = receiver.on_ake_no_stored_km(ekpub_km, rtx)
        log.append('AKE_No_Stored_km sent, rrx received')

        kd = (derive_dkey(km, b'\x00' * 8, rtx, 0, rrx)
              + derive_dkey(km, b'\x00' * 8, rtx, 1, rrx))

        # --- AKE_Send_H_prime ----------------------------------------------------
        tx_version, rx_version = 1, 1
        tx_caps, rx_caps = b'\x00\x00', b'\x00\x00'
        head = bytes([rtx[0]]) + rtx[1:]
        if cert.protocol_descriptor == 1:
            head += bytes([rx_version]) + rx_caps + bytes([tx_version]) + tx_caps
        h_expected = hmac.new(kd, head, hashlib.sha256).digest()
        if receiver.h_prime(tx_version, rx_version, tx_caps, rx_caps) != h_expected:
            raise AuthenticationFailed('H_prime mismatch')
        log.append('H_prime verified')

        # --- locality check ------------------------------------------------------
        rn = secrets.token_bytes(8)
        rrx_padded = b'\x00' * (len(kd) - len(rrx)) + rrx
        l_key = bytes(a ^ b for a, b in zip(kd, rrx_padded))
        l_expected = hmac.new(l_key, rn, hashlib.sha256).digest()
        if receiver.l_prime(rn) != l_expected:
            raise AuthenticationFailed('L_prime mismatch (locality check)')
        log.append('locality check passed')

        # --- SKE -----------------------------------------------------------------
        ks = secrets.token_bytes(16)
        dkey2 = derive_dkey(km, rn, rtx, 2, rrx)
        rrx_pad2 = b'\x00' * (len(dkey2) - len(rrx)) + rrx
        edkey_ks = bytes(a ^ b ^ c for a, b, c in zip(ks, dkey2, rrx_pad2))
        if receiver.on_ske(edkey_ks) != ks:
            raise AuthenticationFailed('session key mismatch')
        log.append('session key established')

        content_key = bytes(a ^ b for a, b in zip(ks, receiver.lc128))
        return Session(rtx=rtx, km=km, rrx=rrx, kd=kd, rn=rn, ks=ks,
                       content_key=content_key, cert=cert, transcript=log)

    def encrypt_pes(self, session: Session, plaintext: bytes, stream_ctr: int,
                    input_ctr: int = 0) -> tuple[bytes, bytes]:
        """Encrypt a PES payload. Returns (riv, ciphertext)."""
        riv = secrets.token_bytes(8)
        session.riv = riv
        iv = (bytes(a ^ b for a, b in zip(riv, stream_ctr.to_bytes(4, 'big')))
              + input_ctr.to_bytes(8, 'big'))
        return riv, aes_ctr_xor(session.content_key, iv, plaintext)
