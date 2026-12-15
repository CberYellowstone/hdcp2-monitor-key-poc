"""Measure what the receiver has to do inside the transmitter's 7 ms locality window.

HDCP 2.3 section 2.3: the transmitter starts a 7 ms watchdog at LC_Init and aborts if
LC_Send_L_prime has not arrived. The receiver's crypto cost has to fit inside that budget
together with the wire time, which is what decides whether a software sink can sit behind a
cable, a LAN hop, or nothing at all.

Usage:
    python poc/bench_latency.py
"""

from __future__ import annotations

import hashlib
import hmac
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from hdcp import KEYS_DIR, load_key

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)

LOCALITY_BUDGET_MS = 7.0
# message sizes from IIA 2.3 section 4: 3-byte msg_id/LENGTH header + payload
LC_INIT_BYTES = 3 + 8
LC_SEND_L_PRIME_BYTES = 3 + 32


def bench_hmac(rounds: int = 2000) -> float:
    key, msg = b'k' * 32, b'\x00' * 8
    samples = []
    for _ in range(rounds):
        t0 = time.perf_counter_ns()
        hmac.new(key, msg, hashlib.sha256).digest()
        samples.append((time.perf_counter_ns() - t0) / 1e6)
    return statistics.median(samples)


def bench_oaep(private_key, rounds: int = 300) -> float:
    ct = private_key.public_key().encrypt(b'k' * 16, OAEP)
    samples = []
    for _ in range(rounds):
        t0 = time.perf_counter_ns()
        private_key.decrypt(ct, OAEP)
        samples.append((time.perf_counter_ns() - t0) / 1e6)
    return statistics.median(samples)


def bench_aes_throughput(mb: int = 64) -> float:
    key = bytes(range(16))
    block = b'\x00' * (1 << 20)
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    t0 = time.perf_counter()
    for _ in range(mb):
        ecb.update(block)
    return mb / (time.perf_counter() - t0)


def wire_ms(nbytes: int, bitrate: int) -> float:
    """Byte time on a serial control channel: 9 bits per byte (8 data + ack)."""
    return nbytes * 9 / bitrate * 1000


def main() -> int:
    key = load_key('19b2e50ce7')

    hmac_ms = bench_hmac()
    oaep_ms = bench_oaep(key)
    aes_mbps = bench_aes_throughput()

    print('receiver-side cost')
    print(f'  HMAC-SHA256 (locality reply) : {hmac_ms * 1000:8.1f} us')
    print(f'  RSAES-OAEP decrypt (AKE)     : {oaep_ms:8.3f} ms')
    print(f'  AES-ECB throughput           : {aes_mbps:8.0f} MB/s')

    print(f'\nlocality-check budget: {LOCALITY_BUDGET_MS} ms')
    print(f'  LC_Init {LC_INIT_BYTES}B, LC_Send_L_prime {LC_SEND_L_PRIME_BYTES}B\n')
    print(f'{"channel":30s} {"wire":>9s} {"free":>9s}  verdict')
    for name, bitrate in (('HDMI DDC 100 kHz', 100_000),
                          ('HDMI DDC 400 kHz', 400_000),
                          ('DisplayPort AUX 1 Mbit/s', 1_000_000)):
        wire = wire_ms(LC_INIT_BYTES, bitrate) + wire_ms(LC_SEND_L_PRIME_BYTES, bitrate)
        free = LOCALITY_BUDGET_MS - wire
        verdict = 'fits' if free > 0 else 'too slow'
        print(f'{name:30s} {wire:8.3f} ms {free:8.3f} ms  {verdict}')

    print('\nheadroom left for a network hop (HDMI DDC 100 kHz worst case):')
    base = wire_ms(LC_INIT_BYTES, 100_000) + wire_ms(LC_SEND_L_PRIME_BYTES, 100_000)
    for label, rtt in (('same host', 0.05), ('LAN switch', 0.3),
                       ('LAN Wi-Fi', 3.0), ('WAN metro', 15.0)):
        total = base + rtt
        print(f'  {label:12s} RTT {rtt:6.2f} ms -> total {total:6.2f} ms  '
              f'{"fits" if total < LOCALITY_BUDGET_MS else "exceeds"}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
