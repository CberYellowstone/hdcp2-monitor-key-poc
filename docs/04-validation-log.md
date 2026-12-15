# Records the environment the PoC was validated in, and the exact command output.

## Environment

- Windows 11 (10.0.26300), Python 3.13.15, cryptography 50.0.0
- CPU: 13th Gen Intel Core i9-13900H
- No HDMI/DP input or capture hardware present, so no physical-link demonstration

## Commands and results

### `python poc/selfcheck.py`

27 checks, 0 failures. Covers, per identity: modulus width, p*q == n, p != q,
d*e == 1 mod lambda, certificate sample present, DCP signature valid, certificate modulus and
exponent match the stored key, PEM loads and matches, derived signature accepted by the
certificate's own public key, and a full live session that decrypts a frame. Plus one global
check that a forged certificate fails under kpubdcp, and two for LC128.

### `python poc/run_poc.py --self-signed`

```
=== 19b2  receiver_id=19b2e50ce7  pd=1
    - certificate accepted: receiver_id=19b2e50ce7
    - receiver not in revocation list (SRM v3, 0 entries)
    - AKE_No_Stored_km sent, rrx received
    - H_prime verified
    - locality check passed
    - session key established
    - frame decrypted: True
=== d235  receiver_id=d235f5c09a  pd=0
    ... same eight steps, frame decrypted: True

self-signed certificate accepted by transmitter: False (DCP signature verify=False)
```

### `python poc/bench_latency.py`

```
receiver-side cost
  HMAC-SHA256 (locality reply) :      2.8 us
  RSAES-OAEP decrypt (AKE)     :    0.093 ms
  AES-ECB throughput           :     1471 MB/s

locality-check budget: 7.0 ms
channel                             wire      free  verdict
HDMI DDC 100 kHz                  4.140 ms    2.860 ms  fits
HDMI DDC 400 kHz                  1.035 ms    5.965 ms  fits
DisplayPort AUX 1 Mbit/s          0.414 ms    6.586 ms  fits

headroom left for a network hop (HDMI DDC 100 kHz worst case):
  same host    RTT   0.05 ms -> total   4.19 ms  fits
  LAN switch   RTT   0.30 ms -> total   4.44 ms  fits
  LAN Wi-Fi    RTT   3.00 ms -> total   7.14 ms  exceeds
  WAN metro    RTT  15.00 ms -> total  19.14 ms  exceeds
```

### `python poc/scan_firmware.py --from-factors <image>`

Verified against the two source images used for the keys. Both report one certificate with a
matching factor pair. The scanner locates candidates by the public exponent rather than a fixed
5-byte pattern, because the protocol/reserved field is `0x0000` in most vendor images and
`0x1000` only in the specification example; matching the fixed pattern drops the `0x0000`
variant entirely.

## Not covered here

- Physical link: requires HDMI input hardware (FPGA board or capture card with programmable
  HDCP logic). The author of the original research used a ZCU104.
- Decryption of any real protected content: the PoC decrypts its own test vectors, which is
  sufficient to prove the keys and the protocol chain.
