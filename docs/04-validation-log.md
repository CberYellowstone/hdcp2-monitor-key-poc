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

## Second corpus campaign (independent re-scan)

A second collection round targeted vendors the first pass could not reach. Every finding below
was re-scanned from disk with this repository's own scanner rather than taken from the
collection notes.

Newly confirmed carriers of `d235f5c09a / 2f75`, all with the private factors in the same image:

| Brand | Model | Firmware |
| --- | --- | --- |
| Sony | INZONE M9 II (SDM-27U9M2) | M006, M007 |
| CORSAIR | XENEON 315QHD165 | V102 |
| Dough | Spectrum One (ES07D03) | v105 rev957, v106 rev988, v108 rev1148, v1169-E771 Beta03 |
| Elo | 1302L | Resume-on-Touch monitor FW |
| Cooler Master | GP27U, GP2711 | v1.45 (Firmware B), v1.05 |
| InterPixel | IPQ27X70 | REV1 |
| BenQ | SW272U | V007 |
| HP | Z27q G3, Z32, Z24u G3, Z27xs G3, P34hc G4 | 1.3.5.0, 1.44.43, 1.2.11.0, 1.1.18.0, 1.0.4.0 |

One new carrier of `19b2e50ce7 / 1e97`, certificate only, no factors in the image:

| Brand | Model | Firmware |
| --- | --- | --- |
| BenQ | MOBIUZ EX3210U | V012 |

Packages scanned with no certificate present: HP Z32k G3, E27u G4, P32u G5; ZOWIE XL2566K;
Alienware AW3423DWF; Lenovo Y27q-20, Qreator 27; BenQ EW3270U, EL2870U, PD2725U, PD3220U,
SW271C, EX3410R, EX3415R, EW3880R.

Packages that could not be obtained: ViewSonic (support site rebuilt as a search form, no
firmware section), iiyama (Cloudflare challenge on every path), Acer (HTTP/2 protocol error and
403; the global driver library has no firmware category for these models), Dell/Alienware
(driver detail pages 403, `dl.dell.com` requires an unpublished folder id), ZOWIE XL2546K
(only drivers and EDID packages published), Dough ES07DC9 / ES07D02 / ES07E30 (the support page
generates no links; guessed CDN paths return Shopify placeholder pages).

The reference research assigns `0ec1…/b82c…` to Sony INZONE M9 II, `1636…/6dfd…` to CORSAIR
XENEON 315QHD165 and `f65d…/f7b5…` to Dough Spectrum One. None of those three identities appear
in any official public firmware obtained for those models; all carry `d235 / 2f75` instead.
AES brute force over the surrounding constants, plus deflate / zlib / LZMA / bzip2 sweeps at every
offset, produced no further certificates, so the discrepancy is recorded rather than resolved.

### Commands used in this campaign

```
python poc/scan_firmware.py --from-factors <package or member>   # per-package re-verification
python poc/selfcheck.py                                          # after merging the new rows
```

`selfcheck.py` result after the merge: 27 checks, 0 failures.

