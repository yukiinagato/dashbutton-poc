# Technical Findings

Date: 2026-12-31

Target: Amazon Dash Button, 2nd gen (JK76PL), ATSAMG55J19A + ATWINC1500,
firmware `60019520_JP` (6.0.195).

The setup-AP results below were observed on a single button. The custom-CA
test used the same unit in a separate cold-boot run. Other firmware versions,
hardware revisions, and normal cloud operation weren't tested.

## 1. `/locale` JSON stack overwrite

`POST /locale` on the setup HTTP server needs no auth or session. Its JSON
parser writes member value pointers into a fixed stack buffer with no bounds
check on member count. On 6.0.195, sending a 30-member object makes member 29
(0-indexed) overlap the saved link register in the handler frame, so returning
jumps to an address taken from the request body.

The full dump request is saved at `evidence/firmware-dump/request_body.bin`
(778 bytes, SHA-256
`7f7b8220b95a3e4315c7b8fe0d01cc31bb290949f9d434bf9a11bec936dad874`).
`poc/dash_poc.py selftest` reproduces it byte-for-byte from the bundled
stage1 and stage2 binaries.

### Payload layout

Member 29's value is a single JSON string structured as:

```text
" 0x32 <52-byte stage1> AA <ASCII hex of stage2> "
```

The opening quote (`0x22`) paired with `0x32` decodes in Thumb as
`adds r2, #0x22` and falls straight into stage1. Stage1 locates itself,
decodes the inline ASCII hex into aligned executable memory, and branches to
it. Byte choices keep the string free of NUL, `"`, and `\`.

Dump request offsets:

| Field | Value |
| --- | --- |
| HTTP body | 778 bytes |
| Trigger | offset 337 (`0x32`; opening quote at 336) |
| Stage1 | offset 338, 52 bytes + 2 bytes padding |
| Inline ASCII hex | starts at offset 392 |
| Stage2 | 192 bytes |
| Stage1 PC-relative immediate | 50 |

The marker request uses the same slot and hex offset: 634-byte body, 120-byte
stage2, hex starting at 392. Both match the captured metadata and builder
output.

### Marker PoC

`poc/payloads/stage2_http_marker_417a9c.bin` calls the firmware's
`taos_http_sendData` wrapper (Thumb entry `0x417a9d`) on the active request
socket. The button sent back 121 bytes:

```text
bytes   0..61   original 62-byte HTTP/1.1 406 response
bytes  62..120  injected 59-byte response

HTTP/1.1 200 OK
Content-Length: 20

DASH_HTTP_OK_417A9C
```

Both responses are in `evidence/http-marker/response.raw` (SHA-256
`a9cbdff89ae4f1f402f0c996dfe687f6ed03f5b78100a4e3ccc355e7989c4c33`). The
stock handler can't emit the second response, confirming arbitrary code
execution on the button itself.

## 2. Read-only firmware dump

`poc/payloads/stage2_http_dump_flash_live_8c.bin` runs from the same hook. It
grabs the active connection handle, writes a 102-byte HTTP header on the open
socket, then streams 496 x 1,024-byte chunks from internal flash
(`0x404000..0x47ffff`) before sitting in a halt loop. Nothing is erased or
written to flash.

Response layout:

```text
offset       size      contents
0            62        original HTTP/1.1 406 response
62           102       stage2 HTTP/1.1 200 header, Content-Length: 507904
164          507904    internal firmware bytes from 0x404000
total        508068
```

- Raw capture SHA-256: `d34fbafe7975c7b8dae12e2e514a47c27a1391bbd4e5241ff4b5bc0c565ee979`
- Extracted image (507,904 bytes) SHA-256: `58389f5674c210b6cab1dcaf85bb9251307d45e58cc360404410d17ab0815c97`

Captured on 2026-12-27 over Wi-Fi—no debugger, shell, or hardware mods. Only
the raw response is committed (not a duplicate extracted `.bin`), and
`poc/verify_evidence.py` checks both hashes.

This only dumps flash; it doesn't install persistent firmware, keep a service
alive across reboots, redirect button presses, or touch Amazon account state.

## 3. Custom CA in the WINC1500 root store

Separate lab result on the same unit, unrelated to the read-only dump payload
above.

The dumped WINC1500 certificate store is 4,096 bytes and starts with the
format-5 magic `11f112f213f314f415f516f617f718f8`. Offset `0x10` holds a
little-endian entry count of 6. Diffing against
`evidence/winc-custom-ca/root-store-merged.bin`:

| Region | Original | Merged |
| --- | --- | --- |
| Count at `0x10` | 6 | 7 |
| Free slot `0x734..0x79f` | 108 bytes of `0xff` | one 108-byte certificate entry |
| Rest of file | - | unchanged |

`evidence/winc-custom-ca/root-ca.pem` is the public ECDSA P-256 root cert
(`CN=yukiinagato`). `leaf-rsa.pem` is the public RSA-2048 leaf cert with CN
and SAN `dash-button-na-aws-opf.amazon.com`, signed by that root. No private
keys are included.

Once the merged store was flashed and verified, the button cold-booted, hit
the lab DNS and NTP servers, finished three TLS 1.2 handshakes
(`AES128-GCM-SHA256`), and sent:

```text
06:24:33.648 +09:00   POST /2/b   77 bytes
06:24:34.090 +09:00   POST /2/d   989 bytes
06:24:43.971 +09:00   POST /2/f   71 bytes
```

All three carried `Host: dash-button-na-aws-opf.amazon.com` and
`User-Agent: Rio/v0.9.0`. Telemetry in `/2/d` included
`HTTPSCONN = 00000035`, `HTTPSCREDSRECVD = 0000000d`, and
`REGTOKSENDSUCC = 00000001`.

`evidence/winc-custom-ca/tls-success-excerpt.txt` holds the relevant lines
from the full lab log (not published here). Earlier runs with an ECDSA leaf
failed at `NO_SHARED_CIPHER` before cert verification; switching to an
RSA-2048 leaf under the same root worked.

### Caveats

Getting here required prior native execution to write the patched store, plus
local DNS, NTP, and an HTTPS responder. It confirms the WINC1500 will trust a
custom root and speak HTTPS locally, not that you can rewrite the server URL
across cold boots, attack over the Internet, or survive arbitrary resets or
firmware updates. The store-writing code is not included in this release.

## Offline checks

```sh
python3 poc/dash_poc.py selftest
python3 poc/verify_evidence.py
python3 -m unittest discover -s poc/tests -v
```

All three run offline. Hardware commands in the README reuse the same builder
and only target the tested `60019520_JP` offsets.
