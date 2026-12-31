# Amazon Dash Button Setup-AP Exploit and Firmware Dump

PoC for a 2nd-gen Amazon Dash Button (JK76PL) on firmware `60019520_JP`
(6.0.195). The button's unauthenticated HTTP setup interface has a stack
overflow in `POST /locale` that overwrites a saved return address and runs
attacker-supplied Thumb code.

The payloads here show native code execution and a read-only dump of the
507,904-byte internal flash image. Separately, lab notes under `evidence/`
record the WINC1500 accepting a locally added root CA once its certificate
store is patched.

## Summary of results

| Finding | Evidence |
| --- | --- |
| Unauthenticated `POST /locale` lets a 30-member JSON object overwrite saved stack state. | `evidence/firmware-dump/request_body.bin` (778 bytes, reproduced byte-for-byte by the builder). |
| Overwrite yields Thumb code execution inside the HTTP handler. | `evidence/http-marker/response.raw`: stock 62-byte `406` followed by a 59-byte `200` from stage2. |
| Code execution reads out `0x404000..0x47ffff`. | `evidence/firmware-dump/response.raw`: 508,068 bytes (62-byte `406` + 102-byte header + 507,904-byte image). |
| Patched WINC1500 root store trusts a custom CA. | 4,096-byte merged store adds one 108-byte entry; lab log shows three TLS sessions (`POST /2/b`, `/2/d`, `/2/f`). |

- Extracted firmware SHA-256: `58389f5674c210b6cab1dcaf85bb9251307d45e58cc360404410d17ab0815c97`
- Raw dump capture SHA-256: `d34fbafe7975c7b8dae12e2e514a47c27a1391bbd4e5241ff4b5bc0c565ee979`

Payload layout, response offsets, and caveats are in
[docs/findings.md](docs/findings.md).

## Offline verification

Needs Python 3.10+ (stdlib only, no hardware or network):

```sh
python3 poc/dash_poc.py selftest
python3 poc/verify_evidence.py
python3 -m unittest discover -s poc/tests -v
```

`selftest` rebuilds both request bodies from the bundled stage1 assembly and
compares the 778-byte dump request against the capture. `verify_evidence.py`
checks hashes, HTTP splits, and the root-store diff (33 checks). The unittest
suite covers the builder and recorded offsets.

## Running against hardware

These payloads can hang or crash the button, so expect to pull/reset
power afterward. Only run this on a button you own. Offsets and addresses are
hardcoded for `60019520_JP` (6.0.195), and the script does not fingerprint
firmware before sending.

1. Hold the button until it enters setup mode and join its open SoftAP
   (usually `Amazon ConfigureMe`). The target normally sits at `192.168.0.1`.
2. Sanity-check connectivity (read-only):

   ```sh
   python3 poc/dash_poc.py check --host 192.168.0.1
   ```

3. Run the HTTP marker payload:

   ```sh
   python3 poc/dash_poc.py run-stage2 --allow-crash \
     --host 192.168.0.1 \
     --stage2-file poc/payloads/stage2_http_marker_417a9c.bin
   ```

   Should return 121 bytes with SHA-256
   `a9cbdff89ae4f1f402f0c996dfe687f6ed03f5b78100a4e3ccc355e7989c4c33`: the
   normal `406`, then an injected `HTTP/1.1 200 OK` with body
   `DASH_HTTP_OK_417A9C`.

4. Power-cycle the button, re-enter setup mode, and dump flash:

   ```sh
   python3 poc/dash_poc.py firmware-dump --allow-crash --host 192.168.0.1
   ```

   Should produce 508,068 raw bytes and a 507,904-byte image matching the
   hashes above. The recorded run took ~13.7 s; the script times out at 180 s.

Outputs go into `runs/` (request body, raw response, extracted firmware,
metadata). The dump payload reads 496 chunks of 1,024 bytes straight from
memory-mapped flash, never erases or programs flash, and halts when done.

`run-stage2` accepts a custom Thumb stage2 binary, which runs with firmware
privileges, so review custom payloads before sending. All hardware payload
commands require `--allow-crash`.

## Layout

- `poc/dash_poc.py`: payload builder, capture logic, and hardware CLI.
- `poc/verify_evidence.py`: offline verifier for captured data (33 checks).
- `poc/payloads/`: stage1 and both stage2 binaries, plus stage2 assembly.
- `poc/tests/test_poc.py`: builder and geometry unit tests.
- `evidence/http-marker/`: 121-byte capture showing the injected `200 OK`.
- `evidence/firmware-dump/`: recorded 778-byte request, 508,068-byte response, and metadata.
- `evidence/winc-custom-ca/`: public root/leaf certs, original and merged WINC root stores, inspection output, and a trimmed TLS log excerpt.
- `SHA256SUMS`: checksums for evidence and payload files.

## Limits

Tested only on the 6.0.195 setup-AP path. This gives one-shot code execution
in setup mode—no persistence, no short-press hijack, no reboot-surviving
service, and no cloud account access.

The custom-CA test depended on prior code execution to patch the root store
plus temporary local DNS, NTP, and an HTTPS responder, and does not change the
hardcoded server URL on its own. Private keys and the full raw lab log are
omitted.

## License

Original code and docs are MIT ([LICENSE](LICENSE)). Captured device data and
certs are included as research evidence; see [NOTICE](NOTICE).
