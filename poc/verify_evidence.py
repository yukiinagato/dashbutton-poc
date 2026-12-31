#!/usr/bin/env python3
"""Offline integrity checks for the evidence shipped in this repository.

This script only reads files in this repository. It does not contact a button
or any network service.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"

STOCK_406 = (
    b"HTTP/1.1 406  \r\n"
    b"Content-Type: text/html\r\n"
    b"Content-Length: 0\r\n"
    b"\r\n"
)
MARKER_HEADER = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Length: 20\r\n"
    b"\r\n"
)
MARKER_BODY = b"DASH_HTTP_OK_417A9C\n"
DUMP_HEADER = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: application/octet-stream\r\n"
    b"Content-Length: 507904\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)

MARKER_SHA256 = "a9cbdff89ae4f1f402f0c996dfe687f6ed03f5b78100a4e3ccc355e7989c4c33"
DUMP_SHA256 = "d34fbafe7975c7b8dae12e2e514a47c27a1391bbd4e5241ff4b5bc0c565ee979"
FIRMWARE_SHA256 = (
    "58389f5674c210b6cab1dcaf85bb9251307d45e58cc360404410d17ab0815c97"
)
REQUEST_SHA256 = (
    "7f7b8220b95a3e4315c7b8fe0d01cc31bb290949f9d434bf9a11bec936dad874"
)
ROOT_STORE_PATTERN = bytes.fromhex("11f112f213f314f415f516f617f718f8")
RECOVERED_STORE_SHA256 = (
    "45493334bb26ef8a1013d0d5208b924dacd750f1448926515dd7ddc92e48c0cf"
)
MERGED_STORE_SHA256 = (
    "01c335a2f40e6c47461a52cd85d460cdc89cfb2c33bb6c46b24b78830ce6b6ce"
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    passed = 0
    failed = 0
    verified: dict[str, bytes] = {}

    def check(label: str, condition: bool) -> None:
        nonlocal passed, failed
        if condition:
            print(f"[PASS] {label}")
            passed += 1
        else:
            print(f"[FAIL] {label}")
            failed += 1

    def read(relative: str) -> bytes:
        path = EVIDENCE / relative
        data = path.read_bytes()
        verified[relative] = data
        return data

    marker = read("http-marker/response.raw")
    expected_marker = STOCK_406 + MARKER_HEADER + MARKER_BODY
    check("HTTP marker capture is 121 bytes", len(marker) == 121)
    check(
        "HTTP marker capture SHA-256 matches the recording",
        digest(marker) == MARKER_SHA256,
    )
    check("HTTP marker capture has the recorded stock 406 prefix", marker.startswith(STOCK_406))
    check(
        "HTTP marker capture contains the complete injected response",
        marker[len(STOCK_406) :] == MARKER_HEADER + MARKER_BODY,
    )

    dump = read("firmware-dump/response.raw")
    request = read("firmware-dump/request_body.bin")
    check("firmware capture is 508068 bytes", len(dump) == 508068)
    check("firmware capture SHA-256 matches the recording", digest(dump) == DUMP_SHA256)
    prefix = STOCK_406 + DUMP_HEADER
    check("firmware capture starts with 62-byte stock 406 and 102-byte injected header", dump.startswith(prefix))
    check("firmware capture prefix ends at byte 164", len(prefix) == 164)
    firmware = dump[len(prefix) :]
    check("firmware payload is 507904 bytes", len(firmware) == 507904)
    check("firmware payload SHA-256 matches the recording", digest(firmware) == FIRMWARE_SHA256)
    check("firmware payload occupies 496 chunks of 1024 bytes", len(firmware) == 496 * 1024)
    check("recorded /locale request is 778 bytes", len(request) == 778)
    check("recorded /locale request SHA-256 matches", digest(request) == REQUEST_SHA256)

    dump_meta = json.loads(read("firmware-dump/meta.json"))
    check(
        "firmware metadata names the recorded 778-byte request",
        dump_meta.get("body_len") == 778
        and dump_meta.get("raw_len") == 508068
        and dump_meta.get("trigger_offset") == 337
        and dump_meta.get("hex_offset") == 392
        and dump_meta.get("stage1_pc_imm8") == 50
        and dump_meta.get("stage2_len") == 192,
    )
    marker_meta = json.loads(read("http-marker/meta.json"))
    check(
        "marker metadata names the recorded 634-byte request",
        marker_meta.get("body_len") == 634
        and marker_meta.get("raw_len") == 121
        and marker_meta.get("trigger_offset") == 337
        and marker_meta.get("hex_offset") == 392
        and marker_meta.get("stage1_pc_imm8") == 50
        and marker_meta.get("stage2_len") == 120,
    )

    original_store = read("winc-custom-ca/recovered-winc-root-4096.bin")
    merged_store = read("winc-custom-ca/root-store-merged.bin")
    check("recovered WINC root store is 4096 bytes", len(original_store) == 4096)
    check(
        "recovered WINC root store SHA-256 matches",
        digest(original_store) == RECOVERED_STORE_SHA256,
    )
    check("merged WINC root store is 4096 bytes", len(merged_store) == 4096)
    check(
        "merged WINC root store SHA-256 matches",
        digest(merged_store) == MERGED_STORE_SHA256,
    )
    check(
        "both stores have the format-5 header",
        original_store.startswith(ROOT_STORE_PATTERN)
        and merged_store.startswith(ROOT_STORE_PATTERN),
    )
    check(
        "store count increases from six to seven",
        original_store[0x10] == 6 and merged_store[0x10] == 7,
    )
    check(
        "only the count byte changed before the appended entry",
        original_store[0x11:0x734] == merged_store[0x11:0x734],
    )
    entry = merged_store[0x734:0x7A0]
    check("appended entry is 108 bytes", len(entry) == 108)
    check("appended entry slot is unused (all 0xff) in the original", original_store[0x734:0x7A0] == b"\xff" * 108)
    check("appended entry has data", any(byte != 0xFF for byte in entry))
    check(
        "bytes after the appended entry are unchanged",
        original_store[0x7A0:] == merged_store[0x7A0:],
    )

    expected_hashes = {
        "winc-custom-ca/root-ca.pem": "80ff004f340dd6a151547a311e8a6e3f9eae765e00634df77d80e7d1dd895de4",
        "winc-custom-ca/leaf-rsa.pem": "0527dbe4d7b6ab3da3fc16a6e1a997003dd6a2edbea89ba0dec12cc3a1244fb2",
        "winc-custom-ca/recovered-winc-root-4096.bin": RECOVERED_STORE_SHA256,
        "winc-custom-ca/root-store-merged.bin": MERGED_STORE_SHA256,
    }
    for relative, expected in expected_hashes.items():
        check(f"{relative} SHA-256 matches", digest(read(relative)) == expected)

    ca_pem = verified["winc-custom-ca/root-ca.pem"]
    leaf_pem = verified["winc-custom-ca/leaf-rsa.pem"]
    check("custom CA file contains a public certificate only", b"BEGIN CERTIFICATE" in ca_pem and b"PRIVATE KEY" not in ca_pem)
    check("leaf file contains a public certificate only", b"BEGIN CERTIFICATE" in leaf_pem and b"PRIVATE KEY" not in leaf_pem)
    check("root and leaf certificates are distinct", ca_pem != leaf_pem)

    print(f"\n{passed} checks passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
