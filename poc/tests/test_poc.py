from __future__ import annotations

import hashlib
import subprocess
import sys
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
POC_DIR = REPO / "poc"
sys.path.insert(0, str(POC_DIR))

import dash_poc  # noqa: E402


class CombinedPayloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.stage1 = dash_poc._load_bundled_stage1()
        cls.dump_stage2 = dash_poc.DUMP_STAGE2_PATH.read_bytes()
        cls.marker_stage2 = dash_poc.MARKER_STAGE2_PATH.read_bytes()

    def test_dump_request_matches_live_recording(self) -> None:
        expected = (REPO / "evidence" / "firmware-dump" / "request_body.bin").read_bytes()
        actual, trigger_offset, layout = dash_poc.build_locale_combined_payload(
            self.stage1, self.dump_stage2
        )
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual), dash_poc.RECORDED_REQUEST_LEN)
        self.assertEqual(
            hashlib.sha256(actual).hexdigest(), dash_poc.RECORDED_REQUEST_SHA256
        )
        self.assertEqual(trigger_offset, 337)
        self.assertEqual(
            layout,
            {
                "hex_offset": 392,
                "pad_after_stage1": 2,
                "imm8": 50,
                "payload_len": 192,
            },
        )

    def test_marker_request_has_recorded_geometry(self) -> None:
        actual, trigger_offset, layout = dash_poc.build_locale_combined_payload(
            self.stage1, self.marker_stage2
        )
        self.assertEqual(len(actual), 634)
        self.assertEqual(trigger_offset, 337)
        self.assertEqual(layout["hex_offset"], 392)
        self.assertEqual(layout["pad_after_stage1"], 2)
        self.assertEqual(layout["payload_len"], 120)
        self.assertEqual(actual.count(self.marker_stage2.hex().encode("ascii")), 1)

    def test_combined_body_stays_inside_request_buffer(self) -> None:
        body, _, _ = dash_poc.build_locale_combined_payload(
            self.stage1, self.dump_stage2
        )
        self.assertLessEqual(len(body), 1499)
        self.assertNotIn(b"\x00", body)

    def test_builder_rejects_oversized_stage2(self) -> None:
        with self.assertRaises(ValueError):
            dash_poc.build_locale_combined_payload(self.stage1, b"\x01" * 600)

    def test_builder_rejects_forbidden_stage1_byte(self) -> None:
        with self.assertRaises(ValueError):
            dash_poc.build_locale_combined_payload(b"xF00\x00" + b"\x01" * 8, b"\x01")


class EvidenceVerifierTests(unittest.TestCase):
    def test_offline_verifier_exits_zero(self) -> None:
        result = subprocess.run(
            [sys.executable, str(POC_DIR / "verify_evidence.py")],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("33 checks passed, 0 failed", result.stdout)

    def test_recorded_response_has_two_http_responses(self) -> None:
        raw = (REPO / "evidence" / "firmware-dump" / "response.raw").read_bytes()
        self.assertEqual(raw[:164].count(b"HTTP/1.1"), 2)
        self.assertEqual(raw.count(b"Content-Length: 507904"), 1)
        self.assertEqual(len(raw) - 164, dash_poc.FIRMWARE_LEN)


if __name__ == "__main__":
    unittest.main()
