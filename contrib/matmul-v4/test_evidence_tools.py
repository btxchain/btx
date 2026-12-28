#!/usr/bin/env python3
"""Unit tests for MatMul public evidence sanitization, privacy, and provenance tools."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MATMUL_DIR = Path(__file__).resolve().parent


def _load_module(module_name: str, filename: str):
    path = MATMUL_DIR / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


sanitize_mod = _load_module("sanitize_public_evidence", "sanitize-public-evidence.py")
check_mod = _load_module("check_public_evidence", "check-public-evidence.py")
provenance_mod = _load_module("verify_evidence_provenance", "verify-evidence-provenance.py")


class SanitizePublicEvidenceTests(unittest.TestCase):
    def test_creator_home_full_path_is_redacted(self) -> None:
        unix_home = "/" + "home" + "/alice"
        sample = f"log={unix_home}/private-repo/run.log bare={unix_home}"
        with (
            mock.patch.object(os.path, "expanduser", return_value=unix_home),
            mock.patch.dict(os.environ, {"USER": "alice"}, clear=False),
            mock.patch.object(os, "uname", return_value=mock.Mock(nodename="workstation-9")),
        ):
            redacted = sanitize_mod.redact_text(sample)

        self.assertEqual(redacted, "log=<redacted-path> bare=<redacted-path>")
        self.assertNotIn("private-repo", redacted)
        self.assertNotIn("<redacted-home>", redacted)

    def test_custom_nonstandard_home_full_path_is_redacted_before_user(self) -> None:
        custom_home = "/srv/alice"
        sample = (
            f'path="{custom_home}/private-repo/run.log" '
            f'bare="{custom_home}" '
            f'sibling="/srv/alice2/keep.txt"'
        )
        with (
            mock.patch.object(os.path, "expanduser", return_value=custom_home),
            mock.patch.dict(os.environ, {"USER": "alice"}, clear=False),
            mock.patch.object(os, "uname", return_value=mock.Mock(nodename="builder-1")),
        ):
            redacted = sanitize_mod.redact_text(sample)

        self.assertEqual(
            redacted,
            'path="<redacted-path>" bare="<redacted-path>" sibling="/srv/alice2/keep.txt"',
        )

    def test_short_hostnames_do_not_corrupt_json_keys_or_identifiers(self) -> None:
        payload = {
            "device_id": 0,
            "macs": 2048,
            "gpu_model": "Ada",
            "script": "multi-gpu-golden-corpus.sh",
            "host": "dev",
            "fqdn": "gpu.internal",
            "endpoint": "mac:8332",
            "upper_host": "DEV",
        }
        raw = json.dumps(payload, sort_keys=True)
        with (
            mock.patch.object(os.path, "expanduser", return_value="/srv/ci-runner"),
            mock.patch.dict(os.environ, {"USER": "ciuser"}, clear=False),
            mock.patch.object(os, "uname", return_value=mock.Mock(nodename="dev")),
        ):
            redacted = sanitize_mod.redact_text(raw, extra_hosts=("gpu", "mac"))

        parsed = json.loads(redacted)
        self.assertEqual(parsed["device_id"], 0)
        self.assertEqual(parsed["macs"], 2048)
        self.assertEqual(parsed["gpu_model"], "Ada")
        self.assertEqual(parsed["script"], "multi-gpu-golden-corpus.sh")
        self.assertEqual(parsed["host"], "<redacted-host>")
        self.assertEqual(parsed["fqdn"], "<redacted-host>.internal")
        self.assertEqual(parsed["endpoint"], "<redacted-host>:8332")
        self.assertEqual(parsed["upper_host"], "<redacted-host>")


class CheckPublicEvidenceIPv6Tests(unittest.TestCase):
    def test_compressed_and_ipv4_mapped_ipv6_addresses_are_rejected(self) -> None:
        cases = (
            "peer=2001:db8::1",
            "link=fe80::1a2b:3c4d",
            "ula=fd00::1",
            "mapped=::ffff:192.0.2.1",
            "prefix=2001:db8::",
            "url=http://[2001:db8::1]:8332/rpc",
            "full=2001:0db8:0000:0000:0000:0000:0000:0001",
        )
        dummy_path = Path("evidence.json")
        for sample in cases:
            with self.subTest(sample=sample):
                failures = check_mod.check_network_identity(sample, dummy_path)
                self.assertTrue(
                    any("contains network address" in msg for msg in failures),
                    f"Expected network address failure for {sample!r}, got {failures!r}",
                )

    def test_allowlisted_ipv6_addresses_pass(self) -> None:
        cases = (
            "bind=::",
            "loopback=::1",
            "expanded_loopback=0000:0000:0000:0000:0000:0000:0000:0001",
            "expanded_wildcard=0:0:0:0:0:0:0:0",
        )
        dummy_path = Path("evidence.json")
        for sample in cases:
            with self.subTest(sample=sample):
                failures = check_mod.check_network_identity(sample, dummy_path)
                self.assertEqual(failures, [])

    def test_timestamps_hashes_and_cpp_scopes_do_not_false_positive(self) -> None:
        sample = (
            '{"timestamp": "2026-12-27T12:34:56Z", '
            '"duration": "12:34:56", '
            '"sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90", '
            '"expr": "std::vector<int> and ::std::cout"}'
        )
        failures = check_mod.check_network_identity(sample, Path("evidence.json"))
        self.assertEqual(failures, [])


class VerifyEvidenceProvenanceEncodingTests(unittest.TestCase):
    def test_load_exclusions_handles_non_utf8_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bad_exclusions = root / "exclusions.json"
            bad_exclusions.write_bytes(b"\xff\xfe\x00not-utf8")

            exclusions, errors = provenance_mod.load_exclusions(root, str(bad_exclusions))

        self.assertEqual(exclusions, {})
        self.assertEqual(len(errors), 1)
        self.assertIn("unreadable JSON", errors[0])

    def test_main_handles_non_utf8_evidence_json_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            evidence_dir = root / "doc" / "evidence"
            evidence_dir.mkdir(parents=True)
            (evidence_dir / "broken.json").write_bytes(b"\x80\x81\x82invalid-utf8")

            exclusions_file = root / "exclusions.json"
            exclusions_file.write_text(
                json.dumps({"schema_version": 1, "exclusions": []}),
                encoding="utf-8",
            )

            stdout = io.StringIO()
            argv = [
                "verify-evidence-provenance.py",
                "--root",
                str(root),
                "--evidence-dir",
                "doc/evidence",
                "--exclusions",
                str(exclusions_file),
            ]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout):
                rc = provenance_mod.main()

        output = stdout.getvalue()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  doc/evidence/broken.json: unreadable JSON", output)

    def test_main_handles_non_utf8_exclusions_file_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            evidence_dir = root / "doc" / "evidence"
            evidence_dir.mkdir(parents=True)
            (evidence_dir / "ok.json").write_text('{"note": "clean"}', encoding="utf-8")

            exclusions_file = root / "exclusions.json"
            exclusions_file.write_bytes(b"\xff\xfeinvalid")

            stdout = io.StringIO()
            argv = [
                "verify-evidence-provenance.py",
                "--root",
                str(root),
                "--evidence-dir",
                "doc/evidence",
                "--exclusions",
                str(exclusions_file),
            ]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout):
                rc = provenance_mod.main()

        output = stdout.getvalue()
        self.assertEqual(rc, 1)
        self.assertIn("unreadable JSON", output)


if __name__ == "__main__":
    unittest.main()
