"""Offline checks for the native market qualification entry point."""
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


RUNNER = Path(__file__).resolve().parents[1] / "qualification" / "live_market.py"


class LiveMarketRunnerTest(unittest.TestCase):
    def test_documented_entry_point(self):
        result = subprocess.run(
            [sys.executable, str(RUNNER), "--help"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--lab", result.stdout)
        self.assertIn("--output", result.stdout)

    def test_requests_match_the_market_application(self):
        # The standalone runner adds its source root to sys.path.
        with patch.object(sys, "path", sys.path.copy()):
            request_for = runpy.run_path(str(RUNNER))["request_for"]

        requests = {
            "publishswapoffer": {
                "sell_asset": "from", "buy_asset": "to", "sizes": ["10"],
                "kind": "firm", "slots": 1, "ttl": 300,
            },
            "requestpublicswapquote": {"provider": "maker", "offer_id": "offer", "tier": 0},
            "previewswap": {
                "quote_id": "quote", "max_local_fee_atoms": "10", "refund_fee_atoms": "5",
                "claim_fee_atoms": "2", "min_receive_atoms": "196",
            },
        }
        for method, expected in requests.items():
            with self.subTest(method=method):
                self.assertEqual(request_for(method, {**expected, "unrelated": "ignored"}), expected)

        with self.assertRaisesRegex(RuntimeError, r"publishswapoffer\.sell_asset"):
            request_for("publishswapoffer", {})

    def run_report(self, *, case_fails=False, unqualified=None, build_receipt='legacy'):
        with patch.object(sys, "path", sys.path.copy()):
            runner = runpy.run_path(str(RUNNER))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "candidate"
            binary_bytes = b"offline fixture executable bytes"
            binary.write_bytes(binary_bytes)
            receipt = root / "build-receipt"
            receipt_bytes = b"opaque legacy receipt bytes"
            receipt.write_bytes(receipt_bytes)
            binary_sha = hashlib.sha256(binary_bytes).hexdigest()
            cfg = {
                "a": {"url": "http://localhost:1", "wallet": "a"},
                "b": {"url": "http://localhost:2", "wallet": "b"},
                "miners": {},
                "cases": [{"name": "first"}, {"name": "second"}],
                "candidate_build": {
                    "btxd": str(binary),
                    "sha256": "0" * 64 if unqualified == "binary" else binary_sha,
                    "source_manifest_sha256": "supplied legacy manifest",
                    "build_receipt": str(receipt),
                },
            }
            if build_receipt != "legacy":
                with patch.object(sys, "path", sys.path.copy()):
                    producer = runpy.run_path(str(RUNNER.with_name("lab.py")))
                produce = producer["build_evidence"]
                # Use the real file-producing code with controlled checkout metadata.
                with patch.dict(produce.__globals__, {"run": lambda argv: "1" * 40 if argv[-1] == "HEAD" else ""}):
                    primary = root / "primary"
                    primary.mkdir()
                    cfg["candidate_build"] = produce(binary, primary)
                    receipt = Path(cfg["candidate_build"]["build_receipt"])
                    if build_receipt == "replaced":
                        replacement = root / "replacement"
                        replacement.mkdir()
                        other_binary = replacement / "candidate"
                        other_binary.write_bytes(b"another offline fixture executable")
                        other_receipt = produce(other_binary, replacement)
                        receipt.write_bytes(Path(other_receipt["build_receipt"]).read_bytes())
                receipt_bytes = receipt.read_bytes()
            if unqualified == "receipt":
                receipt.unlink()
            config = root / "lab.json"
            config.write_text(json.dumps(cfg))
            output = root / "report"

            def call(method, params=None, wallet=None):
                if method == "getblockchaininfo":
                    return {"chain": "regtest"}
                if method == "getswapnetworkinfo":
                    return {"automatic_spend_atoms": "0"}
                if method == "setswapmode":
                    return {"mode": "maker"}
                self.fail(f"Unexpected RPC: {method}")

            def run_case(case):
                if case_fails:
                    raise RuntimeError("controlled case failure")
                return {"status": "PASS"}

            stdout = io.StringIO()
            argv = [str(RUNNER), "--lab", str(config), "--output", str(output)]
            with (
                patch.object(sys, "argv", argv),
                patch.object(runner["RPC"], "call", side_effect=call) as rpc,
                patch.object(runner["Lab"], "run_case", side_effect=run_case) as cases,
                redirect_stdout(stdout),
            ):
                self.assertEqual(runner["main"](), 2)

            report = json.loads((output / "NATIVE_LIFECYCLE_REPORT.json").read_text())
            self.assertEqual(json.loads(stdout.getvalue()), report)
            self.assertFalse(report["complete"])
            self.assertFalse(report["production_authorized"])
            if build_receipt == "replaced":
                self.assertEqual(
                    report.get("preflight"),
                    {"status": "FAIL", "error": "Build receipt hash mismatch"},
                    report,
                )
                self.assertNotIn("candidate_build", report)
                rpc.assert_not_called()
                cases.assert_not_called()
            elif unqualified is not None:
                rpc.assert_not_called()
                cases.assert_not_called()
            else:
                self.assertEqual(cases.call_count, 1 if case_fails else 2)
            expected_identity = {
                "binary_sha256": binary_sha,
                "build_receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
                "harness_script_sha256": hashlib.sha256(RUNNER.read_bytes()).hexdigest(),
            }
            return report, expected_identity

    def test_report_carries_build_identity_after_passing_or_failing_cases(self):
        for case_fails in (False, True):
            with self.subTest(case_fails=case_fails):
                report, identity = self.run_report(case_fails=case_fails)
                self.assertEqual(report["tests"]["first"]["status"], "FAIL" if case_fails else "PASS")
                self.assertEqual(report["tests"]["second"]["status"], "NOT_RUN" if case_fails else "PASS")
                self.assertEqual(report.get("candidate_build"), identity)

    def test_rejected_preflight_does_not_report_build_identity(self):
        for unqualified, message in (
            ("binary", "Candidate binary hash mismatch"),
            ("receipt", "Build receipt not present"),
        ):
            with self.subTest(unqualified=unqualified):
                report, _ = self.run_report(unqualified=unqualified)
                self.assertEqual(report["preflight"], {"status": "FAIL", "error": message})
                self.assertNotIn("candidate_build", report)

    def test_generated_build_receipt_matches_the_lab_handoff(self):
        report, identity = self.run_report(build_receipt="matching")
        self.assertEqual(report["tests"]["first"]["status"], "PASS")
        self.assertEqual(report.get("candidate_build"), identity)

    def test_replaced_build_receipt_stops_before_contacting_the_lab(self):
        self.run_report(build_receipt="replaced")

    def test_funded_restart_proves_the_original_funding(self):
        runner = runpy.run_path(str(RUNNER))
        lab_class = runner["Lab"]
        original = {"id": "1" * 64, "asset": "btx", "kind": "fund", "txid": "a" * 64}
        changed = {**original, "id": "2" * 64, "txid": "b" * 64}
        responder = {**original, "id": "3" * 64, "txid": "c" * 64}
        for funds, expected in (
            ([original], "PASS"),
            ([changed], "FAIL"),
            ([original, changed], "FAIL"),
        ):
            with self.subTest(funds=[row["txid"] for row in funds]):
                with tempfile.TemporaryDirectory() as directory:
                    out = Path(directory)
                    restarted = []

                    def market(role, method, values):
                        self.assertEqual(values, {"swap_id": "test-swap"})
                        if method == "getswap":
                            return {"funding_broadcast": True, "stage": "complete"}
                        if method == "exportswapreceipt":
                            return {"test_receipt": True}
                        self.assertEqual(method, "listswapoperations")
                        if role == "b":
                            return {"operations": [responder]}
                        return {"operations": funds if restarted else [original]}

                    a = SimpleNamespace(market=lambda method, values: market("a", method, values))
                    b = SimpleNamespace(market=lambda method, values: market("b", method, values))
                    cfg = {"a": {"url": "http://127.0.0.1:1"}, "b": {"url": "http://127.0.0.1:2"},
                           "miners": {}, "cases": [{"name": "restart", "scenario": "restart"}]}

                    def start(lab, _case, _public):
                        lab.a, lab.b = a, b
                        return a, b, "test-swap"

                    with (
                        patch.object(lab_class, "preflight", return_value={}),
                        patch.object(lab_class, "start", autospec=True, side_effect=start),
                        patch.object(lab_class, "restart_node", side_effect=lambda _node, key: restarted.append(key)),
                        redirect_stdout(io.StringIO()),
                    ):
                        self.assertEqual(runner["qualify"](cfg, out), 2)
                    self.assertEqual(restarted, ["a", "b"])
                    report = json.loads((out / runner["REPORT_FILE"]).read_text())
                    row = report["tests"]["restart"]
                    self.assertEqual(row["status"], expected, row)
                    if funds == [changed]:
                        self.assertIn("funding operation changed after restart", row["error"])
