"""Offline checks for the native market qualification entry point."""
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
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
