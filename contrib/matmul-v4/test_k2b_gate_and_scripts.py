#!/usr/bin/env python3
"""Unit tests for k2b-gate.py and matmul-v4 helper shell scripts."""

import importlib.util
import io
import json
import math
import os
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent


def load_k2b_gate():
    spec = importlib.util.spec_from_file_location("k2b_gate", SCRIPT_DIR / "k2b-gate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


k2b = load_k2b_gate()


def make_report(
    filename="r.json",
    host="h1",
    backend="cuda",
    schema_version=2,
    profile="bmx4c",
    bit_exact=True,
    stage_bit_exact=True,
    native_path_eligible=True,
    tensor_share_pct=72.5,
    device_native_kernel_wired=True,
    nps=1000.0,
):
    return {
        "_file": filename,
        "tool": "matmul-v4-report",
        "schema_version": schema_version,
        "profile": profile,
        "host": host,
        "backend": backend,
        "bit_exact": bit_exact,
        "native_path_eligible": native_path_eligible,
        "tensor_share_pct": tensor_share_pct,
        "mt24": {"device_native_kernel_wired": device_native_kernel_wired},
        "stages": {
            "bit_exact": stage_bit_exact,
            "cpu_reference_nonce_per_s": nps,
        },
    }


def make_valid_go_pair():
    dc_nv = make_report(
        filename="b200.json",
        host="b200",
        backend="cuda",
        tensor_share_pct=80.0,
        nps=5000.0,
    )
    cons_amd = make_report(
        filename="rx.json",
        host="rx",
        backend="hip",
        tensor_share_pct=65.0,
        nps=1200.0,
    )
    labels = {
        "b200": ("nvidia", "datacenter", "B200"),
        "rx": ("amd", "consumer", "RX"),
    }
    return [dc_nv, cons_amd], labels


class TestK2bGate(unittest.TestCase):
    def test_valid_go_baseline(self):
        reports, labels = make_valid_go_pair()
        go, gates, rows, reasons, notes, extra = k2b.evaluate(reports, labels)
        self.assertTrue(go)
        self.assertTrue(all(gates.values()), gates)
        self.assertEqual(reasons, [])

    def test_nan_and_inf_tensor_share_pct_fail_g4(self):
        for bad_tsp in (float("nan"), float("inf"), float("-inf"), "NaN", "inf", True):
            with self.subTest(tensor_share_pct=bad_tsp):
                reports, labels = make_valid_go_pair()
                reports[0]["tensor_share_pct"] = bad_tsp
                go, gates, rows, reasons, _, _ = k2b.evaluate(reports, labels)
                self.assertFalse(go)
                self.assertFalse(gates["G4_tensor_majority"])
                self.assertIsNone(rows[0]["tensor_share_pct"])
                self.assertTrue(
                    any("G4 tensor-majority" in r for r in reasons),
                    f"expected G4 reason, got {reasons}",
                )

    def test_throughput_nps_rejects_nan_inf_nonpositive_and_bool(self):
        for bad_nps in (float("nan"), float("inf"), float("-inf"), 0.0, -42.0, "NaN", True):
            with self.subTest(nps=bad_nps):
                rep = make_report(nps=bad_nps)
                self.assertIsNone(k2b.throughput_nps(rep))

        self.assertEqual(k2b.throughput_nps(make_report(nps=123.5)), 123.5)

        reports, labels = make_valid_go_pair()
        reports[0]["stages"]["cpu_reference_nonce_per_s"] = float("nan")
        go, gates, _, reasons, _, _ = k2b.evaluate(reports, labels)
        self.assertFalse(go)
        self.assertFalse(gates["G5_no_inversion"])
        self.assertTrue(any("G5" in r for r in reasons))

    def test_strict_boolean_checks_reject_string_false(self):
        # bit_exact="false" must fail G1
        reports, labels = make_valid_go_pair()
        reports[0]["bit_exact"] = "false"
        go, gates, rows, reasons, _, _ = k2b.evaluate(reports, labels)
        self.assertFalse(go)
        self.assertFalse(gates["G1_bit_exact"])
        self.assertFalse(rows[0]["bit_exact"])

        # stages.bit_exact="false" must fail G1
        reports, labels = make_valid_go_pair()
        reports[0]["stages"]["bit_exact"] = "false"
        go, gates, rows, _, _, _ = k2b.evaluate(reports, labels)
        self.assertFalse(go)
        self.assertFalse(gates["G1_bit_exact"])
        self.assertFalse(rows[0]["bit_exact"])

        # native_path_eligible="false" must fail G3
        reports, labels = make_valid_go_pair()
        reports[0]["native_path_eligible"] = "false"
        go, gates, rows, _, _, _ = k2b.evaluate(reports, labels)
        self.assertFalse(go)
        self.assertFalse(gates["G3_mt24_cross_vendor"])
        self.assertFalse(rows[0]["native_path_eligible"])

        # device_native_kernel_wired="false" must fail G5
        reports, labels = make_valid_go_pair()
        reports[0]["mt24"]["device_native_kernel_wired"] = "false"
        go, gates, rows, _, _, _ = k2b.evaluate(reports, labels)
        self.assertFalse(go)
        self.assertFalse(gates["G5_no_inversion"])
        self.assertFalse(rows[0]["device_measured"])

    def test_g2_profile_failure_records_reason_and_prints_in_human_output(self):
        reports, labels = make_valid_go_pair()
        wrong_profile = make_report(
            filename="v41.json",
            host="oldgpu",
            backend="cuda",
            schema_version=1,
            profile="v41",
        )
        reports.append(wrong_profile)
        labels["oldgpu"] = ("nvidia", "consumer", "RTX4090")

        go, gates, rows, reasons, notes, extra = k2b.evaluate(reports, labels)
        self.assertFalse(go)
        self.assertFalse(gates["G2_profile"])
        self.assertTrue(
            any("G2 profile FAIL" in r and "v41.json" in r for r in reasons),
            f"expected G2 blocking reason, got {reasons}",
        )

        buf = io.StringIO()
        with redirect_stdout(buf):
            k2b.print_human(go, gates, rows, reasons, notes, extra)
        out = buf.getvalue()
        self.assertIn("[FAIL] G2 ENC-BMX4C profile", out)
        self.assertIn("G2 profile FAIL", out)


class TestMatmulScripts(unittest.TestCase):
    SHELL_SCRIPTS = [
        "verify-backend.sh",
        "multi-gpu-golden-corpus.sh",
        "cuda-profile1-soak.sh",
        "measure-hardware.sh",
    ]

    def test_bash_syntax_all_modified_scripts(self):
        for name in self.SHELL_SCRIPTS:
            with self.subTest(script=name):
                res = subprocess.run(
                    ["bash", "-n", str(SCRIPT_DIR / name)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_verify_backend_profile_missing_arg_exits_2(self):
        res = subprocess.run(
            ["bash", str(SCRIPT_DIR / "verify-backend.sh"), "cuda", "--profile"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("missing value for --profile", res.stdout + res.stderr)
        self.assertNotIn("shift count out of range", res.stdout + res.stderr)

    def test_verify_backend_find_and_marker_hardening(self):
        src = (SCRIPT_DIR / "verify-backend.sh").read_text(encoding="utf-8")
        self.assertNotIn("| head -1)\n", src.replace("|| true)", ""))
        self.assertNotIn("find \"$BUILD\" -type f -name matmul-v4-report | head -1", src)
        self.assertNotIn("find \"$BUILD\" -type f -name test_btx | head -1", src)
        self.assertIn('find "$BUILD" -type f -name matmul-v4-report -print -quit', src)
        self.assertIn('find "$BUILD" -type f -name test_btx -print -quit', src)
        self.assertIn('DEVICE_BMX4C_MT24_PASS:${BACKEND}:[^[:space:]]*" | head -1 || true)', src)

    def test_multi_gpu_golden_corpus_compare_only_missing_backend_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            raw_dir = out_dir / "raw"
            raw_dir.mkdir(parents=True)
            # Provide only cuda raw file while requesting cuda,metal
            (raw_dir / "profile1-cuda-2.json").write_text("{}", encoding="utf-8")

            res = subprocess.run(
                [
                    "bash",
                    str(SCRIPT_DIR / "multi-gpu-golden-corpus.sh"),
                    "--compare-only",
                    "--backends",
                    "cuda,metal",
                    "--episodes",
                    "2",
                    "--out-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
            self.assertIn("missing raw artifact for requested backend metal", res.stderr)

    def test_multi_gpu_golden_corpus_required_vs_present_not_tautological(self):
        src = (SCRIPT_DIR / "multi-gpu-golden-corpus.sh").read_text(encoding="utf-8")
        self.assertIn('for be in "${REQUESTED_BACKENDS[@]}"; do', src)
        self.assertIn("required = set(requested_backends)", src)
        self.assertIn("present = set(backends)", src)
        self.assertIn('"backends_requested": requested_backends,', src)

    def test_cuda_profile1_soak_competing_branch_and_cleanup_guards(self):
        src = (SCRIPT_DIR / "cuda-profile1-soak.sh").read_text(encoding="utf-8")
        m = re.search(
            r"scenario_competing_branch\(\)\s*\{(.*?)\n\}",
            src,
            re.DOTALL,
        )
        self.assertIsNotNone(m)
        body = m.group(1)
        self.assertRegex(
            body,
            r"if \[\[ \"\$\{tip_a\}\" != \"\$\{tip_b\}\" \]\]; then\s+"
            r"connect_peers\s+"
            r"wait_tips_equal 900\s+"
            r"disconnect_peers\s+"
            r"fi",
        )

        # Dynamically execute the cleanup() function with a failing write_status
        # to verify rm -rf "${WORKDIR}" and release_gpu_lock still execute under set -euo pipefail.
        cm = re.search(r"(cleanup\(\)\s*\{.*?\n\})", src, re.DOTALL)
        self.assertIsNotNone(cm)
        cleanup_fn = cm.group(1)
        with tempfile.TemporaryDirectory() as tmp:
            workdir = Path(tmp) / "runtime"
            workdir.mkdir()
            lock_marker = Path(tmp) / "lock_released"
            harness = f"""
set -euo pipefail
WORKDIR={json.dumps(str(workdir))}
KEEP_RUNTIME=0
SOAK_START_EPOCH=0
event() {{ return 1; }}
stop_node() {{ return 0; }}
now_epoch() {{ echo 10; }}
export_counts() {{ return 0; }}
counts_json() {{ echo '{{}}'; }}
write_status() {{ return 1; }}
write_summary() {{ return 1; }}
release_gpu_lock() {{ touch {json.dumps(str(lock_marker))}; }}
{cleanup_fn}
cleanup
"""
            res = subprocess.run(["bash", "-c", harness], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(workdir.exists(), "WORKDIR should be removed even if write_status fails")
            self.assertTrue(lock_marker.exists(), "release_gpu_lock should run even if write_status fails")

    def test_measure_hardware_rc_build_dirs_distinct(self):
        src = (SCRIPT_DIR / "measure-hardware.sh").read_text(encoding="utf-8")
        rc_if_idx = src.index('if [ "$BACKEND" = "rc" ]; then')
        rc_fi_idx = src.index("\nfi\n", rc_if_idx)
        build_idx = src.index('BUILD="${BUILD_DIR:-$ROOT/build-measure-$BACKEND}"')
        self.assertGreater(build_idx, rc_fi_idx)

        # Dynamically test BUILD resolution for `rc cuda` vs `rc cpu`.
        lines = src.splitlines()
        # Extract lines from set -euo pipefail through BUILD=...
        prefix_lines = []
        for line in lines:
            prefix_lines.append(line)
            if line.startswith('BUILD="${BUILD_DIR:-$ROOT/build-measure-$BACKEND}"'):
                break
        prefix = "\n".join(prefix_lines)
        # Replace BASH_SOURCE lookup with fixed ROOT for isolated bash -c execution.
        prefix = prefix.replace(
            'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"',
            'ROOT="/repo"',
        )
        for args, expected in (
            (["rc", "cuda"], "/repo/build-measure-cuda"),
            (["rc", "cpu"], "/repo/build-measure-cpu"),
            (["rc"], "/repo/build-measure-cpu"),
            (["cuda", "rc"], "/repo/build-measure-cuda"),
        ):
            with self.subTest(args=args):
                cmd = ["bash", "-c", prefix + '\necho "$BUILD"', "measure-hardware.sh", *args]
                res = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip(), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
