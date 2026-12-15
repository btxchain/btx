#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test Pay With Compute CLI producer-to-consumer envelope handoffs and RPC flags."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMPUTE_DIR = ROOT / "contrib" / "compute"
RUNNER = COMPUTE_DIR / "reference-job-runner.py"
BTX_COMPUTE = COMPUTE_DIR / "btx-compute"
PWC_PROVIDER = COMPUTE_DIR / "pwc-provider.py"
ACCESS_GATE = COMPUTE_DIR / "reference-access-gate.py"
README = COMPUTE_DIR / "README.md"

MOCK_BTX_CLI = r'''#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

state = json.loads(Path(os.environ["MOCK_CLI_STATE"]).read_text(encoding="utf-8"))
argv = sys.argv[1:]
flags = []
while argv and argv[0].startswith("-"):
    flags.append(argv.pop(0))
method = argv[0]
params = argv[1:]
state["calls"].append({"flags": flags, "method": method, "params": params})
Path(os.environ["MOCK_CLI_STATE"]).write_text(json.dumps(state, indent=2), encoding="utf-8")

for key, prefix in (("expected_rpcport", "-rpcport="), ("expected_rpcuser", "-rpcuser="), ("expected_rpcpassword", "-rpcpassword=")):
    val = state.get(key)
    if val is not None and f"{prefix}{val}" not in flags:
        sys.stderr.write(f"missing {prefix}{val} in {flags}\n")
        sys.exit(1)

if method == "createcomputejob":
    req = json.loads(params[0])
    payload = {
        "record_type": "compute_job_v1",
        "schema_version": 1,
        "agreement_id": req["agreement_id"],
        "subject_pubkey": req["subject_pubkey"],
        "beneficiary_ref": req.get("beneficiary_ref", ""),
        "job_class": req["job_class"],
        "credit_p1e_microunits": req["credit_p1e_microunits"],
        "profile_id": "aa" * 48,
        "input_commitment": req["input_commitment"],
        "executor_spec_commitment": req["executor_spec_commitment"],
        "result_schema_commitment": req["input_commitment"],
        "verification_method": "ISSUER_ACCEPTANCE",
        "issued_at_ms": req.get("now_ms", 1500),
        "expires_at_ms": req["expires_at_ms"],
        "nonce": req.get("nonce", "nonce-1"),
    }
    print(json.dumps({
        "body": {"domain": "BTX/ComputeJob/v1", "network": "regtest", "payload": payload},
        "signature": "bb" * 64,
        "job_id": "cc" * 32,
        "automatic_spend_atoms": 0,
    }))
elif method == "quotecomputeaccess":
    req = json.loads(params[0])
    offer = req.get("offer", req)
    settlement = offer.get("settlement", offer) if isinstance(offer, dict) else {}
    passport = req.get("passport", {})
    if not isinstance(passport, dict) or "profile_id" not in passport or "profile_id" not in settlement:
        sys.stderr.write("error code: -8\nerror message:\nCOMPUTE_PROFILE_MISMATCH: profile\n")
        sys.exit(1)
    print(json.dumps({
        "estimate_only": True,
        "settlement_requires_receipts": True,
        "automatic_spend_atoms": 0,
        "profile_match": passport["profile_id"] == settlement["profile_id"],
        "required_p1e_microunits": settlement.get("required_p1e_microunits", 0),
    }))
elif method == "verifycomputeaccessgrant":
    req = json.loads(params[0])
    env = req.get("envelope", {})
    payload = env.get("body", {}).get("payload", {})
    valid = (
        bool(req.get("trusted_issuer_pubkey"))
        and req.get("trusted_issuer_pubkey") == env.get("issuer_pubkey")
        and req.get("subject_pubkey") == payload.get("subject_pubkey")
        and req.get("resource_ref") == payload.get("resource_ref")
    )
    print(json.dumps({"valid": valid, "rights": payload.get("rights", ["USE"]) if valid else [], "automatic_spend_atoms": 0}))
else:
    print(json.dumps({"ok": True, "method": method}))
'''


def det_commit(input_commitment: str) -> str:
    return hashlib.sha256(b"BTX/PWC/regtest-job/v1" + input_commitment.encode()).hexdigest()


class PwcCliHandoffTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pwc-cli-test.")
        self.tmpdir = Path(self._tmp.name)
        self.mock_cli = self.tmpdir / "mock-btx-cli"
        self.mock_cli.write_text(MOCK_BTX_CLI, encoding="utf-8")
        self.mock_cli.chmod(self.mock_cli.stat().st_mode | stat.S_IXUSR)
        self.state_file = self.tmpdir / "state.json"
        self.state_file.write_text(json.dumps({"calls": []}), encoding="utf-8")
        self.env = dict(os.environ, MOCK_CLI_STATE=str(self.state_file))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_flat_and_signed_job_envelope_handoff(self) -> None:
        flat = subprocess.run(
            [sys.executable, str(RUNNER)],
            input=json.dumps({"job_class": "REGTEST_DETERMINISTIC", "input_commitment": "flat-demo"}),
            text=True,
            capture_output=True,
            check=True,
        )
        flat_out = json.loads(flat.stdout)
        self.assertEqual(flat_out["output_commitment"], det_commit("flat-demo"))
        self.assertNotIn("job_id", flat_out)

        job_req = self.tmpdir / "job-req.json"
        job_req.write_text(json.dumps({
            "agreement_id": "aa" * 32,
            "subject_pubkey": "22" * 32,
            "job_class": "REGTEST_DETERMINISTIC",
            "credit_p1e_microunits": 1_000_000,
            "input_commitment": "handoff-alpha",
            "executor_spec_commitment": "regtest-runner",
            "expires_at_ms": 9000,
            "nonce": "n1",
            "now_ms": 1500,
        }), encoding="utf-8")
        produced = subprocess.run(
            [sys.executable, str(PWC_PROVIDER), "--btx-cli", str(self.mock_cli), "--regtest",
             "--json", "job", "--request", str(job_req)],
            text=True, capture_output=True, check=True, env=self.env,
        )
        job_file = self.tmpdir / "job.json"
        job_file.write_text(produced.stdout, encoding="utf-8")

        for cmd_kwargs in (
            {"args": [sys.executable, str(RUNNER)], "input": produced.stdout},
            {"args": [sys.executable, str(BTX_COMPUTE), "run-regtest-job", "--job", str(job_file)]},
        ):
            res = subprocess.run(**cmd_kwargs, text=True, capture_output=True, check=True)
            parsed = json.loads(res.stdout)
            self.assertEqual(parsed["output_commitment"], det_commit("handoff-alpha"))
            self.assertEqual(parsed["job_id"], "cc" * 32)

        wrapped_file = self.tmpdir / "wrapped-job.json"
        wrapped_file.write_text(json.dumps({"envelope": json.loads(produced.stdout)}), encoding="utf-8")
        wrapped = subprocess.run(
            [sys.executable, str(BTX_COMPUTE), "run-regtest-job", "--job", str(wrapped_file)],
            text=True, capture_output=True, check=True,
        )
        self.assertEqual(json.loads(wrapped.stdout)["job_id"], "cc" * 32)

    def test_forbidden_keys_and_non_job_envelopes_fail_closed(self) -> None:
        base_env = {
            "job_id": "cc" * 32,
            "body": {
                "domain": "BTX/ComputeJob/v1",
                "payload": {
                    "record_type": "compute_job_v1",
                    "job_class": "REGTEST_DETERMINISTIC",
                    "input_commitment": "x",
                },
            },
        }
        outer_bad = json.loads(json.dumps(base_env))
        outer_bad["command"] = "uname"
        inner_bad = json.loads(json.dumps(base_env))
        inner_bad["body"]["payload"]["prompt"] = "inject"
        wrong_type = json.loads(json.dumps(base_env))
        wrong_type["body"]["payload"]["record_type"] = "compute_offer_v1"
        mismatch_id = {"job_id": "11" * 32, "envelope": json.loads(json.dumps(base_env))}
        mixed_job = json.loads(json.dumps(base_env))
        mixed_job["job_class"] = "REGTEST_DETERMINISTIC"
        wrong_domain = json.loads(json.dumps(base_env))
        wrong_domain["body"]["domain"] = "BTX/ComputeOffer/v1"

        for payload, expected in (
            (outer_bad, "COMPUTE_RESULT_INVALID: command"),
            (inner_bad, "COMPUTE_RESULT_INVALID: prompt"),
            (wrong_type, "COMPUTE_RECORD_INVALID"),
            (mismatch_id, "COMPUTE_RECORD_INVALID: job_id mismatch"),
            (mixed_job, "COMPUTE_RECORD_INVALID: mixed envelope"),
            (wrong_domain, "COMPUTE_RECORD_INVALID: domain"),
            ({"job_class": "PRODUCTION_INFERENCE", "input_commitment": "x"}, "COMPUTE_RECORD_INVALID"),
        ):
            res = subprocess.run([sys.executable, str(RUNNER)], input=json.dumps(payload), text=True, capture_output=True)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(expected, res.stderr + res.stdout)

        # Verify btx-compute fails closed without leaking --rpcpassword on CLI error and rejects invalid --rpcport
        bad_quote = self.tmpdir / "bad-quote.json"
        bad_quote.write_text(json.dumps({"offer": {"profile_id": "missing"}, "passport": {}}), encoding="utf-8")
        fail_res = subprocess.run(
            [sys.executable, str(BTX_COMPUTE), "--btx-cli", str(self.mock_cli), "--regtest",
             "--rpcport", "19555", "--rpcuser", "alice", "--rpcpassword", "super-secret-pass",
             "quote", "--request", str(bad_quote)],
            text=True, capture_output=True, env=self.env,
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertNotIn("super-secret-pass", fail_res.stderr + fail_res.stdout)

        bad_port = subprocess.run(
            [sys.executable, str(BTX_COMPUTE), "--rpcport", "99999", "profile", "--name", "btx-rc-p1e-toy-v1"],
            text=True, capture_output=True,
        )
        self.assertNotEqual(bad_port.returncode, 0)

    def test_quote_signed_offer_and_rpc_connection_flags(self) -> None:
        self.state_file.write_text(json.dumps({
            "expected_rpcport": "19555",
            "expected_rpcuser": "alice",
            "expected_rpcpassword": "secret",
            "calls": [],
        }), encoding="utf-8")
        quote_req = self.tmpdir / "quote.json"
        quote_req.write_text(json.dumps({
            "offer": {
                "offer_id": "dd" * 32,
                "body": {
                    "domain": "BTX/ComputeOffer/v1",
                    "payload": {
                        "record_type": "compute_offer_v1",
                        "settlement": {
                            "profile_id": "aa" * 48,
                            "required_p1e_microunits": 3_000_000,
                        },
                    },
                },
                "signature": "ee" * 64,
            },
            "passport": {"profile_id": "aa" * 48, "p1e_microunits_per_hour": 1_000_000},
            "duty_cycle_bps": 10000,
        }), encoding="utf-8")
        q_res = subprocess.run(
            [sys.executable, str(BTX_COMPUTE), "--btx-cli", str(self.mock_cli), "--regtest",
             "--rpcport", "19555", "--rpcuser", "alice", "--rpcpassword", "secret",
             "quote", "--request", str(quote_req)],
            text=True, capture_output=True, check=True, env=self.env,
        )
        self.assertTrue(json.loads(q_res.stdout)["profile_match"])

        p_res = subprocess.run(
            [sys.executable, str(PWC_PROVIDER), "--btx-cli", str(self.mock_cli), "--regtest",
             "--rpcport", "19555", "--rpcuser", "alice", "--rpcpassword", "secret",
             "--json", "balance", "--agreement", "aa" * 32],
            text=True, capture_output=True, check=True, env=self.env,
        )
        self.assertEqual(json.loads(p_res.stdout)["method"], "getcomputebalance")

    def test_readme_access_gate_example_and_execution(self) -> None:
        text = README.read_text(encoding="utf-8")
        m = re.search(r"python3 contrib/compute/reference-access-gate\.py(?:\\\n|[^\n])+", text)
        self.assertIsNotNone(m)
        self.assertIn("--trusted-issuer", m.group(0))

        grant = self.tmpdir / "grant.json"
        grant.write_text(json.dumps({
            "issuer_pubkey": "11" * 32,
            "body": {
                "payload": {
                    "record_type": "compute_access_grant_v1",
                    "subject_pubkey": "22" * 32,
                    "resource_ref": "urn:btx:pwc:demo-model",
                    "rights": ["USE"],
                }
            },
        }), encoding="utf-8")
        ok = subprocess.run(
            [sys.executable, str(ACCESS_GATE), "--btx-cli", str(self.mock_cli), "--regtest",
             "--grant", str(grant), "--trusted-issuer", "11" * 32,
             "--subject", "22" * 32, "--resource", "urn:btx:pwc:demo-model", "--json"],
            text=True, capture_output=True, env=self.env,
        )
        self.assertEqual(ok.returncode, 0)
        self.assertTrue(json.loads(ok.stdout)["permitted"])


if __name__ == "__main__":
    unittest.main()
