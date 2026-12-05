#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Deterministic REGTEST ONLY job runner.

This process never executes a command, prompt, model card, or downloaded file.
Production job classes are refused.
"""

from __future__ import annotations

import hashlib
import json
import sys

FORBIDDEN = {
    "command", "shell", "exec", "argv", "url", "download", "script", "eval", "prompt",
}
ENVELOPE_DOMAIN = "BTX/ComputeJob/v1"


def commit(input_commitment: str) -> str:
    return hashlib.sha256(b"BTX/PWC/regtest-job/v1" + input_commitment.encode()).hexdigest()


def _find_forbidden(node, found: set[str]) -> None:
    if isinstance(node, dict):
        found.update(FORBIDDEN.intersection(node))
        for value in node.values():
            _find_forbidden(value, found)
    elif isinstance(node, list):
        for item in node:
            _find_forbidden(item, found)


def _extract_job_id(obj: dict, current: str | None) -> str | None:
    if "job_id" not in obj:
        return current
    raw = obj["job_id"]
    if not isinstance(raw, str) or not raw.strip():
        raise SystemExit("COMPUTE_RECORD_INVALID: job_id")
    if current is not None and raw != current:
        raise SystemExit("COMPUTE_RECORD_INVALID: job_id mismatch")
    return raw


def _unwrap_job(job: dict) -> tuple[dict, str | None]:
    target = job
    job_id = _extract_job_id(job, None)
    enveloped = False

    if "envelope" in target:
        enveloped = True
        if "job_class" in target or "input_commitment" in target:
            raise SystemExit("COMPUTE_RECORD_INVALID: mixed envelope and payload fields")
        env = target.get("envelope")
        if not isinstance(env, dict):
            raise SystemExit("COMPUTE_RECORD_INVALID: envelope")
        job_id = _extract_job_id(env, job_id)
        target = env

    if "body" in target:
        enveloped = True
        if "job_class" in target or "input_commitment" in target:
            raise SystemExit("COMPUTE_RECORD_INVALID: mixed envelope and payload fields")
        body = target.get("body")
        if not isinstance(body, dict) or not isinstance(body.get("payload"), dict):
            raise SystemExit("COMPUTE_RECORD_INVALID: payload")
        if "domain" in body and body.get("domain") != ENVELOPE_DOMAIN:
            raise SystemExit("COMPUTE_RECORD_INVALID: domain")
        payload = body["payload"]
        if payload.get("record_type") != "compute_job_v1":
            raise SystemExit("COMPUTE_RECORD_INVALID: expected compute_job_v1")
        job_id = _extract_job_id(payload, job_id)
        return payload, job_id

    if enveloped or ("record_type" in target and target.get("record_type") != "compute_job_v1"):
        raise SystemExit("COMPUTE_RECORD_INVALID: expected compute_job_v1")
    return target, job_id


def run(job: dict) -> dict:
    if not isinstance(job, dict):
        raise SystemExit("COMPUTE_RESULT_INVALID")
    extra: set[str] = set()
    _find_forbidden(job, extra)
    if extra:
        raise SystemExit("COMPUTE_RESULT_INVALID: " + ",".join(sorted(extra)))
    payload, job_id = _unwrap_job(job)
    if payload.get("job_class") != "REGTEST_DETERMINISTIC":
        raise SystemExit("COMPUTE_RECORD_INVALID: only REGTEST_DETERMINISTIC is built in")
    raw = payload.get("input_commitment")
    if not isinstance(raw, str) or not raw or len(raw) > 4096:
        raise SystemExit("COMPUTE_RECORD_INVALID: input_commitment")
    out: dict[str, object] = {
        "job_class": "REGTEST_DETERMINISTIC",
        "test_only": True,
        "output_commitment": commit(raw),
        "note": "REGTEST TEST ONLY. This is not production inference.",
    }
    if job_id is not None:
        out["job_id"] = job_id
    return out


def main() -> None:
    raw = sys.stdin.read() if len(sys.argv) == 1 else open(sys.argv[1], encoding="utf-8").read()
    print(json.dumps(run(json.loads(raw)), sort_keys=True))


if __name__ == "__main__":
    main()
