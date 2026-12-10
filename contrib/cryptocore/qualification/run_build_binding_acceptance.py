#!/usr/bin/env python3
"""Native qualification-v2 enforcement against an actual installed FIPS provider.

All credentials and records generated here are SYNTHETIC TEST FIXTURES. Their
acceptance flag tests the verifier; it is not an authenticated release event or
deployment qualification. The runner copies every file it mutates into a fresh
temporary directory, refuses system-library binding, and deletes its fixture.

Build btx-cryptocore-tool with CMAKE_BUILD_RPATH='$ORIGIN/../lib'. Run this tool
as an isolated administrator test identity, e.g. a Linux user namespace, with
--fixture-parent pointing at a private, trusted directory. No network is used.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import time


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(path, algorithm="sha384"):
    return hashlib.new(algorithm, path.read_bytes()).hexdigest()


def write(path, value, mode=0o600):
    data = value if isinstance(value, bytes) else encoded(value)
    with path.open("wb") as stream:
        os.chmod(path, mode)
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--module", required=True, type=Path)
    parser.add_argument("--integrity-config", required=True, type=Path)
    parser.add_argument("--libcrypto", required=True, type=Path)
    parser.add_argument("--libssl", required=True, type=Path)
    parser.add_argument("--fixture-parent", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise RuntimeError("isolated administrator test identity required")
    cases = []
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="synthetic-build-binding-", dir=args.fixture_parent) as temp:
        root = Path(temp).resolve()
        for name in ("bin", "lib", "provider", "keys"):
            (root / name).mkdir(mode=0o700)
        application = root / "bin/btx-cryptocore-tool"
        crypto, ssl = root / "lib/libcrypto.so.3", root / "lib/libssl.so.3"
        module, config = root / "provider/fips.so", root / "provider/fipsmodule.cnf"
        for source, target in ((args.binary, application), (args.libcrypto, crypto), (args.libssl, ssl),
                               (args.module, module), (args.integrity_config, config)):
            shutil.copyfile(source.resolve(), target)
            target.chmod(0o500 if target == application else 0o400)
        master = root / "master"
        write(master, os.urandom(32))  # Synthetic key only; no production provenance.
        now = int(time.time())
        manifest = {"version": 1, "mode": "APPROVED", "provider_version": "3.5.9",
                    "module_file": str(module), "module_sha256": digest(module, "sha256"),
                    "integrity_config_file": str(config), "config_sha256": digest(config, "sha256"),
                    "operating_environment": "|".join((platform.system(), platform.release(), platform.machine())),
                    "qualification_id": "SYNTHETIC_BUILD_BINDING_TEST_NOT_DEPLOYMENT_QUALIFICATION",
                    "deployment_qualified": False, "key_directory": str(root / "keys"),
                    "vault_kek_file": str(master), "keks": {"test-storage": str(master)}}
        mf, qf, af = root / "manifest.json", root / "qualification.json", root / "accepted.json"

        def request(case, operation="random", arguments=None, *, failure=None):
            write(mf, manifest)
            request_body = {"version": 1, "op": operation, "args": {"length": 32} if arguments is None else arguments}
            process = subprocess.run([str(application), "rpc", "--manifest", str(mf)],
                input=encoded(request_body), capture_output=True, timeout=60,
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
            stderr = process.stderr.decode("utf-8", "replace").strip()
            passed = process.returncode == 0 if failure is None else process.returncode != 0 and failure in stderr
            cases.append({"case": case, "pass": passed})
            if not passed:
                raise AssertionError(f"{case}: exit={process.returncode}, error={stderr}")
            if failure is not None:
                if process.stdout:
                    raise AssertionError("rejected service emitted a success or payload response")
                return None
            value = json.loads(process.stdout)
            assert value["ok"] is True
            return value

        initial = request("unqualified-status-observable", "status", {})
        assert initial["evidence"]["approved"] is True and initial["evidence"]["deployment_qualified"] is False
        observed = request("actual-application-and-loaded-libraries", "build_identity", {})["result"]
        assert [row["role"] for row in observed["files"]] == ["application", "libcrypto", "libssl"]
        assert [row["path"] for row in observed["files"]] == [str(application), str(crypto), str(ssl)], (
            "test binary did not load the isolated library copies; build with CMAKE_BUILD_RPATH='$ORIGIN/../lib'")
        assert len({(Path(row["path"]).stat().st_dev, Path(row["path"]).stat().st_ino) for row in observed["files"]}) == 3
        request("unqualified-protected-operation-rejected", failure="not qualified")
        manifest.update(deployment_qualified=True, qualification_claim_file=str(qf), qualification_claim_sha384="0"*96)
        policy_projection = {key: value for key,value in manifest.items() if key != "qualification_claim_sha384"}
        policy_hash = hashlib.sha384(b"BTXCC-PROVIDER-POLICY-1\x00" + encoded(policy_projection)).hexdigest()
        release_hash = hashlib.sha384(encoded({"synthetic_test_release": True, "build_binding": observed})).hexdigest()
        acceptance = {"format": "BTXCC-ACCEPTED-RELEASE-2", "product": "btx-cryptocore", "channel": "TEST-ONLY",
                      "version_counter": 8, "manifest_sha384": release_hash, "accepted_at_ms": (now - 30) * 1000,
                      "expires_at_ms": (now + 900) * 1000, "approved_verifier": True, "build_bindings": [observed],
                      "provider_policy_digest_algorithm":"BTXCC-PROVIDER-POLICY-1", "provider_policy_sha384":policy_hash}
        services = [{"operation": operation, "approved_service_reference": "SYNTHETIC-TEST-ONLY",
                     "key_provenance_policy": "GENERATED_OR_EXPLICITLY_QUALIFIED"}
                    for operation in ("random", "digest", "key_create", "sign", "verify", "key_destroy")]
        claim = {"version": 2, "qualification_id": manifest["qualification_id"], "product": "btx-cryptocore",
                 "profile_id": "BTX-APPROVED-1", "certificate": "5586", "provider_version": "3.5.9",
                 "module_sha256": manifest["module_sha256"], "config_sha256": manifest["config_sha256"],
                 "operating_environment": manifest["operating_environment"], "not_before_utc": now - 30,
                 "expires_utc": now + 900, "status": "QUALIFIED", "scope": "provider-services",
                 "build_binding": observed, "release_manifest_sha384": release_hash, "release_counter": 8,
                 "release_acceptance_file": str(af), "release_acceptance_sha384": "",
                 "services": services}

        def publish():
            write(af, acceptance)
            claim["release_acceptance_sha384"] = digest(af)
            write(qf, claim)
            manifest.update(deployment_qualified=True, qualification_claim_file=str(qf), qualification_claim_sha384=digest(qf))

        publish()
        positive = request("synthetic-v2-current-build-services-accepted")
        assert positive["evidence"]["build_binding"] == observed
        assert len(base64.b64decode(positive["result"]["data_b64"])) == 32
        create = {"key_ref": "test-key", "algorithm": "ML-DSA-44", "purpose": "TREASURY_BCP1", "allowed_contexts_b64": [""]}
        key = request("actual-approved-key-generation", "key_create", create)["result"]
        sign = {"key_ref": "test-key", "algorithm": "ML-DSA-44", "message_b64": base64.b64encode(bytes(range(32))).decode(), "context_b64": ""}
        signature = request("actual-approved-signature", "sign", sign)["result"]
        verify = dict(sign)
        del verify["key_ref"]
        verify.update(public_key_b64=key["public_key_raw_b64"], signature_b64=signature["signature_b64"])
        assert request("actual-approved-native-signature-verify", "verify", verify)["result"]["valid"] is True
        original_claim, original_acceptance = copy.deepcopy(claim), copy.deepcopy(acceptance)

        for name, field, value in (("old-claim-version", "version", 1), ("revoked-claim", "status", "REVOKED"),
                                  ("expired-claim", "expires_utc", now - 1),
                                  ("wrong-environment", "operating_environment", "TEST-WRONG"),
                                  ("wrong-provider-module", "module_sha256", "0" * 64)):
            claim[field] = value; publish()
            request(name, failure="qualification")
            claim = copy.deepcopy(original_claim)
        for index, role in enumerate(("application", "libcrypto", "libssl")):
            claim["build_binding"]["files"][index]["sha384"] = "0" * 96
            publish(); request(f"wrong-{role}-expected-hash", failure="build mismatch")
            claim = copy.deepcopy(original_claim)
        claim["build_binding"]["files"][1] = dict(claim["build_binding"]["files"][0], role="libcrypto")
        publish(); request("duplicate-build-object-roles", failure="build mismatch")
        claim = copy.deepcopy(original_claim)
        claim["services"] = [service for service in services if service["operation"] != "random"]
        publish(); request("unqualified-individual-service", failure="qualification scope")
        claim = copy.deepcopy(original_claim)
        claim["services"][0]["key_provenance_policy"] = "UNQUALIFIED"
        publish(); request("unqualified-key-provenance-policy", failure="service qualification")
        claim = copy.deepcopy(original_claim)
        for name, field, value in (("acceptance-counter-mismatch", "version_counter", 7),
                                  ("acceptance-expired", "expires_at_ms", (now - 1) * 1000),
                                  ("acceptance-unapproved-verifier", "approved_verifier", False),
                                  ("acceptance-manifest-mismatch", "manifest_sha384", "0" * 96),
                                  ("acceptance-policy-digest-mismatch", "provider_policy_sha384", "0" * 96),
                                  ("acceptance-policy-algorithm-mismatch", "provider_policy_digest_algorithm", "RAW-SHA384"),
                                  ("acceptance-missing-build", "build_bindings", [])):
            acceptance[field] = value; publish()
            request(name, failure="release" if field != "build_bindings" else "accepted release")
            acceptance = copy.deepcopy(original_acceptance)
        publish(); manifest["qualification_claim_sha384"] = "0" * 96
        request("qualification-record-tampering", failure="qualification record integrity")
        publish(); write(af, encoded(acceptance) + b"\n")
        request("acceptance-record-tampering", failure="release acceptance integrity")
        publish()
        manifest["approved_imports"] = {"SYNTHETIC_UNREVIEWED_POLICY": {"source_generation_qualified": True}}
        request("unauthorized-provider-policy-cannot-inherit-acceptance", failure="release")
        del manifest["approved_imports"]
        for role, target in (("application", application), ("libcrypto", crypto), ("libssl", ssl)):
            original, mode = target.read_bytes(), target.stat().st_mode & 0o777
            try:
                write(target, original + b"BTX-SYNTHETIC-UNAUTHORIZED-REPLACEMENT\n", mode)
                request(f"actual-{role}-replacement-cannot-inherit-qualification", failure="build mismatch")
            finally:
                write(target, original, mode)
        request("restored-reviewed-build-resumes-qualified-test-service")
        retired = request("actual-qualified-key-retirement", "key_destroy", {"key_ref": "test-key", "reason": "synthetic fixture complete"})
        assert retired["result"]["retired"] is True
        request("retired-key-unusable", "sign", sign, failure="retired key")
    print(json.dumps({"deployment_qualification": False, "synthetic_records_only": True,
                      "actual_provider": "3.5.9", "elapsed_seconds": round(time.monotonic() - start, 3),
                      "cases": cases}, indent=2))


if __name__ == "__main__":
    main()
