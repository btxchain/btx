#!/usr/bin/env python3
"""Exercise the actual CryptoCore vault and ComputeNet signing executables.

Only temporary PublicTest keys are created. This does not qualify a FIPS module.
No secret key, vault KEK, or private manifest is included in the output receipt.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cryptocore-tool", required=True, type=Path)
    parser.add_argument("--computenet-tool", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    crypto_tool = args.cryptocore_tool.resolve(strict=True)
    signing_tool = args.computenet_tool.resolve(strict=True)
    checks = []

    def check(name, passed):
        checks.append({"name": name, "status": "PASS" if passed else "FAIL"})
        if not passed:
            raise AssertionError(name)

    with tempfile.TemporaryDirectory(prefix="btx-computenet-vault-") as directory:
        private = Path(directory)
        private.chmod(0o700)
        keys = private / "keys"
        keys.mkdir(mode=0o700)
        kek = private / "vault.kek"
        with kek.open("xb") as out:
            out.write(os.urandom(32))
        kek.chmod(0o600)
        manifest_path = private / "manifest.json"
        manifest = {"version": 1, "mode": "PUBLIC_TEST", "key_directory": str(keys), "vault_kek_file": str(kek)}

        def save_manifest():
            manifest_path.write_text(json.dumps(manifest))
            manifest_path.chmod(0o600)

        def native(operation, values):
            result = subprocess.run([str(crypto_tool), "rpc", "--manifest", str(manifest_path)],
                                    input=json.dumps({"version": 1, "op": operation, "args": values}),
                                    text=True, capture_output=True, timeout=20)
            if result.returncode:
                raise RuntimeError("CryptoCore qualification operation failed: " + result.stderr)
            return json.loads(result.stdout)["result"]

        def create(reference, algorithm, purpose, contexts):
            return native("key_create", {"key_ref": reference, "algorithm": algorithm, "purpose": purpose,
                "allowed_contexts_b64": [base64.b64encode(context.encode()).decode() for context in contexts]})

        def sign(request):
            return subprocess.run([str(signing_tool), "sign", "--manifest", str(manifest_path)],
                                  input=json.dumps(request), text=True, capture_output=True, timeout=20)

        save_manifest()
        identity = create("compute-identity", "ML-DSA-87", "IDENTITY",
                          ["BTX/ComputeNet/Record/v1", "BTX/CryptoCore/PrivateMessage/v1"])
        create("compute-transport", "ML-KEM-1024", "TRANSPORT", ["BTX/ComputeNet/Private/v1"])
        public_der = base64.b64decode(identity["public_key_b64"], validate=True)
        principal = hashlib.sha256(public_der).hexdigest()
        check("dedicated_vault_keys_created", (keys / "compute-identity.key").exists() and (keys / "compute-transport.key").exists())
        manifest["computenet"] = {"key_ref": "compute-identity", "identity": principal, "owner_identity": principal,
                                 "transport": {"kem_key_ref": "compute-transport", "enrollments": []}}
        save_manifest()
        now = time.time_ns() // 1_000_000
        request = {"genesis": "01" * 32, "kind": "quote_request", "recipient": "02" * 32,
                   "sequence": 1, "created_ms": now, "expires_ms": now + 60_000, "regtest": True,
                   "fields": {"offer_id": "03" * 32, "artifact_digest": "04" * 32,
                              "input_digest": "05" * 32, "max_active_ms": "1000", "max_atoms": "1000", "slots": "1"}}
        signed = sign(request)
        check("native_vault_signs_typed_quote_request", signed.returncode == 0)
        record = json.loads(signed.stdout)
        check("native_identity_matches_canonical_public_key", record["sender"] == principal and record["signer_role"] == "requester")
        check("public_test_refused_outside_regtest", sign({**request, "regtest": False}).returncode != 0)
        check("json_cannot_grant_owner_authority", sign({**request, "owner": True}).returncode != 0)
        check("operator_tool_cannot_mint_provider_usage", sign({**request, "kind": "usage"}).returncode != 0)
        check("noncanonical_amount_rejected", sign({**request, "fields": {**request["fields"], "max_atoms": "01"}}).returncode != 0)
        check("expired_signing_request_rejected", sign({**request, "created_ms": now - 60_000, "expires_ms": now - 1000}).returncode != 0)
        create("wrong-purpose", "ML-DSA-87", "TREASURY_BCP1", ["BTX/ComputeNet/Record/v1"])
        manifest["computenet"]["key_ref"] = "wrong-purpose"
        save_manifest()
        check("wallet_purpose_key_refused", sign(request).returncode != 0)
        manifest["computenet"]["key_ref"] = "compute-identity"
        save_manifest()
        native("key_destroy", {"key_ref": "compute-identity", "reason": "temporary qualification key retired"})
        check("retired_identity_refused", sign(request).returncode != 0)

    receipt = {"suite": "native_cryptocore_vault_and_computenet_tool", "status": "PASS", "checks": checks,
               "cryptocore_mode": "PUBLIC_TEST", "deployment_qualified": False,
               "cryptocore_tool_sha256": hashlib.sha256(crypto_tool.read_bytes()).hexdigest(),
               "computenet_tool_sha256": hashlib.sha256(signing_tool.read_bytes()).hexdigest(),
               "private_material_retained": False}
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"suite": receipt["suite"], "status": "PASS", "checks": len(checks), "deployment_qualified": False}))


if __name__ == "__main__":
    main()
