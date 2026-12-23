#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Record the exact integration baseline and legacy interface preservation.

This is a source audit. A successful audit does not certify daemon, wallet,
network, sandbox, or payment behavior. Runtime gates have separate evidence.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess


PINNED_BASE = "92c2a3dee5506cc10908a860c32967eec6884a00"
ANCHORS = {
    "src/rpc/compute.cpp": ("PWC qualification", "PRESERVE"),
    "src/modelnet/compute_economy.cpp": ("ModelNet work-credit economy", "PRESERVE"),
    "src/modelnet/compute_economy.h": ("ModelNet compute dispatcher", "PRESERVE"),
    "src/modelnet/canonical_codec.cpp": ("Historical ModelNet canonical signatures", "PRESERVE"),
    "src/modelnet/canonical_codec.h": ("Historical ModelNet codec limits", "PRESERVE"),
    "src/modelnet/identity.cpp": ("Existing ModelNet identity", "PRESERVE"),
    "src/modelnet/identity.h": ("Existing ModelNet identity authority", "PRESERVE"),
    "src/shared_p2p/core.h": ("Shared service registry", "ADD_COMPUTENET_3"),
    "src/shared_p2p/broker.h": ("Owner-only ModelNet broker", "PRESERVE_SCOPE"),
    "src/shared_p2p/runtime.h": ("Parent core lifetime", "NARROW_INTEGRATION"),
    "src/shared_p2p/modelnet_adapter.h": ("ModelNet PQ1 admission", "PRESERVE"),
    "src/shared_p2p/swapnet_adapter.h": ("SwapNet admission", "PRESERVE"),
    "src/cryptocore/include/btx/cryptocore/provider.hpp": ("CryptoCore operations and Approved context", "REUSE"),
    "src/cryptocore/include/btx/cryptocore/types.hpp": ("CryptoCore secret/key types", "REUSE"),
    "src/cryptocore/provider.cpp": ("CryptoCore operation implementation", "REUSE"),
    "src/cryptocore/CMakeLists.txt": ("CryptoCore OpenSSL dependency", "REUSE"),
    "src/swapnet/wallet_bridge.cpp": ("Internal wallet HTLC import callback", "PRESERVE"),
    "src/swapnet/node.cpp": ("SwapNet local ownership", "PRESERVE"),
    "src/swapnet/CMakeLists.txt": ("SwapNet build", "PRESERVE"),
    "src/rpc/swapnet.cpp": ("SwapNet RPC", "PRESERVE"),
    "src/rpc/modelnet.cpp": ("ModelNet RPC", "PRESERVE"),
    "src/modelnet/helper.cpp": ("Isolated ModelNet helper", "PRESERVE"),
    "src/modelnet/CMakeLists.txt": ("ModelNet build", "PRESERVE"),
    "src/node/resource_governor.h": ("Host resource authority", "LOCAL_AUTHORITY"),
    "src/node/resource_governor.cpp": ("Host pressure decisions", "LOCAL_AUTHORITY"),
    "src/init.cpp": ("Daemon lifetime", "NARROW_INTEGRATION"),
    "src/rpc/register.h": ("RPC registration", "ADD_SEPARATE_NAMESPACE"),
    "src/CMakeLists.txt": ("Native targets and CryptoCore default", "NARROW_INTEGRATION"),
    "CMakeLists.txt": ("Build configuration", "NARROW_INTEGRATION"),
    "CMakePresets.json": ("Available platform/fuzz presets", "PRESERVE"),
    "src/test/compute_economy_tests.cpp": ("Existing economy regression", "PRESERVE"),
    "src/test/compute_economy_review_tests.cpp": ("Existing adversarial economy regression", "PRESERVE"),
    "test/functional/feature_modelnet_compute_economy.py": ("Existing compute-economy functional test", "PRESERVE"),
    "test/functional/feature_pay_with_compute.py": ("Existing PWC functional test", "PRESERVE"),
    "test/functional/feature_pay_with_compute_review.py": ("Existing PWC review regression", "PRESERVE"),
    "test/functional/rpc_compute_qualification.py": ("Existing qualification RPC test", "PRESERVE"),
    "test/functional/feature_swapnet.py": ("Existing SwapNet functional test", "PRESERVE"),
    "test/functional/feature_swapnet_market.py": ("Existing SwapNet market functional test", "PRESERVE"),
    "doc/modelnet/swarm/11_DIRECT_POST_QUANTUM_PAYMENT_CHANNEL_CONTRACT.md": ("Unqualified native channel boundary", "PRESERVE"),
    "COPYING": ("BTX source license", "PRESERVE"),
}


def git(repo: Path, *args: str, optional: bool = False) -> bytes | None:
    run = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if run.returncode:
        if optional:
            return None
        raise RuntimeError(f"git command failed: {args!r}")
    return run.stdout


def blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def old_file(repo: Path, base: str, path: str) -> bytes | None:
    return git(repo, "show", f"{base}:{path}", optional=True)


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def collect(repo: Path, base: str, output: Path) -> dict:
    resolved = git(repo, "rev-parse", "--verify", f"{base}^{{commit}}")
    assert resolved is not None
    base = resolved.decode("ascii").strip()
    current = git(repo, "rev-parse", "HEAD")
    assert current is not None
    head = current.decode("ascii").strip()
    output.mkdir(parents=True, exist_ok=True)
    changed = git(repo, "diff", "--name-only", "-z", base)
    new = git(repo, "ls-files", "--others", "--exclude-standard", "-z")
    assert changed is not None and new is not None
    changed_paths = {p.decode("utf-8") for p in changed.split(b"\0") + new.split(b"\0") if p}
    records = []
    for path in sorted(set(ANCHORS) | changed_paths):
        before = old_file(repo, base, path)
        file = repo / path
        after = file.read_bytes() if file.is_file() and not file.is_symlink() else None
        role, treatment = ANCHORS.get(path, ("ComputeNet changeset", "NEW_OR_CHANGED"))
        records.append({
            "path": path,
            "baseline_blob_sha1": blob_id(before) if before is not None else None,
            "working_blob_sha1": blob_id(after) if after is not None else None,
            "baseline_sha256": hashlib.sha256(before).hexdigest() if before is not None else None,
            "working_sha256": hashlib.sha256(after).hexdigest() if after is not None else None,
            "baseline_bytes": len(before) if before is not None else None,
            "working_bytes": len(after) if after is not None else None,
            "unchanged": before is not None and before == after,
            "role": role,
            "treatment": treatment,
        })

    pwc = (old_file(repo, base, "src/rpc/compute.cpp") or b"").decode("utf-8")
    economy = (old_file(repo, base, "src/modelnet/compute_economy.cpp") or b"").decode("utf-8")
    codec = (old_file(repo, base, "src/modelnet/canonical_codec.cpp") or b"").decode("utf-8")
    pwc_methods = sorted(set(re.findall(r'\{"mining",\s*&([A-Za-z0-9_]+)\}', pwc)))
    methods_match = re.search(r"const std::set<std::string>& Methods\(\).*?return k;", economy, re.S)
    economy_methods = sorted(set(re.findall(r'"([a-z]+compute[a-z]+)"', methods_match.group(0)))) if methods_match else []
    native_path = repo / "src/rpc/computenet.cpp"
    native_text = native_path.read_text() if native_path.exists() else ""
    native_methods = sorted(set(re.findall(r'^COMPUTENET_RPC\((\w+),', native_text, re.M)))
    collisions = sorted(set(native_methods) & set(pwc_methods + economy_methods))
    compatibility = {
        "base_sha": base,
        "head_sha": head,
        "pinned_spec_sha": PINNED_BASE,
        "pinned_matches_execution_base": base == PINNED_BASE,
        "scope": "SOURCE_INSPECTION_ONLY_RUNTIME_ACCEPTANCE_REQUIRES_SEPARATE_LOGS",
        "pwc_methods": pwc_methods,
        "modelnet_compute_economy_methods": economy_methods,
        "computenet_methods_found": native_methods,
        "rpc_name_collisions": collisions,
        "legacy_preservation": [r for r in records if r["treatment"] == "PRESERVE"],
        "historical_domains": {
            "modelnet_per_type": "BTX/<record_type>/v1 followed by one NUL byte",
            "modelnet_v11": "BTX/035/SignedRecord/v1 followed by one NUL byte",
            "pwc_network": "BTX/PWC/network/v1 then chain string; legacy behavior retained",
            "v11_domain_found": '"BTX/035/SignedRecord/v1"' in codec,
        },
        "wallet_boundary": {
            "source": "src/swapnet/wallet_bridge.cpp",
            "private_callback": "ImportHTLC",
            "required_principal": "__swapnet_internal__",
            "registered_as_public_rpc": False,
            "computenet_authority": "none; no automatic wallet bridge reuse",
        },
    }
    write_json(output / "source_register.json", {"repository": "https://github.com/btxchain/btx", "base_sha": base, "head_sha": head, "files": records})
    write_json(output / "compatibility_matrix.json", compatibility)
    with (output / "source_register.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)
    with (output / "old_to_new_surface_map.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["existing_owner", "existing_path", "existing_surface", "new_owner", "change_policy"])
        for method in pwc_methods:
            writer.writerow(["PWC", "src/rpc/compute.cpp", method, "none", "PRESERVE_EXACT_METHOD"])
        for method in economy_methods:
            writer.writerow(["ModelNet economy", "src/modelnet/compute_economy.cpp", method, "none", "PRESERVE_SIGNED_RECORDS_AND_METHOD"])
        for path, (role, treatment) in ANCHORS.items():
            writer.writerow([role, path, "source component", "ComputeNet only where declared", treatment])
    summary = {"base_sha": base, "head_sha": head, "source_files": len(records), "pwc_method_count": len(pwc_methods), "economy_method_count": len(economy_methods), "rpc_name_collisions": collisions}
    write_json(output / "source_audit_summary.json", summary)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--base", default=PINNED_BASE)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.base):
        parser.error("--base must be an exact lowercase 40-digit commit SHA")
    summary = collect(args.repo.resolve(), args.base, args.out.resolve())
    print(json.dumps(summary, sort_keys=True))
    return 1 if summary["rpc_name_collisions"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
