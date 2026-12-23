#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Generate structural field schemas directly from the native v1 key registry.

These schemas cover decoded string-valued Fields. They do not replace binary
canonicalization, CryptoCore signatures, issuer roles, time, or ledger policy.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "contrib/computenet/contracts/native/v1"
ID_FIELDS = {
    "attempt_id", "artifact_digest", "input_digest", "policy_digest", "requester_identity",
    "provider_identity", "lease_id", "mandate_id", "quote_id", "offer_id", "job_id", "meter_epoch",
    "ready_id", "receipt_id", "prev_receipt_id", "last_receipt_id", "evidence_digest", "output_digest",
    "idempotency_key", "request_id", "challenge", "local_challenge", "cursor", "next_cursor",
    "swapnet_operator_id", "unit_account_id", "subject_identity",
}
NUMERIC_FIELDS = {
    "capacity_slots", "slots", "max_active_ms", "price_atoms_per_hour", "max_atoms", "fee_cap_atoms",
    "ready_deadline_ms", "revocation_epoch", "max_output_bytes", "cumulative_active_ms", "cumulative_charge_atoms",
    "receipt_sequence", "window_start_ns", "window_end_ns", "accepted_active_ms", "accepted_charge_atoms",
    "final_active_ms", "output_size_bytes", "max_control_frame_bytes",
    "workload_dimension", "workload_iterations", "workload_seed", "page_limit", "page_size",
    "native_price_atoms_per_hour", "price_per_hour", "cancelled", "completed", "faulted",
    "observed_through_ms",
}
ROLES = {
    "Offer": "provider", "Quote": "provider", "Mandate": "owner", "Reservation": "requester",
    "LeaseAck": "provider", "Job": "requester", "Ready": "provider", "Start": "requester",
    "Usage": "provider", "Acceptance": "requester", "Cancel": "requester", "Fault": "provider",
    "Stop": "provider", "Result": "provider", "Revoke": "owner", "Capability": "provider", "QuoteRequest": "requester", "ChannelHello": "requester",
    "HistoryRequest": "requester", "HistoryPage": "provider",
    "CommercialTerms": "requester", "ReputationStatement": "requester",
}

# This registry documents the actual explicit-object RPC API. Check its method
# set against native registration so a proposed endpoint cannot appear here.
ID = {"type": "string", "pattern": "^[0-9a-f]{64}$", "not": {"const": "0" * 64}}
ENVELOPE = {"type": "string", "pattern": "^(?:[0-9a-f]{2})+$", "maxLength": 65536}
ATOMS = {"type": "string", "pattern": "^(0|[1-9][0-9]*)$", "maxLength": 20,
         "description": "Exact BTX atoms, maximum 2100000000000000; native contextual checks apply."}


def uint(maximum: int, minimum: int = 0) -> dict:
    return {"oneOf": [{"type": "integer", "minimum": minimum, "maximum": maximum},
                      {"type": "string", "pattern": "^(0|[1-9][0-9]*)$", "maxLength": 20}],
            "description": f"Native exact integer bounds {minimum}..{maximum} apply to either representation."}


RPCS = {
    "getcomputenetstatus": ({}, [], "authenticated_local_rpc", "status"),
    "getcomputenetcapabilities": ({}, [], "authenticated_local_rpc", "capabilities"),
    "getcomputenetpolicy": ({}, [], "configured_local_owner", "policy"),
    "setcomputenetpolicy": ({"hosting_enabled": {"type": "boolean"}, "draining": {"type": "boolean"},
        "capacity_slots": uint(32), "per_requester_slots": uint(32, 1), "max_active_ms": uint(3600000, 1),
        "price_atoms_per_hour": ATOMS, "region": {"type": "string", "minLength": 1, "maxLength": 64,
        "pattern": "^[A-Za-z0-9_.:-]+$"}}, None, "configured_local_owner", "policy"),
    "publishcomputenetoffer": ({}, [], "configured_local_owner", "signed_envelope"),
    "listcomputenetoffers": ({"limit": uint(64, 1), "cursor": ID}, [], "authenticated_local_rpc", "record_page"),
    "getcomputenetoffer": ({"offer_id": ID}, None, "authenticated_local_rpc", "signed_envelope"),
    "quotecomputenetlease": ({"offer_id": ID, "requester_identity": ID, "max_active_ms": uint(3600000, 1),
        "slots": uint(1, 1), "max_atoms": ATOMS, "artifact_digest": ID, "input_digest": ID}, None,
        "owner_or_configured_requester_provider_side", "signed_envelope"),
    "reservecomputenetlease": ({"mandate_hex": ENVELOPE, "reservation_hex": ENVELOPE}, None,
        "owner_or_configured_requester_and_verified_signatures", "lease"),
    "startcomputenetjob": ({"envelope_hex": ENVELOPE}, None,
        "owner_or_configured_requester_and_verified_job_or_start", "apply_result"),
    "cancelcomputenetjob": ({"envelope_hex": ENVELOPE}, None,
        "owner_or_configured_requester_and_verified_cancel", "apply_result"),
    "importcomputenetrecord": ({"envelope_hex": ENVELOPE}, None,
        "owner_or_configured_principal_and_verified_nonprovider_record", "apply_result"),
    "getcomputenetlease": ({"lease_id": ID}, None, "owner_or_configured_lease_requester", "lease"),
    "getcomputenetjob": ({"job_id": ID}, None, "owner_or_configured_lease_requester", "lease"),
    "listcomputenetreceipts": ({"lease_id": ID, "limit": uint(64, 1), "cursor": ID}, ["lease_id"],
        "owner_or_configured_lease_requester", "record_page"),
    "verifycomputenetreceipt": ({"envelope_hex": ENVELOPE}, None, "authenticated_local_rpc", "verified_envelope"),
    "getcomputenetsettlementstatus": ({"lease_id": ID}, None, "owner_or_configured_lease_requester", "unsettled_obligations"),
    "sendcomputenetrecord": ({"envelope_hex": ENVELOPE, "peer_id": uint((1 << 63) - 1)}, None,
        "owner_or_configured_local_identity_and_local_signature", "queued_delivery"),
    "listcomputenetmessages": ({"direction": {"enum": ["inbox", "outbox"]}, "limit": uint(64, 1), "cursor": ID}, ["direction"],
        "owner_or_configured_local_identity", "evidence_only_record_page"),
    "pausecomputenetlease": ({"note_hex": ENVELOPE}, None, "owner_or_matching_signed_sender", "lease"),
    "resumecomputenetlease": ({"note_hex": ENVELOPE}, None, "owner_or_matching_signed_sender", "lease"),
    "checkpointcomputenetledger": ({}, [], "configured_local_owner", "checkpoint"),
    "paycomputenetobligation": ({"note_hex": ENVELOPE}, None, "configured_local_owner", "payment_unqualified"),
}


def rpc_contracts() -> None:
    native = (ROOT / "src/rpc/computenet.cpp").read_text()
    actual = set(re.findall(r'^COMPUTENET_RPC\((\w+),', native, re.M))
    if actual != set(RPCS):
        raise RuntimeError(f"native RPC registration changed: {actual.symmetric_difference(RPCS)}")
    methods = []
    for method, (properties, required, authority, result) in RPCS.items():
        schema = {"$schema": "https://json-schema.org/draft/2020-12/schema",
                  "$id": f"urn:btx:computenet:v1:rpc:{method}", "title": f"{method} request",
                  "type": "object", "properties": properties,
                  "required": list(properties) if required is None else required, "additionalProperties": False}
        write(OUT / "rpc" / f"{method}.request.schema.json", schema)
        methods.append({"method": method, "params": "exactly one object request",
                        "request_schema": f"rpc/{method}.request.schema.json",
                        "authority": authority, "result_kind": result,
                        "automatic_retry": False, "remote_wallet_delegation": False})
    write(OUT / "rpc_catalog.json", {"protocol_version": 1, "status": "IMPLEMENTED_NATIVE_RPC_REGISTRY",
        "native_registration": "src/rpc/computenet.cpp",
        "native_registration_sha256": hashlib.sha256(native.encode()).hexdigest(),
        "native_implementation": "src/computenet/service.cpp", "methods": methods})


def allows_zero_id(key: str, kind: str) -> bool:
    if key in {"prev_receipt_id", "last_receipt_id", "request_id", "cursor"}:
        return True
    # quote_id and swapnet_operator_id may be zero only on commercial terms.
    # Kinds 1..20 keep the nonzero quote_id schema.
    return kind == "CommercialTerms" and key in {"quote_id", "swapnet_operator_id"}


def schema_property(key: str, kind: str) -> dict:
    if key == "result_class":
        return {"const": "BATCH_CPU"}
    if key == "output_size_bytes":
        return {"const": "32"}
    if key == "output_hex":
        return {"type": "string", "pattern": "^[0-9a-f]{64}$",
                "description": "Exactly 32 public CPU result bytes; native verification checks output_digest independently."}
    if key in ID_FIELDS:
        rule = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
        if not allows_zero_id(key, kind):
            rule["not"] = {"const": "0" * 64}
        return rule
    if key in NUMERIC_FIELDS:
        return {"type": "string", "pattern": "^(0|[1-9][0-9]*)$", "maxLength": 20,
                "description": "Canonical unsigned decimal. Native ValidateFields and Ledger enforce exact arithmetic and contextual ceilings."}
    if key in {"process_terminated", "sandbox_disposed", "private_workloads", "complete"}:
        return {"type": "string", "enum": ["false"] if key == "private_workloads" else ["true", "false"]}
    if key == "receipt_chain":
        return {"type": "string", "pattern": "^(?:[0-9a-f]{64}){1,8}$",
                "description": "Concatenated usage receipt ids, 1 through 8, in page order."}
    if key in {"asset", "native_asset", "egress_policy"}:
        return {"const": "BTX" if key != "egress_policy" else "DENY"}
    if key == "unit_code":
        return {"type": "string", "pattern": "^[A-Z0-9]{2,8}$"}
    if key == "operator_name":
        return {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9_.:-]+$"}
    if key == "service_id":
        return {"type": "string", "enum": ["1", "2", "3"]}
    return {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9_.:-]+$"}


def sample(key: str, kind: str) -> str:
    if key == "output_hex":
        return "0" * 64
    if key in ID_FIELDS:
        return "0" * 64 if allows_zero_id(key, kind) else "a" * 64
    if key in NUMERIC_FIELDS:
        return {"max_active_ms": "1000", "price_atoms_per_hour": "3600000", "max_atoms": "1000",
                "cumulative_active_ms": "100", "cumulative_charge_atoms": "100", "accepted_active_ms": "100",
                "accepted_charge_atoms": "100", "fee_cap_atoms": "0", "revocation_epoch": "0",
                "ready_deadline_ms": "1800000060000", "window_start_ns": "1000000000", "window_end_ns": "1100000000",
                "max_control_frame_bytes": "32768", "max_output_bytes": "4096", "page_limit": "2", "page_size": "2", "workload_dimension": "32",
                "workload_iterations": "100", "workload_seed": "1", "output_size_bytes": "32",
                "native_price_atoms_per_hour": "3600000", "price_per_hour": "3600000",
                "cancelled": "0", "completed": "1", "faulted": "0", "observed_through_ms": "1700000000000"}.get(key, "1")
    return {"asset": "BTX", "native_asset": "BTX", "egress_policy": "DENY", "process_terminated": "true", "sandbox_disposed": "true",
            "private_workloads": "false", "profile_id": "btx-cpu-matmul-v1", "runtime_profile": "btx-cpu-matmul-v1",
            "isolation_profile": "linux-exec-sealed-seccomp-cpu-v1", "sandbox_profile": "linux-exec-sealed-seccomp-cpu-v1",
            "region": "UNSPECIFIED", "data_class": "PUBLIC", "reason": "OWNER_CANCEL",
            "fault_code": "RESOURCE_EXHAUSTED", "result_class": "BATCH_CPU", "complete": "true",
            "receipt_chain": "a" * 128, "unit_code": "BTX", "service_id": "1", "operator_name": "LOCAL"}.get(key, "fixture")


def write(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    source = (ROOT / "src/computenet/protocol.cpp").read_text()
    header = (ROOT / "src/computenet/protocol.h").read_text()
    keys = {name: re.findall(r'"([a-z_]+)"', body) for name, body in re.findall(r'\{Kind::(\w+),\s*\{([^}]*)\}\}', source)}
    names = dict(re.findall(r'K\((\w+),"([a-z_]+)"\)', source))
    kinds_match = re.search(r'enum class Kind[^\{]*\{(.*?)\};', header, re.S)
    if kinds_match is None:
        raise RuntimeError("native Kind registry not found")
    kind_ids = {name: int(number) for name, number in re.findall(r'(\w+)\s*=\s*(\d+)', kinds_match.group(1))}
    if set(keys) != set(names) or set(keys) != set(kind_ids) or set(keys) != set(ROLES):
        raise RuntimeError("native kind registry changed; review field schemas and role mapping before regenerating")
    records = []
    for name, properties in keys.items():
        wire_name = names[name]
        schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": f"urn:btx:computenet:v1:fields:{wire_name}",
                  "title": f"Native ComputeNet {wire_name} decoded fields", "type": "object",
                  "description": "String-valued canonical native Fields view. No signature or authority is conferred by JSON Schema validation.",
                  "properties": {key: schema_property(key, name) for key in properties}, "required": properties, "additionalProperties": False}
        write(OUT / "fields" / f"{wire_name}.schema.json", schema)
        write(OUT / "examples" / f"{wire_name}.fields.json", {key: sample(key, name) for key in properties})
        records.append({"kind": wire_name, "kind_id": kind_ids[name], "required_role": ROLES[name], "required_fields": properties,
                        "schema": f"fields/{wire_name}.schema.json", "example": f"examples/{wire_name}.fields.json"})
    write(OUT / "record_catalog.json", {"protocol_version": 1, "service_id": 3, "status": "IMPLEMENTED_NATIVE_FIELD_REGISTRY",
        "source": "src/computenet/protocol.cpp", "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "canonical_encoding": "binary big-endian, bytewise-sorted string map; JSON is diagnostic only",
        "signature": "CryptoCore ML-DSA-87, context BTX/ComputeNet/Record/v1", "records": records})
    errors = re.findall(r'E\((\w+),"([A-Z_]+)"\)', source)
    write(OUT / "errors.json", {"status": "IMPLEMENTED_NATIVE_ERROR_ENUM", "source": "src/computenet/protocol.cpp",
        "errors": [{"code": code, "enum": enum, "automatic_retry": False,
                    "action": "Reconcile original IDs and explicit state; never create a replacement charge on an ambiguous response."} for enum, code in errors]})
    rpc_contracts()
    print(f"Generated {len(records)} native structural schemas and {len(errors)} error codes")


if __name__ == "__main__":
    main()
