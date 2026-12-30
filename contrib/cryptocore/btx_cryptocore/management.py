"""One-request local management CLI for existing CryptoCore service APIs.

All commands are explicit operator actions. Secrets arrive through stdin; no
credential, password, recovery secret, private key, or signing PIN is an argument.
There is no shell hook, network broadcast, or automatic backup removal.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import sys
import time

from . import canonical
from .backend import NativeBackend
from .evidence import HistoricalKey, ReceiptLedger, verify_chain, verify_document, renew_evidence
from .migration import BtxEnc2Decoder, MigrationManager, WalletAuthenticatedDecoder, verify_artifact
from .provider_policy import policy_digest
from .release import ReleaseKey, ReleaseState, sign_release, verify_release, verify_release_files


def _keys(records: list, cls):
    if type(records) is not list or not 1 <= len(records) <= 64:
        raise ValueError("trusted key count")
    found = {}
    for record in records:
        if cls is ReleaseKey:
            canonical.exact_keys(record, {"key_id", "algorithm", "public_key_b64", "not_before_ms", "not_after_ms", "revoked"})
            key = ReleaseKey(record["key_id"], record["algorithm"], canonical.unb64(record["public_key_b64"]),
                             record["not_before_ms"], record["not_after_ms"], record["revoked"])
        else:
            canonical.exact_keys(record, {"key_id", "algorithm", "public_key_b64", "valid_from_ms", "valid_until_ms", "revoked_at_ms", "purpose"})
            key = HistoricalKey(record["key_id"], record["algorithm"], canonical.unb64(record["public_key_b64"]),
                                record["valid_from_ms"], record["valid_until_ms"], record["revoked_at_ms"], record["purpose"])
        if key.key_id in found:
            raise ValueError("duplicate trusted key id")
        found[key.key_id] = key
    return found


@contextlib.contextmanager
def _ledger(backend, options):
    canonical.exact_keys(options, {"database", "ledger_id", "key_ref", "key_id", "algorithm"})
    ledger = ReceiptLedger(options["database"], backend, ledger_id=options["ledger_id"],
                           key_ref=options["key_ref"], key_id=options["key_id"], algorithm=options["algorithm"])
    try:
        yield ledger
    finally:
        ledger.close()


def dispatch(backend, request: dict) -> dict:
    canonical.exact_keys(request, {"version", "operation", "parameters"})
    if type(request["version"]) is not int or request["version"] != 1 or type(request["parameters"]) is not dict:
        raise ValueError("management request version")
    op, args = request["operation"], request["parameters"]
    if type(op) is not str:
        raise ValueError("management operation not allowlisted")
    now = time.time_ns() // 1_000_000
    if op == "key-create":
        canonical.exact_keys(args, {"key_ref", "algorithm", "purpose", "allowed_contexts_b64"})
        return backend.create_key(args["key_ref"], args["algorithm"], purpose=args["purpose"],
                                  allowed_contexts=[canonical.unb64(c, maximum=255) for c in args["allowed_contexts_b64"]])
    if op == "key-import":
        canonical.exact_keys(args, {"key_ref", "algorithm", "purpose", "allowed_contexts_b64", "private_key_b64", "encoding", "origin_ref"})
        return backend.import_key(args["key_ref"], args["algorithm"], canonical.unb64(args["private_key_b64"], maximum=32768),
                                  encoding=args["encoding"], purpose=args["purpose"], origin_ref=args["origin_ref"],
                                  allowed_contexts=[canonical.unb64(c, maximum=255) for c in args["allowed_contexts_b64"]])
    if op == "key-retire":
        canonical.exact_keys(args, {"key_ref", "reason"})
        return backend.destroy_key(args["key_ref"], reason=args["reason"])
    if op.startswith("receipt-"):
        fields = {"receipt-append": {"operation_id", "event"}, "receipt-export": {"first", "last"},
                  "receipt-batch": {"first", "last", "previous_batch_hash"},
                  "receipt-checkpoint": {"application_state_digest"}}
        if op not in fields:
            raise ValueError("unknown receipt operation")
        canonical.exact_keys(args, {"ledger", *fields[op]})
        with _ledger(backend, args["ledger"]) as ledger:
            if op == "receipt-append":
                return {"receipt": ledger.append(args["operation_id"], args["event"])}
            if op == "receipt-export":
                return {"receipts": ledger.export(args["first"], args["last"])}
            if op == "receipt-batch":
                return {"batch": ledger.batch(args["first"], args["last"], args["previous_batch_hash"])}
            return {"checkpoint": ledger.checkpoint(application_state_digest=args["application_state_digest"])}
    if op == "evidence-verify":
        canonical.exact_keys(args, {"records", "ledger_id", "trusted_keys", "trusted_observed_at_ms"})
        keys = _keys(args["trusted_keys"], HistoricalKey)
        head = verify_chain(backend, args["records"], keys.__getitem__, now_ms=now, ledger_id=args["ledger_id"],
                            trusted_observed_at_ms=args["trusted_observed_at_ms"])
        return {"verified": True, "head_hash": head}
    if op == "evidence-renew":
        canonical.exact_keys(args, {"records", "trusted_keys", "trusted_observed_at_ms", "key_ref", "key_id", "algorithm", "anchor_ref"})
        keys = _keys(args["trusted_keys"], HistoricalKey)
        def verify(record):
            return verify_document(backend, record, keys.__getitem__, now_ms=now,
                                   trusted_observed_at_ms=args["trusted_observed_at_ms"])
        renewed = renew_evidence(backend, args["records"], verify_historical=verify, key_ref=args["key_ref"],
                                 key_id=args["key_id"], algorithm=args["algorithm"], created_at_ms=now,
                                 anchor_ref=args["anchor_ref"])
        return {"renewal": renewed}
    if op == "artifact-verify":
        canonical.exact_keys(args, {"path", "kek_ref", "artifact_id"})
        trusted = NativeBackend._trusted_file(args["path"])
        with open(trusted, "rb") as stream:
            return {"verified": True, "artifact": verify_artifact(backend, stream, kek_ref=args["kek_ref"], expected_artifact_id=args["artifact_id"])}
    if op.startswith("migration-"):
        common = {"root", "kek_ref"}
        fields = {"migration-convert": {"name", "source_format", "secret_b64", "sodium_library"},
                  "migration-status": set(), "migration-recover": {"migration_id"},
                  "migration-rollback": {"migration_id"},
                  "migration-retire-backup": {"migration_id", "independently_verified_recovery"}}
        if op not in fields:
            raise ValueError("unknown migration operation")
        canonical.exact_keys(args, common | fields[op])
        manager = MigrationManager(args["root"], backend, kek_ref=args["kek_ref"])
        try:
            if op == "migration-convert":
                secret = canonical.unb64(args["secret_b64"], maximum=32)
                if args["source_format"] == "BTXENC2":
                    decoder = BtxEnc2Decoder(secret, sodium_library=args["sodium_library"])
                elif args["source_format"] == "BTXAUTH1-EXPORT" and args["sodium_library"] is None:
                    decoder = WalletAuthenticatedDecoder(secret)
                else:
                    raise ValueError("supported authenticated legacy format required")
                return manager.migrate(args["name"], decoder, source_format=args["source_format"])
            if op == "migration-status":
                return {"migrations": manager.status()}
            if op == "migration-retire-backup":
                if args["independently_verified_recovery"] is not True:
                    raise ValueError("independent recovery confirmation required")
                return manager.retire_backup(args["migration_id"], independently_verified_recovery=True)
            return (manager.recover if op == "migration-recover" else manager.rollback)(args["migration_id"])
        finally:
            manager.close()
    if op == "release-sign":
        canonical.exact_keys(args, {"release_manifest", "key_ref", "key_id", "algorithm"})
        return {"signature": sign_release(backend, args["release_manifest"], key_ref=args["key_ref"],
                                           key_id=args["key_id"], algorithm=args["algorithm"], now_ms=now)}
    if op in {"release-verify", "release-accept"}:
        fields = {"envelope", "trusted_keys", "threshold", "loader_version", "product", "channel", "staging_root", "target_provider_manifest"}
        if op == "release-accept":
            fields.add("database")
        canonical.exact_keys(args, fields)
        keys = _keys(args["trusted_keys"], ReleaseKey)
        target = NativeBackend._trusted_file(args["target_provider_manifest"])
        with open(target, "rb") as stream:
            provider_bytes = stream.read(1_048_577)
        if len(provider_bytes) > 1_048_576:
            raise ValueError("target provider manifest size")
        provider_manifest = canonical.loads(provider_bytes, max_bytes=1_048_576)
        # Preserve byte binding for historical release-1 records. Release-2
        # uses the native verifier and deployment launcher's policy projection.
        # A caller-supplied digest is never treated as evidence of this file.
        envelope = args["envelope"]
        if not isinstance(envelope, dict) or not isinstance(envelope.get("manifest"), dict):
            raise ValueError("release envelope manifest required")
        if envelope["manifest"].get("format") == "BTXCC-RELEASE-2":
            provider_digest = policy_digest(backend, provider_manifest)
        else:
            provider_digest = backend.digest(provider_bytes).hex()
        options = dict(trusted_keys=keys, threshold=args["threshold"], now_ms=now,
                       loader_version=args["loader_version"], expected_provider_manifest_digest=provider_digest)
        if op == "release-verify":
            manifest = verify_release(backend, args["envelope"], expected_product=args["product"],
                                       expected_channel=args["channel"], **options)
            verify_release_files(backend, args["staging_root"], manifest)
            return {"verified": True, "manifest": manifest}
        state = ReleaseState(args["database"], backend)
        try:
            return state.accept(args["envelope"], staging_root=args["staging_root"], product=args["product"],
                                 channel=args["channel"], **options)
        finally:
            state.close()
    raise ValueError("management operation not allowlisted")


def main(argv=None):
    parser = argparse.ArgumentParser(description="BTX CryptoCore local management; one JSON request on stdin")
    parser.add_argument("--executable", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--public-test", action="store_true", help="explicitly nonapproved local testing")
    args = parser.parse_args(argv)
    try:
        request = canonical.loads(sys.stdin.buffer.read(canonical.MAX_BYTES + 1))
        backend = NativeBackend(args.executable, args.manifest, require_approved=not args.public_test)
        result = dispatch(backend, request)
        sys.stdout.buffer.write(canonical.dumps({"version": 1, "ok": True, "result": result}) + b"\n")
        return 0
    except (ValueError, RuntimeError, KeyError, TypeError, OSError):
        sys.stderr.write("CryptoCore management request rejected\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
