"""BTX CryptoCore local service and CLI entry point."""
from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path

from . import canonical
from .backend import NativeBackend
from .client import Client, RemoteClient
from .custody import CustodyService, LocalNode, SigningKey
from .identity import RootKey, TrustStore, decode64, exact_fields
from .ipc import Dispatcher, MAX_FRAME, METHODS, PeerBinding, UnixServer
from .policy import PolicyEngine, RoutePolicy
from .recovery import inspect_operation


def _input() -> dict:
    encoded = sys.stdin.buffer.read(MAX_FRAME + 1)
    result = canonical.loads(encoded, max_bytes=MAX_FRAME)
    if not isinstance(result, dict):
        raise ValueError("object input required")
    return result


def _configuration(path: str) -> dict:
    trusted = NativeBackend._trusted_file(path)
    with open(trusted, "rb") as stream:
        result = canonical.loads(stream.read(MAX_FRAME + 1), max_bytes=MAX_FRAME)
    exact_fields(result, {"version", "native_executable", "provider_manifest", "provider_profile_id", "trust_database",
                          "policy_database", "socket", "socket_group", "roots", "profile_id", "allowed_routes",
                          "required_approvals", "node", "verifier_node", "signing_keys", "peers"},
                         {"transport_publications"})
    if type(result["version"]) is not int or result["version"] != 1:
        raise ValueError("configuration version")
    return result


def _trust(config: dict):
    backend = NativeBackend(config["native_executable"], config["provider_manifest"], require_approved=True,
                            profile_id=config["provider_profile_id"])
    roots = []
    for entry in config["roots"]:
        exact_fields(entry, {"key_id", "organization_id", "algorithm", "public_key_b64"})
        roots.append(RootKey(entry["key_id"], entry["organization_id"], entry["algorithm"], decode64(entry["public_key_b64"])))
    return TrustStore(config["trust_database"], backend, roots)


def _publish_transport(config: dict, trust: TrustStore, organization: str | None = None):
    results = []
    for publication in config.get("transport_publications", []):
        exact_fields(publication, {"organization", "snapshot_file", "checkpoint_file", "group"})
        if organization is None or publication["organization"] == organization:
            results.append(trust.publish_transport(publication["organization"], snapshot_file=publication["snapshot_file"],
                                                   checkpoint_file=publication["checkpoint_file"], group=publication["group"]))
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="BTX CryptoCore scoped local custody service")
    sub = parser.add_subparsers(dest="command", required=True)
    recovery = sub.add_parser("recover-status")
    recovery.add_argument("--database", required=True)
    recovery.add_argument("--actor-id", required=True)
    recovery.add_argument("operation_id")
    remote = sub.add_parser("remote-call")
    remote.add_argument("--executable", required=True)
    remote.add_argument("--manifest", required=True)
    remote.add_argument("method", choices=sorted(METHODS))
    for name in ("serve", "enroll", "revocations", "publish-enrollment", "revoke-authorization"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--config", required=True)
        if name == "revoke-authorization":
            cmd.add_argument("authorization_id")
    for name in ("health", "authorize", "prepare", "approve", "sign", "status", "cancel"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--socket", required=True)
        cmd.add_argument("--server-uid", type=int, required=True)
        if name in {"sign", "status", "cancel"}:
            cmd.add_argument("operation_id")
    args = parser.parse_args(argv)
    trust = policy = None
    try:
        if args.command in {"serve", "enroll", "revocations", "publish-enrollment", "revoke-authorization"}:
            config = _configuration(args.config)
            trust = _trust(config)
            if args.command == "enroll":
                enrolled = trust.enroll(_input())
                result = {"key_id": enrolled.key_id,
                          "transport_publications": _publish_transport(config, trust, enrolled.body["organization_id"])}
            elif args.command == "revocations":
                envelope = _input()
                trust.update_revocations(envelope)
                result = {"updated": True, "transport_publications": _publish_transport(config, trust, envelope["body"]["organization_id"])}
            elif args.command == "publish-enrollment":
                result = {"transport_publications": _publish_transport(config, trust)}
            else:
                policy = PolicyEngine(config["policy_database"], trust,
                                      RoutePolicy(config["profile_id"], frozenset(config["allowed_routes"])),
                                      required_approvals=config["required_approvals"])
                if args.command == "revoke-authorization":
                    policy.revoke_authorization(args.authorization_id)
                    result = {"revoked": args.authorization_id}
                else:
                    node_cfg = config["node"]
                    exact_fields(node_cfg, {"executable", "config", "wallet", "network", "genesis_hash",
                                            "change_scripts", "allow_slh_fips205", "rpc_port", "expected_node_id"})
                    node = LocalNode(node_cfg["executable"], node_cfg["config"], node_cfg["wallet"],
                                     rpc_port=node_cfg["rpc_port"], expected_node_id=node_cfg["expected_node_id"])
                    verifier_cfg = config["verifier_node"]
                    exact_fields(verifier_cfg, {"executable", "config", "wallet", "rpc_port", "expected_node_id"})
                    verifier = LocalNode(verifier_cfg["executable"], verifier_cfg["config"], verifier_cfg["wallet"],
                                         rpc_port=verifier_cfg["rpc_port"], expected_node_id=verifier_cfg["expected_node_id"])
                    keys = []
                    for entry in config["signing_keys"]:
                        exact_fields(entry, {"key_id", "key_ref", "algorithm", "public_key_b64"})
                        keys.append(SigningKey(entry["key_id"], entry["key_ref"], entry["algorithm"], decode64(entry["public_key_b64"])))
                    service = CustodyService(policy, node, keys, network=node_cfg["network"], genesis_hash=node_cfg["genesis_hash"],
                                             change_scripts=frozenset(node_cfg["change_scripts"]), allow_slh_fips205=node_cfg["allow_slh_fips205"],
                                             require_approved=True, independent_node=verifier)
                    bindings = {}
                    for entry in config["peers"]:
                        exact_fields(entry, {"uid", "actor_id", "methods", "gateway", "expected_transport"})
                        if type(entry["uid"]) is not int or entry["uid"] < 0 or entry["uid"] in bindings:
                            raise ValueError("duplicate or invalid peer UID")
                        bindings[entry["uid"]] = PeerBinding(entry["actor_id"], frozenset(entry["methods"]),
                                                           gateway=entry["gateway"], expected_transport=entry["expected_transport"])
                    # Fail startup before binding when approved operation is unavailable.
                    service._provider()
                    service.validate_nodes()
                    _publish_transport(config, trust)
                    server = UnixServer(config["socket"], Dispatcher(service, bindings), group=config["socket_group"])
                    for signum in (signal.SIGTERM, signal.SIGINT):
                        signal.signal(signum, lambda *_: server.stop())
                    server.serve()
                    result = {"stopped": True}
        elif args.command == "recover-status":
            result = inspect_operation(args.database, operation_id=args.operation_id, actor_id=args.actor_id)
        elif args.command == "remote-call":
            result = RemoteClient(args.executable, args.manifest).call(args.method, _input())
        else:
            client = Client(args.socket, server_uid=args.server_uid)
            if args.command == "health":
                result = client.health()
            elif args.command == "authorize":
                result = client.authorize(_input())
            elif args.command == "prepare":
                result = client.prepare(_input())
            elif args.command == "approve":
                result = client.approve(_input())
            else:
                result = getattr(client, args.command)(args.operation_id)
        sys.stdout.buffer.write(canonical.dumps({"ok": True, "result": result}) + b"\n")
        return 0
    except (ValueError, RuntimeError, KeyError, TypeError, OSError) as exc:
        # No raw provider stderr, private key paths, credentials or signing inputs.
        sys.stderr.write(type(exc).__name__ + ": request rejected\n")
        return 1
    finally:
        if policy is not None:
            policy.close()
        if trust is not None:
            trust.close()


if __name__ == "__main__":
    raise SystemExit(main())
