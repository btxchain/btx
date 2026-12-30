"""BCP/1 coordinator over a watch-only node and isolated CryptoCore signer.

The module implements the shipped 0.34.18 package encoder, not the illustrative
BTXPSBT example in older documentation. It never calls sendrawtransaction.
"""
from __future__ import annotations

import json
import os
import re
import selectors
import subprocess
import time
import stat
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from . import canonical
from .backend import NativeBackend
from .identity import decode64, exact_fields, identifier, integer
from .policy import MAX_ATOMS, PolicyEngine, PolicyError, checked_sum

MAX_NODE_REPLY = 16 * 1024 * 1024
LOCAL_METHODS = frozenset({"getsigningdigests", "decoderawtransaction", "gettxout", "getblockhash",
                           "finalizeexternalsign", "testmempoolaccept", "getexchangereadiness",
                           "getcustodyidentity", "getwalletinfo"})


class CustodyError(ValueError):
    pass


def hex_bytes(value: Any, *, length: int | None = None, maximum: int = 2_000_000) -> bytes:
    if not isinstance(value, str) or len(value) > maximum * 2 or not re.fullmatch(r"(?:[0-9a-f]{2})+", value):
        raise CustodyError("NONCANONICAL_HEX")
    result = bytes.fromhex(value)
    if length is not None and len(result) != length:
        raise CustodyError("HEX_LENGTH")
    return result


def digest_message_bytes(digest_hex: str) -> bytes:
    # uint256::GetHex() uses reversed display order. Do not hash it again.
    return hex_bytes(digest_hex, length=32)[::-1]


def rpc_atoms(value: Any) -> int:
    if type(value) is int:
        decimal = Decimal(value)
    elif type(value) is Decimal:
        decimal = value
    else:
        raise CustodyError("RPC_AMOUNT_TYPE")
    atom_count = decimal * 100_000_000
    if not atom_count.is_finite() or atom_count != atom_count.to_integral_value():
        raise CustodyError("RPC_AMOUNT_PRECISION")
    return integer(int(atom_count), 0, MAX_ATOMS)


class LocalNode:
    """Bounded subprocess RPC to literal loopback, using the node cookie file.

    The fixed method allowlist includes only inspection, signature attachment,
    and mempool simulation. It provides no broadcast or unrestricted RPC method.
    """
    def __init__(self, executable: str, config: str, wallet: str, *, rpc_port: int,
                 expected_node_id: str, timeout: float = 30):
        self.executable = NativeBackend._trusted_file(executable, executable=True)
        self.config = NativeBackend._trusted_file(config)
        self.wallet = identifier(wallet)
        self.rpc_port = integer(rpc_port, 1, 65535)
        hex_bytes(expected_node_id, length=32)
        if expected_node_id == "0" * 64:
            raise CustodyError("UNPROVISIONED_NODE_IDENTITY")
        self.expected_node_id = expected_node_id
        if stat.S_IMODE(os.stat(self.config).st_mode) & 0o077:
            raise CustodyError("NODE_RPC_CREDENTIAL_CONFIG_MUST_BE_PRIVATE")
        if not 0 < timeout <= 120:
            raise CustodyError("NODE_TIMEOUT")
        self.timeout = timeout

    @property
    def endpoint_identity(self) -> tuple[str, int]:
        return ("127.0.0.1", self.rpc_port)

    def custody_identity(self) -> dict:
        identity = self.call("getcustodyidentity")
        exact_fields(identity, {"version", "node_id", "process_instance_id", "network", "wallet_restriction", "rpc_methods"})
        if type(identity["version"]) is not int or identity["version"] != 1 or identity["node_id"] != self.expected_node_id:
            raise CustodyError("NODE_IDENTITY_MISMATCH")
        hex_bytes(identity["process_instance_id"], length=32)
        methods = identity["rpc_methods"]
        if (not isinstance(methods, list) or len(set(methods)) != len(methods)
                or set(methods) != LOCAL_METHODS or identity["wallet_restriction"] != self.wallet):
            raise CustodyError("NODE_RPC_ACCOUNT_NOT_LEAST_PRIVILEGE")
        return identity

    def call(self, method: str, *parameters: Any):
        if method not in LOCAL_METHODS:
            raise CustodyError("NODE_METHOD_NOT_ALLOWED")
        def parameter_bytes(value):
            if isinstance(value, str):
                if "\n" in value or "\r" in value:
                    raise CustodyError("NODE_PARAMETER_NEWLINE")
                return value.encode("utf-8")
            return canonical.dumps(value)
        payload = b"".join(parameter_bytes(x) + b"\n" for x in parameters)
        # The service has a sanitized environment and no HOME. A private client
        # data directory avoids default-directory discovery or server datadir
        # access; authentication is the explicitly scoped account in config.
        args = [self.executable, "-datadir=" + str(Path(self.config).parent),
                "-conf=" + self.config, "-rpcconnect=127.0.0.1",
                "-rpcport=" + str(self.rpc_port), "-rpcwallet=" + self.wallet, "-stdin", method]
        process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, close_fds=True)
        assert process.stdin and process.stdout and process.stderr
        selector = selectors.DefaultSelector()
        output, errors = bytearray(), bytearray()
        deadline, offset = time.monotonic() + self.timeout, 0
        for stream, event in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ),
                              (process.stderr, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event)
        try:
            while selector.get_map():
                if time.monotonic() >= deadline:
                    raise CustodyError("NODE_TIMEOUT")
                for event, mask in selector.select(min(0.2, deadline - time.monotonic())):
                    stream = event.fileobj
                    if mask & selectors.EVENT_WRITE:
                        if offset < len(payload):
                            try:
                                offset += os.write(stream.fileno(), payload[offset:offset + 65536])
                            except BrokenPipeError as exc:
                                raise CustodyError("NODE_REQUEST_REJECTED") from exc
                        if offset == len(payload):
                            selector.unregister(stream)
                            stream.close()
                    else:
                        chunk = os.read(stream.fileno(), 65536)
                        if not chunk:
                            selector.unregister(stream)
                            stream.close()
                        else:
                            target = output if stream is process.stdout else errors
                            target.extend(chunk)
                            if len(target) > (MAX_NODE_REPLY if stream is process.stdout else 4096):
                                raise CustodyError("NODE_REPLY_LIMIT")
            try:
                returncode = process.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise CustodyError("NODE_TIMEOUT") from exc
            if returncode != 0:
                raise CustodyError("NODE_RPC_FAILED")
        except BaseException:
            process.kill()
            process.wait()
            raise
        finally:
            selector.close()
            for stream in (process.stdin, process.stdout, process.stderr):
                if not stream.closed:
                    stream.close()
        # Native RPC decimal display amounts must be read exactly, never floats.
        try:
            if method == "getblockhash":
                raw_hash = output.decode("ascii").strip()
                hex_bytes(raw_hash, length=32)
                return raw_hash
            return json.loads(output, parse_float=Decimal, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()),
                              object_pairs_hook=canonical._pairs)
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise CustodyError("NODE_INVALID_JSON") from exc


@dataclass(frozen=True)
class SigningKey:
    key_id: str
    key_ref: str
    algorithm: str
    public_key: bytes

    def __post_init__(self):
        identifier(self.key_id)
        if not self.key_ref or not self.public_key or self.algorithm not in {"ML-DSA-44", "SLH-DSA-SHAKE-128s"}:
            raise CustodyError("INVALID_NATIVE_SIGNING_KEY")


class CustodyService:
    def __init__(self, policy: PolicyEngine, node: Any, signing_keys: list[SigningKey], *, network: str,
                 genesis_hash: str, change_scripts: frozenset[str], allow_slh_fips205: bool = False,
                 require_approved: bool = True, independent_node: Any | None = None):
        self.policy, self.backend, self.node = policy, policy.backend, node
        self.network, self.genesis = identifier(network), genesis_hash
        hex_bytes(genesis_hash, length=32)
        self.keys = {key.public_key.hex(): key for key in signing_keys}
        if not signing_keys or len(self.keys) != len(signing_keys) or len({x.key_id for x in signing_keys}) != len(signing_keys):
            raise CustodyError("SIGNING_KEY_COLLISION")
        for script in change_scripts:
            self._p2mr(script)
        self.change_scripts = change_scripts
        self.allow_slh = allow_slh_fips205
        self.require_approved = require_approved
        self.independent_node = independent_node
        if independent_node is node:
            raise CustodyError("VERIFIER_MUST_BE_INDEPENDENT")

    def validate_nodes(self) -> dict:
        """Inspect actual endpoints/processes/wallets before preparing or signing.

        A different configuration filename is never independence evidence.
        The stable identities are operator-pinned; the per-process challenge
        distinguishes two ports/configurations which reach the same daemon.
        """
        observed = []
        for label, node in (("builder", self.node), ("verifier", self.independent_node)):
            if node is None:
                continue
            if self.require_approved and not isinstance(node, LocalNode):
                raise CustodyError("QUALIFIED_CUSTODY_REQUIRES_PINNED_LOCAL_NODE_ADAPTER")
            identity = node.custody_identity()
            wallet = node.call("getwalletinfo")
            if (not isinstance(wallet, dict) or wallet.get("private_keys_enabled") is not False
                    or wallet.get("walletname") != node.wallet):
                raise CustodyError("CUSTODY_WALLET_MUST_DISABLE_PRIVATE_KEYS")
            if identity.get("network") != self.network:
                raise CustodyError("NODE_IDENTITY_NETWORK_MISMATCH")
            observed.append((label, node.endpoint_identity, identity))
        if len(observed) == 2:
            left, right = observed[0], observed[1]
            if (left[1] == right[1] or left[2]["node_id"] == right[2]["node_id"]
                    or left[2]["process_instance_id"] == right[2]["process_instance_id"]):
                raise CustodyError("VERIFIER_ENDPOINT_NODE_AND_PROCESS_MUST_BE_DISTINCT")
        return {label: {"endpoint": f"{endpoint[0]}:{endpoint[1]}", **identity}
                for label, endpoint, identity in observed}

    @staticmethod
    def _p2mr(script: str):
        raw = hex_bytes(script, length=34)
        if raw[:2] != b"\x52\x20":
            raise CustodyError("NON_P2MR_OUTPUT")

    def _provider(self):
        if self.require_approved and self.independent_node is None:
            raise CustodyError("INDEPENDENT_VERIFIER_REQUIRED")
        evidence = self.backend.service_evidence()
        if self.require_approved and not (evidence.get("approved") is True and evidence.get("self_test_passed") is True
                                         and evidence.get("deployment_qualified") is True):
            raise CustodyError("APPROVED_SIGNER_UNAVAILABLE")
        return evidence

    def inspect(self, supplied_package: dict) -> tuple[dict, dict]:
        self._provider()
        self.validate_nodes()
        if self.node.call("getblockhash", 0) != self.genesis:
            raise CustodyError("NODE_GENESIS_MISMATCH")
        if self.independent_node is not None and self.independent_node.call("getblockhash", 0) != self.genesis:
            raise CustodyError("VERIFIER_GENESIS_MISMATCH")
        if not isinstance(supplied_package, dict):
            raise CustodyError("BCP1_FORMAT")
        if supplied_package.get("format") != "BTXPSBT" or type(supplied_package.get("version")) is not int or supplied_package.get("version") != 1:
            raise CustodyError("BCP1_FORMAT")
        if supplied_package.get("network") != self.network or supplied_package.get("chain") != "BTX":
            raise CustodyError("BCP1_NETWORK")
        if supplied_package.get("sighash") != "DEFAULT":
            raise CustodyError("BCP1_SIGHASH")
        verified = self.node.call("getsigningdigests", supplied_package)
        package = verified.get("package") if isinstance(verified, dict) else None
        if not isinstance(package, dict) or package.get("network") != self.network or package.get("chain") != "BTX":
            raise CustodyError("BCP1_CANONICAL_PACKAGE")
        if package.get("profile") != "BTX_EXCHANGE_PROFILE_V1" or package.get("sighash") != "DEFAULT":
            raise CustodyError("BCP1_PROFILE")
        if self.independent_node is not None:
            independently_verified = self.independent_node.call("getsigningdigests", supplied_package)
            if not isinstance(independently_verified, dict) or canonical.dumps(independently_verified.get("package")) != canonical.dumps(package):
                raise CustodyError("INDEPENDENT_DIGEST_MISMATCH")
        raw = package.get("unsigned_tx")
        hex_bytes(raw)
        decoded = self.node.call("decoderawtransaction", raw)
        if self.independent_node is not None and self.independent_node.call("decoderawtransaction", raw) != decoded:
            raise CustodyError("INDEPENDENT_TRANSACTION_MISMATCH")
        if not isinstance(decoded, dict) or any("shielded" in key.lower() and value for key, value in decoded.items()):
            raise CustodyError("UNQUALIFIED_SHIELDED_TRANSACTION")
        inputs, outputs = package.get("inputs"), decoded.get("vout")
        if not isinstance(inputs, list) or not 1 <= len(inputs) <= 256 or not isinstance(outputs, list) or not 1 <= len(outputs) <= 256:
            raise CustodyError("BCP1_SIZE")
        if not isinstance(decoded.get("vin"), list) or len(decoded["vin"]) != len(inputs):
            raise CustodyError("BCP1_INPUT_COUNT")
        total_inputs, key_ids, seen = [], [], set()
        uses_slh = False
        for index, entry in enumerate(inputs):
            if not isinstance(entry, dict):
                raise CustodyError("BCP1_INPUT_ENTRY")
            key = self.keys.get(entry.get("pubkey"))
            if key is None:
                raise CustodyError("UNENROLLED_TREASURY_KEY")
            expected_wire = "slh_dsa_128s" if key.algorithm == "SLH-DSA-SHAKE-128s" else "ml_dsa_44"
            if entry.get("algo") != expected_wire or entry.get("signature"):
                raise CustodyError("BCP1_ALGORITHM_OR_ALREADY_SIGNED")
            uses_slh |= expected_wire == "slh_dsa_128s"
            digest_message_bytes(entry.get("digest"))
            prevout = (entry.get("txid"), entry.get("vout"))
            hex_bytes(prevout[0], length=32)
            integer(prevout[1], 0, 2**32 - 1)
            if prevout in seen:
                raise CustodyError("DUPLICATE_PREVOUT")
            seen.add(prevout)
            raw_input = decoded["vin"][index]
            if not isinstance(raw_input, dict) or (raw_input.get("txid"), raw_input.get("vout")) != prevout:
                raise CustodyError("RAW_PREVOUT_MISMATCH")
            observed = self.node.call("gettxout", *prevout, True)
            if not isinstance(observed, dict):
                raise CustodyError("PREVOUT_UNAVAILABLE")
            observed_spk = observed.get("scriptPubKey")
            if not isinstance(observed_spk, dict):
                raise CustodyError("PREVOUT_VALUE_OR_SCRIPT_MISMATCH")
            value = rpc_atoms(observed.get("value"))
            if self.independent_node is not None:
                independent_prevout = self.independent_node.call("gettxout", *prevout, True)
                independent_spk = independent_prevout.get("scriptPubKey") if isinstance(independent_prevout, dict) else None
                if (not isinstance(independent_prevout, dict) or not isinstance(independent_spk, dict)
                        or rpc_atoms(independent_prevout.get("value")) != value
                        or independent_spk.get("hex") != observed_spk.get("hex")):
                    raise CustodyError("INDEPENDENT_PREVOUT_MISMATCH")
            if value != entry.get("amount_atoms") or observed_spk.get("hex") != entry.get("scriptPubKey"):
                raise CustodyError("PREVOUT_VALUE_OR_SCRIPT_MISMATCH")
            self._p2mr(entry["scriptPubKey"])
            total_inputs.append(value)
            key_ids.append(key.key_id)
        if uses_slh:
            readiness = self.node.call("getexchangereadiness")
            if not self.allow_slh or not isinstance(readiness, dict) or readiness.get("cryptocore_bcp1_slh_fips205") is not True:
                raise CustodyError("SLH_FIPS205_BCP1_NOT_QUALIFIED")
            if self.independent_node is not None:
                independent_readiness = self.independent_node.call("getexchangereadiness")
                if not isinstance(independent_readiness, dict) or independent_readiness.get("cryptocore_bcp1_slh_fips205") is not True:
                    raise CustodyError("INDEPENDENT_SLH_FIPS205_BCP1_NOT_QUALIFIED")
        principal, total_outputs, destinations = [], [], []
        for index, output in enumerate(outputs):
            if not isinstance(output, dict) or output.get("n") != index:
                raise CustodyError("NONCANONICAL_OUTPUT_INDEX")
            spk = output.get("scriptPubKey")
            if not isinstance(spk, dict):
                raise CustodyError("NON_P2MR_OUTPUT")
            script = spk.get("hex")
            self._p2mr(script)
            amount = rpc_atoms(output.get("value"))
            total_outputs.append(amount)
            if script not in self.change_scripts:
                principal.append(amount)
                destination = spk.get("address", "script:" + script)
                destinations.append(identifier(destination))
        fee = checked_sum(total_inputs) - checked_sum(total_outputs)
        if fee < 0:
            raise CustodyError("NEGATIVE_FEE")
        summary = {"principal_atoms": str(checked_sum(principal)), "fee_atoms": str(fee),
                   "destinations": sorted(set(destinations)) or ["SELF"], "signing_key_ids": sorted(set(key_ids)),
                   "transaction_sha384": self.backend.digest(canonical.dumps(package)).hex()}
        return package, summary

    def prepare(self, request: dict, *, actor_id: str) -> dict:
        exact_fields(request, {"operation_id", "idempotency_key", "authorization_id", "action", "terms_id", "package"})
        package, observed = self.inspect(request["package"])
        summary = {"version": 1, "operation_id": request["operation_id"], "idempotency_key": request["idempotency_key"],
                   "authorization_id": request["authorization_id"], "actor_id": actor_id, "network_id": self.genesis,
                   "action": request["action"], "terms_id": request["terms_id"], "route": "BTX_NATIVE",
                   "profile_id": self.policy.route_policy.profile_id, **observed}
        result = self.policy.reserve(summary, actor_id=actor_id, payload=package)
        return {**result, "review": summary, "broadcast": False}

    def sign(self, operation_id: str, *, actor_id: str) -> dict:
        existing = self.policy.status(operation_id, actor_id=actor_id)
        if existing["state"] == "SIGNED":
            return existing
        # Preflight before marking SIGNING catches outages without uncertainty.
        self._provider()
        package = self.policy.payload(operation_id, actor_id=actor_id)
        checked, summary = self.inspect(package)
        if self.backend.digest(canonical.dumps(checked)) != self.backend.digest(canonical.dumps(package)):
            raise CustodyError("PACKAGE_CHANGED_SINCE_APPROVAL")
        request, perform = self.policy.begin_sign(operation_id, actor_id=actor_id)
        if not perform:
            return request
        try:
            if any(summary[k] != request[k] for k in summary):
                raise CustodyError("APPROVED_SUMMARY_MISMATCH")
            signatures = []
            signer_evidence = []
            for index, entry in enumerate(package["inputs"]):
                key = self.keys[entry["pubkey"]]
                purpose = "RECOVERY" if request["action"] == "RECOVER_NATIVE" else "TREASURY"
                credential = self.policy.trust.resolve(key.key_id, purpose=purpose, role="SIGN_NATIVE")
                if credential.public_key != key.public_key or credential.algorithm != key.algorithm:
                    raise CustodyError("SIGNING_CREDENTIAL_KEY_MISMATCH")
                message = digest_message_bytes(entry["digest"])
                signature = self.backend.sign(key.key_ref, key.algorithm, message, context=b"")
                if hasattr(self.backend, "signer_evidence"):
                    signing_evidence = self.backend.signer_evidence()
                elif self.require_approved:
                    raise CustodyError("SIGNER_EVIDENCE_MISSING")
                else:
                    signing_evidence = {"kind": "TEST_UNQUALIFIED", "approved": False}
                if not self.backend.verify(key.algorithm, key.public_key, message, signature, context=b""):
                    raise CustodyError("SIGNER_RETURNED_INVALID_SIGNATURE")
                signatures.append({"index": index, "pubkey": key.public_key.hex(), "signature": signature.hex()})
                signer_evidence.append({"index": index, "key_id": key.key_id, "evidence": signing_evidence})
            finalized = self.node.call("finalizeexternalsign", package, signatures)
            if finalized.get("complete") is not True or finalized.get("broadcast") is not False:
                raise CustodyError("NATIVE_SIGNATURE_VERIFICATION_FAILED")
            raw = finalized.get("hex")
            hex_bytes(raw)
            if self.independent_node is not None:
                independently_finalized = self.independent_node.call("finalizeexternalsign", package, signatures)
                if (independently_finalized.get("complete") is not True or independently_finalized.get("broadcast") is not False
                        or independently_finalized.get("hex") != raw or independently_finalized.get("txid") != finalized.get("txid")):
                    raise CustodyError("INDEPENDENT_SIGNATURE_VERIFICATION_FAILED")
            accepted = self.node.call("testmempoolaccept", [raw])
            if not isinstance(accepted, list) or len(accepted) != 1 or accepted[0].get("allowed") is not True:
                raise CustodyError("CURRENT_TIP_MEMPOOL_REJECTED")
            txid = finalized.get("txid")
            hex_bytes(txid, length=32)
            if accepted[0].get("txid") != txid:
                raise CustodyError("FINALIZED_TXID_MISMATCH")
            if self.independent_node is not None:
                independently_accepted = self.independent_node.call("testmempoolaccept", [raw])
                if (not isinstance(independently_accepted, list) or len(independently_accepted) != 1
                        or independently_accepted[0].get("allowed") is not True or independently_accepted[0].get("txid") != txid):
                    raise CustodyError("INDEPENDENT_MEMPOOL_REJECTED")
            result = {"version": 1, "operation_id": operation_id, "txid": txid, "hex": raw,
                      "signatures": signatures, "signer_evidence": signer_evidence, "broadcast": False,
                      "node_evidence": self.validate_nodes(),
                      "signature_semantics": "FIPS204_OR_FIPS205_PURE_EMPTY_CONTEXT",
                      "provider_evidence": self._provider()}
            return self.policy.complete_sign(operation_id, actor_id=actor_id, result=result)
        except BaseException:
            self.policy.mark_unknown(operation_id, actor_id=actor_id)
            raise
