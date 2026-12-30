#!/usr/bin/env python3
"""Qualify two actual btxd processes over localhost TCP with mutual CryptoCore pins.

Creates disposable regtest datadirs and PublicTest vaults, then exercises the
native BTX P2P loop and its fresh, encrypted ComputeNet connection challenges.
No hosted job, mining, wallet funding or settlement is requested. One physical
host is exercised; this is not production or physical two-host qualification.
The output receipt contains public observations only, never cookies or keys.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time


def untrusted_component(path):
    """Return the first component of path that CryptoCore would refuse, or None.

    CryptoCore opens every component of a vault path without following links
    and requires a directory that is not writable by group or others and is
    owned by root or this user (src/cryptocore/src/bridge_internal.hpp). The
    vaults are created below path, so path itself must pass the same test.
    """
    current = Path("/")
    for part in path.parts[1:]:
        current = current / part
        try:
            info = os.lstat(current)
        except OSError:
            return current
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022 or info.st_uid not in (0, os.geteuid()):
            return current
    return None


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def private_json(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        json.dump(value, stream)
        stream.write("\n")
    path.chmod(0o600)


def save_receipt(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", prefix=path.name + ".", suffix=".tmp", dir=path.parent,
                                     delete=False) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(value, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    temporary.replace(path)


def provision(directory, crypto_tool, env):
    """Create only purpose-bound ephemeral PublicTest keys through native tools."""
    directory.mkdir(mode=0o700)
    keys = directory / "keys"
    keys.mkdir(mode=0o700)
    kek = directory / "vault.kek"
    descriptor = os.open(kek, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(os.urandom(32))
    manifest_path = directory / "manifest.json"
    manifest = {"version": 1, "mode": "PUBLIC_TEST", "key_directory": str(keys), "vault_kek_file": str(kek)}
    private_json(manifest_path, manifest)

    def create(reference, algorithm, purpose, contexts):
        request = {"version": 1, "op": "key_create", "args": {
            "key_ref": reference, "algorithm": algorithm, "purpose": purpose,
            "allowed_contexts_b64": [base64.b64encode(context.encode()).decode() for context in contexts]}}
        process = subprocess.run([str(crypto_tool), "rpc", "--manifest", str(manifest_path)], env=env,
                                 input=json.dumps(request), text=True, capture_output=True, timeout=30)
        if process.returncode:
            # stdout may contain a successful earlier secret-bearing operation;
            # never include native operation output in the public receipt.
            raise RuntimeError("native CryptoCore key_create failed for " + algorithm +
                               " (exit " + str(process.returncode) + ")")
        response = json.loads(process.stdout)
        if response.get("error") or not isinstance(response.get("result"), dict):
            raise RuntimeError("native CryptoCore key_create returned no result")
        return response["result"]

    signer = create("compute-identity", "ML-DSA-87", "IDENTITY",
                    ["BTX/ComputeNet/Record/v1", "BTX/CryptoCore/PrivateMessage/v1"])
    kem = create("compute-transport", "ML-KEM-1024", "TRANSPORT", ["BTX/ComputeNet/Private/v1"])
    signing_der = base64.b64decode(signer["public_key_b64"], validate=True)
    kem_der = base64.b64decode(kem["public_key_b64"], validate=True)
    identity = hashlib.sha256(signing_der).hexdigest()
    manifest["computenet"] = {"key_ref": "compute-identity", "identity": identity, "owner_identity": identity,
                             "transport": {"kem_key_ref": "compute-transport", "enrollments": []}}
    return {"manifest_path": manifest_path, "manifest": manifest, "identity": identity,
            "signing_public_der_hex": signing_der.hex(), "kem_public_der_hex": kem_der.hex()}


def enroll(local, peer):
    now = time.time_ns() // 1_000_000
    local["manifest"]["computenet"]["transport"]["enrollments"] = [{
        "identity": peer["identity"], "signing_public_der_hex": peer["signing_public_der_hex"],
        "kem_public_der_hex": peer["kem_public_der_hex"], "not_before_ms": now - 1000,
        "expires_ms": now + 600_000, "revision": 1}]
    private_json(local["manifest_path"], local["manifest"])


class Node:
    def __init__(self, name, directory, identity, rpc_socket, p2p_socket, daemon, env, disable_wallet=False):
        self.name, self.directory, self.identity = name, directory, identity
        directory.mkdir(mode=0o700)
        self.rpc_port = rpc_socket.getsockname()[1]
        self.p2p_port = p2p_socket.getsockname()[1]
        self.log_path = directory / "qualification.log"
        self.log = self.log_path.open("w")
        self.process = None
        self.rpc_sequence = 0
        self.graceful_shutdown = False
        self.flags = ["-regtest=1", "-server=1", "-printtoconsole=1", "-debug=net", "-listen=1", f"-bind=127.0.0.1:{self.p2p_port}",
                      f"-port={self.p2p_port}", "-connect=0", "-dnsseed=0", "-fixedseeds=0", "-dns=0",
                      # BTX reserves automatic outbound capacity even with
                      # -connect=0. Leave a real inbound slot for node 1.
                      "-discover=0", "-listenonion=0", "-onlynet=ipv4", "-maxconnections=16", "-dbcache=32",
                      "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={self.rpc_port}",
                      f"-datadir={directory}", "-computenet=1", "-computenethost=0", "-computenetowner=__cookie__",
                      f"-computenetmanifest={identity['manifest_path']}"]
        if disable_wallet:
            self.flags.append("-disablewallet=1")
        # Keep all four selected ports reserved until each corresponding daemon
        # is about to bind them. No externally reachable interface is used.
        rpc_socket.close()
        p2p_socket.close()
        try:
            self.process = subprocess.Popen([str(daemon), *self.flags], env=env, stdout=self.log,
                                            stderr=subprocess.STDOUT)
        except BaseException:
            self.log.close()
            raise

    def rpc(self, method, params=None):
        cookie = (self.directory / "regtest/.cookie").read_text().strip()
        if not cookie.startswith("__cookie__:"):
            raise RuntimeError(self.name + " did not provide an isolated RPC cookie")
        self.rpc_sequence += 1
        connection = http.client.HTTPConnection("127.0.0.1", self.rpc_port, timeout=3)
        try:
            request = {"jsonrpc": "2.0", "id": self.rpc_sequence, "method": method, "params": [] if params is None else params}
            connection.request("POST", "/", json.dumps(request), {
                "Authorization": "Basic " + base64.b64encode(cookie.encode()).decode(),
                "Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise RuntimeError(self.name + " RPC response exceeded qualification bound")
            decoded = json.loads(raw)
            if decoded.get("error"):
                raise RuntimeError(self.name + " RPC " + method + " failed: " + json.dumps(decoded["error"]))
            if response.status != 200 or decoded.get("id") != self.rpc_sequence or "result" not in decoded:
                raise RuntimeError(self.name + " RPC response correlation failed")
            return decoded["result"]
        finally:
            connection.close()

    def await_rpc(self, timeout):
        deadline = time.monotonic() + timeout
        last_error = "startup pending"
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(self.name + " native daemon exited during startup (exit " + str(self.process.returncode) + ")")
            try:
                return self.rpc("getblockchaininfo")
            except (OSError, RuntimeError, ValueError, http.client.HTTPException) as error:
                last_error = str(error)
                time.sleep(0.1)
        raise RuntimeError(self.name + " native RPC startup timeout: " + last_error)

    def stop(self):
        if self.process.poll() is None:
            self.rpc("stop")
            self.process.wait(timeout=30)
            self.graceful_shutdown = self.process.returncode == 0
        return self.graceful_shutdown

    def cleanup(self):
        if self.process is not None and self.process.poll() is None:
            try:
                self.stop()
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, http.client.HTTPException):
                self.process.terminate()
                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)
        self.log.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--cryptocore-tool", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--library-path", default="")
    parser.add_argument("--disable-wallet", action="store_true", help="disable both native wallets and qualify read-only ComputeNet RPC availability")
    parser.add_argument("--timeout", type=float, default=90, help="startup and authentication timeout in seconds (1..600)")
    parser.add_argument("--work-dir", type=Path,
                        help="existing private directory for the disposable vaults and datadirs; every component must be "
                             "a real directory owned by root or you and not writable by group or others (default: the "
                             "system temporary directory)")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")
    work_dir = Path(os.path.normpath(args.work_dir)) if args.work_dir else Path(tempfile.gettempdir())
    if not work_dir.is_absolute():
        parser.error("--work-dir must be an absolute path")
    daemon = args.daemon.resolve(strict=True)
    crypto_tool = args.cryptocore_tool.resolve(strict=True)
    env = os.environ.copy()
    if args.library_path:
        env["LD_LIBRARY_PATH"] = args.library_path
    receipt = {"suite": "native_btxd_two_process_localhost_peer_authentication", "status": "FAIL",
               "cryptocore_mode": "PUBLIC_TEST", "record_signatures": "ML-DSA-87",
               "private_transport": "ML-KEM-1024/ML-DSA-87/AES-256-GCM",
               "daemon_sha256": file_sha256(daemon), "cryptocore_tool_sha256": file_sha256(crypto_tool),
               "qualifier_sha256": file_sha256(Path(__file__).resolve()),
               "native_tcp_rpc": False, "native_btx_p2p_tcp": False, "native_daemon_processes": 0,
               "physical_hosts": 1, "physical_two_host_qualified": False, "production_qualified": False,
               "hosted_work_exercised": False, "funded_settlement": False,
               "wallet_disabled": args.disable_wallet,
               "existing_user_data_accessed": False, "private_material_retained": False, "checks": []}

    def check(name, passed):
        receipt["checks"].append({"name": name, "status": "PASS" if passed else "FAIL"})
        if not passed:
            raise RuntimeError(name)

    nodes, reserved = [], []
    failed = None
    with tempfile.TemporaryDirectory(prefix="btx-cn-native-peers-", dir=work_dir) as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        try:
            refused = untrusted_component(work_dir)
            if refused is not None:
                raise RuntimeError(str(refused) + " is a link, not owned by root or this user, or writable by group or "
                                   "others; CryptoCore refuses vault paths below it. Pass --work-dir, or set TMPDIR, "
                                   "to a private directory")
            identities =[provision(root / ("identity-" + str(i)), crypto_tool, env) for i in range(2)]
            check("independent_ephemeral_vault_identities", identities[0]["identity"] != identities[1]["identity"])
            enroll(identities[0], identities[1])
            enroll(identities[1], identities[0])
            for _ in range(4):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                reserved.append(sock)
                sock.bind(("127.0.0.1", 0))
            for i in range(2):
                nodes.append(Node("node-" + str(i), root / ("node-" + str(i)), identities[i],
                                  reserved[2 * i], reserved[2 * i + 1], daemon, env, args.disable_wallet))
            initial = [node.await_rpc(args.timeout) for node in nodes]
            receipt["native_tcp_rpc"] = True
            genesis = [node.rpc("getblockhash", [0]) for node in nodes]
            check("two_native_regtest_nodes_at_height_zero", all(chain["chain"] == "regtest" and chain["blocks"] == 0 for chain in initial))
            check("same_actual_chain_genesis", genesis[0] == genesis[1] and len(genesis[0]) == 64)
            receipt["network_genesis"] = genesis[0]
            receipt["provider_identities"] = [identity["identity"] for identity in identities]
            before = [node.rpc("getcomputenetstatus", [{}]) for node in nodes]
            receipt["status_before_connect"] = before
            for i, status in enumerate(before):
                check("node_" + str(i) + "_optional_service_ready", status.get("enabled") is True and status.get("status") == "READY")
                check("node_" + str(i) + "_exact_genesis_and_identity", status["network_genesis"] == genesis[i] and status["provider_identity"] == identities[i]["identity"])
                check("node_" + str(i) + "_enrolled_private_transport", status["cryptocore_mode"] == "PUBLIC_TEST" and status["transport"]["private_transport_configured"] is True)
                check("node_" + str(i) + "_no_initial_peer_authentication", status["transport"]["authenticated_peers"] == 0)
            if args.disable_wallet:
                wallet_checks = []
                wallet_methods = {"getwalletinfo", "listwallets", "createwallet", "loadwallet", "sendtoaddress"}
                for i, node in enumerate(nodes):
                    help_text = node.rpc("help")
                    methods = {match.group(1) for line in help_text.splitlines()
                               if (match := re.match(r"^([a-z][a-z0-9_]+)(?:\s|$)", line))}
                    check("node_" + str(i) + "_disabled_wallet_rpcs_absent", not methods.intersection(wallet_methods))
                    read_only_methods = {"getcomputenetstatus", "getcomputenetcapabilities", "listcomputenetoffers"}
                    check("node_" + str(i) + "_computenet_read_only_rpcs_registered", read_only_methods.issubset(methods))
                    capabilities = node.rpc("getcomputenetcapabilities", [{}])
                    offers = node.rpc("listcomputenetoffers", [{}])
                    check("node_" + str(i) + "_computenet_reads_work_without_wallet", capabilities["enabled"] is True and
                          capabilities["wallet_authority_present"] is False and capabilities["automatic_spend_atoms"] == "0" and
                          offers["records"] == [])
                    wallet_checks.append({"wallet_methods_checked_absent": sorted(wallet_methods),
                                          "read_only_methods_present": sorted(read_only_methods),
                                          "capabilities": capabilities, "offers": offers})
                receipt["wallet_disabled_rpc_evidence"] = wallet_checks
            nodes[0].rpc("addnode", ["127.0.0.1:" + str(nodes[1].p2p_port), "onetry"])
            deadline = time.monotonic() + args.timeout
            after = before
            while time.monotonic() < deadline:
                if any(node.process.poll() is not None for node in nodes):
                    raise RuntimeError("native daemon exited during peer authentication")
                after = [node.rpc("getcomputenetstatus", [{}]) for node in nodes]
                if all(status["transport"]["authenticated_peers"] >= 1 for status in after):
                    break
                time.sleep(0.1)
            receipt["status_after_connect"] = after
            peers = [node.rpc("getpeerinfo") for node in nodes]
            receipt["native_peer_info"] = peers
            receipt["native_network_info"] = [node.rpc("getnetworkinfo") for node in nodes]
            check("fresh_mutual_private_connection_challenge", all(status["transport"]["authenticated_peers"] >= 1 for status in after))
            mailboxes = []
            for i, node in enumerate(nodes):
                check("node_" + str(i) + "_only_localhost_peer", len(peers[i]) == 1 and peers[i][0]["addr"].startswith("127.0.0.1:"))
                for command in ("cnhello", "cnprivate"):
                    check("node_" + str(i) + "_native_" + command + "_both_directions",
                          peers[i][0]["bytessent_per_msg"].get(command, 0) > 0 and peers[i][0]["bytesrecv_per_msg"].get(command, 0) > 0)
                inbox = node.rpc("listcomputenetmessages", [{"direction": "inbox", "limit": 64}])
                outbox = node.rpc("listcomputenetmessages", [{"direction": "outbox", "limit": 64}])
                # ChannelHello is an ephemeral connection proof, not a durable
                # business operation. A spoofed public greeting must never fill
                # the protected mailbox or consume its retained-history quota.
                check("node_" + str(i) + "_handshake_does_not_fill_mailbox", not inbox["records"] and not outbox["records"] and
                      not inbox["next_cursor"] and not outbox["next_cursor"])
                check("node_" + str(i) + "_handshake_does_not_advance_economic_history", after[i]["records"] == before[i]["records"] and
                      after[i]["next_local_sequence"] == before[i]["next_local_sequence"])
                check("node_" + str(i) + "_no_hosting_or_spend", after[i]["hosting_enabled"] is False and
                      after[i]["worker_configured"] is False and after[i]["automatic_spend_atoms"] == "0" and
                      after[i]["wallet_authority_present"] is False and after[i]["outstanding_atoms"] == "0" and after[i]["leases"] == 0)
                mailboxes.append({"inbox": inbox, "outbox": outbox})
            receipt["native_btx_p2p_tcp"] = True
            receipt["mailboxes_after_ephemeral_handshake"] = mailboxes
            receipt["authentication_evidence"] = "native Transport authenticated_peers after enrolled signed private proof of both fresh connection challenges, corroborated by native cnhello/cnprivate TCP byte counters"
            final_chain = [node.rpc("getblockchaininfo") for node in nodes]
            receipt["final_chain"] = [{"chain": chain["chain"], "blocks": chain["blocks"], "headers": chain["headers"],
                                       "bestblockhash": chain["bestblockhash"]} for chain in final_chain]
            check("monetary_rpc_remains_regtest_height_zero", all(chain["chain"] == "regtest" and chain["blocks"] == 0 and
                  chain["bestblockhash"] == genesis[0] for chain in final_chain))
            for node in nodes:
                check(node.name + "_graceful_rpc_shutdown", node.stop())
            receipt["status"] = "PASS"
        except Exception as error:
            failed = error
            receipt["error"] = str(error)
        finally:
            for node in nodes:
                node.cleanup()
            for sock in reserved:
                sock.close()
            receipt["graceful_shutdown"] = len(nodes) == 2 and all(node.graceful_shutdown for node in nodes)
            receipt["native_daemon_processes"] = len(nodes)
            receipt["process_exit_codes"] = [node.process.returncode for node in nodes]
            # These logs contain only the disposable node's public diagnostics;
            # cookie files, vault documents, KEKs and manifests are never copied.
            if failed:
                receipt["native_startup_log_tails"] = {node.name: node.log_path.read_text(errors="replace")[-16000:] for node in nodes}
    receipt["temporary_datadirs_removed"] = not root.exists()
    save_receipt(args.receipt, receipt)
    print(json.dumps({"suite": receipt["suite"], "status": receipt["status"], "checks": len(receipt["checks"]),
                      "native_btx_p2p_tcp": receipt["native_btx_p2p_tcp"], "physical_hosts": 1, "physical_two_host_qualified": False,
                      "wallet_disabled": args.disable_wallet,
                      "graceful_shutdown": receipt["graceful_shutdown"], "receipt": str(args.receipt)}))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
