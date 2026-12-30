#!/usr/bin/env python3
"""Qualify one hosted ComputeNet purchase through an actual btxd on regtest.

Starts one disposable regtest btxd with -computenet=1 -computenethost=1 and the
pinned btx-computed, sets a hosting policy as owner, publishes an offer and
drives contrib/computenet/examples/buyer.py through quote, owner mandate,
reserve, job, READY, start, result and accept. It then checks exact replays,
the requester scope, a clean restart, and a buyer cancel of a second running
job. Loopback only. No wallet funds move and automatic spend must stay 0. One
physical host is exercised; this is not production or two-host qualification.
The receipt contains public observations only, never cookies, keys or manifests.
"""
import argparse
import base64
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from qualify_peer_nodes import file_sha256, private_json, provision, save_receipt, untrusted_component  # noqa: E402

BUYER_CLI = HERE / "examples" / "buyer.py"
PRICE_ATOMS_PER_HOUR = "3600000"  # one atom per active millisecond
SHORT = {"seed": 42, "dimension": 64, "iterations": 600, "max_ms": 2000}
LONG = {"seed": 91, "dimension": 64, "iterations": 250000, "max_ms": 10000}


class Rpc:
    def __init__(self, port, user, password):
        self.port = port
        self.auth = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.sequence = 0

    def __call__(self, method, *params, allow_error=False):
        self.sequence += 1
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        try:
            connection.request("POST", "/", json.dumps({"jsonrpc": "2.0", "id": self.sequence, "method": method,
                                                        "params": list(params)}),
                               {"Authorization": "Basic " + self.auth, "Content-Type": "application/json"})
            raw = connection.getresponse().read(4 * 1024 * 1024 + 1)
        finally:
            connection.close()
        if len(raw) > 4 * 1024 * 1024:
            raise RuntimeError(method + " response exceeded qualification bound")
        decoded = json.loads(raw)
        if decoded.get("error"):
            if allow_error:
                return {"__error__": decoded["error"]}
            raise RuntimeError(method + " failed: " + json.dumps(decoded["error"]))
        return decoded["result"]


class Node:
    def __init__(self, directory, daemon, env, flags):
        self.directory, self.daemon, self.env, self.flags = directory, daemon, env, flags
        self.process = None
        self.log_path = directory / "qualification.log"
        self.graceful = []

    def start(self, rpc_port, timeout):
        log = self.log_path.open("a")
        self.process = subprocess.Popen([str(self.daemon), *self.flags], env=self.env, stdout=log, stderr=subprocess.STDOUT)
        log.close()
        cookie = self.directory / "regtest" / ".cookie"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("btxd exited during startup (exit " + str(self.process.returncode) + ")")
            if cookie.exists():
                user, password = cookie.read_text().strip().split(":", 1)
                owner = Rpc(rpc_port, user, password)
                try:
                    owner("getblockchaininfo")
                    return owner
                except (OSError, RuntimeError, ValueError, http.client.HTTPException):
                    pass
            time.sleep(0.2)
        raise RuntimeError("btxd RPC startup timeout")

    def stop(self, owner):
        if self.process is None or self.process.poll() is not None:
            return False
        owner("stop")
        self.process.wait(timeout=60)
        ok = self.process.returncode == 0
        self.graceful.append(ok)
        return ok

    def cleanup(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)

    def workers(self):
        if self.process is None or self.process.poll() is not None:
            return []
        out = subprocess.run(["pgrep", "-P", str(self.process.pid), "-f", "btx-computed"], capture_output=True, text=True)
        return [int(pid) for pid in out.stdout.split()]


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def rpcauth(user, password):
    salt = secrets.token_hex(16)
    return f"{user}:{salt}$" + hmac.new(salt.encode(), password.encode(), "sha256").hexdigest()


def private_file(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True, help="installed btx-computed; not writable by group or others")
    parser.add_argument("--cryptocore-tool", type=Path, required=True)
    parser.add_argument("--computenet-tool", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--library-path", default="")
    parser.add_argument("--work-dir", type=Path,
                        help="existing private directory for the disposable vaults and datadir (default: the system "
                             "temporary directory)")
    parser.add_argument("--timeout", type=float, default=120, help="startup, qualification and job timeout in seconds (10..600)")
    args = parser.parse_args()
    if not 10 <= args.timeout <= 600:
        parser.error("--timeout must be between 10 and 600 seconds")
    work_dir = Path(os.path.normpath(args.work_dir)) if args.work_dir else Path(tempfile.gettempdir())
    if not work_dir.is_absolute():
        parser.error("--work-dir must be an absolute path")
    daemon = args.daemon.resolve(strict=True)
    worker = args.worker.resolve(strict=True)
    crypto_tool = args.cryptocore_tool.resolve(strict=True)
    computenet_tool = args.computenet_tool.resolve(strict=True)
    env = os.environ.copy()
    if args.library_path:
        env["LD_LIBRARY_PATH"] = args.library_path
    worker_sha256 = file_sha256(worker)
    receipt = {"suite": "native_btxd_hosted_purchase", "status": "FAIL", "cryptocore_mode": "PUBLIC_TEST",
               "daemon_sha256": file_sha256(daemon), "worker_sha256": worker_sha256,
               "cryptocore_tool_sha256": file_sha256(crypto_tool), "computenet_tool_sha256": file_sha256(computenet_tool),
               "qualifier_sha256": file_sha256(Path(__file__).resolve()), "physical_hosts": 1,
               "production_qualified": False, "funded_settlement": False, "hosted_work_exercised": False,
               "private_material_retained": False, "checks": []}

    def check(name, passed, detail=None):
        entry = {"name": name, "status": "PASS" if passed else "FAIL"}
        if detail is not None:
            entry["observed"] = detail
        receipt["checks"].append(entry)
        if not passed:
            raise RuntimeError(name)

    failed = None
    node = None
    with tempfile.TemporaryDirectory(prefix="btx-cn-hosted-", dir=work_dir) as temporary:
        root = Path(temporary)
        root.chmod(0o700)
        try:
            refused = untrusted_component(work_dir)
            if refused is not None:
                raise RuntimeError(str(refused) + " is a link, not owned by root or this user, or writable by group or "
                                   "others; CryptoCore refuses vault paths below it. Pass --work-dir, or set TMPDIR, "
                                   "to a private directory")
            if os.stat(worker).st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise RuntimeError(str(worker) + " is writable by group or others; the worker controller refuses it")
            provider = provision(root / "provider", crypto_tool, env)
            owner_identity = provision(root / "owner", crypto_tool, env)
            buyer = provision(root / "buyer", crypto_tool, env)
            outsider = provision(root / "outsider", crypto_tool, env)
            provider["manifest"]["computenet"]["owner_identity"] = owner_identity["identity"]
            for identity in (provider, owner_identity, buyer):
                private_json(identity["manifest_path"], identity["manifest"])
            check("four_independent_ephemeral_identities",
                  len({provider["identity"], owner_identity["identity"], buyer["identity"], outsider["identity"]}) == 4)
            buyer_password, outsider_password = secrets.token_hex(16), secrets.token_hex(16)
            buyer_cookie = root / "buyer.cookie"
            private_file(buyer_cookie, "buyer:" + buyer_password)
            rpc_port = free_port()
            datadir = root / "node"
            datadir.mkdir(mode=0o700)
            flags = ["-regtest=1", "-server=1", "-printtoconsole=1", "-listen=0", "-connect=0", "-dnsseed=0",
                     "-fixedseeds=0", "-dns=0", "-discover=0", "-listenonion=0", "-dbcache=32", "-rpcbind=127.0.0.1",
                     "-rpcallowip=127.0.0.1", f"-rpcport={rpc_port}", f"-datadir={datadir}", "-computenet=1",
                     "-computenethost=1", "-computenetowner=__cookie__",
                     f"-computenetmanifest={provider['manifest_path']}", f"-computenetworker={worker}",
                     f"-computenetworkersha256={worker_sha256}",
                     "-rpcauth=" + rpcauth("buyer", buyer_password), f"-computenetprincipal=buyer:{buyer['identity']}",
                     "-rpcauth=" + rpcauth("outsider", outsider_password),
                     f"-computenetprincipal=outsider:{outsider['identity']}"]
            node = Node(datadir, daemon, env, flags)
            owner = node.start(rpc_port, args.timeout)
            buyer_rpc, outsider_rpc = Rpc(rpc_port, "buyer", buyer_password), Rpc(rpc_port, "outsider", outsider_password)

            def wait(predicate, seconds):
                deadline = time.monotonic() + seconds
                while time.monotonic() < deadline:
                    value = predicate()
                    if value:
                        return value
                    time.sleep(0.2)
                return None

            # The governor refuses hosted work until it has a sample.
            check("resource_governor_sample",
                  wait(lambda: owner("getresourcegovernorinfo")["cpu"]["load"] >= 0, args.timeout) is not None)
            policy = {"hosting_enabled": True, "draining": False, "capacity_slots": 1, "per_requester_slots": 1,
                      "max_active_ms": LONG["max_ms"], "price_atoms_per_hour": PRICE_ATOMS_PER_HOUR,
                      "region": "LOCAL_QUALIFICATION"}
            check("buyer_cannot_set_policy", "__error__" in buyer_rpc("setcomputenetpolicy", policy, allow_error=True))
            owner("setcomputenetpolicy", policy)
            status = wait(lambda: (lambda s: s if s.get("isolation_qualified") and s.get("performance_qualified") else None)(
                owner("getcomputenetstatus", {})), args.timeout)
            check("worker_isolation_and_performance_qualified", status is not None)
            genesis = status["network_genesis"]
            receipt["network_genesis"] = genesis
            receipt["provider_identity"] = provider["identity"]
            offer = owner("publishcomputenetoffer", {})
            check("owner_publishes_signed_offer", isinstance(offer.get("record_id"), str))

            def buyer_cli(journal, *command, sign=True, ok=True):
                cmd = [sys.executable, "-I", str(BUYER_CLI), command[0]]
                if command[0] != "input-digest":
                    cmd += ["--endpoint", f"http://127.0.0.1:{rpc_port}", "--cookie", str(buyer_cookie), "--journal", str(journal)]
                if sign:
                    cmd += ["--tool", str(computenet_tool), "--manifest", str(buyer["manifest_path"]), "--regtest"]
                cmd += list(command[1:])
                process = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=args.timeout)
                if process.returncode != 0:
                    if ok:
                        raise RuntimeError("buyer " + command[0] + " refused: " + process.stderr.strip()[-300:])
                    return None
                return json.loads(process.stdout)

            def purchase(journal, terms, sequence):
                digest = buyer_cli(journal, "input-digest", "--seed", str(terms["seed"]), "--dimension", str(terms["dimension"]),
                                   "--iterations", str(terms["iterations"]), sign=False)["input_digest"]
                buyer_cli(journal, "quote", "--route", "local", "--network", genesis, "--provider", provider["identity"],
                          "--requester", buyer["identity"], "--offer", offer["record_id"], "--artifact", worker_sha256,
                          "--input-digest", digest, "--seed", str(terms["seed"]), "--dimension", str(terms["dimension"]),
                          "--iterations", str(terms["iterations"]), "--max-active-ms", str(terms["max_ms"]),
                          "--max-atoms", str(terms["max_ms"]))
                template = buyer_cli(journal, "mandate-request", sign=False)
                now = int(time.time() * 1000)
                fields = dict(template["fields"], revocation_epoch="0")
                request = {"genesis": template["genesis"], "kind": template["kind"], "recipient": template["recipient"],
                           "sequence": sequence, "created_ms": now, "expires_ms": now + 3_600_000, "fields": fields,
                           "regtest": True}
                signed = subprocess.run([str(computenet_tool), "sign", "--manifest", str(owner_identity["manifest_path"])],
                                        env=env, input=json.dumps(request), capture_output=True, text=True, timeout=60)
                if signed.returncode != 0:
                    raise RuntimeError("owner signing tool refused the mandate")
                mandate = journal.with_name(journal.stem + "-mandate.json")
                private_file(mandate, signed.stdout)
                buyer_cli(journal, "reserve", "--mandate", str(mandate))
                buyer_cli(journal, "job")
                check("ready_" + journal.stem, wait(lambda: buyer_cli(journal, "ready", sign=False, ok=False), args.timeout) is not None)
                buyer_cli(journal, "start")
                data = json.loads(journal.read_text())
                return data["operation_ids"]["lease_id"], data

            # Purchase A: one short job to completion.
            journal_a = root / "purchase-a.json"
            lease_a, _ = purchase(journal_a, SHORT, 1)
            result = wait(lambda: buyer_cli(journal_a, "result", sign=False, ok=False), args.timeout)
            check("result_and_cumulative_usage", result is not None)
            receipt["hosted_work_exercised"] = True
            buyer_cli(journal_a, "accept", "--expect-output", result["output_hex"])
            lease = owner("getcomputenetlease", {"lease_id": lease_a})
            summary_a = {k: lease.get(k) for k in ("state", "active_ms", "charged_atoms", "physical_stop_confirmed")}
            check("lease_closed_with_physical_stop_and_bounded_time", lease.get("state") == "CLOSED" and
                  lease.get("physical_stop_confirmed") is True and 0 < int(lease.get("active_ms", 0)) <= SHORT["max_ms"], summary_a)
            settlement = owner("getcomputenetsettlementstatus", {"lease_id": lease_a})
            obligations = settlement.get("obligations", [])
            check("one_accrued_unsettled_obligation_no_payment", len(obligations) == 1 and
                  obligations[0].get("status") == "ACCRUED_UNSETTLED" and
                  obligations[0].get("amount_atoms") == result["cumulative_charge_atoms"] and
                  settlement.get("payment_confirmed") is False and settlement.get("automatic_spend_atoms") == "0",
                  {"status": settlement.get("status"), "obligations": len(obligations)})
            records = json.loads(journal_a.read_text())["records"]
            replay = buyer_rpc("startcomputenetjob", {"envelope_hex": records["start"]["envelope_hex"]}, allow_error=True)
            check("start_replay_is_duplicate", replay.get("duplicate") is True and
                  owner("getcomputenetlease", {"lease_id": lease_a}).get("active_ms") == lease.get("active_ms"))
            replay = buyer_rpc("importcomputenetrecord", {"envelope_hex": records["acceptance"]["envelope_hex"]}, allow_error=True)
            check("acceptance_replay_is_duplicate", replay.get("duplicate") is True and
                  len(owner("getcomputenetsettlementstatus", {"lease_id": lease_a}).get("obligations", [])) == 1)
            check("other_principal_cannot_read_lease",
                  "__error__" in outsider_rpc("getcomputenetlease", {"lease_id": lease_a}, allow_error=True))
            check("other_principal_cannot_list_receipts",
                  "__error__" in outsider_rpc("listcomputenetreceipts", {"lease_id": lease_a, "limit": 8}, allow_error=True))
            check("buyer_cannot_request_payout",
                  "__error__" in buyer_rpc("paycomputenetobligation", {"note_hex": "00"}, allow_error=True))

            # Clean restart: the lease, the obligation and hosting must come back.
            check("graceful_stop_before_restart", node.stop(owner))
            owner = node.start(rpc_port, args.timeout)
            restarted = owner("getcomputenetstatus", {})
            check("hosting_ready_after_clean_restart", restarted.get("status") == "READY" and restarted.get("failure") == "" and
                  restarted.get("hosting_enabled") is True,
                  {k: restarted.get(k) for k in ("status", "failure", "hosting_enabled", "isolation_qualified")})
            after = owner("getcomputenetlease", {"lease_id": lease_a})
            check("restart_keeps_lease_and_obligation", after.get("state") == "CLOSED" and
                  after.get("active_ms") == lease.get("active_ms") and
                  len(owner("getcomputenetsettlementstatus", {"lease_id": lease_a}).get("obligations", [])) == 1)
            buyer_rpc = Rpc(rpc_port, "buyer", buyer_password)
            replay = buyer_rpc("startcomputenetjob", {"envelope_hex": records["start"]["envelope_hex"]}, allow_error=True)
            check("start_replay_after_restart_is_duplicate", replay.get("duplicate") is True)

            # Purchase B: a long job cancelled by the buyer while it runs.
            journal_b = root / "purchase-b.json"
            lease_b, _ = purchase(journal_b, LONG, 2)
            running = wait(lambda: (lambda l: l if int(l.get("active_ms", 0)) > 0 else None)(
                owner("getcomputenetlease", {"lease_id": lease_b})), args.timeout)
            workers = node.workers()
            check("long_job_running_in_worker", running is not None and len(workers) >= 1)
            buyer_cli(journal_b, "cancel", "--reason", "QUALIFICATION_CANCEL")
            stopped = wait(lambda: (lambda l: l if l.get("physical_stop_confirmed") else None)(
                owner("getcomputenetlease", {"lease_id": lease_b})), args.timeout)
            summary_b = {k: (stopped or {}).get(k) for k in ("state", "active_ms", "charged_atoms", "physical_stop_confirmed")}
            check("cancel_stops_worker_physically", stopped is not None and stopped.get("state") == "CLOSED", summary_b)
            kinds = [row.get("kind") for row in owner("listcomputenetreceipts", {"lease_id": lease_b, "limit": 64})["records"]]
            check("cancelled_job_has_no_result", "result" not in kinds, kinds)
            check("cancelled_time_billed_at_quoted_rate", 0 < int(stopped["active_ms"]) < LONG["max_ms"] and
                  str(stopped["charged_atoms"]) == str(stopped["active_ms"]), summary_b)
            check("no_obligation_without_acceptance",
                  not owner("getcomputenetsettlementstatus", {"lease_id": lease_b}).get("obligations"))
            check("no_worker_process_remains", wait(lambda: not node.workers(), 10) is not None)
            final = owner("getcomputenetstatus", {})
            check("final_status_ready_no_auto_spend", final.get("status") == "READY" and final.get("active_slots") == 0 and
                  final.get("automatic_spend_atoms") == "0",
                  {k: final.get(k) for k in ("status", "leases", "active_slots", "outstanding_atoms", "automatic_spend_atoms")})
            receipt["leases"] = {"completed": summary_a, "cancelled": summary_b}
            check("graceful_shutdown", node.stop(owner))
            receipt["status"] = "PASS"
        except Exception as error:
            failed = error
            receipt["error"] = str(error)
        finally:
            if node is not None:
                node.cleanup()
                receipt["graceful_shutdown"] = bool(node.graceful) and all(node.graceful)
                if failed and node.log_path.exists():
                    receipt["native_log_tail"] = node.log_path.read_text(errors="replace")[-16000:]
    receipt["temporary_datadir_removed"] = not root.exists()
    save_receipt(args.receipt, receipt)
    print(json.dumps({"suite": receipt["suite"], "status": receipt["status"], "checks": len(receipt["checks"]),
                      "hosted_work_exercised": receipt["hosted_work_exercised"], "physical_hosts": 1,
                      "error": receipt.get("error", ""), "receipt": str(args.receipt)}))
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
