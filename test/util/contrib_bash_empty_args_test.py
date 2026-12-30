#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Run operator scripts without their optional CLI arguments.

Bash before 4.4 treats "${empty[@]}" as an unbound variable under set -u, and
macOS ships /bin/bash 3.2. Each script runs against a stub CLI under every
distinct bash on this host: the one on PATH and /bin/bash.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
RECOVER = REPO_ROOT / "contrib" / "bridge" / "recover-pending-batch.sh"
MULTISIG = REPO_ROOT / "contrib" / "pq-multisig" / "local_pq_multisig_setup.sh"
MEASURE = REPO_ROOT / "contrib" / "matmul-v4" / "measure-hardware.sh"
MINING_LOOP = REPO_ROOT / "contrib" / "mining" / "live-mining-loop.sh"
TXID = "11" * 32

# Logs its argv as one JSON line and prints the reply for the first known
# RPC method in argv.
STUB_CLI = """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["STUB_LOG"], "a", encoding="utf8") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
replies = json.loads({replies!r})
for arg in sys.argv[1:]:
    if arg in replies:
        print(replies[arg])
        sys.exit(0)
sys.exit("stub: no reply for " + " ".join(sys.argv[1:]))
"""

# Logs its argv; "--build <dir>" leaves an rc harness that exits 0.
STUB_CMAKE = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ["STUB_LOG"], "a", encoding="utf8") as log:
    log.write(json.dumps(args) + "\\n")
if args[:1] == ["--build"]:
    harness = Path(args[1]) / "matmul-v4-rc-harness"
    harness.parent.mkdir(parents=True, exist_ok=True)
    harness.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf8")
    harness.chmod(0o755)
"""


def bash_interpreters() -> list[str]:
    found: dict[str, str] = {}
    for candidate in (shutil.which("bash"), "/bin/bash"):
        if candidate and os.access(candidate, os.X_OK):
            found.setdefault(os.path.realpath(candidate), candidate)
    return list(found.values())


class EmptyArgsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="contrib-empty-args-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.log = self.tmp / "calls.jsonl"
        self.bashes = bash_interpreters()
        self.assertTrue(self.bashes, "no bash found")

    def write_stub(self, path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf8")
        path.chmod(0o755)
        return path

    def write_cli(self, replies: dict[str, str]) -> Path:
        return self.write_stub(self.tmp / "stub-cli", STUB_CLI.format(replies=json.dumps(replies)))

    def take_calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        calls = [json.loads(line) for line in self.log.read_text(encoding="utf8").splitlines()]
        self.log.unlink()
        return calls

    def run_script(self, bash: str, args: list[str], env: dict[str, str],
                   unset: tuple[str, ...] = ()) -> tuple[subprocess.CompletedProcess, list[list[str]]]:
        full_env = {name: value for name, value in os.environ.items() if name not in unset}
        full_env.update(env, STUB_LOG=str(self.log))
        run = subprocess.run([bash, *args], env=full_env, capture_output=True, text=True, encoding="utf8", timeout=120)
        return run, self.take_calls()

    def test_bridge_recovery_without_rpc_args(self) -> None:
        cli = self.write_cli({
            "gettxout": '{"value": 1.0, "confirmations": 6, "scriptPubKey": {"address": "btx1qstub"}}',
            "bridge_importpending": '{"status": "imported"}',
            "bridge_listpending": "[]",
        })
        args = [str(RECOVER), "--cli", str(cli), "--wallet", "w", "--plan-hex", "00",
                "--funding-txid", TXID, "--vout", "0", "--amount", "1"]
        cases = (
            ([], []),
            (["--datadir", "/tmp/btx data", "--rpc-arg", "-regtest"], ["-datadir=/tmp/btx data", "-regtest"]),
        )
        for bash in self.bashes:
            for extra, prefix in cases:
                with self.subTest(bash=bash, extra=extra):
                    run, calls = self.run_script(bash, args + extra, {},
                                                 unset=("BTX_BRIDGE_RECOVER_CLI", "BTX_BRIDGE_RECOVER_DATADIR"))
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    self.assertEqual(len(calls), 3, calls)
                    self.assertEqual(calls[0], [*prefix, "gettxout", TXID, "0"])
                    self.assertEqual(calls[1][:-1], [*prefix, "-rpcwallet=w", "bridge_importpending", "00", TXID, "0", "1"])
                    self.assertEqual(calls[2], [*prefix, "-rpcwallet=w", "bridge_listpending"])

    @unittest.skipUnless(shutil.which("jq"), "local_pq_multisig_setup.sh needs jq")
    def test_pq_multisig_setup_without_cli_args(self) -> None:
        cli = self.write_cli({
            "getnewaddress": "btx1qsigner",
            "exportpqkey": '{"key": "00ab", "algorithm": "ml-dsa-44"}',
            "addpqmultisigaddress": '{"address": "btx1qsafe"}',
        })
        args = [str(MULTISIG), "--coordinator", "coord", "--threshold", "2", "signerA", "signerB"]
        for bash in self.bashes:
            for cli_args, prefix in (({}, []), ({"BTX_CLI_ARGS": "-regtest -rpcport=19332"}, ["-regtest", "-rpcport=19332"])):
                with self.subTest(bash=bash, cli_args=cli_args):
                    run, calls = self.run_script(bash, args, {"BTX_CLI": str(cli), **cli_args}, unset=("BTX_CLI_ARGS",))
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    self.assertEqual(len(calls), 5, calls)
                    self.assertEqual(calls[0], [*prefix, "-rpcwallet=signerA", "getnewaddress"])
                    self.assertEqual(calls[4][:len(prefix) + 3], [*prefix, "-rpcwallet=coord", "addpqmultisigaddress", "2"])

    def test_measure_hardware_cpu_without_backend_flags(self) -> None:
        tools = self.tmp / "tools"
        self.write_stub(tools / "cmake", STUB_CMAKE)
        for n, bash in enumerate(self.bashes):
            with self.subTest(bash=bash):
                build = self.tmp / f"build-{n}"
                env = {"PATH": str(tools) + os.pathsep + os.environ["PATH"], "BUILD_DIR": str(build)}
                run, calls = self.run_script(bash, [str(MEASURE), "cpu", "rc", "--toy"], env)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(len(calls), 2, calls)
                self.assertEqual(calls[0][0], "-S")
                self.assertEqual(calls[0][2:], ["-B", str(build), "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_GUI=OFF",
                                                "-DENABLE_WALLET=ON", "-DWITH_SQLITE=ON", "-DBUILD_TESTS=OFF",
                                                "-DBUILD_UTIL=ON"])
                self.assertEqual(calls[1][:2], ["--build", str(build)])

    @unittest.skipUnless(shutil.which("jq"), "live-mining-loop.sh needs jq")
    def test_mining_loop_survives_its_last_peer_being_disabled(self) -> None:
        peer = "stale.example:19335"
        cli = self.write_cli({
            "getmininginfo": json.dumps({"chain_guard": {
                "healthy": False, "should_pause_mining": False,
                "reason": "insufficient_peer_consensus", "recommended_action": "add_outbound_peers"}}),
            "getpeerinfo": json.dumps([{"addr": peer, "inbound": False, "connection_type": "manual",
                                        "synced_headers": -1, "synced_blocks": -1}]),
            "disconnectnode": "null",
            "setnetworkactive": "true",
            "addnode": "null",
            "generatetoaddress": '["block"]',
        })
        env = {"BTX_MINING_HOST_OS_FOR_TEST": "Linux", "BTX_MINING_HOST_ARCH_FOR_TEST": "x86_64",
               "BTX_MINING_MAX_LOOPS": "3", "BTX_MINING_PEER_REMEDIATION_THRESHOLD": "1",
               "BTX_MINING_PEER_REMEDIATION_COOLDOWN_SECS": "0"}
        unset = tuple(name for name in os.environ if name.startswith("BTX_"))
        for n, bash in enumerate(self.bashes):
            with self.subTest(bash=bash):
                results = self.tmp / f"mining-{n}"
                run, calls = self.run_script(bash, [str(MINING_LOOP), f"--cli={cli}", f"--results-dir={results}",
                                                    f"--bootstrap-peers={peer}", "--address=payout", "--sleep=0"],
                                             env, unset=unset)
                health = (results / "live-mining-health.log").read_text(encoding="utf8")
                self.assertIn(f"peer-mesh-auto-disabled node={peer}", health)
                self.assertIn("max-loops-reached loops=3", health, run.stderr)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(sum("generatetoaddress" in call for call in calls), 3, calls)


if __name__ == "__main__":
    unittest.main()
