#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Run the commands of doc/offline-signing-tutorial.md on two nodes that never connect."""

from decimal import Decimal
from pathlib import Path
import re
import shlex
import shutil
import subprocess

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal


class DocOfflineSigningTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [[], ["-connect=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_cli()
        if shutil.which("jq") is None or shutil.which("bash") is None:
            raise SkipTest("jq or bash not found")

    def setup_network(self):
        self.setup_nodes()  # not connected: the offline host has no block chain

    def commands(self):
        """(host, command) for every prompt in the sh blocks, continuation lines included."""
        text = (Path(self.config["environment"]["SRCDIR"]) / "doc/offline-signing-tutorial.md").read_text(encoding="utf-8")
        for block in re.findall(r"```sh\n(.*?)```", text, re.DOTALL):
            for found in re.finditer(r"^ *\[(online|offline)\]\$ ((?:.*\\\n)*.*)$", block, re.MULTILINE):
                yield found.groups()

    def run_test(self):
        online, offline = self.nodes
        online.createwallet("miner")
        miner = online.get_wallet_rpc("miner")
        mining_address = miner.getnewaddress()
        self.generatetoaddress(online, 101, mining_address, sync_fun=self.no_op)
        destination = miner.getnewaddress()
        client = str(self.options.bitcoincli)
        files = Path(self.options.tmpdir) / "files"
        files.mkdir()

        ran = []
        for host, command in self.commands():
            node = {"online": online, "offline": offline}[host]
            cli = " ".join(map(shlex.quote, [client, f"-datadir={node.datadir_path}", f"-conf={node.datadir_path / 'bitcoin.conf'}"]))
            command = command.replace("./build/bin/btx-cli -signet", cli).replace("/path/to", str(files))
            command = command.replace("tbtx1zdestination", destination)
            result = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=300)
            assert_equal((command, result.returncode, result.stderr), (command, 0, ""))
            ran.append(command)
            if "importdescriptors" in command:
                assert '"success": false' not in result.stdout, result.stdout
            if command.startswith("sed "):
                miner.sendtoaddress(result.stdout.strip(), Decimal("0.01"))
                self.generatetoaddress(online, 1, mining_address, sync_fun=self.no_op)
            if "sendrawtransaction" in command:
                self.generatetoaddress(online, 1, mining_address, sync_fun=self.no_op)

        assert any("sendrawtransaction" in command for command in ran)
        assert_equal(offline.getblockcount(), 0)
        assert_equal(miner.getreceivedbyaddress(destination), Decimal("0.005"))
        # The change came back to the watch-only wallet, which holds no private keys.
        watch = online.get_wallet_rpc("watch_only_wallet")
        assert_equal(watch.getwalletinfo()["private_keys_enabled"], False)
        assert 0 < watch.getbalances()["mine"]["trusted"] < Decimal("0.005")


if __name__ == "__main__":
    DocOfflineSigningTest(__file__).main()
