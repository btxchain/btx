#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Verify btx-cli forwards string/base64 PSBT and JSON packages to BCP/1 RPCs."""

from decimal import Decimal
import json
import subprocess

from test_framework.blocktools import REGTEST_GENERIC_P2P_MATMUL_ARGS
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, rpc_port


class WalletBCP1CliPackageTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [list(REGTEST_GENERIC_P2P_MATMUL_ARGS) + ["-autoshieldcoinbase=0", "-nomodelnet"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_cli(self, *args):
        node = self.nodes[0]
        cmd = [node.cli.binary, f"-datadir={node.datadir_path}", "-regtest", f"-rpcport={rpc_port(0)}", *args]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise AssertionError(f"btx-cli {args[0]} failed (rc={res.returncode}): {res.stderr.strip()}")
        return json.loads(res.stdout)

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("miner")
        miner = node.get_wallet_rpc("miner")
        node.createwallet("source")
        source = node.get_wallet_rpc("source")
        self.generatetoaddress(node, 110, miner.getnewaddress(), sync_fun=self.no_op)

        node.createwallet(wallet_name="venue", disable_private_keys=True, blank=True)
        venue = node.get_wallet_rpc("venue")
        entries = []
        deposits = []
        for index in range(3):
            pubkey = source.getaddressinfo(source.getnewaddress())["pubkey"]
            address = node.deriveaddresses(f"mr({pubkey})", None, {"require_checksum": False})[0]
            entries.append({"pubkey": pubkey, "index": index, "branch": 1 if index == 0 else 0})
            if index:
                deposits.append(address)
        venue.importdepositpool(entries)
        for address in deposits:
            miner.sendtoaddress(address, Decimal("2"))
        self.generatetoaddress(node, 1, miner.getnewaddress(), sync_fun=self.no_op)

        batch = venue.createexchangebatch([{"address": miner.getnewaddress(), "amount": Decimal("1.0")}], {"fee_rate": 25})
        psbt = batch["psbt"]
        expected_digests = [d["digest"] for d in batch["digests"]]

        # Base64 PSBT strings must reach PackageFromArg instead of failing JSON parsing in btx-cli.
        prep_cli = self.run_cli("-rpcwallet=venue", "prepareexternalsign", psbt)
        assert_equal([d["digest"] for d in prep_cli["digests"]], expected_digests)

        prep_named = self.run_cli("-rpcwallet=venue", "-named", "prepareexternalsign", f"package={psbt}")
        assert_equal([d["digest"] for d in prep_named["digests"]], expected_digests)

        dig_cli = self.run_cli("-rpcwallet=venue", "getsigningdigests", psbt)
        assert_equal([d["digest"] for d in dig_cli["digests"]], expected_digests)

        fin_cli = self.run_cli("-rpcwallet=venue", "finalizeexternalsign", psbt, "[]")
        assert_equal(fin_cli["complete"], False)
        assert_equal(fin_cli["broadcast"], False)

        # JSON object form continues to parse as an object.
        prep_obj = self.run_cli("-rpcwallet=venue", "prepareexternalsign", json.dumps(batch, default=float))
        assert_equal([d["digest"] for d in prep_obj["digests"]], expected_digests)


if __name__ == "__main__":
    WalletBCP1CliPackageTest(__file__).main()
