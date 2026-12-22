#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The helper RPC fan-out reaches a peer helper on regtest.

searchmodels, searchbounties, getmodelfeed and getreleasefeed with a network
scope query each peer's ext/search or ext/feed. The fan-out refused loopback
targets, so with every helper on 127.0.0.1 no test reached a peer's reply.
node0 hosts a model, opens a release campaign and publishes a bounty; node1 has
node0 as model peer and runs each fan-out, which must get node0's reply.
"""

import os

from feature_modelnet_bounty_lifecycle import MATMUL_OFF_ARGS, sample_terms
from feature_modelnet_release_search_sync import write_safetensors
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, p2p_port


class ModelnetPeerFanoutTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.supports_cli = False
        self.model_ports = [p2p_port(self.num_nodes + 1), p2p_port(self.num_nodes + 2)]
        common = ["-modelnet=1", "-modellandiscovery=0", "-modelstorage=64MiB", "-autoshieldcoinbase=0", *MATMUL_OFF_ARGS]
        self.extra_args = [
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[0]}", "-modelhost=1"],
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[1]}",
             f"-modelpeer=127.0.0.1:{self.model_ports[0]}"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        self.skip_if_no_wallet()
        exeext = self.config["environment"].get("EXEEXT", "")
        builddir = self.config["environment"].get("BUILDDIR")
        if not builddir or not os.path.isfile(os.path.join(builddir, "bin", f"btx-modeld{exeext}")):
            if not os.environ.get("BTXMODELD"):
                raise SkipTest("btx-modeld not found")

    def setup_network(self):
        self.setup_nodes()

    def helper_ready(self, node):
        try:
            return bool(node.getmodelnetworkinfo().get("helper_ready"))
        except JSONRPCException:
            return False

    def host(self, node, tag):
        model_dir = os.path.join(node.datadir_path, f"model-{tag}")
        os.makedirs(model_dir, exist_ok=True)
        write_safetensors(os.path.join(model_dir, f"{tag}.safetensors"), tag)
        return node.hostmodel(model_dir)

    def reply_count(self, out, method):
        coverage = out.get("coverage") if isinstance(out.get("coverage"), dict) else out
        received = coverage.get("responses_received")
        self.log.info("%s: responses_received=%s timed_out=%s", method, received, coverage.get("timed_out"))
        assert received is not None and received >= 1, f"{method} got no peer reply: {coverage}"

    def run_test(self):
        publisher, searcher = self.nodes
        for node in self.nodes:
            self.wait_until(lambda: self.helper_ready(node), timeout=60)
        assert_equal(searcher.addmodelnode(f"127.0.0.1:{self.model_ports[0]}")["ok"], True)

        hosted = self.host(publisher, "fanoutmodel")
        release_model = self.host(publisher, "fanoutrelease")
        publisher.createmodelrelease({
            "uri": release_model["uri"],
            "secret32_hex": "cd" * 32,
            "refund_height": 100000,
            "target_atoms": 5_000_000,
            "display_name": "fanout release",
            "short_description": "regtest",
        })
        wallet = publisher.get_wallet_rpc(self.default_wallet_name)
        council = [wallet.exportpqkey(wallet.getnewaddress())["pubkey"] for _ in range(2)]
        draft = publisher.createbountydraft({"terms": sample_terms(council, threshold=2)})
        bounty_id = publisher.publishbounty({"draft_id": draft["draft_id"]})["bounty_id"]

        self.log.info("searchmodels reaches the peer with every network scope")
        for scope in ("NETWORK", "PEERS", "ALL"):
            out = searcher.searchmodels({"text": "fanoutmodel", "scope": scope, "limit": 20})
            self.reply_count(out, f"searchmodels {scope}")
            assert hosted["model_id"] in [h.get("model_id") for h in out.get("results", [])]

        self.log.info("searchbounties takes the peer's published bounty")
        out = searcher.searchbounties({"text": "repository maintenance Japanese", "scope": "NETWORK", "limit": 20})
        self.reply_count(out, "searchbounties NETWORK")
        assert bounty_id in [h.get("bounty_id") for h in out.get("results", []) if isinstance(h, dict)]

        self.log.info("the feed RPCs reach the peer")
        self.reply_count(searcher.getmodelfeed({"scope": "NETWORK", "limit": 50}), "getmodelfeed NETWORK")
        self.reply_count(searcher.getreleasefeed({"scope": "NETWORK", "limit": 50}), "getreleasefeed NETWORK")

        for node in self.nodes:
            assert self.helper_ready(node)


if __name__ == '__main__':
    ModelnetPeerFanoutTest(__file__).main()
