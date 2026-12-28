#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The ModelNet allowlist decides which peer may download a hosted model.

setmodelnetallowlist stores the list in btxd, and btx-modeld serves the pieces.
A peer outside the list gets nothing, a peer whose address is bound to a listed
identity gets the model, and a change needs no restart. A commercial book that
cannot be read, or that is missing, refuses every download.
"""

import os

from feature_modelnet_release_search_sync import MATMUL_OFF, write_safetensors
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, p2p_port

LISTED = "ab" * 32
REFUSAL = "identity is outside the ModelNet allowlist"


class ModelnetAllowlistTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.rpc_timeout = 120
        self.model_ports = [p2p_port(self.num_nodes + 1), p2p_port(self.num_nodes + 2)]
        common = ["-modelnet=1", "-modellandiscovery=0", "-modelstorage=64MiB", "-swapnet=0",
                  "-computenetowner=__cookie__", *MATMUL_OFF]
        self.extra_args = [
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[0]}", "-modelhost=1"],
            [*common, f"-modelbind=127.0.0.1:{self.model_ports[1]}", "-modelfollowpeers=0"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        exeext = self.config["environment"].get("EXEEXT", "")
        builddir = self.config["environment"].get("BUILDDIR")
        if not builddir or not os.path.isfile(os.path.join(builddir, "bin", f"btx-modeld{exeext}")):
            if not os.environ.get("BTXMODELD"):
                raise SkipTest("btx-modeld not found")

    def setup_network(self):
        self.setup_nodes()

    def wait_for_helper(self, node):
        def ready():
            try:
                return bool(node.getmodelnetworkinfo().get("helper_ready"))
            except JSONRPCException:
                return False
        self.wait_until(ready, timeout=60)

    def host(self, tag):
        host = self.nodes[0]
        model_dir = os.path.join(host.datadir_path, f"model-{tag}")
        os.makedirs(model_dir)
        write_safetensors(os.path.join(model_dir, f"{tag}.safetensors"), tag)
        return host.hostmodel(model_dir)

    def download(self, model):
        """Run one download and return whether the peer holds the whole model.

        A refusal by the allowlist is final, so it ends the job at once.
        """
        peer = self.nodes[1]
        job = peer.getmodel(model["uri"], "FREE_ONLY")
        if job.get("job_id"):
            def finished():
                self.last_job = peer.getmodeljob(job["job_id"])["jobs"][0]
                return self.last_job["status"] not in ("queued", "running")
            self.wait_until(finished, timeout=60)
        held = [m for m in peer.listmodels()["models"] if m["model_id"] == model["model_id"]]
        return bool(held) and not held[0]["incomplete"]

    def run_test(self):
        host, peer = self.nodes
        for node in self.nodes:
            self.wait_for_helper(node)
        models = [self.host(f"allowlist{i}") for i in range(9)]
        assert_equal(peer.addmodelnode(f"127.0.0.1:{self.model_ports[0]}")["ok"], True)

        self.log.info("An empty list admits every peer")
        assert self.download(models[0])

        self.log.info("A peer outside the list gets nothing")
        host.setmodelnetallowlist({"identities": [LISTED]})
        assert not self.download(models[1])
        assert "HTTP 403" in str(self.last_job) and REFUSAL in str(self.last_job), self.last_job

        self.log.info("A peer whose address is bound to a listed identity is admitted")
        host.bindswapnetoperator({"operator_name": "127.0.0.1", "identity": LISTED})
        assert self.download(models[2])

        self.log.info("The list holds after a restart")
        host.setmodelnetallowlist({"identities": ["cd" * 32]})
        self.restart_node(0)
        self.wait_for_helper(host)
        assert not self.download(models[3])

        self.log.info("A book that cannot be read refuses every download")
        host.setmodelnetallowlist({"identities": []})
        self.stop_node(0)
        with open(host.chain_path / "commercial" / "book.txt", "ab") as book:
            book.write(b"damaged\n")
        self.start_node(0)
        self.wait_for_helper(host)
        assert not self.download(models[4])

        self.log.info("Moving the damaged book away does not admit everyone")
        book_path = host.chain_path / "commercial" / "book.txt"
        os.rename(book_path, host.chain_path / "commercial" / "book.damaged")
        assert not self.download(models[5])
        assert "HTTP 403" in str(self.last_job) and REFUSAL in str(self.last_job), self.last_job

        self.log.info("A restart writes a new book with an empty list")
        self.restart_node(0)
        self.wait_for_helper(host)
        assert self.download(models[6])

        self.log.info("Removing a book with a list does not admit everyone")
        host.setmodelnetallowlist({"identities": ["cd" * 32]})
        os.remove(book_path)
        assert not self.download(models[7])
        assert "HTTP 403" in str(self.last_job) and REFUSAL in str(self.last_job), self.last_job

        self.log.info("The next change writes the book again and applies at once")
        host.setmodelnetallowlist({"identities": []})
        assert self.download(models[7])

        self.log.info("A book removed before the helper first reads it does not admit everyone")
        host.setmodelnetallowlist({"identities": ["cd" * 32]})
        self.restart_node(0)
        self.wait_for_helper(host)
        os.remove(book_path)
        assert not self.download(models[8])
        assert "HTTP 403" in str(self.last_job) and REFUSAL in str(self.last_job), self.last_job


if __name__ == "__main__":
    ModelnetAllowlistTest(__file__).main()
