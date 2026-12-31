#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""setnetworkactive and -networkactive also switch the model network.

While the network is off, a node neither sends models to peers nor fetches
any. A download that waited goes on when the network is on again.
"""

import os
import signal
import time
from pathlib import Path

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

MODEL_BYTES = 1 << 20


class ModelNetNetworkActiveTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()

    def setup_network(self):
        address = f"127.0.0.1:{p2p_port(self.num_nodes + 1)}"
        common = ["-modellandiscovery=0", "-disablewallet=1", "-modelstorage=64MiB"]
        peer = [*common, "-modelbind=0", f"-modelpeer={address}"]
        self.add_nodes(self.num_nodes, [
            [*common, "-modelhost=1", f"-modelbind={address}"],
            [*peer, "-modelfollowpeers=0"],
            [*peer, "-modelfollowpeers=1", "-networkactive=0"],
        ])
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: self.ready(node), timeout=60)

    def ready(self, node):
        try:
            return node.getmodelnetworkinfo().get("helper_ready") is True
        except JSONRPCException:
            return False

    def host_model(self, number):
        path = Path(self.options.tmpdir) / f"{number}.safetensors"
        size = str(MODEL_BYTES).encode()
        header = b'{"t":{"dtype":"U8","shape":[' + size + b'],"data_offsets":[0,' + size + b']}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + bytes([number]) * MODEL_BYTES)
        return self.nodes[0].hostmodel(str(path))["model_id"]

    def held(self, node):
        return {m["model_id"] for m in node.listmodels()["models"] if m.get("complete")}

    def job(self, node, job_id):
        return node.getmodeljob(job_id)["jobs"][0]

    def download(self, node, model_id):
        return node.getmodel(model_id, "FREE_ONLY")["job_id"]

    def wait_done(self, node, job_id):
        self.wait_until(lambda: self.job(node, job_id)["status"] == "done", timeout=60)

    def waiting_download(self, node, model_id):
        """Start a download and check that it gets nothing. Return its id and error."""
        job_id = self.download(node, model_id)
        self.wait_until(lambda: self.job(node, job_id).get("last_err") or model_id in self.held(node), timeout=30)
        time.sleep(3)
        job = self.job(node, job_id)
        assert_equal((job["status"], job["bytes_committed"]), ("running", 0))
        assert model_id not in self.held(node)
        return job_id, job["last_err"]

    def switch(self, node, active):
        assert_equal(node.setnetworkactive(active), active)
        # btxd tells its helper within a fraction of a second.
        time.sleep(2)

    def run_test(self):
        host, user, offline = self.nodes
        models = [self.host_model(number) for number in range(4)]
        self.wait_done(user, self.download(user, models[0]))

        self.log.info("A node with the network off does not send models")
        self.switch(host, False)
        job_id, _ = self.waiting_download(user, models[1])
        self.switch(host, True)
        self.wait_done(user, job_id)

        self.log.info("A node with the network off does not fetch models")
        self.switch(user, False)
        job_id, error = self.waiting_download(user, models[2])
        assert "setnetworkactive" in error, error
        self.switch(user, True)
        self.wait_done(user, job_id)

        self.log.info("A node that started with -networkactive=0 has not followed its peer")
        assert_equal(offline.getnetworkinfo()["networkactive"], False)
        assert_equal(self.held(offline), set())
        self.switch(offline, True)
        self.wait_until(lambda: self.held(offline) == set(models), timeout=60)

        self.log.info("A helper that is started again still knows that the network is off")
        self.switch(user, False)
        pid = user.getmodelnetworkinfo()["owner_helper_pid"]
        os.kill(pid, signal.SIGKILL)
        self.wait_until(lambda: self.ready(user) and user.getmodelnetworkinfo()["owner_helper_pid"] != pid, timeout=60)
        _, error = self.waiting_download(user, models[3])
        assert "setnetworkactive" in error, error


if __name__ == "__main__":
    ModelNetNetworkActiveTest(__file__).main()
