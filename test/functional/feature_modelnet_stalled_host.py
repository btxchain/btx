#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A download goes on from another contact when one stalls in the middle of it.

A host that falls asleep keeps the connection open and sends nothing. The
download waited ten minutes for it although another host had the model.
"""

import os
from pathlib import Path
import signal
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import p2p_port

SIZE = 40 << 20
LIMIT = 1500000
FIRST_MODEL_PORT_NODE = 5


class ModelNetStalledHostTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        contacts = [f"127.0.0.1:{p2p_port(FIRST_MODEL_PORT_NODE + i)}" for i in range(2)]
        common = ["-modellandiscovery=0", "-modelfollowpeers=0", "-disablewallet=1"]
        self.extra_args = [[*common, "-modelhost=1", f"-modelbind={contact}", f"-modeluploadlimit={LIMIT}"] for contact in contacts]
        self.extra_args.append([*common, "-modelbind=0", *(f"-modelpeer={contact}" for contact in contacts)])
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def run_test(self):
        first, second, user = self.nodes
        path = Path(self.options.tmpdir) / "model.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[%d],"data_offsets":[0,%d]}}' % (SIZE, SIZE)
        path.write_bytes(len(header).to_bytes(8, "little") + header + os.urandom(SIZE))
        model_id = first.hostmodel(str(path))["model_id"]
        second.hostmodel(str(path))

        self.log.info("The host that serves the download stops in the middle of it")
        job = user.getmodel(model_id, "FREE_ONLY")["job_id"]
        self.wait_until(lambda: user.getmodeljob(job)["jobs"][0]["bytes_committed"] > 0, timeout=60)
        asleep = first.getmodelnetworkinfo()["owner_helper_pid"]
        os.kill(asleep, signal.SIGSTOP)
        try:
            start = time.monotonic()
            self.wait_until(lambda: any(m["model_id"] == model_id and m.get("complete") for m in user.listmodels()["models"]), timeout=900)
            seconds = time.monotonic() - start
        finally:
            os.kill(asleep, signal.SIGCONT)
        self.log.info(f"The other host finished the download after {seconds:.0f} s")
        assert seconds < 300


if __name__ == "__main__":
    ModelNetStalledHostTest(__file__).main()
