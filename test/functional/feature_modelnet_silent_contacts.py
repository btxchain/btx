#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Contacts that do not answer do not hold up a download from one that does.

getmodel asked the contacts in the order of the list, and then all others again
for every file of the model. Each silent contact cost a handshake timeout.
"""

import socket
import time
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import p2p_port

# Free ports next to the P2P ports of the nodes in this test.
FIRST_MODEL_PORT_NODE = 5
SILENT = 2
FILES = 3


class ModelNetSilentContactsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        # The kernel accepts connections for these, and nobody ever answers.
        self.silent = []
        for i in range(SILENT):
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", p2p_port(FIRST_MODEL_PORT_NODE + i)))
            listener.listen(128)
            self.silent.append(listener)
        contacts = [f"127.0.0.1:{p2p_port(FIRST_MODEL_PORT_NODE + i)}" for i in range(SILENT + 1)]
        common = ["-modellandiscovery=0", "-modelfollowpeers=0", "-disablewallet=1"]
        self.extra_args = [
            [*common, "-modelhost=1", f"-modelbind={contacts[-1]}"],
            [*common, "-modelbind=0", *(f"-modelpeer={contact}" for contact in contacts)],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def run_test(self):
        host, user = self.nodes
        folder = Path(self.options.tmpdir) / "model"
        folder.mkdir()
        header = b'{"t":{"dtype":"U8","shape":[16],"data_offsets":[0,16]}}'
        for i in range(FILES):
            (folder / f"model-{i}.safetensors").write_bytes(len(header).to_bytes(8, "little") + header + f"{i}".encode().ljust(16, b"."))
        model_id = host.hostmodel(str(folder))["model_id"]

        self.log.info("Wait until the node has seen which contact offers the model")

        def offered():
            peers = user.getmodelnetworkinfo()["native_participation"]["peer_observations"]
            return any(model_id in peer["advertised_models"] for peer in peers)
        self.wait_until(offered, timeout=90)

        self.log.info("The download does not wait for the silent contacts")
        start = time.monotonic()
        user.getmodel(model_id, "FREE_ONLY")
        self.wait_until(lambda: any(m["model_id"] == model_id and m.get("complete") for m in user.listmodels()["models"]), timeout=300)
        seconds = time.monotonic() - start
        self.log.info(f"{FILES} small files took {seconds:.1f} s")
        assert seconds < 20


if __name__ == "__main__":
    ModelNetSilentContactsTest(__file__).main()
