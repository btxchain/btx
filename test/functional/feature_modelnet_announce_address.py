#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A node that listens on all interfaces tells its model contacts how to reach it.

By default the helper listens on 0.0.0.0. It cannot name that address to a
contact, so it announces the public address of btxd (-externalip, or one that
-discover found) with its own port. A third node that knows only the contact
then learns the seeder and follows its models.
"""

from pathlib import Path

from test_framework.socks5 import Socks5Configuration, Socks5Server
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# Free ports next to the P2P ports of the nodes in this test.
SEEDER_PORT_NODE = 5
CONTACT_PORT_NODE = 6
PROXY_PORT_NODE = 7
# Reserved address. Only the proxy of this test answers for it.
PUBLIC_IP = "240.0.0.1"


class ModelNetAnnounceAddressTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True

    def setup_network(self):
        self.seeder_port = p2p_port(SEEDER_PORT_NODE)
        contact = f"127.0.0.1:{p2p_port(CONTACT_PORT_NODE)}"
        conf = Socks5Configuration()
        conf.addr = ("127.0.0.1", p2p_port(PROXY_PORT_NODE))
        conf.unauth = True
        conf.auth = True
        conf.destinations_factory = self.redirect
        self.asked = set()
        self.socks = Socks5Server(conf)
        self.socks.start()
        proxy = f"-proxy=127.0.0.1:{p2p_port(PROXY_PORT_NODE)}"
        common = ["-modellandiscovery=0", "-natpmp=0", "-disablewallet=1"]
        self.seeder_args = [*common, "-modelhost=1", f"-modelbind=0.0.0.0:{self.seeder_port}", f"-modelpeer={contact}", "-modelfollowpeers=0"]
        self.extra_args = [
            [*self.seeder_args, f"-externalip={PUBLIC_IP}"],
            [*common, proxy, f"-modelbind={contact}", "-modelfollowpeers=0"],
            [*common, proxy, "-modelbind=0", f"-modelpeer={contact}", "-modelfollowpeers=1"],
        ]
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        for node in self.nodes:
            self.wait_for_helper(node)

    def redirect(self, addr, port):
        self.asked.add((addr, port))
        if (addr, port) == (PUBLIC_IP, self.seeder_port):
            return {"actual_to_addr": "127.0.0.1", "actual_to_port": port}
        return None

    def wait_for_helper(self, node):
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def host(self, node, name):
        path = Path(self.options.tmpdir) / f"{name}.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[16],"data_offsets":[0,16]}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"-"))
        return node.hostmodel(str(path))["model_id"]

    def complete(self, node):
        return {m["model_id"] for m in node.listmodels()["models"] if m.get("complete")}

    def run_test(self):
        seeder, contact, third = self.nodes

        self.log.info("A third node learns the seeder from the contact and follows its model")
        model_id = self.host(seeder, "first")
        self.wait_until(lambda: contact.getmodelnetworkinfo()["providers_known"] == 1, timeout=60)
        self.wait_until(lambda: self.complete(third) == {model_id}, timeout=90)
        assert_equal(self.complete(contact), set())
        assert_equal(self.asked, {(PUBLIC_IP, self.seeder_port)})

        self.log.info("The seeder does not store its own address when the contact sends it back")
        assert_equal(seeder.getmodelnetworkinfo()["providers_known"], 0)

        self.log.info("Without a public address there is nothing to announce")
        self.stop_nodes()
        self.start_node(0, self.seeder_args + ["-discover=0"])
        self.start_node(1)
        for node in self.nodes[:2]:
            self.wait_for_helper(node)
        received = contact.getmodelnetworkinfo()["pex_records_received"]
        self.wait_until(lambda: contact.getmodelnetworkinfo()["pex_records_received"] >= received + 2, timeout=60)
        assert_equal(contact.getmodelnetworkinfo()["providers_known"], 0)
        self.socks.stop()


if __name__ == "__main__":
    ModelNetAnnounceAddressTest(__file__).main()
