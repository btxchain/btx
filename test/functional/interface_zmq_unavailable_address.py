#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""One ZMQ address that cannot be used does not silence the others.

The address can be gone after a reboot, when btxd starts before a VPN or a
container network. This test needs no pyzmq.
"""

import socket

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

# 192.0.2.0/24 is reserved for documentation, so no interface has it.
UNAVAILABLE = "tcp://192.0.2.1:28333"


class ZMQUnavailableAddressTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_bitcoind_zmq()

    def active(self):
        return sorted((n["type"], n["address"]) for n in self.nodes[0].getzmqnotifications())

    def run_test(self):
        node = self.nodes[0]
        port = p2p_port(self.num_nodes + 3)
        good = f"tcp://127.0.0.1:{port}"
        warning = "Warning: -zmqpubhashtx: nothing is published on " + UNAVAILABLE + ": Failed to bind address: "

        self.log.info("The other notifications stay on, and a warning names the one that is off")
        # pubhashtx is set up after pubhashblock and before pubsequence.
        with node.assert_debug_log([f"-zmqpubhashtx: nothing is published on {UNAVAILABLE}"]):
            self.restart_node(0, [f"-zmqpubhashblock={good}", f"-zmqpubhashtx={UNAVAILABLE}", f"-zmqpubsequence={good}"])
        assert_equal(self.active(), [("pubhashblock", good), ("pubsequence", good)])
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            sock.settimeout(10)
            # ZMTP greeting: the publisher really listens.
            assert_equal(sock.recv(1), b"\xff")
        self.generate(node, 1)
        self.stop_and_check(warning)

        self.log.info("With no usable address btxd starts and warns")
        self.start_node(0, [f"-zmqpubhashtx={UNAVAILABLE}"])
        assert_equal(self.active(), [])
        self.stop_and_check(warning)

        self.log.info("Without a problem there is no warning")
        self.start_node(0, [f"-zmqpubhashblock={good}"])
        assert_equal(self.active(), [("pubhashblock", good)])
        self.stop_node(0)

    def stop_and_check(self, warning):
        node = self.nodes[0]
        node.stderr.seek(0)
        written = node.stderr.read().decode("utf8").strip()
        assert written.startswith(warning) and "\n" not in written, written
        self.stop_node(0, expected_stderr=written)


if __name__ == '__main__':
    ZMQUnavailableAddressTest(__file__).main()
