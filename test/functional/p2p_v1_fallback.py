#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A v2 node falls back to v1 when the other side only speaks v1.

A node sends its version message to an inbound v1 peer at once. The connecting
v2 node can therefore receive it before the v1 side has closed the connection.
It must still try again with the v1 transport.
"""

import socket

from test_framework.messages import msg_version
from test_framework.p2p import MAGIC_BYTES, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

V1_PREFIX = MAGIC_BYTES["regtest"] + b"version\x00\x00\x00\x00\x00"


class V1FallbackTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-v2transport=1", "-modelnet=0"]]

    def read_first_bytes(self, conn):
        data = b""
        while len(data) < len(V1_PREFIX):
            part = conn.recv(len(V1_PREFIX) - len(data))
            assert part, "connection closed early"
            data += part
        return data

    def v1_version_message(self):
        peer = P2PInterface()
        peer.magic_bytes = MAGIC_BYTES["regtest"]
        version = msg_version()
        version.nVersion = 800002
        version.nServices = 1
        version.strSubVer = "/v1-only/"
        return peer.build_message(version)

    def run_test(self):
        node = self.nodes[0]
        early = self.v1_version_message()
        assert_equal(early[:len(V1_PREFIX)], V1_PREFIX)
        # The complete message, only its header, and one that arrives in two parts.
        for parts in ([early], [early[:24]], [early[:10], early[10:]]):
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(5)
                listener.settimeout(30)
                addr = "127.0.0.1:%d" % listener.getsockname()[1]
                self.log.info("Send a v1 version of %d bytes in %d part(s) to a v2 node", sum(map(len, parts)), len(parts))
                node.addnode(node=addr, command="onetry", v2transport=True)
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(30)
                    assert self.read_first_bytes(conn) != V1_PREFIX
                    for part in parts:
                        conn.sendall(part)
                        if part is not parts[-1]:
                            self.wait_until(lambda: any(p["addr"] == addr and p["bytesrecv"] == len(part) for p in node.getpeerinfo()))
                    self.log.info("It connects again with the v1 transport")
                    conn2, _ = listener.accept()
                    with conn2:
                        conn2.settimeout(30)
                        assert_equal(self.read_first_bytes(conn2), V1_PREFIX)
            self.wait_until(lambda: node.getpeerinfo() == [])


if __name__ == '__main__':
    V1FallbackTest(__file__).main()
