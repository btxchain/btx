#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""SwapNet runs only on connections that carry relay traffic.

Block-relay-only links carry no tx or addr relay, so that the link is harder
to infer (RejectIncomingTxs and SetupAddressRelay in src/net_processing.cpp).
SwapNet frames follow the same rule and also stay off short-lived addr-fetch
links:

- An outbound full-relay peer and an inbound peer get swhello "2:<genesis>".
- A block-relay-only or addr-fetch peer gets no SwapNet frame, also after the
  5 s hello retry has run.
- A SwapNet frame from such a peer is dropped without penalty: the peer is not
  admitted, gets no reply and stays connected.
"""

from test_framework.messages import msg_swapnet, msg_swhello
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SWAPNET_COMMANDS = {cls.msgtype.decode() for cls in msg_swapnet.__subclasses__()}


def swapnet_frames(peer):
    """Return the SwapNet message types this peer received, with counts."""
    with p2p_lock:
        return {msgtype: n for msgtype, n in peer.message_count.items() if msgtype in SWAPNET_COMMANDS and n}


class SwapNetConnectionTypesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelbind=off", "-swapnet=1"]]

    def admitted(self):
        return self.nodes[0].getswapbootstrapinfo()["admitted_peers"]

    def run_test(self):
        node = self.nodes[0]
        hello = b"2:" + node.getblockhash(0).encode()
        assert "swhello" in SWAPNET_COMMANDS

        self.log.info("An outbound full-relay peer gets swhello and is admitted")
        full = node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=0, connection_type="outbound-full-relay")
        full.wait_until(lambda: "swhello" in full.last_message)
        assert_equal(full.last_message["swhello"].payload, hello)
        full.send_message(msg_swhello(hello))
        self.wait_until(lambda: self.admitted() == 1)

        self.log.info("Block-relay-only and addr-fetch peers send swhello")
        silent = {
            "block-relay-only": node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=1, connection_type="block-relay-only"),
            "addr-fetch": node.add_outbound_p2p_connection(P2PInterface(), p2p_idx=2, connection_type="addr-fetch"),
        }
        for peer in silent.values():
            peer.send_message(msg_swhello(hello))
            peer.sync_with_ping()

        self.log.info("An inbound peer gets swhello, and again after 5 s without a reply")
        # The second hello shows the retry has run since the peers above connected.
        late = node.add_p2p_connection(P2PInterface())
        late.wait_until(lambda: late.message_count["swhello"] >= 2)
        assert_equal(late.last_message["swhello"].payload, hello)

        self.log.info("Block-relay-only and addr-fetch peers got no SwapNet frame and were not admitted")
        for conn_type, peer in silent.items():
            peer.sync_with_ping()
            frames = swapnet_frames(peer)
            assert not frames, f"{conn_type} peer received SwapNet frames {frames}"
        assert_equal(self.admitted(), 1)

        self.log.info("They were not penalized and stay connected")
        for peer in silent.values():
            assert peer.is_connected
        assert_equal(sorted(p["connection_type"] for p in node.getpeerinfo()),
                     ["addr-fetch", "block-relay-only", "inbound", "outbound-full-relay"])


if __name__ == "__main__":
    SwapNetConnectionTypesTest(__file__).main()
