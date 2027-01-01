#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A maker reaches every node, also through a node with many connections.

A hub has eight peers before a maker and a user connect. The hub must pass the
record of the maker on to the user, and the quote request of the user on to the
maker.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time

from test_framework.messages import msg_swhello
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework

BTC_GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
BTC = f"btc:{BTC_GENESIS}:0:native"


class BitcoinStub(BaseHTTPRequestHandler):
    """Answers the few Bitcoin regtest RPCs a maker needs to quote. Moves nothing."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        now = int(time.time())
        result = {
            "getblockchaininfo": {"chain": "regtest", "blocks": 200, "headers": 200, "initialblockdownload": False},
            "getblockhash": BTC_GENESIS,
            "getblockcount": 200,
            "getbestblockhash": "11" * 32,
            "getblockheader": {"time": now - 60, "mediantime": now - 300},
            "listwallets": ["fund", "watch"],
            "getwalletinfo": {"descriptors": True, "private_keys_enabled": not self.path.endswith("/watch")},
            "listunspent": [{"amount": 5.0, "confirmations": 50, "spendable": True, "safe": True}],
        }[request["method"]]
        body = json.dumps({"id": request["id"], "result": result, "error": None}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SwapNetManyPeersTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-swapnet=1", "-modelbind=off"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()

    def btx_asset(self, node):
        return next(a["asset"] for a in node.listswapassets()["assets"] if a["asset"].startswith("btx:"))

    def make_maker(self, node, numerator):
        """The node buys BTX and pays `numerator` per mille in BTC."""
        node.setswapassetpolicy({"policy": {
            "asset": BTC, "rpc_url": f"http://127.0.0.1:{self.bitcoin.server_port}",
            "wallet": "fund", "watch_wallet": "watch"}})
        node.setswapmode({"mode": "maker"})
        expires = int(time.time()) + 3600
        mandate = node.createswapmandate({"mandate": {
            "principal": node.getswapauthinfo()["principal"], "asset": BTC,
            "max_total_atoms": "100000000", "max_trade_atoms": "10000000",
            "max_fee_atoms": "100000", "expires_at": expires, "nonce": "%064x" % (numerator + 1)}})
        node.setswapmarket({
            "market": {"sell_asset": self.btx_asset(node), "buy_asset": BTC,
                       "numerator": str(numerator), "denominator": "1000", "maker_fee_atoms": "0",
                       "max_receive_network_fee_atoms": "1000", "max_input_atoms": "100000000",
                       "expires_at": expires},
            "mandate_id": mandate["mandate_id"], "max_local_fee_atoms": "10000",
            "refund_fee_atoms": "5000", "claim_fee_atoms": "5000"})

    def run_test(self):
        hub, maker, user = self.nodes
        self.bitcoin = ThreadingHTTPServer(("127.0.0.1", 0), BitcoinStub)
        threading.Thread(target=self.bitcoin.serve_forever, daemon=True).start()
        for node in self.nodes:
            node.createwallet(wallet_name="w")
        self.generate(hub, 1, sync_fun=self.no_op)

        self.log.info("Eight peers connect to the hub first, then the maker and the user")
        genesis = hub.getblockhash(0).encode()
        for _ in range(8):
            peer = hub.add_p2p_connection(P2PInterface())
            peer.wait_until(lambda: "swhello" in peer.last_message)
            peer.send_message(msg_swhello(b"2:" + genesis))
        self.connect_nodes(1, 0)
        self.connect_nodes(2, 0)
        self.sync_blocks()
        self.wait_until(lambda: hub.getswapbootstrapinfo()["admitted_peers"] == 10)

        self.log.info("The user learns about a maker that starts later")
        self.make_maker(maker, 100)
        maker.publishswapprovider()
        identity = maker.getswapwalletinfo()["identity"]

        def knows(node):
            return identity in [p["body"]["identity"] for p in node.listswapproviders()["providers"]]

        self.wait_until(lambda: knows(hub), timeout=30)
        self.wait_until(lambda: knows(user), timeout=30)

        self.log.info("The maker receives the quote request of the user")
        requests = []

        def quoted():
            # A quote that is lost on its way back is not what is tested here,
            # so the user asks again when none has arrived.
            requests.append(user.requestswapquote({
                "sell_asset": self.btx_asset(user), "buy_asset": BTC, "sell_atoms": "1000000"})["request_id"])
            end = time.time() + 10
            while time.time() < end:
                if any(user.getswapquotes({"request_id": request})["quotes"] for request in requests):
                    return True
                time.sleep(0.5)
            return False

        self.wait_until(quoted, timeout=60)
        self.bitcoin.shutdown()


if __name__ == "__main__":
    SwapNetManyPeersTest(__file__).main()
