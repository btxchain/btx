#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A quote that a forwarding node could not deliver at once still arrives.

Five makers and a user connect to one hub. The user asks for a quote. All five
quotes reach the hub at the same time, more than the user accepts from one peer
in that moment, so some are dropped. Each maker repeats its quote until the user
acknowledges it, and the hub must forward the repeat.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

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


class SwapNetRelayRepeatTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 7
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
        hub, user, *makers = self.nodes
        self.bitcoin = ThreadingHTTPServer(("127.0.0.1", 0), BitcoinStub)
        threading.Thread(target=self.bitcoin.serve_forever, daemon=True).start()
        for node in self.nodes:
            node.createwallet(wallet_name="w")
        self.generate(hub, 1, sync_fun=self.no_op)
        for i in range(1, self.num_nodes):
            self.connect_nodes(i, 0)
        self.sync_blocks()
        for i, node in enumerate(makers):
            self.make_maker(node, 100 + i)
        self.wait_until(lambda: hub.getswapbootstrapinfo()["admitted_peers"] == self.num_nodes - 1)
        self.log.info("Let the allowance of every connection fill up after the handshakes")
        time.sleep(20)

        self.log.info("The user receives the quote of every maker")
        request = user.requestswapquote({
            "sell_asset": self.btx_asset(user), "buy_asset": BTC, "sell_atoms": "1000000"})["request_id"]

        def amounts():
            return sorted(q["buy_atoms"] for q in user.getswapquotes({"request_id": request})["quotes"])

        expected = [str((100 + i) * 1000) for i in range(len(makers))]
        # A quote is valid for 60 seconds.
        end = time.time() + 45
        while amounts() != expected and time.time() < end:
            time.sleep(0.5)
        assert_equal(amounts(), expected)
        self.bitcoin.shutdown()


if __name__ == "__main__":
    SwapNetRelayRepeatTest(__file__).main()
