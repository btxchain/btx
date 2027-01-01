#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A burst of SwapNet messages reaches the peer complete.

A node accepts a limited amount from each peer and drops what exceeds it. The
sending node must spread its messages so that none is dropped. Here a maker
publishes eight offers at once, and the user asks for a quote in between.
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


class SwapNetBurstTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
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
        maker, user = self.nodes
        self.bitcoin = ThreadingHTTPServer(("127.0.0.1", 0), BitcoinStub)
        threading.Thread(target=self.bitcoin.serve_forever, daemon=True).start()
        for node in self.nodes:
            node.createwallet(wallet_name="w")
        self.generate(maker, 1, sync_fun=self.no_op)
        self.connect_nodes(1, 0)
        self.sync_blocks()
        self.make_maker(maker, 100)
        maker.publishswapprovider()
        self.wait_until(lambda: user.listswapproviders()["providers"], timeout=40)
        # A node asks for the whole list again 60 and 120 seconds after its start,
        # and sometimes soon after it has connected. Publish in between, so that
        # only the burst itself can deliver the offers. By then the allowance is
        # full as well: it refills in 16 seconds.
        self.wait_until(lambda: user.uptime() >= 66, timeout=90)

        self.log.info("The maker publishes eight offers at once, the user asks for a quote")
        sell_asset = self.btx_asset(user)
        offers = {maker.publishswapoffer({
            "sell_asset": sell_asset, "buy_asset": BTC, "sizes": [str(1000000 + n)], "ttl": 300,
        })["offer"]["body"]["offer_id"] for n in range(8)}
        request = user.requestswapquote({
            "sell_asset": sell_asset, "buy_asset": BTC, "sell_atoms": "1000000"})["request_id"]

        def missing():
            return offers - {o["body"]["offer_id"] for o in user.listswappublicoffers()["offers"]}

        def quoted():
            return bool(user.getswapquotes({"request_id": request})["quotes"])

        deadline = time.time() + 45
        while time.time() < deadline and (missing() or not quoted()):
            time.sleep(1)
        self.log.info("Offers missing at the user: %d of 8. Quote received: %s", len(missing()), quoted())
        assert_equal(len(missing()), 0)
        assert quoted()
        self.bitcoin.shutdown()


if __name__ == "__main__":
    SwapNetBurstTest(__file__).main()
