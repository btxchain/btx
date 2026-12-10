#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A failed walletpassphrase must not deadlock against walletlock or the relock timer.

walletpassphrase relocks the wallet when the unlock fails. That relock takes
m_relock_mutex, so it must not run while cs_wallet is already held, or it
inverts the order used by walletlock, walletpassphrasechange, rescans and the
timed relock callback (m_relock_mutex, then cs_wallet).
"""

import socket
import threading
import time

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_rpc_proxy

PASSPHRASE = "WalletPassphrase"
WRONG = "NotTheWalletPassphrase"
# authproxy reports an HTTP timeout as this JSON-RPC code.
RPC_TIMEOUT_CODE = -344


def is_timeout(exc):
    if isinstance(exc, JSONRPCException):
        return exc.error.get("code") == RPC_TIMEOUT_CODE
    return isinstance(exc, (socket.timeout, TimeoutError))


class WalletPassphraseLockOrderTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser)
        parser.add_argument("--case", default="all", choices=["all", "walletlock", "timer"])
        parser.add_argument("--rounds", type=int, default=10)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def scaled(self, seconds):
        return int(seconds * self.options.timeout_factor)

    def proxy(self, path="/wallet/enc", timeout=20):
        return get_rpc_proxy(self.nodes[0].url + path, 0, timeout=self.scaled(timeout))

    def call(self, name, results, *args):
        try:
            getattr(self.proxy(), name)(*args)
            results[name] = "ok"
        except (JSONRPCException, socket.timeout, TimeoutError) as e:
            if is_timeout(e):
                results[name] = "timeout"
            else:
                results[name] = "rpc_error %d" % e.error["code"]

    def wallet_responds(self):
        try:
            self.proxy(timeout=10).getwalletinfo()
            return True
        except (JSONRPCException, socket.timeout, TimeoutError) as e:
            if is_timeout(e):
                return False
            raise

    def fail_deadlock(self, what, wallet_answers):
        assert self.nodes[0].process.poll() is None, "btxd exited instead of hanging"
        node_responds = True
        try:
            self.proxy(path="", timeout=10).getblockcount()
        except (JSONRPCException, socket.timeout, TimeoutError) as e:
            if not is_timeout(e):
                raise
            node_responds = False
        self.log.error("DEADLOCK after %s; getwalletinfo %s, getblockcount %s", what,
                       "answers" if wallet_answers else "hangs",
                       "answers" if node_responds else "hangs too")
        try:
            self.nodes[0].kill_process()
        except AssertionError as e:
            # The helper may report its parent's exit on stderr.
            self.log.info("kill_process: %s", e)
        raise AssertionError("wallet deadlocked after %s (getblockcount %s)" %
                             (what, "answers" if node_responds else "hangs"))

    def wrong_duration(self):
        start = time.monotonic()
        try:
            self.proxy().walletpassphrase(WRONG, 1)
        except JSONRPCException as e:
            assert_equal(e.error["code"], -14)
        return time.monotonic() - start

    def run_walletlock_case(self, rounds):
        duration = self.wrong_duration()
        delay = max(duration / 3, 0.01)
        self.log.info("Failed unlock takes %.3f s; walletlock follows after %.3f s", duration, delay)
        for i in range(rounds):
            self.proxy().walletpassphrase(PASSPHRASE, 600)
            results = {}
            t1 = threading.Thread(target=self.call, args=("walletpassphrase", results, WRONG, 600))
            t2 = threading.Thread(target=self.call, args=("walletlock", results))
            t1.start()
            time.sleep(delay)
            t2.start()
            t1.join(self.scaled(25))
            t2.join(self.scaled(25))
            wallet_answers = self.wallet_responds()
            self.log.info("round %d: %s, getwalletinfo answers: %s", i, results, wallet_answers)
            if any(v.startswith("timeout") for v in results.values()) or not wallet_answers:
                self.fail_deadlock("walletpassphrase(wrong) racing walletlock, round %d" % i, wallet_answers)
            assert_equal(results.get("walletpassphrase"), "rpc_error -14")
            assert_equal(results.get("walletlock"), "ok")

    def run_timer_case(self, rounds):
        duration = self.wrong_duration()
        self.log.info("Failed unlock takes %.3f s; overlapping it with the 1 s relock timer", duration)
        for i in range(rounds):
            results = {}
            self.proxy().walletpassphrase(PASSPHRASE, 1)
            # Start the failing unlock so that the timer fires while it derives the key.
            time.sleep(max(1.0 - duration / 2, 0))
            self.call("walletpassphrase", results, WRONG, 600)
            time.sleep(0.2)
            wallet_answers = self.wallet_responds()
            self.log.info("round %d: %s, getwalletinfo answers: %s", i, results, wallet_answers)
            if results["walletpassphrase"].startswith("timeout") or not wallet_answers:
                self.fail_deadlock("walletpassphrase(wrong) racing the relock timer, round %d" % i, wallet_answers)
            assert_equal(results["walletpassphrase"], "rpc_error -14")

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="enc", passphrase=PASSPHRASE)
        if self.options.case in ("all", "walletlock"):
            self.log.info("Race a failed walletpassphrase against walletlock")
            self.run_walletlock_case(self.options.rounds)
        if self.options.case in ("all", "timer"):
            self.log.info("Race a failed walletpassphrase against the timed relock")
            self.run_timer_case(self.options.rounds)
        self.log.info("Wallet still answers after all rounds")
        assert self.wallet_responds()


if __name__ == "__main__":
    WalletPassphraseLockOrderTest(__file__).main()
