#!/usr/bin/env python3
# Copyright (c) 2020-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test -startupnotify."""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_equal,
)

NODE_DIR = "node0"
FILE_NAME = "test.txt"


class StartupNotifyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def run_test(self):
        tmpdir_file = self.nodes[0].datadir_path / FILE_NAME
        assert not tmpdir_file.exists()

        self.log.info("Test -startupnotify command is run when node starts")
        self.restart_node(0, extra_args=[f"-startupnotify=echo '{FILE_NAME}' >> {NODE_DIR}/{FILE_NAME}"])
        self.wait_until(lambda: tmpdir_file.exists())

        self.log.info("Test -startupnotify is executed once")

        def get_count():
            with open(tmpdir_file, "r", encoding="utf8") as f:
                file_content = f.read()
                return file_content.count(FILE_NAME)

        self.wait_until(lambda: get_count() > 0)
        assert_equal(get_count(), 1)

        self.log.info("Test node is fully started")
        assert_equal(self.nodes[0].getblockcount(), 200)

        self.test_rpc_ready_at_notify()
        self.test_failed_start_does_not_notify()

    def test_rpc_ready_at_notify(self):
        if not self.is_cli_available():
            self.log.info("Skipping the RPC warmup check: btx-cli is not available")
            return
        self.log.info("Test RPC is out of warmup when the -startupnotify command runs")
        node = self.nodes[0]
        out_file = node.datadir_path / "notify_out.txt"
        err_file = node.datadir_path / "notify_err.txt"
        # No -rpcwait: a call made while RPC is still in warmup fails with error -28.
        cli = f"{self.options.bitcoincli} -datadir={node.datadir_path} -conf={node.bitcoinconf} getblockcount"
        self.restart_node(0, extra_args=[f"-startupnotify={cli} > {out_file} 2> {err_file}"])

        def read(path):
            return path.read_text(encoding="utf8").strip() if path.exists() else ""

        self.wait_until(lambda: read(out_file) != "" or read(err_file) != "")
        assert_equal(read(err_file), "")
        assert_equal(read(out_file), "200")

    def test_failed_start_does_not_notify(self):
        self.log.info("Test -startupnotify does not run when a later startup step fails")
        node = self.nodes[0]
        failed_file = node.datadir_path / "notify_failed.txt"
        started_file = node.datadir_path / "notify_started.txt"
        self.stop_node(0)
        node.assert_start_raises_init_error(
            ["-swapnetmode=bogus", f"-startupnotify=echo failed > {failed_file}"],
            r"Error: SwapNet could not start \(unknown -swapnetmode\)",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        # A command started by the failed run has finished long before the next
        # start completes, so this start is the sync point for the check below.
        self.start_node(0, extra_args=[f"-startupnotify=echo started > {started_file}"])
        self.wait_until(lambda: started_file.exists())
        assert not failed_file.exists()


if __name__ == '__main__':
    StartupNotifyTest(__file__).main()
