#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test contrib/devtools/matmul_memory_bench.sh against the built btxd.

The script writes its own config file into a fresh datadir and starts btxd
with only -datadir. Run it for one block and check that the node read that
file (it ran on regtest) and that the script printed its CSV row.
"""

import os
from pathlib import Path
import signal
import subprocess

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, rpc_port

CSV_HEADER = "iter,height_before,height_after,rss_before_kb,rss_after_kb,diff_kb,threads_before,threads_after,elapsed_s"


class MatMulMemoryBenchTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        self.skip_if_no_cli()

    def setup_network(self):
        pass

    def run_test(self):
        script = Path(self.config["environment"]["SRCDIR"]) / "contrib" / "devtools" / "matmul_memory_bench.sh"
        datadir = Path(self.options.tmpdir) / "membench"
        pid_file = datadir / "regtest" / "btxd.pid"
        env = dict(os.environ,
                   BIN_DIR=os.path.join(self.config["environment"]["BUILDDIR"], "bin"),
                   DATADIR=str(datadir),
                   RPCPORT=str(rpc_port(0)),
                   P2PPORT=str(p2p_port(0)),
                   MODE="descriptor",
                   DISABLE_WALLET="1",
                   ITERATIONS="1",
                   BLOCKS_PER_ITER="1",
                   BACKEND="",
                   FIXED_CYCLE="0",
                   DAEMONIZE="1")

        self.log.info("Run the bench script for one block")
        result = None
        try:
            result = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, encoding="utf8",
                                    timeout=300 * self.options.timeout_factor)
        finally:
            # The script asks the node to stop over RPC and does not wait for
            # it to exit. Stop a node that a failed run left behind.
            if pid_file.exists():
                if result is None or result.returncode != 0:
                    os.kill(int(pid_file.read_text(encoding="utf8")), signal.SIGTERM)
                self.wait_until(lambda: not pid_file.exists())
        if result.returncode != 0:
            raise AssertionError(f"matmul_memory_bench.sh exited with {result.returncode}:\n{result.stderr}")

        self.log.info("Check the node read the script's config file and ran on regtest")
        assert (datadir / "btx.conf").is_file()
        assert not (datadir / "bitcoin.conf").exists()
        assert (datadir / "regtest" / "blocks").is_dir()

        self.log.info("Check the script mined one block and printed its CSV row")
        lines = result.stdout.splitlines()
        row = lines[lines.index(CSV_HEADER) + 1]
        assert_equal(row.split(",")[:3], ["1", "0", "1"])
        assert_equal((datadir / "rss.csv").read_text(encoding="utf8").splitlines(), [row])
        assert_equal(lines[-1], f"results_dir={datadir}")


if __name__ == "__main__":
    MatMulMemoryBenchTest(__file__).main()
