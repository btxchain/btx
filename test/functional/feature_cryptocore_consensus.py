#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. MIT license.
"""Mixed baseline/candidate chain validation with real toy Profile-1 ExactReplay.

This test reuses the branch's strict activation fixture. It is a regtest
compatibility result, not historical mainnet replay or a GPU qualification.
"""
import hashlib
import json
from pathlib import Path
from feature_matmul_v47_epoch_a_activation import BTXMatMulV47EpochAActivation
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal


class CryptoCoreConsensus(BTXMatMulV47EpochAActivation):
    def add_options(self, parser):
        parser.add_argument("--baseline-bitcoind", required=True)
        parser.add_argument("--baseline-cli", required=True)
        parser.add_argument("--report")

    def set_test_params(self):
        super().set_test_params()
        self.extra_args = [list(args) + ["-modelnet=0", "-autoshieldcoinbase=0"] for args in self.extra_args]
        self.extra_args[0] += ["-swapnet=0"]
        self.extra_args[1] += ["-swapnet=1", "-swapnetprivaterequired=1",
                               "-swapnetprivateconfig=/nonexistent/cryptocore-consensus-test.json"]

    def setup_nodes(self):
        baseline, candidate = Path(self.options.baseline_bitcoind), Path(self.options.bitcoind)
        assert baseline.resolve() != candidate.resolve(), "two independently built executables required"
        self.add_nodes(2, self.extra_args,
                       binary=[str(baseline), str(candidate)],
                       binary_cli=[self.options.baseline_cli, self.options.bitcoincli])
        self.start_nodes()

    def equal_state(self):
        old, new = self.nodes
        a, b = old.getblockchaininfo(), new.getblockchaininfo()
        for key in ["chain", "blocks", "headers", "bestblockhash", "chainwork"]:
            assert_equal(a[key], b[key])
        left, right = old.gettxoutsetinfo(), new.gettxoutsetinfo()
        for key in ["height", "bestblock", "txouts", "total_amount"]:
            assert_equal(left[key], right[key])
        commitment = [key for key in ["hash_serialized_3", "muhash"] if key in left]
        assert commitment, "node must provide a UTXO commitment"
        for key in commitment:
            assert_equal(left[key], right[key])
        assert_equal(new.getswapnetworkinfo()["monetary_node_independent"], True)
        return {key: left[key] for key in ["height", "bestblock", "txouts", *commitment]}

    def run_test(self):
        # The inherited fixture mines the atomic Epoch-A boundary, requires
        # consensus mode, observes actual ExactReplay relay evidence and
        # rejects duplicate relay accounting across the mixed binaries.
        super().run_test()
        old, new = self.nodes
        states = [self.equal_state()]
        self.log.info("Mine on the candidate; the pristine baseline accepts its blocks")
        self.generate(new, 2)
        self.sync_all()
        states.append(self.equal_state())

        self.log.info("Compare malformed-block decisions without changing either chain")
        # Mutate the fixed native header in the exact native serialization;
        # avoid reconstructing versioned block payloads in a test codec.
        malformed = bytearray.fromhex(old.getblock(old.getbestblockhash(), 0))
        malformed[36] ^= 1  # nVersion(4), previous hash(32), Merkle root.
        def submit_result(node, encoded):
            try:
                return {"result": node.submitblock(encoded)}
            except JSONRPCException as error:
                return {"error_code": error.error["code"], "error": error.error["message"]}
        rejection = [submit_result(node, malformed.hex()) for node in self.nodes]
        assert_equal(rejection[0], rejection[1])
        assert_equal(rejection[0]["error_code"], -22)
        bad_target = bytearray.fromhex(old.getblock(old.getbestblockhash(), 0))
        bad_target[72:76] = bytes(4)
        invalid_target = [submit_result(node, bad_target.hex()) for node in self.nodes]
        assert_equal(invalid_target[0], invalid_target[1])
        assert invalid_target[0].get("result") not in {None, "duplicate", "duplicate-inconclusive"}
        assert_equal(self.equal_state(), states[-1])

        self.log.info("Compare reorganization, restart and full regtest block reindex")
        stale = old.getbestblockhash()
        old.invalidateblock(stale)
        parent = old.getblock(old.getbestblockhash())
        old.setmocktime(parent["time"] + 600)
        self.generate(old, 2, sync_fun=self.no_op)
        self.sync_all()
        old.setmocktime(0)
        states.append(self.equal_state())
        assert states[-1]["bestblock"] != stale
        for index in range(2):
            self.restart_node(index, extra_args=self.extra_args[index] + ["-reindex=1"])
        self.connect_nodes(0, 1)
        self.sync_all()
        assert_equal(self.equal_state(), states[-1])
        report = {
            "scope": "REGTEST_MIXED_VERSION_PROFILE1_TOY_EXACTREPLAY",
            "historical_mainnet_replay": False,
            "production_gpu_qualification": False,
            "consensus_mode": True,
            "baseline_sha256": hashlib.sha256(Path(self.options.baseline_bitcoind).read_bytes()).hexdigest(),
            "candidate_sha256": hashlib.sha256(Path(self.options.bitcoind).read_bytes()).hexdigest(),
            "equal_chain_and_utxo_states": states,
            "invalid_block_result": rejection[0],
            "invalid_difficulty_result": invalid_target[0],
            "reorganization_and_reindex_passed": True,
            "protected_service_outage_did_not_stop_validation": True,
        }
        if self.options.report:
            Path(self.options.report).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    CryptoCoreConsensus(__file__).main()
