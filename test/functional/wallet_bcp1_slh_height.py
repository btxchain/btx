#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""BCP/1 local completeness must not override height-dependent SLH validity.

Use the pinned C-002 wallet fixture to sign the *same* unsigned P2MR spend in
historical and FIPS-205 modes. Both are complete BCP/1 packages. The unchanged
node must admit only the mode for the next block, including across a rollback.
No approved-provider claim is made for these ordinary native wallet signatures.
"""

from decimal import Decimal
import json
from pathlib import Path

from test_framework.blocktools import REGTEST_GENERIC_P2P_MATMUL_ARGS
from test_framework.messages import tx_from_hex
from test_framework.script import CScript, OP_CHECKSIG_SLHDSA
from test_framework.util import assert_equal, assert_raises_rpc_error
from wallet_c002_slh_mempool_boundary import C002_HEIGHT, WalletC002SLHMempoolBoundaryTest


class WalletBCP1SLHHeightTest(WalletC002SLHMempoolBoundaryTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--report", help="Write nonsecret result evidence outside the disposable node datadir")

    def set_test_params(self):
        super().set_test_params()
        self.extra_args[0] += list(REGTEST_GENERIC_P2P_MATMUL_ARGS) + [
            "-autoshieldcoinbase=0", "-modelnet=0", "-swapnet=0",
        ]

    def _package_and_signature(self, node, wallet, signed_hex):
        decoded = node.decoderawtransaction(signed_hex)
        assert_equal(len(decoded["vin"]), 1)
        vin = decoded["vin"][0]
        signature, leaf, control = vin["txinwitness"]
        self._assert_slh_witness(node, signed_hex)
        instructions = list(CScript(bytes.fromhex(leaf)))
        assert_equal(len(instructions), 2)
        assert_equal(instructions[1], OP_CHECKSIG_SLHDSA)
        assert_equal(len(instructions[0]), 32)
        previous = node.gettxout(vin["txid"], vin["vout"])
        assert previous is not None
        package = {
            "format": "BTXPSBT", "version": 1, "network": "regtest",
            "sighash": "DEFAULT",
            "unsigned_tx": tx_from_hex(signed_hex).serialize_without_witness().hex(),
            "inputs": [{
                "txid": vin["txid"], "vout": vin["vout"],
                "amount_atoms": int(previous["value"] * Decimal(100_000_000)),
                "scriptPubKey": previous["scriptPubKey"]["hex"],
                "p2mr": {"leaf_script": leaf, "control_block": control,
                         "leaf_version": bytes.fromhex(control)[0]},
                "pubkey": instructions[0].hex(), "algo": "slh_dsa_128s",
            }],
        }
        prepared = wallet.prepareexternalsign(package)
        assert_equal(prepared["broadcast"], False)
        return prepared, signature

    def _complete(self, wallet, package, signature, expected_hex):
        result = wallet.finalizeexternalsign(package, [signature])
        assert_equal(result["complete"], True)
        assert_equal(result["broadcast"], False)
        assert_equal(result["in_process_sign"], False)
        assert_equal(result["hex"], expected_hex)
        return result

    def _admission(self, node, signed_hex, expected):
        result = node.testmempoolaccept([signed_hex])[0]
        assert_equal(result["allowed"], expected)
        if not expected:
            # A nonfinal transaction, missing prevout, or fee failure would not
            # establish that the height-selected signature verifier was used.
            reason = result.get("reject-reason", "")
            assert any(text in reason for text in (
                "Invalid SLH-DSA signature", "mandatory-script-verify-flag-failed",
                "mempool-script-verify-flag-failed",
            )), result
        return {key: result[key] for key in ("txid", "wtxid", "allowed", "reject-reason") if key in result}

    def run_test(self):
        node = self.nodes[0]
        for name in ("miner", "slh", "receiver"):
            node.createwallet(wallet_name=name, descriptors=True)
        miner, slh, receiver = (node.get_wallet_rpc(name) for name in ("miner", "slh", "receiver"))
        mine_address = miner.getnewaddress()
        self.generatetoaddress(node, C002_HEIGHT - 3, mine_address, sync_fun=self.no_op)
        _, addresses = self._import_slh_forced_descriptor(node, slh)
        funding = miner.send(outputs=[{addresses[0]: Decimal("1.0")}], options={"fee_rate": 1})
        self.generatetoaddress(node, 1, mine_address, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), C002_HEIGHT - 2)
        fund_hex = miner.gettransaction(funding["txid"])["hex"]
        vout = self._find_vout_for_address(node, fund_hex, addresses[0])
        unsigned = slh.walletcreatefundedpsbt(
            [{"txid": funding["txid"], "vout": vout}],
            [{receiver.getnewaddress(address_type="p2mr"): Decimal("0.40")}],
            0, {"add_inputs": False, "fee_rate": 1},
        )["psbt"]

        self.log.info("At tip H-2, historical SLH is BCP-complete and valid for the next block")
        legacy = slh.walletprocesspsbt(unsigned)
        assert_equal(legacy["complete"], True)
        package, legacy_signature = self._package_and_signature(node, slh, legacy["hex"])
        self._complete(slh, package, legacy_signature, legacy["hex"])
        legacy_before = self._admission(node, legacy["hex"], True)

        boundary = self.generateblock(node, mine_address, [], sync_fun=self.no_op)["hash"]
        assert_equal(node.getblockcount(), C002_HEIGHT - 1)
        self.log.info("At tip H-1, historical BCP remains complete but mempool rejects its signature mode")
        self._complete(slh, package, legacy_signature, legacy["hex"])
        legacy_after = self._admission(node, legacy["hex"], False)
        assert_equal(node.finalizepsbt(legacy["psbt"])["complete"], False)

        self.log.info("The identical unsigned spend is signed in FIPS-205 mode and accepted at H")
        current = slh.walletprocesspsbt(unsigned)
        assert_equal(current["complete"], True)
        current_package, current_signature = self._package_and_signature(node, slh, current["hex"])
        assert_equal(current_package["unsigned_tx"], package["unsigned_tx"])
        assert_equal(current_package["digests"], package["digests"])
        assert current_signature != legacy_signature
        self._complete(slh, package, current_signature, current["hex"])
        current_after = self._admission(node, current["hex"], True)
        assert_equal(node.getrawmempool(), [])

        self.log.info("Corrupt signatures in either mode remain incomplete")
        for signature in (legacy_signature, current_signature):
            corrupt = bytearray.fromhex(signature)
            corrupt[len(corrupt) // 2] ^= 1
            assert_raises_rpc_error(-8, "CORRUPT_SIGNATURE", slh.finalizeexternalsign, package, [corrupt.hex()])

        self.log.info("Rolling back to H-2 restores historical validation without changing BCP completeness")
        node.invalidateblock(boundary)
        assert_equal(node.getblockcount(), C002_HEIGHT - 2)
        self._complete(slh, package, legacy_signature, legacy["hex"])
        self._complete(slh, package, current_signature, current["hex"])
        legacy_rollback = self._admission(node, legacy["hex"], True)
        current_before = self._admission(node, current["hex"], False)
        node.reconsiderblock(boundary)
        assert_equal(node.getblockcount(), C002_HEIGHT - 1)
        self._admission(node, legacy["hex"], False)
        self._admission(node, current["hex"], True)

        # Only the isolated regtest harness explicitly broadcasts. BCP finalizing
        # above has performed no broadcast and never changed any signature bytes.
        confirmed_txid = node.sendrawtransaction(current["hex"])
        self.generatetoaddress(node, 1, mine_address, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), C002_HEIGHT)
        assert_equal(receiver.gettransaction(confirmed_txid)["confirmations"], 1)
        evidence = {
            "test": "wallet_bcp1_slh_height", "activation_height": C002_HEIGHT,
            "same_unsigned_transaction_and_digest": True,
            "bcp_preserved_both_signature_encodings": True,
            "bcp_did_not_broadcast": True, "corrupt_signature_variants_rejected": 2,
            "tip_108": {"legacy": legacy_before, "standardized": current_before},
            "tip_109": {"legacy": legacy_after, "standardized": current_after},
            "tip_108_after_rollback": {"legacy": legacy_rollback},
            "standardized_confirmed_at_height": C002_HEIGHT,
            "production_consensus_source_changed": False,
            "approved_signing_service_claimed": False,
        }
        report = (Path(self.options.report) if self.options.report else
                  Path(self.options.tmpdir) / "bcp1-slh-height-evidence.json")
        with report.open("x") as output:
            output.write(json.dumps(evidence, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    WalletBCP1SLHHeightTest(__file__).main()
