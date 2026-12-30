#!/usr/bin/env python3
# HTLC hardening review (second pass): F1 fix, activation of the 32-byte preimage rule.
# Local review only. Uses only coins and keys created on a private regtest chain.
"""SCRIPT_VERIFY_P2MR_HTLC_PREIMAGE32 is policy at once and consensus from its height.

Below -regtesthtlcpreimage32height a block may contain a legacy SHA-256 HTLC claim
with a 33-byte preimage (as v0.34.12 allows); from that height such a block is
rejected. The spend is non-standard throughout. A 32-byte claim is valid on both
sides of the height.

The claim witness is signed here. walletprocesspsbt will not sign a multi-leaf
input with no leaf selected, and it will not sign a legacy leaf whose preimage
is not 32 bytes. Consensus still accepts that 33-byte witness before the
activation height. The signature is the test-framework ML-DSA-44 signature
over the P2MR sighash, the same construction MiniWallet uses.
"""

import hashlib
from decimal import Decimal

import test_framework.util as tf_util
from test_framework.crypto.mldsa import MLDSA44Key
from test_framework.key import TaggedHash
from test_framework.messages import COIN, CTxInWitness, CTxOut
from test_framework.psbt import PSBT
from test_framework.script import (
    CScript,
    OP_CHECKSIG_MLDSA,
    OP_EQUALVERIFY,
    OP_SHA256,
    P2MR_LEAF_VERSION,
    P2MRSignatureHash,
    SIGHASH_DEFAULT,
    p2mr_leaf_hash,
)
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.bridge_utils import create_bridge_wallet, find_output, mine_block

tf_util.PORT_RANGE = 20

FEE = 1000
ACTIVATION = 130


def sha256(b):
    return hashlib.sha256(b).digest()


def branch(a, b):
    lo, hi = (a, b) if a < b else (b, a)
    return TaggedHash("P2MRBranch", lo + hi)


class HtlcPreimage32ActivationTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.bind_to_localhost_only = False
        self.extra_args = [["-listen=0", "-dnsseed=0", "-autoshieldcoinbase=0", "-modelbind=off", "-modelnet=0",
                            "-regtestmatmulbindingheight=2147483647",
                            "-regtestmatmulproductdigestheight=2147483647",
                            "-regtestmatmulv4height=2147483647",
                            "-regtestmatmulrequireproductpayload=0",
                            f"-regtesthtlcpreimage32height={ACTIVATION}"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def legacy_leaf(self, secret, pubkey):
        # OP_SHA256 <hash> OP_EQUALVERIFY <pubkey> OP_CHECKSIG_MLDSA.
        # No OP_SIZE. That is the legacy claim leaf the activation rule covers.
        return CScript([OP_SHA256, sha256(secret), OP_EQUALVERIFY, pubkey, OP_CHECKSIG_MLDSA])

    def sign_claim(self, leaf, addr, txid, secret, key):
        vout, value = find_output(self.node, txid, addr, self.sender)
        out_amt = value - Decimal(FEE) / Decimal(COIN)
        psbt = PSBT.from_base64(self.node.createpsbt(
            [{"txid": txid, "vout": vout}], [{self.dest_c: out_amt}], 0))
        tx = psbt.tx
        funded = self.node.decoderawtransaction(self.sender.gettransaction(txid)["hex"])
        spk = bytes.fromhex(funded["vout"][vout]["scriptPubKey"]["hex"])
        spent = [CTxOut(int(value * COIN), spk)]
        sighash = P2MRSignatureHash(tx, spent, SIGHASH_DEFAULT, 0, leaf_script=leaf)
        # SIGHASH_DEFAULT is the missing sighash byte, matching CreatePQSig.
        sig = key.sign(sighash)
        control = bytes([P2MR_LEAF_VERSION]) + p2mr_leaf_hash(self.refund_leaf)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, secret, bytes(leaf), control]
        return tx.serialize().hex()

    def try_block(self, tx_hex):
        """Return (accepted, error). Judged by the tip, and by generateblock's error."""
        h0, n0 = self.node.getbestblockhash(), self.node.getblockcount()
        err = None
        try:
            self.generateblock(self.node, self.mine_addr, [tx_hex], sync_fun=self.no_op)
        except Exception as e:  # noqa: BLE001
            err = str(e)
        accepted = self.node.getblockcount() == n0 + 1 and self.node.getbestblockhash() != h0
        return accepted, err

    def run_test(self):
        self.node = node = self.nodes[0]
        self.sender, self.mine_addr = create_bridge_wallet(self, node, wallet_name="act_sender", amount=Decimal("12"))
        sender = self.sender
        node.createwallet(wallet_name="act_claimer", descriptors=True)
        claimer = node.get_wallet_rpc("act_claimer")
        self.dest_c = claimer.getnewaddress(address_type="p2mr")
        self.claim_key = MLDSA44Key(bytes(range(32)))
        refund_key = MLDSA44Key(bytes(range(1, 33)))
        self.refund_leaf = bytes(CScript([refund_key.pubkey, OP_CHECKSIG_MLDSA]))
        assert node.getblockcount() < ACTIVATION - 10, node.getblockcount()

        def legacy_lock(secret, amount):
            leaf = self.legacy_leaf(secret, self.claim_key.pubkey)
            root = branch(p2mr_leaf_hash(leaf), p2mr_leaf_hash(self.refund_leaf))
            assert_equal(len(root), 32)
            addr = encode_segwit_address("btxrt", 2, root)
            txid = sender.sendtoaddress(addr, amount)
            return leaf, addr, txid

        sa, sb, sc = bytes([0xa1]) * 33, bytes([0xb2]) * 33, bytes([0xc3]) * 32
        la = legacy_lock(sa, Decimal("1"))
        lb = legacy_lock(sb, Decimal("1"))
        lc = legacy_lock(sc, Decimal("1"))
        mine_block(self, node, self.mine_addr)
        claim_a = self.sign_claim(*la, sa, self.claim_key)
        claim_b = self.sign_claim(*lb, sb, self.claim_key)
        claim_c = self.sign_claim(*lc, sc, self.claim_key)

        results = []
        r = node.testmempoolaccept([claim_a])[0]
        results.append(("A1 before activation: 33-byte legacy claim is non-standard", not r["allowed"], r.get("reject-reason")))
        height_a = node.getblockcount() + 1
        ok, err = self.try_block(claim_a)
        results.append((f"A2 before activation (block {height_a} < {ACTIVATION}): the block is valid, as in v0.34.12", ok, err or ""))

        mine_block(self, node, self.mine_addr, ACTIVATION - 1 - node.getblockcount())
        assert_equal(node.getblockcount(), ACTIVATION - 1)
        ok, err = self.try_block(claim_b)
        results.append((f"A3 at activation (block {ACTIVATION}): a block with a 33-byte legacy claim is rejected",
                        not ok and err is not None, (err or "accepted")[:110]))
        ok, err = self.try_block(claim_c)
        results.append((f"A4 at activation (block {ACTIVATION}): a 32-byte legacy claim is valid", ok, err or ""))

        for name, ok, detail in results:
            self.log.info(f"{'PASS' if ok else 'FAIL'} {name} :: {detail}")
        assert all(ok for _, ok, _ in results)


if __name__ == "__main__":
    HtlcPreimage32ActivationTest(__file__).main()
