"""Private consumer-v1 integration library, gated to regtest.

This is a wallet-side safety and recovery boundary, not a public RPC service.
The caller owns the signer, index transports and approval UI. No endpoint is
trusted merely because a response says it is independent or verified. This
module never fetches a URL, signs a monetary transaction or broadcasts one.
It persists exposure *before* passing a preimage to a local signing callback.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .assets import Asset, BTC_REGTEST_GENESIS
from .bitcoin import SECP_ORDER, Transaction, build_spend, compact, htlc_script, p2wsh, p2wsh_address, scriptnum
from .canonical import atoms, digest, dumps, exact_fields, hashlock, hex32, integer, loads
from .errors import SwapError, require
from .policy import ChainClock, Deadline, SafetyPolicy
from .terms import Agreement, LegTerms
from .vault import atomic_private_write

_MAGIC = b"BTX-CONSUMER-RECOVERY-1\x00"
BTX_CONSUMER_REGTEST_GENESIS = "521ad0951ed299e9c56aeb7db8188972772067560351b8e55adf71dbed532360"
_PURPOSES = frozenset({"preimage", "btc-claim", "btc-refund", "btx-claim-seed", "btx-refund-seed"})
_PHASES = frozenset({"PREPARED", "REVEALING", "CLAIM_SIGNED", "CLAIM_BROADCAST",
                     "CLAIM_CONFIRMED", "REFUND_SIGNED", "REFUNDED", "RECOVERY_REQUIRED"})
_TERMINAL = frozenset({"CLAIM_CONFIRMED", "REFUNDED"})
_MAX_PLAINTEXT = 65536
_MAX_CAPSULE = _MAX_PLAINTEXT + len(_MAGIC) + 28


def _hex(value, max_bytes=16384):
    require(type(value) is str and 0 < len(value) <= max_bytes * 2 and len(value) % 2 == 0
            and re.fullmatch("[0-9a-f]+", value) is not None,
            "CONSUMER_HEX", "Expected bounded lowercase hexadecimal bytes")
    return bytes.fromhex(value)


def _name(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value) is not None,
            "CONSUMER_ID", "Expected a bounded local identity")
    return value


def _destination(family, value):
    raw = _hex(value, 10000)
    valid = (len(raw) == 34 and raw[:2] == b"\x52\x20") if family == "btx" else (
        (len(raw) == 22 and raw[:2] == b"\x00\x14") or
        (len(raw) == 34 and raw[:2] in {b"\x00\x20", b"\x51\x20"}))
    require(valid, "CONSUMER_DESTINATION", "Consumer payout must be a supported native witness script")
    return value


def _origin(value):
    require(type(value) is str and len(value) <= 256, "CONSUMER_ORIGIN", "Invalid origin")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as e:
        raise SwapError("CONSUMER_ORIGIN", "Invalid origin") from e
    require(parsed.hostname is not None and parsed.username is None and parsed.password is None
            and not parsed.path and not parsed.query and not parsed.fragment,
            "CONSUMER_ORIGIN", "Use an exact origin without credentials, path, query or fragment")
    require(parsed.scheme == "https" or
            (parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "[::1]", "::1"}),
            "CONSUMER_ORIGIN", "HTTPS required except literal loopback in regtest")
    require(port is None or 1 <= port <= 65535, "CONSUMER_ORIGIN", "Invalid port")
    return value


@dataclass(frozen=True)
class ConsumerPolicy:
    """Owner-installed policy. Peer terms cannot lower its caps or trust rules."""
    btx_genesis: str
    btc_genesis: str = BTC_REGTEST_GENESIS
    network: str = "regtest"
    btx_confirmations: int = 20
    btc_confirmations: int = 6
    btx_claim_margin_blocks: int = 40
    btc_claim_margin_blocks: int = 12
    max_btx_atoms: str = "100000000"
    max_btc_atoms: str = "1000000"
    max_observation_age_seconds: int = 60
    max_tip_age_seconds: int = 7200
    max_maker_outage_seconds: int = 300
    max_active_per_maker: int = 2
    max_records: int = 64
    btx_fastest_block_seconds: int = 30
    btx_slowest_block_seconds: int = 180
    btc_fastest_block_seconds: int = 300
    btc_slowest_block_seconds: int = 900
    settlement_margin_seconds: int = 7200
    reveal_margin_seconds: int = 3600
    planning_headroom_seconds: int = 600

    def __post_init__(self):
        hex32(self.btx_genesis)
        hex32(self.btc_genesis)
        require(self.network == "regtest" and self.btc_genesis == BTC_REGTEST_GENESIS
                and self.btx_genesis == BTX_CONSUMER_REGTEST_GENESIS,
                "CONSUMER_RELEASE_GATED", "Consumer reference execution is regtest-only")
        for key, value in asdict(self).items():
            if key not in {"btx_genesis", "btc_genesis", "network", "max_btx_atoms", "max_btc_atoms"}:
                integer(value, lo=1, hi=1_000_000)
        require(self.max_records <= 1024 and self.max_active_per_maker <= self.max_records,
                "CONSUMER_CAP", "Invalid record or active-session cap")
        require(self.btx_fastest_block_seconds <= self.btx_slowest_block_seconds
                and self.btc_fastest_block_seconds <= self.btc_slowest_block_seconds,
                "CONSUMER_CLOCK", "Invalid planning interval")
        require(self.settlement_margin_seconds > self.max_maker_outage_seconds + self.planning_headroom_seconds,
                "CONSUMER_OUTAGE", "Settlement gap does not cover maker outage plus headroom")
        atoms(self.max_btx_atoms, positive=True)
        atoms(self.max_btc_atoms, positive=True)

    @property
    def id(self):
        return digest("BTX/SWAPNET/CONSUMER-POLICY/1", asdict(self))

    def asset(self, family):
        require(family in {"btc", "btx"}, "CONSUMER_PAIR", "Only native BTC/BTX in v1")
        return Asset(family, self.btc_genesis if family == "btc" else self.btx_genesis).id

    def depth(self, family):
        return self.btc_confirmations if family == "btc" else self.btx_confirmations

    def margin(self, family):
        return self.btc_claim_margin_blocks if family == "btc" else self.btx_claim_margin_blocks

    def safety(self):
        return SafetyPolicy(btx_confirmations=self.btx_confirmations, btc_confirmations=self.btc_confirmations,
                            settlement_margin_seconds=self.settlement_margin_seconds,
                            reveal_margin_seconds=self.reveal_margin_seconds,
                            max_observation_age_seconds=self.max_observation_age_seconds,
                            planning_headroom_seconds=self.planning_headroom_seconds)


def derive_material(consumer_root, policy, swap_index, nonce, purpose, *, counter=0):
    """Derive from a dedicated wallet-side subroot; never pass a native wallet seed.

    The public random nonce must be backed up. It prevents reuse after an index
    counter rollback. PQ outputs are seed material for a pinned qID signer, not
    a claim that its unpublished key-generation interface is implemented here.
    """
    require(type(consumer_root) is bytes and len(consumer_root) == 32,
            "CONSUMER_ROOT", "A dedicated 32-byte consumer subroot is required")
    integer(swap_index, hi=0x7fffffff)
    integer(counter, hi=255)
    hex32(nonce)
    require(purpose in _PURPOSES, "CONSUMER_DERIVATION", "Unknown derivation purpose")
    context = {"version": 1, "btx_genesis": policy.btx_genesis, "btc_genesis": policy.btc_genesis,
               "swap_index": swap_index, "nonce": nonce, "purpose": purpose, "counter": counter}
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=hashlib.sha256(b"BTX/SWAPNET/CONSUMER-DERIVE/1").digest(),
                info=dumps(context)).derive(consumer_root)


def derive_btc_key(consumer_root, policy, swap_index, nonce, role):
    require(role in {"claim", "refund"}, "CONSUMER_KEY_ROLE", "Invalid Bitcoin key role")
    for counter in range(256):
        scalar = int.from_bytes(derive_material(consumer_root, policy, swap_index, nonce,
                                               "btc-" + role, counter=counter), "big")
        if 0 < scalar < SECP_ORDER:
            return ec.derive_private_key(scalar, ec.SECP256K1())
    raise SwapError("CONSUMER_DERIVATION", "Scalar rejection limit reached")


def _tagged_hash(tag, value):
    tag_hash = hashlib.sha256(tag).digest()
    return hashlib.sha256(tag_hash + tag_hash + value).digest()


def btx_htlc(hash_hex, claim_key, refund_key, refund_height):
    """Exact ML-DSA-44 two-leaf P2MR template, independently derived locally."""
    hex32(hash_hex)
    integer(refund_height, lo=1, hi=499999999)
    claim, refund = _hex(claim_key, 1312), _hex(refund_key, 1312)
    require(len(claim) == len(refund) == 1312 and claim != refund,
            "BTX_PQ_KEY", "Distinct raw ML-DSA-44 keys required")
    # CScript minimal PUSHDATA2 for a 1312-byte ML-DSA public key, OP_CHECKSIG_MLDSA.
    claim_leaf = b"\x82\x01\x20\x88\xa8\x20" + bytes.fromhex(hash_hex) + b"\x88\x4d\x20\x05" + claim + b"\xbb"
    refund_leaf = scriptnum(refund_height) + b"\xb1\x75\x4d\x20\x05" + refund + b"\xbb"
    leaves = [_tagged_hash(b"P2MRLeaf", b"\xc2" + compact(len(leaf)) + leaf)
              for leaf in (claim_leaf, refund_leaf)]
    root = _tagged_hash(b"P2MRBranch", b"".join(sorted(leaves)))
    return {"script_pubkey": (b"\x52\x20" + root).hex(), "claim_leaf": claim_leaf.hex(),
            "refund_leaf": refund_leaf.hex(), "claim_control": (b"\xc2" + leaves[1]).hex(),
            "refund_control": (b"\xc2" + leaves[0]).hex()}


def derive_contract(leg):
    family = Asset.parse(leg.asset).family
    if family == "btx":
        return btx_htlc(leg.hashlock, leg.claim_key, leg.refund_key, leg.lock_value)
    require(family == "btc", "CONSUMER_PAIR", "Only BTC/BTX contracts in v1")
    script = htlc_script(leg.hashlock, _hex(leg.claim_key, 33), _hex(leg.refund_key, 33), leg.lock_value)
    return {"script_pubkey": p2wsh(script).hex(), "witness_script": script.hex(),
            "address": p2wsh_address(script, "bcrt")}


@dataclass(frozen=True)
class ConsumerTerms:
    agreement: Agreement
    origin: str
    policy_id: str
    swap_index: int
    issued_at: int
    expires_at: int

    def __post_init__(self):
        _origin(self.origin)
        hex32(self.policy_id)
        integer(self.swap_index, hi=0x7fffffff)
        integer(self.issued_at)
        integer(self.expires_at, lo=self.issued_at + 1, hi=self.issued_at + 120)

    @property
    def id(self):
        return digest("BTX/SWAPNET/CONSUMER-TERMS/1", asdict(self))

    @property
    def signing_message(self):
        return "BTX/SWAPNET/CONSUMER-TERMS/1:" + self.id

    @classmethod
    def parse(cls, body):
        exact_fields(body, cls.__dataclass_fields__)
        return cls(**{**body, "agreement": Agreement.parse(body["agreement"])})


def verify_terms(terms, signatures, *, policy, consumer_root, owner_identity, local_btx_public_key, local_payout_scripts,
                 expected_origin, expected_swap_index, expected_nonce, verify_identity, now, restoring=False):
    """Verify the new swap authority, not a qID login or maker-supplied transaction."""
    require(isinstance(terms, ConsumerTerms), "CONSUMER_TERMS", "Typed terms required")
    integer(now)
    a = terms.agreement
    require(terms.policy_id == policy.id and a.network == policy.btx_genesis,
            "CONSUMER_POLICY", "Terms are bound to another network or policy")
    require(terms.origin == _origin(expected_origin) and a.initiator == owner_identity,
            "CONSUMER_BINDING", "Wrong origin or taker identity")
    integer(expected_swap_index, hi=0x7fffffff)
    hex32(expected_nonce)
    require((terms.swap_index, a.nonce) == (expected_swap_index, expected_nonce),
            "CONSUMER_DERIVATION", "Maker substituted the locally reserved derivation context")
    require(restoring or terms.issued_at <= now < terms.expires_at,
            "CONSUMER_QUOTE_EXPIRED", "Firm terms have expired")
    exact_fields(signatures, {"initiator", "responder"})
    for role in ("initiator", "responder"):
        require(type(signatures[role]) is str and 0 < len(signatures[role]) <= 16384,
                "BAD_SIGNATURE", "Invalid signature encoding")
        require(verify_identity(getattr(a, role), signatures[role], terms.signing_message) is True,
                "BAD_SIGNATURE", "Consumer terms signature failed")
    require({a.long_leg.asset, a.short_leg.asset} == {policy.asset("btc"), policy.asset("btx")},
            "CONSUMER_PAIR", "Only configured native BTC/BTX pair is enabled")
    exact_fields(local_payout_scripts, {"btc", "btx"})
    secret = derive_material(consumer_root, policy, terms.swap_index, a.nonce, "preimage")
    require(a.long_leg.hashlock == a.short_leg.hashlock == hashlock(secret),
            "CONSUMER_SECRET", "Taker must generate the secret locally")
    for leg, role in ((a.long_leg, "refund"), (a.short_leg, "claim")):
        family = Asset.parse(leg.asset).family
        require(leg.lock_domain == "height", "CONSUMER_LOCK", "v1 requires height locks")
        maximum = policy.max_btc_atoms if family == "btc" else policy.max_btx_atoms
        require(atoms(leg.amount_atoms, positive=True) <= atoms(maximum),
                "CONSUMER_AMOUNT_CAP", "Amount exceeds the launch cap")
        require(atoms(leg.max_refund_fee_atoms) < atoms(leg.amount_atoms),
                "CONSUMER_FEE", "Refund fee consumes the lock")
        own_key = getattr(leg, role + "_key")
        if family == "btc":
            key = derive_btc_key(consumer_root, policy, terms.swap_index, a.nonce, role)
            expected_key = key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
        else:
            expected_key = local_btx_public_key
        require(own_key == expected_key, "CONSUMER_KEY_BINDING", "Terms substitute a wallet-owned key")
        own_payout = leg.refund_payout if role == "refund" else leg.payout
        require(_destination(family, own_payout) == _destination(family, local_payout_scripts[family]),
                "CONSUMER_DESTINATION", "Terms substitute a wallet-owned payout")
        require(derive_contract(leg)["script_pubkey"] == leg.lock_commitment,
                "CONSUMER_SCRIPT", "Funded script must be derived locally from all signed terms")
    return terms


@dataclass(frozen=True)
class IndexSource:
    """Installed locally. Operators and URLs never come from an index response."""
    source_id: str
    operator_id: str
    asset: str
    origin: str

    def __post_init__(self):
        _name(self.source_id)
        _name(self.operator_id)
        Asset.parse(self.asset)
        _origin(self.origin)


@dataclass(frozen=True)
class TipView:
    source_id: str
    asset: str
    tip_hash: str
    tip_height: int
    tip_mtp: int
    tip_time: int
    seen_at: int

    def __post_init__(self):
        _name(self.source_id)
        Asset.parse(self.asset)
        hex32(self.tip_hash)
        for value in (self.tip_height, self.tip_mtp, self.tip_time, self.seen_at):
            integer(value)


def verify_tip_quorum(asset, views, *, policy, sources, maker_operator, now):
    require(type(views) in (list, tuple) and 2 <= len(views) <= 8,
            "CONSUMER_QUORUM", "At least two independent chain tips are required")
    require(type(sources) in (list, tuple) and 2 <= len(sources) <= 8,
            "CONSUMER_SOURCES", "Configure two to eight sources per chain")
    configured = {source.source_id: source for source in sources}
    require(len(configured) == len(sources) and len({source.origin for source in sources}) == len(sources),
            "CONSUMER_SOURCES", "Duplicate source ID or origin")
    seen_ids, operators, fingerprints = set(), set(), set()
    require(asset == policy.asset(Asset.parse(asset).family), "CONSUMER_CHAIN", "Wrong chain")
    for view in views:
        require(isinstance(view, TipView) and view.source_id in configured,
                "CONSUMER_SOURCES", "Tip has no configured transport binding")
        source = configured[view.source_id]
        require(source.asset == view.asset == asset and source.operator_id != maker_operator
                and view.source_id not in seen_ids and source.operator_id not in operators,
                "CONSUMER_INDEPENDENCE", "Duplicate operator, maker source or wrong chain")
        seen_ids.add(view.source_id)
        operators.add(source.operator_id)
        require(0 <= now - view.seen_at <= policy.max_observation_age_seconds
                and 0 <= now - view.tip_time <= policy.max_tip_age_seconds and view.tip_mtp <= now,
                "CONSUMER_STALE_VIEW", "Index observation or tip is stale or future-dated")
        fingerprints.add((view.asset, view.tip_hash, view.tip_height, view.tip_mtp, view.tip_time))
    require(len(fingerprints) == 1, "CONSUMER_DISAGREEMENT", "Indexes disagree on the chain tip")
    return views[0]


@dataclass(frozen=True)
class LockView:
    source_id: str
    asset: str
    txid: str
    vout: int
    amount_atoms: str
    script_pubkey: str
    block_hash: str
    block_height: int
    tip_hash: str
    tip_height: int
    tip_mtp: int
    tip_time: int
    seen_at: int
    unspent: bool

    def __post_init__(self):
        _name(self.source_id)
        Asset.parse(self.asset)
        for h in (self.txid, self.block_hash, self.tip_hash):
            hex32(h)
        _hex(self.script_pubkey, 10000)
        atoms(self.amount_atoms, positive=True)
        integer(self.vout, hi=0xffffffff)
        for value in (self.block_height, self.tip_height, self.tip_mtp, self.tip_time, self.seen_at):
            integer(value)
        require(type(self.unspent) is bool, "CONSUMER_VIEW", "Unspent must be a boolean")
        require(0 < self.block_height <= self.tip_height, "CONSUMER_DEPTH", "Confirmed funding required")

    @property
    def confirmations(self):
        return self.tip_height - self.block_height + 1

    def fingerprint(self):
        data = asdict(self)
        del data["source_id"]
        del data["seen_at"]
        return dumps(data)


@dataclass(frozen=True)
class SpendView:
    """Locally transported index observation of one exact approved spend."""
    tip: TipView
    funding_txid: str
    funding_vout: int
    spending_txid: str
    block_hash: str
    block_height: int

    def __post_init__(self):
        require(isinstance(self.tip, TipView), "CONSUMER_VIEW", "Typed tip required")
        for value in (self.funding_txid, self.spending_txid, self.block_hash):
            hex32(value)
        integer(self.funding_vout, hi=0xffffffff)
        integer(self.block_height, hi=self.tip.tip_height)
        require((self.block_height == 0) == (self.block_hash == "0" * 64),
                "CONSUMER_VIEW", "Unconfirmed spends have no block hash")


def verify_lock_quorum(leg, outpoint, views, *, policy, sources, maker_operator, now):
    """Strict agreeing snapshot from >=2 distinct configured non-maker operators.

    This is an index quorum, NOT proof of BTX work/finality. It deliberately
    remains regtest-only. A provider URL alias cannot create another operator.
    """
    integer(now)
    _name(maker_operator)
    require(type(views) in (list, tuple) and 2 <= len(views) <= 8,
            "CONSUMER_QUORUM", "At least two independent index views are required")
    require(type(sources) in (list, tuple) and 2 <= len(sources) <= 8,
            "CONSUMER_SOURCES", "Configure two to eight sources per chain")
    configured = {source.source_id: source for source in sources}
    require(len(configured) == len(sources) and len({source.origin for source in sources}) == len(sources),
            "CONSUMER_SOURCES", "Duplicate source ID or origin")
    source_ids, operators, fingerprints = set(), set(), set()
    family = Asset.parse(leg.asset).family
    require(leg.asset == policy.asset(family), "CONSUMER_CHAIN", "Wrong chain")
    require(type(outpoint) is dict, "CONSUMER_OUTPOINT", "Expected exact funding outpoint")
    exact_fields(outpoint, {"txid", "vout"})
    hex32(outpoint["txid"])
    integer(outpoint["vout"], hi=0xffffffff)
    for view in views:
        require(isinstance(view, LockView) and view.source_id in configured,
                "CONSUMER_SOURCES", "View has no configured transport binding")
        source = configured[view.source_id]
        require(view.source_id not in source_ids and source.operator_id not in operators
                and source.operator_id != maker_operator and source.asset == leg.asset,
                "CONSUMER_INDEPENDENCE", "Duplicate operator, maker source or wrong-chain source")
        source_ids.add(view.source_id)
        operators.add(source.operator_id)
        require(view.asset == leg.asset and (view.txid, view.vout) == (outpoint["txid"], outpoint["vout"])
                and view.amount_atoms == leg.amount_atoms and view.script_pubkey == leg.lock_commitment,
                "CONSUMER_LOCK_MISMATCH", "Index output differs from the locally derived contract")
        require(view.unspent and view.confirmations >= policy.depth(family),
                "CONSUMER_FUNDING", "Funding is spent or below the required depth")
        require(0 <= now - view.seen_at <= policy.max_observation_age_seconds
                and 0 <= now - view.tip_time <= policy.max_tip_age_seconds
                and view.tip_mtp <= now,
                "CONSUMER_STALE_VIEW", "Index observation or chain tip is stale or future-dated")
        fingerprints.add(view.fingerprint())
    require(len(fingerprints) == 1, "CONSUMER_DISAGREEMENT", "Indexes disagree; no preimage may be exposed")
    return views[0]


def check_reveal_window(terms, long_view, short_view, *, policy, now):
    """Check both clocks on every reveal, in either BTC/BTX direction."""
    clocks = []
    for leg, view in ((terms.agreement.long_leg, long_view), (terms.agreement.short_leg, short_view)):
        family = Asset.parse(leg.asset).family
        require(view.asset == leg.asset, "CONSUMER_CHAIN", "Wrong chain clock")
        clocks.append(ChainClock(family, view.tip_height, view.tip_mtp, view.seen_at,
                                 getattr(policy, family + "_fastest_block_seconds"),
                                 getattr(policy, family + "_slowest_block_seconds"), tip_time=view.tip_time))
    short = terms.agreement.short_leg
    short_family = Asset.parse(short.asset).family
    require(short.lock_value - short_view.tip_height > policy.margin(short_family),
            "CONSUMER_CLAIM_CUTOFF", "Short-leg claim cutoff reached")
    safety = policy.safety()
    # Extra planning headroom is required in the remaining gap too. A signed
    # agreement is not permission to expose the secret after its clocks move.
    long_deadline = Deadline("height", terms.agreement.long_leg.lock_value)
    short_deadline = Deadline("height", short.lock_value)
    safety.validate_deadlines(long_deadline, short_deadline, clocks[0], clocks[1], now)
    long_min = long_deadline.remaining(clocks[0])[0]
    short_max = short_deadline.remaining(clocks[1])[1]
    require(long_min - short_max >= policy.settlement_margin_seconds + policy.planning_headroom_seconds,
            "CONSUMER_HEADROOM", "Cross-chain gap has consumed the planning headroom")


def sign_btc_consumer_transaction(consumer_root, policy, terms, plan, preimage=None):
    """Concrete local BTC signer for the reference client; never handles BTX bytes."""
    refund = "locktime" in plan
    leg = terms.agreement.long_leg if refund else terms.agreement.short_leg
    require(leg.asset == plan["asset"] == policy.asset("btc"),
            "CONSUMER_SIGNER_CHAIN", "Bitcoin signer cannot handle this chain")
    require(plan["terms_id"] == terms.id and plan["sighash"] == "ALL",
            "CONSUMER_SIGNER_SCOPE", "Signer plan does not match frozen terms")
    role = "refund" if refund else "claim"
    key = derive_btc_key(consumer_root, policy, terms.swap_index, terms.agreement.nonce, role)
    expected_key = _hex(getattr(leg, role + "_key"), 33)
    contract = derive_contract(leg)
    require(contract["script_pubkey"] == leg.lock_commitment,
            "CONSUMER_SCRIPT", "Signer contract mismatch")
    expected_destination = leg.refund_payout if refund else leg.payout
    fee = atoms(plan["fee_atoms"], positive=True)
    cap = atoms(leg.max_refund_fee_atoms if refund else leg.max_claim_fee_atoms)
    require(plan["destination_script"] == expected_destination and fee <= cap
            and atoms(plan["output_atoms"]) == atoms(leg.amount_atoms) - fee,
            "CONSUMER_SIGNER_SCOPE", "Signer destination, value or fee mismatch")
    if refund:
        require(preimage is None and plan["locktime"] == leg.lock_value,
                "CONSUMER_REFUND", "Refund needs the exact timeout and no preimage")
    else:
        require(preimage == derive_material(consumer_root, policy, terms.swap_index, terms.agreement.nonce, "preimage"),
                "CONSUMER_SECRET", "Claim has the wrong derived preimage")
    tx = build_spend(plan["outpoint"]["txid"], plan["outpoint"]["vout"], atoms(leg.amount_atoms), fee,
                     _hex(expected_destination), bytes.fromhex(contract["witness_script"]), key,
                     secret=preimage, refund_height=leg.lock_value if refund else None,
                     expected_pubkey=expected_key)
    return {"txid": tx.txid, "raw_hex": tx.encode().hex()}


def verify_btc_consumer_transaction(terms, plan, result):
    """Independently parse and verify the exact local BTC claim/refund signature."""
    try:
        refund = "locktime" in plan
        leg = terms.agreement.long_leg if refund else terms.agreement.short_leg
        require(Asset.parse(leg.asset).family == "btc" and plan["asset"] == leg.asset,
                "CONSUMER_SIGNER_CHAIN", "Wrong chain")
        tx = Transaction.decode(_hex(result["raw_hex"], 20000))
        require(tx.txid == result["txid"] and tx.version == 2 and len(tx.inputs) == len(tx.outputs) == 1,
                "CONSUMER_SIGNED_TX", "Unexpected transaction shape")
        txin, txout = tx.inputs[0], tx.outputs[0]
        require((txin.txid, txin.vout) == (plan["outpoint"]["txid"], plan["outpoint"]["vout"])
                and txin.script_sig == b"" and txin.sequence == 0xfffffffd,
                "CONSUMER_SIGNED_TX", "Unexpected input or sequence")
        require(txout.atoms == atoms(plan["output_atoms"]) and txout.script.hex() == plan["destination_script"]
                and tx.locktime == (leg.lock_value if refund else 0),
                "CONSUMER_SIGNED_TX", "Output or locktime changed")
        witness_script = bytes.fromhex(derive_contract(leg)["witness_script"])
        witness = txin.witness
        if refund:
            require(len(witness) == 3 and witness[1:] == [b"", witness_script],
                    "CONSUMER_SIGNED_TX", "Unexpected refund branch")
            pubkey = bytes.fromhex(leg.refund_key)
        else:
            require(len(witness) == 4 and witness[2:] == [b"\x01", witness_script]
                    and hashlock(witness[1]) == leg.hashlock,
                    "CONSUMER_SIGNED_TX", "Unexpected claim witness")
            pubkey = bytes.fromhex(leg.claim_key)
        require(witness[0][-1:] == b"\x01", "CONSUMER_SIGHASH", "SIGHASH_ALL required")
        signature = witness[0][:-1]
        r, s = utils.decode_dss_signature(signature)
        require(0 < r < SECP_ORDER and 0 < s <= SECP_ORDER // 2,
                "CONSUMER_SIGNATURE", "Noncanonical Bitcoin signature")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pubkey).verify(
            signature, tx.sighash_all(0, witness_script, atoms(leg.amount_atoms)),
            ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except (SwapError, ValueError, KeyError, IndexError, TypeError):
        return False
    except Exception:
        return False


class ConsumerJournal:
    """Bounded encrypted client state with SQLite CAS and recovery-before-reveal.

    Active financial records are never expired or evicted. Reaching the record
    cap blocks new sessions; the owner must retain/export completed recovery
    data before choosing a separate journal. This class is local, not an HTTP
    handler. A new process must use restore_for_reconciliation() for capsules.
    """
    def __init__(self, path, consumer_root, policy):
        self.path, self.policy = Path(path), policy
        require(type(consumer_root) is bytes and len(consumer_root) == 32,
                "CONSUMER_ROOT", "Dedicated consumer subroot required")
        self._root = consumer_root
        self._key = HKDF(algorithm=hashes.SHA256(), length=32,
                         salt=hashlib.sha256(b"BTX/SWAPNET/CONSUMER-RECOVERY/1").digest(),
                         info=(policy.btx_genesis + ":" + policy.btc_genesis).encode()).derive(consumer_root)
        self._mu = threading.RLock()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(not self.path.is_symlink() and not self.path.parent.is_symlink(),
                "CONSUMER_PATH", "Recovery paths must not be symlinks")
        if os.name != "nt":
            info = self.path.parent.stat()
            require(info.st_uid == os.getuid() and not info.st_mode & 0o077,
                    "CONSUMER_PERMISSIONS", "Private owner-only directory required")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        if os.name != "nt":
            info = self.path.stat()
            require(info.st_uid == os.getuid() and not info.st_mode & 0o077,
                    "CONSUMER_PERMISSIONS", "Journal must be owner-only")
        self.db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=False, timeout=5)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS consumer_sessions (id TEXT PRIMARY KEY, revision INTEGER NOT NULL, body BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS consumer_counter (id INTEGER PRIMARY KEY CHECK(id=1), next_index INTEGER NOT NULL)")
        self.db.execute("INSERT OR IGNORE INTO consumer_counter(id,next_index) VALUES(1,0)")
        require(self.db.execute("SELECT count(*) FROM consumer_sessions").fetchone()[0] <= policy.max_records,
                "CONSUMER_CAP", "Journal exceeds its configured capacity")

    def close(self):
        with self._mu:
            self.db.close()

    def reserve_context(self):
        """Reserve locally before asking for terms; never accept a maker's nonce.

        The counter is durable across concurrent processes. A fresh random nonce
        is essential even if an old database restores the counter to an earlier
        value. The capsule later preserves the nonce before funding is shown.
        """
        with self._mu:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                index = self.db.execute("SELECT next_index FROM consumer_counter WHERE id=1").fetchone()[0]
                integer(index, hi=0x7fffffff)
                nonce = os.urandom(32).hex()
                self.db.execute("UPDATE consumer_counter SET next_index=? WHERE id=1", (index + 1,))
                self.db.execute("COMMIT")
                return {"swap_index": index, "nonce": nonce}
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def _seal(self, record):
        raw = dumps(record)  # canonical.dumps already enforces the same frame limit.
        require(len(raw) <= _MAX_PLAINTEXT, "CONSUMER_RECOVERY_FORMAT", "Recovery plaintext exceeds its read limit")
        nonce = os.urandom(12)
        return _MAGIC + nonce + AESGCM(self._key).encrypt(nonce, raw, _MAGIC + self.policy.id.encode())

    def _open(self, raw):
        require(type(raw) is bytes and len(_MAGIC) + 28 <= len(raw) <= _MAX_CAPSULE and raw.startswith(_MAGIC),
                "CONSUMER_RECOVERY_FORMAT", "Invalid recovery capsule")
        try:
            nonce = raw[len(_MAGIC):len(_MAGIC) + 12]
            record = loads(AESGCM(self._key).decrypt(nonce, raw[len(_MAGIC) + 12:], _MAGIC + self.policy.id.encode()))
        except Exception as e:
            raise SwapError("CONSUMER_RECOVERY_AUTH", "Recovery authentication failed") from e
        exact_fields(record, {"version", "id", "revision", "terms", "signatures", "maker_operator", "phase",
                              "preimage_exposed", "long_outpoint", "short_outpoint", "claim_txid", "claim_hex",
                              "refund_txid", "refund_hex"})
        terms = ConsumerTerms.parse(record["terms"])
        require(record["version"] == 1 and record["id"] == terms.id and terms.policy_id == self.policy.id
                and record["phase"] in _PHASES and type(record["preimage_exposed"]) is bool,
                "CONSUMER_RECOVERY_FORMAT", "Inconsistent recovery state")
        integer(record["revision"], lo=1)
        _name(record["maker_operator"])
        return record

    def get(self, session_id):
        hex32(session_id)
        with self._mu:
            row = self.db.execute("SELECT revision,body FROM consumer_sessions WHERE id=?", (session_id,)).fetchone()
            require(row is not None, "CONSUMER_SESSION", "Unknown session")
            record = self._open(bytes(row[1]))
            require(record["id"] == session_id and record["revision"] == row[0],
                    "CONSUMER_RECOVERY_AUTH", "Journal row binding failed")
            return record

    def _insert(self, record):
        with self._mu:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                rows = self.db.execute("SELECT body FROM consumer_sessions").fetchall()
                require(len(rows) < self.policy.max_records, "CONSUMER_CAP", "Journal full; active records are never evicted")
                records = [self._open(bytes(row[0])) for row in rows]
                context = (record["terms"]["swap_index"], record["terms"]["agreement"]["nonce"])
                require(all((r["terms"]["swap_index"], r["terms"]["agreement"]["nonce"]) != context for r in records),
                        "CONSUMER_CONTEXT_REUSE", "Never reuse a prior swap's key/preimage derivation context")
                active = sum(r["maker_operator"] == record["maker_operator"] and r["phase"] not in _TERMINAL for r in records)
                require(active < self.policy.max_active_per_maker, "CONSUMER_ACTIVE_CAP", "Too many unfinished swaps with this maker")
                self.db.execute("INSERT INTO consumer_sessions(id,revision,body) VALUES(?,?,?)",
                                (record["id"], record["revision"], self._seal(record)))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

    def _update(self, old, **changes):
        record = {**old, **changes, "revision": old["revision"] + 1}
        require(not old["preimage_exposed"] or record["preimage_exposed"],
                "CONSUMER_EXPOSURE", "Preimage exposure is irreversible")
        with self._mu:
            result = self.db.execute("UPDATE consumer_sessions SET revision=?,body=? WHERE id=? AND revision=?",
                                     (record["revision"], self._seal(record), old["id"], old["revision"]))
            require(result.rowcount == 1, "CONSUMER_CONCURRENT_UPDATE", "Session changed; re-read and reverify")
        return record

    def create(self, terms, signatures, *, owner_identity, local_btx_public_key, local_payout_scripts, expected_origin,
               expected_swap_index, expected_nonce, verify_identity, maker_operator, now):
        verify_terms(terms, signatures, policy=self.policy, consumer_root=self._root,
                     owner_identity=owner_identity, local_btx_public_key=local_btx_public_key,
                     local_payout_scripts=local_payout_scripts,
                     expected_origin=expected_origin, expected_swap_index=expected_swap_index, expected_nonce=expected_nonce,
                     verify_identity=verify_identity, now=now)
        _name(maker_operator)
        record = {"version": 1, "id": terms.id, "revision": 1, "terms": asdict(terms),
                  "signatures": dict(signatures), "maker_operator": maker_operator, "phase": "PREPARED",
                  "preimage_exposed": False, "long_outpoint": None, "short_outpoint": None,
                  "claim_txid": None, "claim_hex": None, "refund_txid": None, "refund_hex": None}
        self._insert(record)
        return record["id"]

    def _read_capsule(self, path):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_size <= _MAX_CAPSULE,
                    "CONSUMER_RECOVERY_FORMAT", "Recovery is not a bounded regular file")
            if os.name != "nt":
                require(info.st_uid == os.getuid() and not info.st_mode & 0o077,
                        "CONSUMER_PERMISSIONS", "Recovery capsule must be owner-only")
            raw = file.read(_MAX_CAPSULE + 1)
        return self._open(raw)

    def export(self, session_id, path):
        record = self.get(session_id)
        atomic_private_write(path, self._seal(record))
        require(self._read_capsule(path) == record, "CONSUMER_RECOVERY_READBACK", "Recovery readback differs")
        return {"id": record["id"], "revision": record["revision"], "authenticated_readback": True}

    def funding_instruction(self, session_id, recovery_path, *, long_tips, short_tips,
                            long_sources, short_sources, now):
        record = self.get(session_id)
        terms = ConsumerTerms.parse(record["terms"])
        require(record["phase"] == "PREPARED" and not record["preimage_exposed"] and record["long_outpoint"] is None,
                "CONSUMER_STATE", "Session cannot request new funding")
        require(terms.issued_at <= now < terms.expires_at, "CONSUMER_QUOTE_EXPIRED", "Quote expired before funding")
        require(self._read_capsule(recovery_path) == record, "CONSUMER_RECOVERY_READBACK",
                "Read back current recovery metadata before displaying a funding destination")
        common = {"policy": self.policy, "maker_operator": record["maker_operator"], "now": now}
        long_tip = verify_tip_quorum(terms.agreement.long_leg.asset, long_tips, sources=long_sources, **common)
        short_tip = verify_tip_quorum(terms.agreement.short_leg.asset, short_tips, sources=short_sources, **common)
        check_reveal_window(terms, long_tip, short_tip, policy=self.policy, now=now)
        leg = terms.agreement.long_leg
        return {"terms_id": terms.id, "asset": leg.asset, "amount_atoms": leg.amount_atoms,
                **derive_contract(leg), "automatic_spend_atoms": "0"}

    def bind_long_funding(self, session_id, outpoint, *, views, sources, now, recovery_path):
        """Persist the taker's long lock even when a maker never supplies a short lock."""
        record = self.get(session_id)
        require(record["phase"] == "PREPARED" and record["long_outpoint"] is None,
                "CONSUMER_STATE", "Long funding is already bound or recovery is required")
        terms = ConsumerTerms.parse(record["terms"])
        verify_lock_quorum(terms.agreement.long_leg, outpoint, views, policy=self.policy,
                           sources=sources, maker_operator=record["maker_operator"], now=now)
        record = self._update(record, long_outpoint=dict(outpoint))
        self.export(session_id, recovery_path)
        return record["revision"]

    def bind_funding(self, session_id, long_outpoint, short_outpoint, *, long_views, short_views,
                     long_sources, short_sources, now, recovery_path):
        record = self.get(session_id)
        require(record["phase"] == "PREPARED", "CONSUMER_STATE", "Funding is already bound or recovery is required")
        terms = ConsumerTerms.parse(record["terms"])
        require(record["long_outpoint"] in (None, long_outpoint) and record["short_outpoint"] is None,
                "CONSUMER_OUTPOINT", "Cannot replace a bound funding outpoint")
        common = {"policy": self.policy, "maker_operator": record["maker_operator"], "now": now}
        long_view = verify_lock_quorum(terms.agreement.long_leg, long_outpoint, long_views, sources=long_sources, **common)
        short_view = verify_lock_quorum(terms.agreement.short_leg, short_outpoint, short_views, sources=short_sources, **common)
        check_reveal_window(terms, long_view, short_view, policy=self.policy, now=now)
        record = self._update(record, long_outpoint=dict(long_outpoint), short_outpoint=dict(short_outpoint))
        self.export(session_id, recovery_path)
        return record["revision"]

    def claim_plan(self, session_id, destination_script, fee_atoms):
        record = self.get(session_id)
        terms = ConsumerTerms.parse(record["terms"])
        require(record["phase"] == "PREPARED" and record["long_outpoint"] and record["short_outpoint"],
                "CONSUMER_STATE", "Verified funding must be bound before approving a claim")
        _hex(destination_script, 10000)
        short = terms.agreement.short_leg
        fee = atoms(fee_atoms, positive=True)
        require(fee <= atoms(short.max_claim_fee_atoms) and fee < atoms(short.amount_atoms),
                "CONSUMER_FEE", "Claim fee exceeds signed terms")
        # Payout is the exact script in the consumer profile, not an arbitrary
        # address supplied at signing time. No foreign response can redirect it.
        require(destination_script == short.payout, "CONSUMER_DESTINATION", "Payout differs from approved terms")
        plan = {"terms_id": session_id, "revision": record["revision"], "asset": short.asset,
                "outpoint": record["short_outpoint"], "destination_script": destination_script,
                "output_atoms": str(atoms(short.amount_atoms) - fee), "fee_atoms": fee_atoms,
                "sighash": "ALL", "automatic_spend_atoms": "0"}
        return {**plan, "plan_id": digest("BTX/SWAPNET/CONSUMER-CLAIM/1", plan)}

    def reveal_to_local_signer(self, session_id, plan, *, approved_plan_id, fetch_views,
                               long_sources, short_sources, now, recovery_path, local_signer,
                               verify_signed_transaction):
        """A private call: local_signer must never forward the preimage to a maker.

        fetch_views runs again immediately before exposure. It must bind source
        IDs to installed transports and timestamps to local receipt time. Signing
        failure leaves REVEALING/exposed persisted, never rolls back to safe.
        """
        # Approval is over an immutable snapshot, never a caller-owned dict that
        # a transport callback or concurrent UI update can mutate after checking.
        plan = loads(dumps(plan))
        require(callable(now), "CONSUMER_CLOCK", "Signing requires a trusted live clock callback")
        clock = now
        expected = self.claim_plan(session_id, plan["destination_script"], plan["fee_atoms"])
        require(plan == expected and approved_plan_id == expected["plan_id"],
                "CONSUMER_APPROVAL", "Exact current claim plan needs owner approval")
        record = self.get(session_id)
        require(record["revision"] == plan["revision"], "CONSUMER_CONCURRENT_UPDATE", "Approval is stale")
        terms = ConsumerTerms.parse(record["terms"])
        long_views, short_views = fetch_views()
        current_now = clock()
        common = {"policy": self.policy, "maker_operator": record["maker_operator"], "now": current_now}
        long_view = verify_lock_quorum(terms.agreement.long_leg, record["long_outpoint"], long_views,
                                      sources=long_sources, **common)
        short_view = verify_lock_quorum(terms.agreement.short_leg, record["short_outpoint"], short_views,
                                       sources=short_sources, **common)
        check_reveal_window(terms, long_view, short_view, policy=self.policy, now=current_now)
        require(self._read_capsule(recovery_path) == record, "CONSUMER_RECOVERY_READBACK", "Current recovery readback required")
        exposed = self._update(record, phase="REVEALING", preimage_exposed=True)
        self.export(session_id, recovery_path)
        # Durable I/O can stall. Recheck the current clock after the export and
        # refuse before even invoking the signer if the checked evidence aged.
        # Keep the conservative exposure record if this check fails.
        common["now"] = clock()
        long_view = verify_lock_quorum(terms.agreement.long_leg, record["long_outpoint"], long_views,
                                      sources=long_sources, **common)
        short_view = verify_lock_quorum(terms.agreement.short_leg, record["short_outpoint"], short_views,
                                       sources=short_sources, **common)
        check_reveal_window(terms, long_view, short_view, policy=self.policy, now=common["now"])
        secret = derive_material(self._root, self.policy, terms.swap_index, terms.agreement.nonce, "preimage")
        # The local signer independently enforces ALL, the exact plan, complete
        # scripts/keys, no additional inputs/outputs, fee and next-block validity.
        # The independently supplied local verifier must parse and validate the
        # bytes, not accept a signer's or HTTP response's `verified` boolean.
        result = loads(dumps(local_signer(terms, loads(dumps(plan)), secret)))
        self._validate_signed_result(terms, plan, result, verify_signed_transaction)
        self._update(exposed, phase="CLAIM_SIGNED", claim_txid=result["txid"], claim_hex=result["raw_hex"])
        self.export(session_id, recovery_path)
        return dict(result)

    @staticmethod
    def _validate_signed_result(terms, plan, result, verify_signed_transaction):
        exact_fields(result, {"txid", "raw_hex"})
        hex32(result["txid"])
        _hex(result["raw_hex"], 20000)
        require(verify_signed_transaction(terms, loads(dumps(plan)), dict(result)) is True,
                "CONSUMER_SIGNED_TX", "Local transaction validation failed")

    def refund_plan(self, session_id, *, views=None, sources=None, now=None, fee_atoms, destination_script, offline=False):
        """Recover the taker's long leg without needing or releasing the preimage."""
        record = self.get(session_id)
        terms = ConsumerTerms.parse(record["terms"])
        long = terms.agreement.long_leg
        require(record["long_outpoint"] is not None and record["phase"] != "REFUNDED",
                "CONSUMER_STATE", "A known unresolved long funding output is required")
        require(type(offline) is bool, "CONSUMER_REFUND", "Offline mode must be explicit")
        if not offline:
            view = verify_lock_quorum(long, record["long_outpoint"], views, policy=self.policy,
                                     sources=sources, maker_operator=record["maker_operator"], now=now)
            require(view.tip_height >= long.lock_value, "CONSUMER_REFUND_EARLY", "Long refund is not final for the next block")
        require(destination_script == long.refund_payout, "CONSUMER_DESTINATION", "Refund destination differs from signed terms")
        fee = atoms(fee_atoms, positive=True)
        require(fee <= atoms(long.max_refund_fee_atoms) and fee < atoms(long.amount_atoms),
                "CONSUMER_FEE", "Refund fee exceeds signed terms")
        plan = {"terms_id": session_id, "revision": record["revision"], "asset": long.asset,
                "outpoint": record["long_outpoint"], "destination_script": destination_script,
                "output_atoms": str(atoms(long.amount_atoms) - fee), "fee_atoms": fee_atoms,
                "locktime": long.lock_value, "sighash": "ALL", "preimage_required": False,
                "claim_can_still_race": True, "offline": offline,
                "requires_maturity_before_broadcast": offline, "automatic_spend_atoms": "0"}
        return {**plan, "plan_id": digest("BTX/SWAPNET/CONSUMER-REFUND/1", plan)}

    def sign_refund(self, session_id, plan, *, approved_plan_id, fetch_views, sources, now,
                    recovery_path, local_signer, verify_signed_transaction):
        plan = loads(dumps(plan))
        require(callable(now), "CONSUMER_CLOCK", "Signing requires a trusted live clock callback")
        views = None if plan.get("offline") is True else fetch_views()
        now = now()
        expected = self.refund_plan(session_id, views=views, sources=sources, now=now,
                                    fee_atoms=plan["fee_atoms"], destination_script=plan["destination_script"],
                                    offline=plan.get("offline", False))
        require(plan == expected and approved_plan_id == plan["plan_id"],
                "CONSUMER_APPROVAL", "Exact current refund plan needs owner approval")
        record = self.get(session_id)
        require(record["revision"] == plan["revision"], "CONSUMER_CONCURRENT_UPDATE", "Approval is stale")
        require(self._read_capsule(recovery_path) == record, "CONSUMER_RECOVERY_READBACK", "Current recovery readback required")
        terms = ConsumerTerms.parse(record["terms"])
        # No preimage crosses this interface; a timeout refund does not need it.
        result = loads(dumps(local_signer(terms, loads(dumps(plan)))))
        self._validate_signed_result(terms, plan, result, verify_signed_transaction)
        self._update(record, phase="REFUND_SIGNED", refund_txid=result["txid"], refund_hex=result["raw_hex"])
        self.export(session_id, recovery_path)
        return dict(result)

    def confirmation_update(self, session_id, *, kind, views, sources, now, recovery_path):
        """An HTTP/mempool acknowledgement never settles a consumer swap.

        Rechecking an accepted transaction after a reorg can reopen the record.
        A conflicting spend is an explicit error for manual reconciliation.
        """
        require(kind in {"claim", "refund"}, "CONSUMER_SPEND", "Unknown spend kind")
        record = self.get(session_id)
        txid = record[kind + "_txid"]
        require(txid is not None, "CONSUMER_STATE", "No locally validated transaction is recorded")
        terms = ConsumerTerms.parse(record["terms"])
        leg = terms.agreement.short_leg if kind == "claim" else terms.agreement.long_leg
        outpoint = record["short_outpoint" if kind == "claim" else "long_outpoint"]
        require(type(views) in (list, tuple) and 2 <= len(views) <= 8
                and all(isinstance(v, SpendView) for v in views),
                "CONSUMER_QUORUM", "At least two exact spend observations required")
        tip = verify_tip_quorum(leg.asset, [v.tip for v in views], policy=self.policy, sources=sources,
                                maker_operator=record["maker_operator"], now=now)
        fingerprints = set()
        for view in views:
            require((view.funding_txid, view.funding_vout, view.spending_txid) ==
                    (outpoint["txid"], outpoint["vout"], txid),
                    "CONSUMER_SPEND_MISMATCH", "A different transaction spent this funding output")
            fingerprints.add((view.block_hash, view.block_height))
        require(len(fingerprints) == 1, "CONSUMER_DISAGREEMENT", "Indexes disagree on spend confirmation")
        height = views[0].block_height
        depth = tip.tip_height - height + 1 if height else 0
        confirmed = depth >= self.policy.depth(Asset.parse(leg.asset).family)
        phase = ("CLAIM_CONFIRMED" if kind == "claim" else "REFUNDED") if confirmed else (
            "CLAIM_BROADCAST" if kind == "claim" else "REFUND_SIGNED")
        self._update(record, phase=phase)
        self.export(session_id, recovery_path)
        return {"id": session_id, "txid": txid, "phase": phase, "confirmations": depth,
                "reorg_monitoring_required": True}

    def restore_for_reconciliation(self, capsule_path):
        record = self._read_capsule(capsule_path)
        record = {**record, "phase": "RECOVERY_REQUIRED", "preimage_exposed": True,
                  "revision": record["revision"] + 1}
        # An authenticated old backup is not proof that a secret was never
        # exposed later. No new funding or claim approval is possible here.
        self._insert(record)
        return {"id": record["id"], "state": "RECOVERY_REQUIRED", "automatic_spend_atoms": "0",
                "requires_live_chain_reconciliation": True}

    def recover_long_outpoint(self, session_id, outpoint, *, views, sources, now, recovery_path):
        """Recover a payment made after the last capsule (which has its full script).

        The caller searches for the locally derived script, then this method
        verifies one exact output. It never trusts a maker-supplied refund key.
        """
        record = self.get(session_id)
        require(record["phase"] == "RECOVERY_REQUIRED" and record["long_outpoint"] in (None, outpoint),
                "CONSUMER_STATE", "Recovery must not replace an already bound output")
        terms = ConsumerTerms.parse(record["terms"])
        verify_lock_quorum(terms.agreement.long_leg, outpoint, views, policy=self.policy, sources=sources,
                           maker_operator=record["maker_operator"], now=now)
        self._update(record, long_outpoint=dict(outpoint))
        self.export(session_id, recovery_path)
