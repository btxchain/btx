"""Consumer safety boundaries use production code, real signatures and AES-GCM.

Index responses are explicit lab fixtures, not live-chain qualification.
"""
from dataclasses import asdict, replace
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from swapnet.assets import Asset, BTC_REGTEST_GENESIS
from swapnet.bitcoin import Transaction, build_spend, parse_htlc_script
from swapnet.canonical import hashlock
from swapnet.consumer import (
    ConsumerJournal, ConsumerPolicy, ConsumerTerms, IndexSource, LockView, TipView, SpendView,
    btx_htlc, check_reveal_window, derive_btc_key, derive_contract, derive_material,
    verify_lock_quorum, verify_terms, sign_btc_consumer_transaction, verify_btc_consumer_transaction,
)
from swapnet.errors import SwapError
from swapnet.terms import Agreement, LegTerms

NOW = 1800000000
ROOT = bytes.fromhex("42" * 32)
BTX_GENESIS = "521ad0951ed299e9c56aeb7db8188972772067560351b8e55adf71dbed532360"
PQ_OWNER = "11" * 1312
PQ_MAKER = "22" * 1312
ORIGIN = "https://maker.example"
DEST = "0014" + "33" * 20
BTX_DEST = "5220" + "34" * 32
PAYOUTS = {"btc": DEST, "btx": BTX_DEST}
NONCE = "bb" * 32
OWNER_ID = "c" * 64
MAKER_ID = "maker"
OWNER_AUTH = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("51" * 32))
MAKER_AUTH = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("61" * 32))
AUTH_KEYS = {OWNER_ID: OWNER_AUTH.public_key(), MAKER_ID: MAKER_AUTH.public_key()}


def verifier(identity, signature, message):
    try:
        AUTH_KEYS[identity].verify(bytes.fromhex(signature), message.encode())
        return True
    except Exception:
        return False


def signature_set(terms):
    return {"initiator": OWNER_AUTH.sign(terms.signing_message.encode()).hex(),
            "responder": MAKER_AUTH.sign(terms.signing_message.encode()).hex()}


def fixture(direction="buy_btx", *, policy=None, nonce=NONCE, swap_index=4):
    policy = policy or ConsumerPolicy(BTX_GENESIS)
    long_family, short_family = ("btc", "btx") if direction == "buy_btx" else ("btx", "btc")
    secret = derive_material(ROOT, policy, swap_index, nonce, "preimage")
    btc_role = "refund" if long_family == "btc" else "claim"
    own_btc = derive_btc_key(ROOT, policy, swap_index, nonce, btc_role)
    btc_pub = own_btc.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
    maker_btc = ec.derive_private_key(7, ec.SECP256K1()).public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()

    def leg(family, long):
        owner, maker = (btc_pub, maker_btc) if family == "btc" else (PQ_OWNER, PQ_MAKER)
        claim, refund = (maker, owner) if long else (owner, maker)
        # Planned windows stay inside SafetyPolicy upper bounds for this direction.
        tip = 1000
        horizon = 21600
        if short_family == "btc":
            short_height = tip + math.ceil(horizon / policy.btc_fastest_block_seconds)
            short_worst = (short_height - tip) * policy.btc_slowest_block_seconds
        else:
            short_height = tip + math.ceil(horizon / policy.btx_fastest_block_seconds)
            short_worst = (short_height - tip) * policy.btx_slowest_block_seconds
        span = policy.settlement_margin_seconds + policy.planning_headroom_seconds
        if long_family == "btc":
            long_height = tip + math.ceil((short_worst + span) / policy.btc_fastest_block_seconds)
        else:
            long_height = tip + math.ceil((short_worst + span) / policy.btx_fastest_block_seconds)
        height = long_height if long else short_height
        result = LegTerms(policy.asset(family), "100000", hashlock(secret), claim, refund,
                          PAYOUTS[family], PAYOUTS[family], "height", height, "pending", "1000", "1000")
        return replace(result, lock_commitment=derive_contract(result)["script_pubkey"])

    a = Agreement(policy.btx_genesis, "d" * 64, OWNER_ID, MAKER_ID, nonce,
                  leg(long_family, True), leg(short_family, False))
    terms = ConsumerTerms(a, ORIGIN, policy.id, swap_index, NOW, NOW + 90)
    signatures = signature_set(terms)
    outpoints = [{"txid": "e" * 64, "vout": 0}, {"txid": "f" * 64, "vout": 1}]
    sources, views = [], []
    for leg, outpoint in zip((a.long_leg, a.short_leg), outpoints):
        family = Asset.parse(leg.asset).family
        src = [IndexSource(f"{family}{n}", f"independent{n}", leg.asset, f"https://{family}{n}.example") for n in (1, 2)]
        view = [LockView(s.source_id, leg.asset, outpoint["txid"], outpoint["vout"], leg.amount_atoms,
                         leg.lock_commitment, "1" * 64, 950, "2" * 64, 1000, NOW - 100, NOW - 10,
                         NOW, True) for s in src]
        sources.append(src)
        views.append(view)
    return policy, terms, signatures, sources, views, outpoints


def check(terms, signatures, policy, **overrides):
    options = dict(policy=policy, consumer_root=ROOT, owner_identity=OWNER_ID, local_btx_public_key=PQ_OWNER, local_payout_scripts=PAYOUTS,
                   expected_origin=ORIGIN, expected_swap_index=terms.swap_index, expected_nonce=terms.agreement.nonce, verify_identity=verifier, now=NOW)
    options.update(overrides)
    return verify_terms(terms, signatures, **options)


def new_journal(tmp_path, direction="buy_btx", **kwargs):
    os.chmod(tmp_path, 0o700)
    data = fixture(direction, **kwargs)
    policy, terms, signatures, sources, views, outpoints = data
    journal = ConsumerJournal(tmp_path / "consumer.sqlite", ROOT, policy)
    sid = journal.create(terms, signatures, owner_identity=OWNER_ID, local_btx_public_key=PQ_OWNER, local_payout_scripts=PAYOUTS,
                         expected_origin=ORIGIN, expected_swap_index=terms.swap_index, expected_nonce=terms.agreement.nonce, verify_identity=verifier, maker_operator="maker-operator", now=NOW)
    return journal, sid, data


def funding_args(data):
    sources, views = data[3], data[4]
    tips = [[TipView(v.source_id, v.asset, v.tip_hash, v.tip_height, v.tip_mtp, v.tip_time, v.seen_at)
             for v in chain] for chain in views]
    return dict(long_tips=tips[0], short_tips=tips[1], long_sources=sources[0], short_sources=sources[1], now=NOW)


def bind(journal, sid, data, capsule):
    _, _, _, sources, views, outpoints = data
    journal.bind_funding(sid, *outpoints, long_views=views[0], short_views=views[1],
                         long_sources=sources[0], short_sources=sources[1], now=NOW, recovery_path=capsule)


@pytest.mark.parametrize("direction", ["buy_btx", "buy_btc"])
def test_signed_terms_and_local_scripts_in_both_directions(direction):
    policy, terms, signatures, _, _, _ = fixture(direction)
    assert check(terms, signatures, policy) is terms
    assert ConsumerTerms.parse(asdict(terms)) == terms
    assert terms.id != terms.agreement.id
    btc_leg = next(leg for leg in (terms.agreement.long_leg, terms.agreement.short_leg)
                   if Asset.parse(leg.asset).family == "btc")
    contract = derive_contract(btc_leg)
    assert parse_htlc_script(bytes.fromhex(contract["witness_script"]))["hashlock"] == btc_leg.hashlock
    assert contract["address"].startswith("bcrt1")


def test_derivation_is_stable_and_domain_separated():
    policy, terms, _, _, _, _ = fixture()
    secret = derive_material(ROOT, policy, 4, NONCE, "preimage")
    assert secret == derive_material(ROOT, policy, 4, NONCE, "preimage")
    values = [secret, derive_material(ROOT, policy, 4, NONCE, "btc-refund"),
              derive_material(ROOT, policy, 4, NONCE, "btc-claim"),
              derive_material(ROOT, policy, 4, NONCE, "btx-claim-seed"),
              derive_material(ROOT, policy, 4, NONCE, "btx-refund-seed"),
              derive_material(ROOT, policy, 5, NONCE, "preimage"),
              derive_material(ROOT, policy, 4, "cc" * 32, "preimage"),
              derive_material(ROOT, policy, 4, NONCE, "preimage", counter=1)]
    assert len(set(values)) == len(values)
    assert hashlock(secret) == terms.agreement.long_leg.hashlock
    with pytest.raises(SwapError, match="CONSUMER_DERIVATION"):
        derive_material(ROOT, policy, 4, NONCE, "wallet-seed")
    with pytest.raises(SwapError, match="CONSUMER_ROOT"):
        derive_material(b"seed", policy, 4, NONCE, "preimage")


@pytest.mark.parametrize("change", ["origin", "expiry", "signature", "owner", "script", "refund_key", "amount", "policy", "pair"])
def test_terms_cannot_substitute_authority(change):
    policy, terms, signatures, _, _, _ = fixture()
    if change == "origin":
        terms = replace(terms, origin="https://phishing.example")
    elif change == "expiry":
        with pytest.raises(SwapError, match="CONSUMER_QUOTE_EXPIRED"):
            check(terms, signatures, policy, now=terms.expires_at)
        return
    elif change == "signature":
        signatures["responder"] = signatures["initiator"]
    elif change == "owner":
        with pytest.raises(SwapError, match="CONSUMER_BINDING"):
            check(terms, signatures, policy, owner_identity="wrong")
        return
    elif change == "script":
        terms = replace(terms, agreement=replace(terms.agreement, short_leg=replace(terms.agreement.short_leg, lock_commitment="52" * 34)))
    elif change == "refund_key":
        other_key = ec.derive_private_key(8, ec.SECP256K1()).public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
        leg = replace(terms.agreement.long_leg, refund_key=other_key)
        leg = replace(leg, lock_commitment=derive_contract(leg)["script_pubkey"])
        terms = replace(terms, agreement=replace(terms.agreement, long_leg=leg))
    elif change == "amount":
        terms = replace(terms, agreement=replace(terms.agreement, long_leg=replace(terms.agreement.long_leg, amount_atoms="1000001")))
    elif change == "policy":
        terms = replace(terms, policy_id="f" * 64)
    elif change == "pair":
        wrong_asset = Asset("btc", "8" * 64).id
        terms = replace(terms, agreement=replace(terms.agreement, long_leg=replace(terms.agreement.long_leg, asset=wrong_asset)))
    if change != "signature":
        signatures = signature_set(terms)  # Even a maker/taker signature cannot weaken owner policy.
    with pytest.raises(SwapError):
        check(terms, signatures, policy)


@pytest.mark.parametrize("network", ["main", "mainnet", "testnet", "signet"])
def test_live_networks_remain_gated(network):
    with pytest.raises(SwapError, match="CONSUMER_RELEASE_GATED"):
        ConsumerPolicy(BTX_GENESIS, network=network)


@pytest.mark.parametrize("mutation", ["operator", "maker", "tip", "amount", "script", "spent", "shallow", "stale", "future", "unknown", "outpoint"])
def test_false_or_nonindependent_index_claims_cannot_expose_secret(mutation):
    policy, terms, _, sources, views, outpoints = fixture()
    leg, src, obs = terms.agreement.short_leg, list(sources[1]), list(views[1])
    if mutation == "operator":
        src[1] = replace(src[1], operator_id=src[0].operator_id)
    elif mutation == "maker":
        src[1] = replace(src[1], operator_id="maker-operator")
    elif mutation == "tip":
        obs[1] = replace(obs[1], tip_hash="9" * 64)
    elif mutation == "amount":
        obs[1] = replace(obs[1], amount_atoms="99999")
    elif mutation == "script":
        obs[1] = replace(obs[1], script_pubkey="52" * 34)
    elif mutation == "spent":
        obs[1] = replace(obs[1], unspent=False)
    elif mutation == "shallow":
        obs[1] = replace(obs[1], block_height=1000)
    elif mutation == "stale":
        obs[1] = replace(obs[1], seen_at=NOW - 61)
    elif mutation == "future":
        obs[1] = replace(obs[1], seen_at=NOW + 1)
    elif mutation == "unknown":
        obs[1] = replace(obs[1], source_id="unconfigured")
    elif mutation == "outpoint":
        obs[1] = replace(obs[1], vout=99)
    with pytest.raises(SwapError):
        verify_lock_quorum(leg, outpoints[1], obs, policy=policy, sources=src,
                           maker_operator="maker-operator", now=NOW)


@pytest.mark.parametrize("direction", ["buy_btx", "buy_btc"])
def test_cutoff_and_cross_chain_gap_rechecked_in_both_directions(direction):
    policy, terms, _, sources, views, outpoints = fixture(direction)
    check_reveal_window(terms, views[0][0], views[1][0], policy=policy, now=NOW)
    family = Asset.parse(terms.agreement.short_leg.asset).family
    boundary = terms.agreement.short_leg.lock_value - policy.margin(family)
    late = replace(views[1][0], tip_height=boundary)
    with pytest.raises(SwapError, match="CONSUMER_CLAIM_CUTOFF"):
        check_reveal_window(terms, views[0][0], late, policy=policy, now=NOW)
    # A maker cannot advertise 'checks once/day' under this always-on profile.
    with pytest.raises(SwapError, match="CONSUMER_OUTAGE"):
        replace(policy, max_maker_outage_seconds=86400)
    a = replace(terms.agreement, long_leg=replace(terms.agreement.long_leg, lock_value=1101))
    with pytest.raises(SwapError, match="UNSAFE_TIMEOUT|CONSUMER_HEADROOM"):
        check_reveal_window(replace(terms, agreement=a), views[0][0], views[1][0], policy=policy, now=NOW)


def test_current_authenticated_recovery_readback_precedes_funding(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    capsule = tmp_path / "swap.cswap"
    with pytest.raises(FileNotFoundError):
        journal.funding_instruction(sid, capsule, **funding_args(data))
    journal.export(sid, capsule)
    instruction = journal.funding_instruction(sid, capsule, **funding_args(data))
    assert instruction["address"].startswith("bcrt1")
    assert instruction["automatic_spend_atoms"] == "0"
    original = capsule.read_bytes()
    assert b"preimage" not in original and data[1].agreement.nonce.encode() not in original
    capsule.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    with pytest.raises(SwapError, match="CONSUMER_RECOVERY_AUTH"):
        journal.funding_instruction(sid, capsule, **funding_args(data))
    capsule.write_bytes(original)
    bind(journal, sid, data, capsule)
    capsule.write_bytes(original)  # A bound session cannot request new funding.
    with pytest.raises(SwapError, match="CONSUMER_STATE"):
        journal.funding_instruction(sid, capsule, **funding_args(data))
    journal.close()


def test_recovery_seed_alone_is_not_negotiated_metadata_and_restore_never_funds(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    capsule = tmp_path / "swap.cswap"
    journal.export(sid, capsule)
    restored_dir = tmp_path / "restore"
    restored = ConsumerJournal(restored_dir / "consumer.sqlite", ROOT, data[0])
    result = restored.restore_for_reconciliation(capsule)
    assert result["state"] == "RECOVERY_REQUIRED"
    assert restored.get(sid)["preimage_exposed"] is True
    with pytest.raises(SwapError, match="CONSUMER_STATE"):
        restored.funding_instruction(sid, capsule, **funding_args(data))
    wrong = ConsumerJournal(tmp_path / "wrong" / "consumer.sqlite", bytes.fromhex("43" * 32), data[0])
    with pytest.raises(SwapError, match="CONSUMER_RECOVERY_AUTH"):
        wrong.restore_for_reconciliation(capsule)
    wrong.close()
    restored.close()
    journal.close()


def test_journal_caps_never_evict_unfinished_financial_state(tmp_path):
    policy = replace(ConsumerPolicy(BTX_GENESIS), max_records=3, max_active_per_maker=2)
    journal, sid, data = new_journal(tmp_path, policy=policy)
    for n in range(1, 30):
        _, terms, signatures, _, _, _ = fixture(policy=policy, nonce=f"{n:064x}")
        if n > 1:
            with pytest.raises(SwapError, match="CONSUMER_ACTIVE_CAP"):
                journal.create(terms, signatures, owner_identity=OWNER_ID, local_btx_public_key=PQ_OWNER, local_payout_scripts=PAYOUTS,
                               expected_origin=ORIGIN, expected_swap_index=terms.swap_index, expected_nonce=terms.agreement.nonce, verify_identity=verifier, maker_operator="maker-operator", now=NOW)
        else:
            journal.create(terms, signatures, owner_identity=OWNER_ID, local_btx_public_key=PQ_OWNER, local_payout_scripts=PAYOUTS,
                           expected_origin=ORIGIN, expected_swap_index=terms.swap_index, expected_nonce=terms.agreement.nonce, verify_identity=verifier, maker_operator="maker-operator", now=NOW)
    assert journal.db.execute("SELECT count(*) FROM consumer_sessions").fetchone()[0] == 2
    assert journal.get(sid)["phase"] == "PREPARED"
    journal.close()


def test_journal_compare_and_swap_rejects_parallel_stale_revision(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    old = journal.get(sid)
    other = ConsumerJournal(journal.path, ROOT, data[0])
    other._update(other.get(sid), phase="REVEALING", preimage_exposed=True)
    with pytest.raises(SwapError, match="CONSUMER_CONCURRENT_UPDATE"):
        journal._update(old, phase="REVEALING", preimage_exposed=True)
    with pytest.raises(SwapError, match="CONSUMER_EXPOSURE"):
        journal._update(journal.get(sid), preimage_exposed=False)
    other.close()
    journal.close()


def test_reveal_checks_fresh_sources_and_persists_exposure_before_signer_failure(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    _, terms, _, sources, views, _ = data
    capsule = tmp_path / "swap.cswap"
    journal.export(sid, capsule)
    bind(journal, sid, data, capsule)
    plan = journal.claim_plan(sid, data[1].agreement.short_leg.payout, "1000")
    calls = []

    def signer(terms, plan, secret):
        calls.append(hashlock(secret))
        assert journal.get(sid)["phase"] == "REVEALING"
        assert journal._read_capsule(capsule)["preimage_exposed"] is True
        raise RuntimeError("signer unavailable after preimage was provided")

    args = dict(approved_plan_id=plan["plan_id"], long_sources=sources[0], short_sources=sources[1],
                now=lambda: NOW, recovery_path=capsule, local_signer=signer, verify_signed_transaction=lambda *_: False)
    disagree = [views[1][0], replace(views[1][1], tip_hash="9" * 64)]
    with pytest.raises(SwapError, match="CONSUMER_DISAGREEMENT"):
        journal.reveal_to_local_signer(sid, plan, fetch_views=lambda: (views[0], disagree), **args)
    assert not calls and not journal.get(sid)["preimage_exposed"]
    with pytest.raises(RuntimeError, match="signer unavailable"):
        journal.reveal_to_local_signer(sid, plan, fetch_views=lambda: views, **args)
    assert calls == [terms.agreement.short_leg.hashlock]
    assert journal.get(sid)["preimage_exposed"] is True
    with pytest.raises(SwapError, match="CONSUMER_STATE"):
        journal.claim_plan(sid, data[1].agreement.short_leg.payout, "1000")
    journal.close()


def test_claim_destination_fee_and_owner_approval_cannot_change(tmp_path):
    journal, sid, data = new_journal(tmp_path, direction="buy_btc")
    capsule = tmp_path / "swap.cswap"
    bind(journal, sid, data, capsule)
    with pytest.raises(SwapError, match="CONSUMER_DESTINATION"):
        journal.claim_plan(sid, "0014" + "99" * 20, "1000")
    with pytest.raises(SwapError, match="CONSUMER_FEE"):
        journal.claim_plan(sid, DEST, "1001")
    plan = journal.claim_plan(sid, data[1].agreement.short_leg.payout, "1000")
    with pytest.raises(SwapError, match="CONSUMER_APPROVAL"):
        journal.reveal_to_local_signer(sid, plan, approved_plan_id="0" * 64, fetch_views=lambda: data[4],
                                       long_sources=data[3][0], short_sources=data[3][1], now=lambda: NOW,
                                       recovery_path=capsule, local_signer=lambda *_: None, verify_signed_transaction=lambda *_: False)
    assert journal.get(sid)["preimage_exposed"] is False
    journal.close()


def test_quorum_refuses_endpoint_aliases(tmp_path):
    policy, terms, _, sources, views, outpoints = fixture()
    sources[1][1] = replace(sources[1][1], origin=sources[1][0].origin)
    with pytest.raises(SwapError, match="CONSUMER_SOURCES"):
        verify_lock_quorum(terms.agreement.short_leg, outpoints[1], views[1], policy=policy,
                           sources=sources[1], maker_operator="maker-operator", now=NOW)


def test_btx_leaf_encoding_has_exact_two_leaf_controls():
    result = btx_htlc("a" * 64, PQ_OWNER, PQ_MAKER, 250)
    assert len(bytes.fromhex(result["claim_control"])) == len(bytes.fromhex(result["refund_control"])) == 33
    assert bytes.fromhex(result["claim_leaf"]).startswith(b"\x82\x01\x20\x88\xa8\x20")
    assert bytes.fromhex(result["claim_leaf"])[-1] == 0xbb
    assert len(bytes.fromhex(result["script_pubkey"])) == 34
    with pytest.raises(SwapError, match="BTX_PQ_KEY"):
        btx_htlc("a" * 64, PQ_OWNER, PQ_OWNER, 250)


def test_funding_recovery_refuses_unsafe_paths_and_permissions(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    capsule = tmp_path / "swap.cswap"
    journal.export(sid, capsule)
    if os.name != "nt":
        capsule.chmod(0o644)
        with pytest.raises(SwapError, match="CONSUMER_PERMISSIONS"):
            journal.funding_instruction(sid, capsule, **funding_args(data))
        capsule.chmod(0o600)
        link = tmp_path / "link.cswap"
        link.symlink_to(capsule)
        with pytest.raises(OSError):
            journal.funding_instruction(sid, link, **funding_args(data))
    journal.close()


def test_wallet_owned_payout_substitution_is_rejected_even_with_signatures():
    policy, terms, _, _, _, _ = fixture()
    leg = replace(terms.agreement.short_leg, payout="5220" + "99" * 32)
    terms = replace(terms, agreement=replace(terms.agreement, short_leg=leg))
    with pytest.raises(SwapError, match="CONSUMER_DESTINATION"):
        check(terms, signature_set(terms), policy)


def test_no_funding_before_independent_chain_timing_checks(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    capsule = tmp_path / "swap.cswap"
    journal.export(sid, capsule)
    args = funding_args(data)
    args["short_tips"][1] = replace(args["short_tips"][1], tip_hash="9" * 64)
    with pytest.raises(SwapError, match="CONSUMER_DISAGREEMENT"):
        journal.funding_instruction(sid, capsule, **args)
    args = funding_args(data)
    args["short_tips"] = [replace(v, tip_height=data[1].agreement.short_leg.lock_value) for v in args["short_tips"]]
    with pytest.raises(SwapError, match="CONSUMER_CLAIM_CUTOFF"):
        journal.funding_instruction(sid, capsule, **args)
    journal.close()


def test_actual_btc_claim_signature_and_confirmation_monitor_reopen_after_reorg(tmp_path):
    journal, sid, data = new_journal(tmp_path, direction="buy_btc")
    policy, terms, _, sources, views, outpoints = data
    capsule = tmp_path / "swap.cswap"
    bind(journal, sid, data, capsule)
    plan = journal.claim_plan(sid, DEST, "1000")
    result = journal.reveal_to_local_signer(
        sid, plan, approved_plan_id=plan["plan_id"], fetch_views=lambda: views,
        long_sources=sources[0], short_sources=sources[1], now=lambda: NOW, recovery_path=capsule,
        local_signer=lambda t, p, secret: sign_btc_consumer_transaction(ROOT, policy, t, p, secret),
        verify_signed_transaction=verify_btc_consumer_transaction)
    assert journal.get(sid)["phase"] == "CLAIM_SIGNED"
    assert verify_btc_consumer_transaction(terms, plan, result)
    tx = Transaction.decode(bytes.fromhex(result["raw_hex"]))
    tx.outputs[0].atoms -= 1
    assert not verify_btc_consumer_transaction(terms, plan, {"txid": tx.txid, "raw_hex": tx.encode().hex()})
    tips = funding_args(data)["short_tips"]
    unconfirmed = [SpendView(t, outpoints[1]["txid"], outpoints[1]["vout"], result["txid"], "0" * 64, 0) for t in tips]
    response = journal.confirmation_update(sid, kind="claim", views=unconfirmed, sources=sources[1], now=NOW, recovery_path=capsule)
    assert response["phase"] == "CLAIM_BROADCAST" and response["confirmations"] == 0
    confirmed = [replace(v, block_hash="7" * 64, block_height=995) for v in unconfirmed]
    response = journal.confirmation_update(sid, kind="claim", views=confirmed, sources=sources[1], now=NOW, recovery_path=capsule)
    assert response["phase"] == "CLAIM_CONFIRMED" and response["confirmations"] == 6
    response = journal.confirmation_update(sid, kind="claim", views=unconfirmed, sources=sources[1], now=NOW, recovery_path=capsule)
    assert response["phase"] == "CLAIM_BROADCAST"
    assert journal.get(sid)["preimage_exposed"] is True
    journal.close()


def test_maker_never_locks_refund_uses_no_preimage_and_survives_restore(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    policy, terms, _, sources, views, outpoints = data
    capsule = tmp_path / "swap.cswap"
    journal.export(sid, capsule)
    journal.bind_long_funding(sid, outpoints[0], views=views[0], sources=sources[0], now=NOW, recovery_path=capsule)
    assert journal.get(sid)["short_outpoint"] is None
    with pytest.raises(SwapError, match="CONSUMER_REFUND_EARLY"):
        journal.refund_plan(sid, views=views[0], sources=sources[0], now=NOW,
                            fee_atoms="1000", destination_script=DEST)
    recovery = ConsumerJournal(tmp_path / "new-device" / "state.sqlite", ROOT, policy)
    recovery.restore_for_reconciliation(capsule)
    restored_capsule = tmp_path / "new-device" / "restored.cswap"
    recovery.export(sid, restored_capsule)
    mature = [replace(v, tip_height=terms.agreement.long_leg.lock_value) for v in views[0]]
    plan = recovery.refund_plan(sid, views=mature, sources=sources[0], now=NOW,
                                fee_atoms="1000", destination_script=DEST)
    assert plan["preimage_required"] is False
    assert plan["claim_can_still_race"] is True
    result = recovery.sign_refund(
        sid, plan, approved_plan_id=plan["plan_id"], fetch_views=lambda: mature, sources=sources[0],
        now=lambda: NOW, recovery_path=restored_capsule,
        local_signer=lambda t, p: sign_btc_consumer_transaction(ROOT, policy, t, p),
        verify_signed_transaction=verify_btc_consumer_transaction)
    tx = Transaction.decode(bytes.fromhex(result["raw_hex"]))
    assert tx.locktime == terms.agreement.long_leg.lock_value
    assert len(tx.inputs[0].witness) == 3 and tx.inputs[0].witness[1] == b""
    secret = derive_material(ROOT, policy, terms.swap_index, terms.agreement.nonce, "preimage")
    assert secret not in tx.inputs[0].witness
    assert recovery.get(sid)["phase"] == "REFUND_SIGNED"
    recovery.close()
    journal.close()


def test_validation_failure_after_signing_preserves_exposure(tmp_path):
    journal, sid, data = new_journal(tmp_path, direction="buy_btc")
    capsule = tmp_path / "swap.cswap"
    bind(journal, sid, data, capsule)
    plan = journal.claim_plan(sid, DEST, "1000")
    with pytest.raises(SwapError, match="CONSUMER_SIGNED_TX"):
        journal.reveal_to_local_signer(
            sid, plan, approved_plan_id=plan["plan_id"], fetch_views=lambda: data[4],
            long_sources=data[3][0], short_sources=data[3][1], now=lambda: NOW, recovery_path=capsule,
            local_signer=lambda t, p, secret: {"txid": "1" * 64, "raw_hex": "00"},
            verify_signed_transaction=verify_btc_consumer_transaction)
    assert journal.get(sid)["preimage_exposed"] is True
    assert journal.get(sid)["phase"] == "REVEALING"
    journal.close()


def test_offline_refund_recovers_without_either_index_or_preimage(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    policy, terms, _, sources, views, outpoints = data
    capsule = tmp_path / "before-funding.cswap"
    journal.export(sid, capsule)
    restored = ConsumerJournal(tmp_path / "offline" / "state.sqlite", ROOT, policy)
    restored.restore_for_reconciliation(capsule)
    current = tmp_path / "offline" / "current.cswap"
    # The older capsule has the full script but no txid. Discover that output
    # once, authenticate it independently, then recovery can work offline.
    restored.recover_long_outpoint(sid, outpoints[0], views=views[0], sources=sources[0], now=NOW, recovery_path=current)
    plan = restored.refund_plan(sid, fee_atoms="1000", destination_script=DEST, offline=True)
    assert plan["requires_maturity_before_broadcast"]

    def unavailable():
        raise AssertionError("Offline refund must not call an index")

    result = restored.sign_refund(
        sid, plan, approved_plan_id=plan["plan_id"], fetch_views=unavailable, sources=[], now=lambda: NOW,
        recovery_path=current, local_signer=lambda t, p: sign_btc_consumer_transaction(ROOT, policy, t, p),
        verify_signed_transaction=verify_btc_consumer_transaction)
    tx = Transaction.decode(bytes.fromhex(result["raw_hex"]))
    assert tx.locktime == terms.agreement.long_leg.lock_value
    assert tx.inputs[0].sequence == 0xfffffffd
    assert tx.inputs[0].witness[1] == b""
    assert restored.get(sid)["phase"] == "REFUND_SIGNED"
    restored.close()
    journal.close()


def test_late_claim_remains_cryptographically_valid_but_consumer_cutoff_rejects_it(tmp_path):
    journal, sid, data = new_journal(tmp_path, direction="buy_btc")
    policy, terms, _, sources, views, _ = data
    capsule = tmp_path / "swap.cswap"
    bind(journal, sid, data, capsule)
    plan = journal.claim_plan(sid, DEST, "1000")
    secret = derive_material(ROOT, policy, terms.swap_index, terms.agreement.nonce, "preimage")
    # The signature and hashlock path do not contain a claim-expiry predicate.
    signed = sign_btc_consumer_transaction(ROOT, policy, terms, plan, secret)
    assert verify_btc_consumer_transaction(terms, plan, signed)
    after_refund = replace(views[1][0], tip_height=terms.agreement.short_leg.lock_value + 1)
    with pytest.raises(SwapError, match="CONSUMER_CLAIM_CUTOFF"):
        check_reveal_window(terms, views[0][0], after_refund, policy=policy, now=NOW)
    # No external Bitcoin node is invoked by this test; consensus race behavior
    # is specified separately and native BTX functional tests cover its guards.
    journal.close()


def test_derivation_context_reserved_locally_and_never_reused_for_another_agreement(tmp_path):
    journal, sid, data = new_journal(tmp_path)
    policy, terms, _, _, _, _ = data
    first = journal.reserve_context()
    second_process = ConsumerJournal(journal.path, ROOT, policy)
    second = second_process.reserve_context()
    assert second["swap_index"] == first["swap_index"] + 1
    assert second["nonce"] != first["nonce"]
    with pytest.raises(SwapError, match="CONSUMER_DERIVATION"):
        check(terms, signature_set(terms), policy, expected_nonce="0" * 64)
    a = replace(terms.agreement, quote_id="9" * 64)
    reused = replace(terms, agreement=a)
    with pytest.raises(SwapError, match="CONSUMER_CONTEXT_REUSE"):
        journal.create(reused, signature_set(reused), owner_identity=OWNER_ID, local_btx_public_key=PQ_OWNER,
                       local_payout_scripts=PAYOUTS, expected_origin=ORIGIN,
                       expected_swap_index=terms.swap_index, expected_nonce=terms.agreement.nonce,
                       verify_identity=verifier, maker_operator="another-maker-operator", now=NOW)
    assert journal.get(sid)["preimage_exposed"] is False
    second_process.close()
    journal.close()


def test_caller_cannot_mutate_approved_claim_outpoint_during_fetch(tmp_path):
    journal, sid, data = new_journal(tmp_path, direction="buy_btc")
    capsule = tmp_path / "swap.cswap"
    bind(journal, sid, data, capsule)
    plan = journal.claim_plan(sid, DEST, "1000")
    approved = plan["plan_id"]
    expected_outpoint = dict(plan["outpoint"])

    def fetch():
        plan["outpoint"]["txid"] = "7" * 64
        plan["fee_atoms"] = "1"
        return data[4]

    result = journal.reveal_to_local_signer(
        sid, plan, approved_plan_id=approved, fetch_views=fetch,
        long_sources=data[3][0], short_sources=data[3][1], now=lambda: NOW, recovery_path=capsule,
        local_signer=lambda t, p, secret: sign_btc_consumer_transaction(ROOT, data[0], t, p, secret),
        verify_signed_transaction=verify_btc_consumer_transaction)
    tx = Transaction.decode(bytes.fromhex(result["raw_hex"]))
    assert (tx.inputs[0].txid, tx.inputs[0].vout) == (expected_outpoint["txid"], expected_outpoint["vout"])
    assert tx.outputs[0].atoms == 99000
    journal.close()


def test_delayed_recovery_export_refuses_before_local_secret_handoff(tmp_path, monkeypatch):
    journal, sid, data = new_journal(tmp_path, direction="buy_btc")
    capsule = tmp_path / "swap.cswap"
    bind(journal, sid, data, capsule)
    plan = journal.claim_plan(sid, DEST, "1000")
    clock, calls = [NOW], []
    original_export = journal.export

    def slow_export(*args):
        result = original_export(*args)
        clock[0] += 61
        return result

    monkeypatch.setattr(journal, "export", slow_export)
    with pytest.raises(SwapError, match="CONSUMER_STALE_VIEW"):
        journal.reveal_to_local_signer(
            sid, plan, approved_plan_id=plan["plan_id"], fetch_views=lambda: data[4],
            long_sources=data[3][0], short_sources=data[3][1], now=lambda: clock[0], recovery_path=capsule,
            local_signer=lambda *_: calls.append("secret received"), verify_signed_transaction=lambda *_: False)
    assert not calls
    assert journal.get(sid)["preimage_exposed"] is True
    assert journal.get(sid)["phase"] == "REVEALING"
    journal.close()


def test_oversized_record_refused_before_mutation_and_prior_record_still_decrypts(tmp_path):
    journal, sid, _ = new_journal(tmp_path)
    old = journal.get(sid)
    with pytest.raises(SwapError, match="FRAME_LIMIT"):
        journal._update(old, claim_hex="00" * 16384, refund_hex="00" * 16384)
    assert journal.get(sid) == old
    journal.close()


def test_regtest_label_cannot_enable_a_mainnet_genesis():
    with pytest.raises(SwapError, match="CONSUMER_RELEASE_GATED"):
        ConsumerPolicy("75a998a39d2d6e25a9ca7de2cc659309c4105839c06cd435ba2b1aabf0fa4601")


def test_published_consumer_interface_vectors_are_reproducible():
    vector = json.loads((Path(__file__).resolve().parents[3] / "doc/swapnet/consumer_v1_vectors.json").read_text())
    assert vector["test_only"] is True
    policy = ConsumerPolicy(**vector["policy"])
    context = vector["derivation_context"]
    root = bytes.fromhex(context["consumer_root_hex"])
    assert policy.id == vector["policy_id"]
    for purpose, expected in vector["derived_32_bytes"].items():
        assert derive_material(root, policy, context["swap_index"], context["nonce"], purpose).hex() == expected
    for role, expected in vector["btc_public_keys"].items():
        key = derive_btc_key(root, policy, context["swap_index"], context["nonce"], role)
        assert key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex() == expected
    script = vector["p2mr_template_input"]
    assert btx_htlc(script["hashlock"], script["claim_pubkey"], script["refund_pubkey"], script["refund_height"]) == vector["p2mr_template_output"]


def test_signing_refuses_a_frozen_integer_clock_before_exposure(tmp_path):
    journal, sid, data = new_journal(tmp_path, direction="buy_btc")
    capsule = tmp_path / "swap.cswap"
    bind(journal, sid, data, capsule)
    plan = journal.claim_plan(sid, DEST, "1000")
    with pytest.raises(SwapError, match="CONSUMER_CLOCK"):
        journal.reveal_to_local_signer(
            sid, plan, approved_plan_id=plan["plan_id"], fetch_views=lambda: data[4],
            long_sources=data[3][0], short_sources=data[3][1], now=NOW, recovery_path=capsule,
            local_signer=lambda *_: None, verify_signed_transaction=lambda *_: False)
    assert journal.get(sid)["preimage_exposed"] is False
    journal.close()
