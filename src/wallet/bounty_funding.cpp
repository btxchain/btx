// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <wallet/bounty_funding.h>

#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <modelnet/bounty.h>
#include <modelnet/types.h>
#include <optional>
#include <policy/policy.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/pqm.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <span.h>
#include <streams.h>
#include <support/cleanse.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace wallet {
namespace {

bool NormalizeKey(const std::string& in, std::string& out, std::string& err)
{
    std::string s = in;
    if (s.empty()) {
        err = "PQ key is empty";
        return false;
    }
    if (s.rfind("pk_slh(", 0) == 0) {
        // One entry is one key: the council size, threshold and duplicate
        // checks count entries.
        const std::string inner = s.size() > 8 && s.back() == ')' ? s.substr(7, s.size() - 8) : std::string{};
        const auto key = IsHex(inner) ? ParseHex(inner) : std::vector<unsigned char>{};
        if (key.size() != SLHDSA128S_PUBKEY_SIZE) {
            err = "pk_slh() key must be SLH-DSA-128s hex";
            return false;
        }
        out = strprintf("pk_slh(%s)", HexStr(key));
        return true;
    }
    if (IsHex(s)) {
        s = ToLower(s);
        const auto key = ParseHex(s);
        if (key.size() == MLDSA44_PUBKEY_SIZE) {
            out = HexStr(key);
            return true;
        }
        err = "council/refund key must be ML-DSA-44 hex";
        return false;
    }
    err = "PQ key";
    return false;
}

bool ExpandDescriptor(const std::string& descriptor, CScript& script, std::string& canonical, std::string& err)
{
    FlatSigningProvider provider;
    std::string parse_err;
    auto parsed = Parse(descriptor, provider, parse_err, /*require_checksum=*/false);
    if (parsed.empty() || !parsed[0]) {
        err = parse_err.empty() ? "descriptor parse failed" : parse_err;
        return false;
    }
    canonical = parsed[0]->ToString();
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    if (!parsed[0]->Expand(/*pos=*/0, DUMMY_SIGNING_PROVIDER, scripts, out) || scripts.size() != 1) {
        err = "descriptor expand failed";
        return false;
    }
    script = scripts[0];
    return true;
}

int CollectWalletPQKeys(CWallet& wallet, const std::vector<std::vector<unsigned char>>& pubkeys, FlatSigningProvider& provider);
bool KeyBytesFromNormalized(const std::string& n, std::vector<unsigned char>& out, std::string& err);

bool WalletCanSignRefundKey(CWallet& wallet, const std::string& refund_key, std::string& err)
{
    if (refund_key.empty()) {
        err = "refund pubkey is not a key this wallet can sign";
        return false;
    }
    std::string normalized;
    if (!NormalizeKey(refund_key, normalized, err)) return false;
    std::vector<unsigned char> bytes;
    if (!KeyBytesFromNormalized(normalized, bytes, err)) return false;
    FlatSigningProvider provider;
    LOCK(wallet.cs_wallet);
    if (CollectWalletPQKeys(wallet, {bytes}, provider) != 1) {
        err = "refund pubkey is not a key this wallet can sign";
        return false;
    }
    return true;
}

bool GenerateWalletRefundKey(CWallet& wallet, std::string& refund_key, std::string& err)
{
    EnsureWalletIsUnlocked(wallet);
    const auto dest = wallet.GetNewChangeDestination(OutputType::P2MR);
    if (!dest) {
        err = util::ErrorString(dest).original;
        return false;
    }
    const CScript script = GetScriptForDestination(*dest);
    std::string candidate;
    {
        LOCK(wallet.cs_wallet);
        for (ScriptPubKeyMan* spk_man : wallet.GetAllScriptPubKeyMans()) {
            auto* desc_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
            if (desc_man == nullptr) continue;
            std::unique_ptr<FlatSigningProvider> keys = desc_man->GetSigningProvider(script, /*include_private=*/true);
            if (!keys) continue;
            for (const auto& [pk, pq] : keys->pq_keys) {
                (void)pq;
                if (keys->GetPQKey(pk) == nullptr) continue;
                if (pk.size() == MLDSA44_PUBKEY_SIZE) {
                    candidate = HexStr(pk);
                    break;
                }
                if (pk.size() == SLHDSA128S_PUBKEY_SIZE) {
                    candidate = strprintf("pk_slh(%s)", HexStr(pk));
                    break;
                }
            }
            if (!candidate.empty()) break;
        }
    }
    if (candidate.empty()) {
        err = "wallet could not generate a refund key it can sign";
        return false;
    }
    refund_key = candidate;
    return WalletCanSignRefundKey(wallet, refund_key, err);
}

bool EnsureWalletRefundKey(CWallet& wallet, std::string& refund_key, std::string& err)
{
    if (refund_key.empty()) return GenerateWalletRefundKey(wallet, refund_key, err);
    std::string normalized;
    if (!NormalizeKey(refund_key, normalized, err)) return false;
    refund_key = normalized;
    return WalletCanSignRefundKey(wallet, refund_key, err);
}

} // namespace

bool ExactTwoLeafTree(const std::string& descriptor, std::string& err)
{
    const int commas_refund = static_cast<int>(std::count(descriptor.begin(), descriptor.end(), ','));
    (void)commas_refund;
    const bool cltv = descriptor.find("cltv_multi_pq(") != std::string::npos ||
                       descriptor.find("cltv_sortedmulti_pq(") != std::string::npos;
    const bool htlc = descriptor.find("htlc_sha256(") != std::string::npos;
    const bool refund = descriptor.find("refund(") != std::string::npos;
    if (descriptor.find("ctv(") != std::string::npos) {
        err = "unsupported extra leaf";
        return false;
    }
    if (!(cltv || htlc) || !refund) {
        err = "exact two-leaf tree required";
        return false;
    }
    if (cltv && htlc) {
        err = "exact two leaves";
        return false;
    }
    const auto first = descriptor.find("mr(");
    if (first == std::string::npos) {
        err = "mr() required";
        return false;
    }
    if (descriptor.find("mr(", first + 3) != std::string::npos) {
        err = "nested mr forbidden";
        return false;
    }
    return true;
}

bool BuildBountyEscrowDescriptor(BountyEscrowPlan& plan, std::string& err)
{
    if (plan.award_height < 1 || plan.award_height >= 500000000 || plan.refund_height < 1 ||
        plan.refund_height >= 500000000) {
        err = "height range; timestamps >=500000000 rejected";
        return false;
    }
    // The refund leaf must open after the council award leaf. With
    // refund_height <= award_height the funder can take the principal back
    // as soon as, or before, the council can award it. Descriptor syntax is
    // unchanged: a plan with refund after award still builds the same mr().
    if (plan.refund_height <= plan.award_height) {
        err = "refund_height must exceed award_height";
        return false;
    }
    if (plan.council_keys.size() < 2 || plan.council_keys.size() > 8) {
        err = "council size/threshold";
        return false;
    }
    if (plan.threshold < 1 || plan.threshold > static_cast<int>(plan.council_keys.size())) {
        err = "council size/threshold";
        return false;
    }
    std::set<std::string> uniq;
    std::vector<std::string> keys;
    for (const auto& k : plan.council_keys) {
        std::string n;
        if (!NormalizeKey(k, n, err)) return false;
        if (!uniq.insert(n).second) {
            err = "duplicate council key";
            return false;
        }
        keys.push_back(n);
    }
    std::string refund;
    if (!NormalizeKey(plan.refund_key, refund, err)) return false;
    plan.refund_key = refund;
    if (plan.principal_atoms <= 0 || plan.principal_atoms > modelnet::MAX_MONEY_ATOMS) {
        err = "MoneyRange";
        return false;
    }
    std::string body = strprintf("mr(cltv_multi_pq(%u,%u", plan.award_height, plan.threshold);
    for (const auto& k : keys) body += "," + k;
    body += strprintf("),refund(%u,%s))", plan.refund_height, refund);
    const std::string with = AddChecksum(body);
    std::string canonical;
    if (!ExpandDescriptor(with, plan.output_script, canonical, err)) return false;
    if (!ExactTwoLeafTree(canonical, err)) return false;
    plan.descriptor = canonical;
    return true;
}

bool BuildStagedHtlcDescriptor(BountyEscrowPlan& plan, std::string& err)
{
    if (plan.refund_height < 1 || plan.refund_height >= 500000000) {
        err = "height range";
        return false;
    }
    std::string refund, claimant;
    if (!NormalizeKey(plan.refund_key, refund, err)) return false;
    if (!NormalizeKey(plan.claimant_key, claimant, err)) return false;
    plan.refund_key = refund;
    plan.claimant_key = claimant;
    if (plan.hashlock_hex.size() != 64) {
        err = "sha256 hashlock";
        return false;
    }
    const std::string body = strprintf("mr(htlc_sha256(%s,%s),refund(%u,%s))", ToLower(plan.hashlock_hex), claimant,
                                       plan.refund_height, refund);
    const std::string with = AddChecksum(body);
    std::string canonical;
    if (!ExpandDescriptor(with, plan.output_script, canonical, err)) return false;
    if (!ExactTwoLeafTree(canonical, err)) return false;
    plan.descriptor = canonical;
    return true;
}

bool LoadBountySecretRef(const std::string& secret_ref, std::vector<unsigned char>& preimage, std::string& err)
{
    if (secret_ref.empty() || secret_ref.find("..") != std::string::npos) {
        err = "secret_ref";
        return false;
    }
    if (secret_ref.rfind("os:", 0) == 0 || secret_ref.rfind("keyring:", 0) == 0) {
        err = "os/keyring secret_ref is not a spend handle; use a local 32-byte file";
        return false;
    }
    const fs::path path{fs::PathFromString(secret_ref)};
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        err = "secret_ref file";
        return false;
    }
    const auto size = fs::file_size(path, ec);
    if (ec || size == 0 || size > 128) {
        err = "secret_ref size";
        return false;
    }
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        err = "secret_ref file";
        return false;
    }
    std::string data(static_cast<size_t>(size), '\0');
    struct DataScrubber {
        std::string& buf;
        ~DataScrubber() {
            if (!buf.empty()) memory_cleanse(buf.data(), buf.size());
        }
    } scrubber{data};
    in.read(data.data(), static_cast<std::streamsize>(size));
    if (!in) {
        err = "secret_ref file";
        return false;
    }
    if (data.size() == 32) {
        preimage.assign(data.begin(), data.end());
        return true;
    }
    while (!data.empty() && (data.back() == '\n' || data.back() == '\r' || data.back() == ' ' || data.back() == '\t')) {
        data.pop_back();
    }
    if (IsHex(data) && data.size() == 64) {
        preimage = ParseHex(ToLower(data));
        return preimage.size() == 32;
    }
    err = "secret_ref must be 32 raw bytes or 64 hex chars";
    return false;
}

bool PrepareBountyFunding(CWallet& wallet, BountyEscrowPlan& plan, std::string& err)
{
    // Always derive the two-leaf escrow. A caller output_script is accepted only
    // when its bytes equal that script; it never selects where the principal goes.
    const CScript supplied = plan.output_script;
    plan.output_script.clear();
    plan.descriptor.clear();
    if (!EnsureWalletRefundKey(wallet, plan.refund_key, err)) return false;
    const bool staged = plan.mode == "STAGED_RELEASE" ||
                        (!plan.hashlock_hex.empty() && !plan.claimant_key.empty());
    if (staged) {
        plan.mode = "STAGED_RELEASE";
        if (!BuildStagedHtlcDescriptor(plan, err)) return false;
    } else if (!BuildBountyEscrowDescriptor(plan, err)) {
        return false;
    }
    if (plan.output_script.empty() || !ExactTwoLeafTree(plan.descriptor, err)) {
        if (err.empty()) err = "derived two-leaf script required";
        return false;
    }
    if (!supplied.empty() && supplied != plan.output_script) {
        err = "output_script does not match the derived two-leaf escrow";
        return false;
    }
    if (plan.fee_reserve_atoms > 0 && plan.fee_atoms > plan.fee_reserve_atoms) {
        err = "reserve exceeded";
        return false;
    }
    CTxDestination dest;
    if (!ExtractDestination(plan.output_script, dest)) dest = CNoDestination(plan.output_script);
    const std::vector<CRecipient> recipients{{dest, plan.principal_atoms, /*fSubtractFeeFromAmount=*/false}};
    CCoinControl coin_control;
    wallet.BlockUntilSyncedToCurrentChain();
    LOCK(wallet.cs_wallet);
    auto res = CreateTransaction(wallet, recipients, /*change_pos=*/std::nullopt, coin_control, /*sign=*/false);
    if (!res) {
        err = util::ErrorString(res).original;
        return false;
    }
    if (plan.fee_reserve_atoms > 0 && res->fee > plan.fee_reserve_atoms) {
        err = "reserve exceeded";
        return false;
    }
    plan.fee_atoms = res->fee;
    plan.unsigned_hex = EncodeHexTx(*res->tx);
    plan.unsigned_txid = res->tx->GetHash().ToUint256();
    if (plan.plan_id.empty()) plan.plan_id = plan.unsigned_txid.GetHex();
    return true;
}

bool InspectBountyTransaction(const BountyEscrowPlan& plan_in, const CMutableTransaction& tx, UniValue& out, std::string& err, const CWallet* change_wallet)
{
    BountyEscrowPlan plan = plan_in;
    const CScript supplied = plan.output_script;
    plan.output_script.clear();
    plan.descriptor.clear();
    const bool staged = plan.mode == "STAGED_RELEASE" ||
                        (!plan.hashlock_hex.empty() && !plan.claimant_key.empty());
    if (staged) {
        if (!BuildStagedHtlcDescriptor(plan, err)) return false;
    } else if (!BuildBountyEscrowDescriptor(plan, err)) {
        return false;
    }
    if (plan.output_script.empty() || !ExactTwoLeafTree(plan.descriptor, err)) {
        if (err.empty()) err = "derived two-leaf script required";
        return false;
    }
    if (!supplied.empty() && supplied != plan.output_script) {
        err = "output_script does not match the derived two-leaf escrow";
        return false;
    }
    if (plan.principal_atoms <= 0) {
        err = "principal_atoms required";
        return false;
    }
    out.setObject();
    out.pushKV("inputs", static_cast<int>(tx.vin.size()));
    out.pushKV("outputs", static_cast<int>(tx.vout.size()));
    int found = 0;
    bool extra = false;
    for (const auto& vout : tx.vout) {
        if (vout.scriptPubKey == plan.output_script) {
            if (vout.nValue != plan.principal_atoms) {
                err = "principal changed";
                return false;
            }
            ++found;
            continue;
        }
        if (change_wallet != nullptr) {
            LOCK(change_wallet->cs_wallet);
            if (!OutputIsChange(*change_wallet, vout)) extra = true;
        } else {
            extra = true;
        }
    }
    if (found != 1) {
        err = found == 0 ? "escrow output missing or keys/heights mutated" : "more than one escrow output";
        return false;
    }
    if (extra) {
        err = "unauthorized extra output";
        return false;
    }
    uint256 expect = plan.unsigned_txid;
    if (!plan.unsigned_hex.empty()) {
        CMutableTransaction planned;
        if (!DecodeHexTx(planned, plan.unsigned_hex, /*try_no_witness=*/true, /*try_witness=*/true)) {
            err = "unsigned plan required";
            return false;
        }
        const uint256 planned_id = planned.GetHash().ToUint256();
        if (expect.IsNull()) expect = planned_id;
        else if (expect != planned_id) {
            err = "transaction fingerprint mutated";
            return false;
        }
    }
    if (expect.IsNull()) {
        err = "unsigned plan required";
        return false;
    }
    CMutableTransaction skel = tx;
    for (auto& in : skel.vin) {
        in.scriptSig.clear();
        in.scriptWitness.SetNull();
    }
    const uint256 skel_id = skel.GetHash().ToUint256();
    if (skel_id != expect && tx.GetHash().ToUint256() != expect) {
        err = "transaction fingerprint mutated";
        return false;
    }
    out.pushKV("escrow_output_present", true);
    out.pushKV("unauthorized_extra_output", false);
    out.pushKV("descriptor", plan.descriptor);
    out.pushKV("sighash", "ALL");
    return true;
}

bool SignBountyTransaction(CWallet& wallet, BountyEscrowPlan& plan, CMutableTransaction& tx, std::string& err)
{
    UniValue insp;
    if (!InspectBountyTransaction(plan, tx, insp, err, &wallet)) return false;
    if (!WalletCanSignRefundKey(wallet, plan.refund_key, err)) return false;
    EnsureWalletIsUnlocked(wallet);
    LOCK(wallet.cs_wallet);
    std::map<COutPoint, Coin> coins;
    for (const CTxIn& txin : tx.vin) {
        if (!coins.emplace(txin.prevout, Coin()).second) {
            err = "duplicate funding input";
            return false;
        }
    }
    wallet.chain().findCoins(coins);
    // The plan and the transaction come from the caller, and the fingerprint
    // check above compares the transaction with the caller's own unsigned_hex.
    // So bound what the signature can cost here: every input must be an
    // unspent coin of this wallet, and the fee may not exceed the plan's fee
    // reserve or this wallet's -maxtxfee.
    CAmount input_atoms{0};
    for (const auto& [outpoint, coin] : coins) {
        if (coin.IsSpent()) {
            err = "funding input is missing or already spent";
            return false;
        }
        if (!(wallet.IsMine(coin.out) & ISMINE_SPENDABLE)) {
            err = "funding input is not owned by this wallet";
            return false;
        }
        if (!MoneyRange(coin.out.nValue) || input_atoms > MAX_MONEY - coin.out.nValue) {
            err = "funding input total out of MoneyRange";
            return false;
        }
        input_atoms += coin.out.nValue;
    }
    CAmount output_atoms{0};
    for (const CTxOut& output : tx.vout) {
        if (!MoneyRange(output.nValue) || output_atoms > MAX_MONEY - output.nValue) {
            err = "funding output total out of MoneyRange";
            return false;
        }
        output_atoms += output.nValue;
    }
    if (input_atoms < output_atoms) {
        err = "funding inputs do not cover the outputs";
        return false;
    }
    const CAmount fee{input_atoms - output_atoms};
    if (plan.fee_reserve_atoms > 0 && fee > plan.fee_reserve_atoms) {
        err = "funding fee exceeds fee_reserve_atoms";
        return false;
    }
    if (fee > wallet.m_default_max_tx_fee) {
        err = "funding fee exceeds -maxtxfee";
        return false;
    }
    std::map<int, bilingual_str> input_errors;
    const bool complete = wallet.SignTransaction(tx, coins, SIGHASH_ALL, input_errors);
    if (!complete && !input_errors.empty()) {
        err = input_errors.begin()->second.original;
        return false;
    }
    return true;
}

UniValue BountyPlanToJson(const BountyEscrowPlan& plan)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("plan_id", plan.plan_id);
    o.pushKV("bounty_id", plan.bounty_id);
    o.pushKV("round_id", plan.round_id);
    o.pushKV("lot_id", plan.lot_id);
    o.pushKV("principal_atoms", std::to_string(plan.principal_atoms));
    o.pushKV("fee_reserve_atoms", std::to_string(plan.fee_reserve_atoms));
    o.pushKV("fee_atoms", plan.fee_atoms);
    o.pushKV("award_height", static_cast<int64_t>(plan.award_height));
    o.pushKV("refund_height", static_cast<int64_t>(plan.refund_height));
    o.pushKV("threshold", plan.threshold);
    // The council keys are part of the escrow terms: without them the plan
    // that prepare and sign return cannot rebuild the escrow for a refund.
    UniValue council(UniValue::VARR);
    for (const auto& k : plan.council_keys) council.push_back(k);
    o.pushKV("council_keys", council);
    o.pushKV("refund_key", plan.refund_key);
    o.pushKV("descriptor", plan.descriptor);
    if (!plan.output_script.empty()) o.pushKV("output_script", HexStr(plan.output_script));
    if (!plan.unsigned_hex.empty()) o.pushKV("unsigned_hex", plan.unsigned_hex);
    if (!plan.unsigned_txid.IsNull()) o.pushKV("unsigned_txid", plan.unsigned_txid.GetHex());
    if (!plan.destination.empty()) o.pushKV("destination", plan.destination);
    if (!plan.prev_txid.IsNull()) o.pushKV("prev_txid", plan.prev_txid.GetHex());
    if (plan.prev_vout >= 0) o.pushKV("prev_vout", plan.prev_vout);
    if (!plan.signed_hex.empty()) {
        o.pushKV("signed_hex", plan.signed_hex);
        o.pushKV("hex", plan.signed_hex);
    }
    if (!plan.psbt.empty()) {
        o.pushKV("psbt", plan.psbt);
        o.pushKV("signatures", plan.signatures);
    }
    o.pushKV("complete", plan.complete);
    if (!plan.selected_path.empty()) o.pushKV("selected_path", plan.selected_path);
    if (!plan.mode.empty()) o.pushKV("mode", plan.mode);
    if (!plan.hashlock_hex.empty()) o.pushKV("hashlock_hex", plan.hashlock_hex);
    if (!plan.claimant_key.empty()) o.pushKV("claimant_key", plan.claimant_key);
    o.pushKV("automatic_spend", 0);
    o.pushKV("helper_defaults", false);
    return o;
}

bool ParseBountyPlan(const UniValue& o, BountyEscrowPlan& plan, std::string& err)
{
    plan = {};
    if (!o.isObject()) {
        err = "plan object";
        return false;
    }
    if (o.exists("secret") || o.exists("preimage") || o.exists("preimage_hex")) {
        err = "preimages are not accepted on the wire; use secret_ref";
        return false;
    }
    auto S = [&](const char* k, std::string& d) {
        if (o.exists(k) && o[k].isStr()) d = o[k].get_str();
    };
    S("bounty_id", plan.bounty_id);
    S("round_id", plan.round_id);
    S("lot_id", plan.lot_id);
    S("plan_id", plan.plan_id);
    S("refund_key", plan.refund_key);
    S("descriptor", plan.descriptor);
    S("unsigned_hex", plan.unsigned_hex);
    S("claimant_key", plan.claimant_key);
    S("hashlock_hex", plan.hashlock_hex);
    S("destination", plan.destination);
    S("signed_hex", plan.signed_hex);
    S("psbt", plan.psbt);
    S("selected_path", plan.selected_path);
    S("mode", plan.mode);
    // Amounts are read like principal_atoms: canonical decimal strings or
    // non-negative integers. A sloppy parse here ("0.5" -> 0, "-5" -> -5)
    // used to switch off the fee_reserve_atoms cap without an error.
    auto A = [&](const char* k, int64_t& d) -> bool {
        if (!o.exists(k)) return true;
        const UniValue& v = o[k];
        if (v.isStr()) {
            if (modelnet::CanonicalAtoms(v.get_str(), d, err)) return true;
        } else if (v.isNum()) {
            d = v.getInt<int64_t>();
            if (MoneyRange(d)) return true;
        }
        err = std::string{k} + ": canonical non-negative atoms required";
        return false;
    };
    if (!A("principal_atoms", plan.principal_atoms)) return false;
    if (!A("fee_reserve_atoms", plan.fee_reserve_atoms)) return false;
    if (!A("fee_atoms", plan.fee_atoms)) return false;
    // CLTV heights: refuse values that would wrap in uint32_t or be read as a time.
    auto H = [&](const char* k, uint32_t& d) -> bool {
        if (!o.exists(k)) return true;
        const int64_t h = o[k].getInt<int64_t>();
        if (h < 0 || h >= LOCKTIME_THRESHOLD) {
            err = std::string{k} + " out of range";
            return false;
        }
        d = static_cast<uint32_t>(h);
        return true;
    };
    if (!H("award_height", plan.award_height)) return false;
    if (!H("refund_height", plan.refund_height)) return false;
    if (o.exists("threshold")) plan.threshold = o["threshold"].getInt<int>();
    if (o.exists("council_keys") && o["council_keys"].isArray()) {
        for (const auto& k : o["council_keys"].getValues()) plan.council_keys.push_back(k.get_str());
    }
    if (o.exists("output_script") && o["output_script"].isStr()) {
        const auto raw = ParseHex(o["output_script"].get_str());
        plan.output_script = CScript(raw.begin(), raw.end());
    }
    if (o.exists("unsigned_txid") && o["unsigned_txid"].isStr()) {
        const auto parsed = uint256::FromHex(o["unsigned_txid"].get_str());
        if (parsed) plan.unsigned_txid = *parsed;
    }
    if (o.exists("refund_pubkey") && plan.refund_key.empty()) plan.refund_key = o["refund_pubkey"].get_str();
    auto parse_txid = [&](const std::string& hex) -> bool {
        const auto parsed = uint256::FromHex(hex);
        if (!parsed) {
            err = "prev_txid";
            return false;
        }
        plan.prev_txid = *parsed;
        return true;
    };
    auto V = [&](const UniValue& v) -> bool {
        const int64_t n = v.getInt<int64_t>();
        if (n < 0 || n > std::numeric_limits<int>::max()) {
            err = "prev_vout";
            return false;
        }
        plan.prev_vout = static_cast<int>(n);
        return true;
    };
    if (o.exists("prevout") && o["prevout"].isObject()) {
        const UniValue& p = o["prevout"];
        if (p.exists("txid") && p["txid"].isStr() && !parse_txid(p["txid"].get_str())) return false;
        if (p.exists("vout") && !V(p["vout"])) return false;
    }
    if (o.exists("txid") && o["txid"].isStr() && plan.prev_txid.IsNull() && !parse_txid(o["txid"].get_str())) {
        return false;
    }
    if (o.exists("vout") && plan.prev_vout < 0 && !V(o["vout"])) return false;
    if (o.exists("prev_txid") && o["prev_txid"].isStr() && !parse_txid(o["prev_txid"].get_str())) return false;
    if (o.exists("prev_vout") && !V(o["prev_vout"])) return false;
    if (o.exists("outpoint") && o["outpoint"].isStr()) {
        const std::string s = o["outpoint"].get_str();
        const auto colon = s.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= s.size()) {
            err = "outpoint";
            return false;
        }
        if (!parse_txid(s.substr(0, colon))) return false;
        uint32_t n;
        if (!ParseUInt32(s.substr(colon + 1), &n) || n > static_cast<uint32_t>(std::numeric_limits<int>::max())) {
            err = "outpoint";
            return false;
        }
        plan.prev_vout = static_cast<int>(n);
    }
    return true;
}

namespace {

bool IsBountyRefundLeaf(const std::vector<unsigned char>& script, std::vector<unsigned char>& pubkey_out)
{
    if (script.size() < 4) return false;
    size_t i = 0;
    if (script[0] == OP_0 || (script[0] >= OP_1 && script[0] <= OP_16)) {
        i = 1;
    } else if (script[0] >= 0x01 && script[0] <= 0x4b) {
        i = 1 + script[0];
    } else {
        return false;
    }
    if (i + 2 > script.size()) return false;
    if (script[i] != OP_CHECKLOCKTIMEVERIFY || script[i + 1] != OP_DROP) return false;
    PQAlgorithm algo{PQAlgorithm::ML_DSA_44};
    Span<const unsigned char> pubkey;
    size_t push_consumed{0};
    const size_t key_offset = i + 2;
    if (!ParseP2MRAnyPubkeyPush(script, key_offset, algo, pubkey, push_consumed)) return false;
    const size_t tail = key_offset + push_consumed;
    if (script.size() != tail + 1 || script[tail] != GetP2MRChecksigOpcode(algo)) return false;
    pubkey_out.assign(pubkey.begin(), pubkey.end());
    return true;
}

std::optional<int64_t> RefundLeafLocktime(const std::vector<unsigned char>& refund_leaf)
{
    const CScript script(refund_leaf.begin(), refund_leaf.end());
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> push;
    if (!script.GetOp(pc, opcode, push)) return std::nullopt;
    if (opcode >= OP_1 && opcode <= OP_16) return CScript::DecodeOP_N(opcode);
    try {
        return CScriptNum(push, /*fRequireMinimal=*/true, /*nMaxNumSize=*/5).GetInt64();
    } catch (const scriptnum_error&) {
        return std::nullopt;
    }
}

bool KeyBytesFromNormalized(const std::string& n, std::vector<unsigned char>& out, std::string& err)
{
    if (n.rfind("pk_slh(", 0) == 0) {
        const auto close = n.find(')');
        if (close == std::string::npos) {
            err = "PQ key";
            return false;
        }
        out = ParseHex(n.substr(7, close - 7));
        return !out.empty();
    }
    if (!IsHex(n)) {
        err = "PQ key";
        return false;
    }
    out = ParseHex(n);
    return !out.empty();
}

int CollectWalletPQKeys(CWallet& wallet, const std::vector<std::vector<unsigned char>>& pubkeys, FlatSigningProvider& provider)
{
    int found = 0;
    for (const auto& pk : pubkeys) {
        for (ScriptPubKeyMan* spk_man : wallet.GetAllScriptPubKeyMans()) {
            auto* desc_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
            if (desc_man == nullptr) continue;
            std::unique_ptr<FlatSigningProvider> keys = desc_man->GetSigningProvider(Span<const unsigned char>{pk});
            if (keys && keys->GetPQKey(pk) != nullptr) {
                provider.Merge(std::move(*keys));
                ++found;
                break;
            }
        }
    }
    return found;
}

} // namespace

bool InspectBountySpend(const BountyEscrowPlan& plan_in, const CMutableTransaction& tx, UniValue& out, std::string& err)
{
    BountyEscrowPlan plan = plan_in;
    if (plan.output_script.empty() && !plan.council_keys.empty() && !plan.refund_key.empty()) {
        if (!BuildBountyEscrowDescriptor(plan, err)) return false;
    }
    out.setObject();
    out.pushKV("inputs", static_cast<int>(tx.vin.size()));
    out.pushKV("outputs", static_cast<int>(tx.vout.size()));
    if (tx.vin.size() != 1 || tx.vout.size() != 1) {
        err = "exactly one input and one output";
        return false;
    }
    const bool claim = plan.selected_path == "claim";
    if (claim) {
        if (tx.vin[0].nSequence != CTxIn::SEQUENCE_FINAL) {
            err = "claim sequence must be final";
            return false;
        }
        if (tx.nLockTime != 0) {
            err = "claim locktime must be 0";
            return false;
        }
    } else if (tx.vin[0].nSequence == CTxIn::SEQUENCE_FINAL) {
        err = "sequence must be non-final for CLTV";
        return false;
    }
    if (plan.prev_vout >= 0) {
        if (tx.vin[0].prevout.n != static_cast<uint32_t>(plan.prev_vout) ||
            tx.vin[0].prevout.hash != Txid::FromUint256(plan.prev_txid)) {
            err = "wrong prevout";
            return false;
        }
    }
    const uint32_t locktime = tx.nLockTime;
    std::string path = plan.selected_path;
    if (path.empty()) {
        if (plan.award_height > 0 && locktime == plan.award_height) path = "award";
        else if (plan.refund_height > 0 && locktime == plan.refund_height) path = "refund";
    }
    if (path == "award" && plan.award_height > 0 && locktime != plan.award_height) {
        err = "locktime does not match award_height";
        return false;
    }
    if (path == "refund" && plan.refund_height > 0 && locktime != plan.refund_height) {
        err = "locktime does not match refund_height";
        return false;
    }
    if (path == "claim" && locktime != 0) {
        err = "claim locktime must be 0";
        return false;
    }
    if (path.empty() && !claim && (plan.award_height > 0 || plan.refund_height > 0) &&
        locktime != plan.award_height && locktime != plan.refund_height) {
        err = "locktime does not match award_height or refund_height";
        return false;
    }
    if (!plan.destination.empty()) {
        const CTxDestination dest = DecodeDestination(plan.destination);
        if (!IsValidDestination(dest) || tx.vout[0].scriptPubKey != GetScriptForDestination(dest)) {
            err = "destination mutated";
            return false;
        }
    }
    if (plan.principal_atoms > 0 && plan.fee_atoms > 0 &&
        tx.vout[0].nValue != plan.principal_atoms - plan.fee_atoms) {
        err = "principal changed";
        return false;
    }
    out.pushKV("escrow_output_present", false);
    out.pushKV("unauthorized_extra_output", false);
    out.pushKV("locktime", static_cast<int64_t>(locktime));
    out.pushKV("selected_path", path);
    out.pushKV("descriptor", plan.descriptor);
    out.pushKV("sighash", "ALL");
    out.pushKV("timelock_enforced", true);
    return true;
}

bool PrepareBountyLeafSpend(CWallet& wallet, BountyEscrowPlan& plan, BountySpendPath path, std::string& err, bool sign)
{
    if (plan.output_script.empty() || plan.descriptor.empty()) {
        if (!plan.hashlock_hex.empty() && !plan.claimant_key.empty()) {
            if (!BuildStagedHtlcDescriptor(plan, err)) return false;
        } else if (!BuildBountyEscrowDescriptor(plan, err)) {
            return false;
        }
    }
    if (path == BountySpendPath::AWARD && !plan.hashlock_hex.empty()) {
        err = "staged lots use preparebountyclaim";
        return false;
    }
    if (path == BountySpendPath::CLAIM) {
        if (plan.hashlock_hex.size() != 64 || plan.claim_preimage.size() != 32) {
            err = "claim requires hashlock and secret_ref";
            return false;
        }
        uint256 digest;
        CSHA256().Write(plan.claim_preimage.data(), plan.claim_preimage.size()).Finalize(digest.begin());
        const auto want = ParseHex(plan.hashlock_hex);
        if (want.size() != 32 || !std::equal(digest.begin(), digest.end(), want.begin())) {
            err = "SHA256(secret_ref) does not match hashlock";
            return false;
        }
    }
    if (plan.destination.empty()) {
        err = "destination required";
        return false;
    }
    if (plan.prev_vout < 0 || plan.prev_txid.IsNull()) {
        err = "funding outpoint required";
        return false;
    }
    const CTxDestination dest = DecodeDestination(plan.destination);
    if (!IsValidDestination(dest)) {
        err = "destination";
        return false;
    }
    const bool claim = path == BountySpendPath::CLAIM;
    const uint32_t locktime = claim ? 0 :
        (path == BountySpendPath::AWARD ? plan.award_height : plan.refund_height);
    if (!claim && (locktime < 1 || locktime >= 500000000)) {
        err = "height range; timestamps >=500000000 rejected";
        return false;
    }
    if (plan.fee_atoms <= 0) {
        err = "fee_atoms required";
        return false;
    }
    const int64_t fee = plan.fee_atoms;
    if (plan.fee_reserve_atoms > 0 && fee > plan.fee_reserve_atoms) {
        err = "reserve exceeded";
        return false;
    }
    plan.fee_atoms = fee;
    plan.selected_path = path == BountySpendPath::AWARD ? "award" :
                         (claim ? "claim" : "refund");

    FlatSigningProvider parse_provider;
    std::string parse_err;
    auto parsed = Parse(plan.descriptor, parse_provider, parse_err, /*require_checksum=*/false);
    if (parsed.empty() || !parsed[0]) {
        err = parse_err.empty() ? "descriptor parse failed" : parse_err;
        return false;
    }
    std::vector<CScript> scripts;
    FlatSigningProvider expand_out;
    if (!parsed[0]->Expand(/*pos=*/0, DUMMY_SIGNING_PROVIDER, scripts, expand_out) || scripts.size() != 1) {
        err = "descriptor expand failed";
        return false;
    }
    if (plan.output_script.empty()) plan.output_script = scripts[0];
    if (scripts[0] != plan.output_script) {
        err = "descriptor does not match output_script";
        return false;
    }
    int witver{-1};
    std::vector<unsigned char> program;
    if (!scripts[0].IsWitnessProgram(witver, program) || witver != 2 || program.size() != uint256::size()) {
        err = "descriptor did not expand to a P2MR output";
        return false;
    }
    const uint256 merkle{Span<const unsigned char>(program)};
    P2MRSpendData spenddata;
    if (!expand_out.GetP2MRSpendData(WitnessV2P2MR{merkle}, spenddata) || spenddata.scripts.empty()) {
        err = "descriptor produced no P2MR spend data";
        return false;
    }
    std::vector<unsigned char> refund_leaf, refund_ctrl, refund_pk;
    std::vector<unsigned char> award_leaf, award_ctrl;
    for (const auto& [leaf_script, controls] : spenddata.scripts) {
        if (controls.empty()) {
            err = "missing control block";
            return false;
        }
        std::vector<unsigned char> pk;
        if (IsBountyRefundLeaf(leaf_script, pk)) {
            if (!refund_leaf.empty()) {
                err = "more than one refund leaf";
                return false;
            }
            refund_leaf = leaf_script;
            refund_ctrl = *controls.begin();
            refund_pk = std::move(pk);
        } else {
            if (!award_leaf.empty()) {
                err = "more than one award leaf";
                return false;
            }
            award_leaf = leaf_script;
            award_ctrl = *controls.begin();
        }
    }
    if (refund_leaf.empty() || award_leaf.empty()) {
        err = "exact two-leaf tree required";
        return false;
    }

    wallet.BlockUntilSyncedToCurrentChain();
    const int tip = wallet.chain().getHeight().value_or(-1);
    if (!claim && tip < static_cast<int>(locktime)) {
        err = strprintf("timelock not mature (tip %d < locktime %u)", tip, locktime);
        return false;
    }

    const COutPoint outpoint{Txid::FromUint256(plan.prev_txid), static_cast<uint32_t>(plan.prev_vout)};
    std::map<COutPoint, Coin> coins;
    coins[outpoint];
    wallet.chain().findCoins(coins);
    const auto it = coins.find(outpoint);
    if (it == coins.end() || it->second.IsSpent()) {
        err = "outpoint not found in the UTXO set (unconfirmed, spent, or unknown)";
        return false;
    }
    const Coin& prev_coin = it->second;
    if (claim && static_cast<int64_t>(prev_coin.nHeight) > tip) {
        err = "funding output is unconfirmed; refusing to reveal the preimage";
        return false;
    }
    if (claim) {
        const std::optional<int64_t> refund_lock = RefundLeafLocktime(refund_leaf);
        if (!refund_lock.has_value()) {
            err = "refund leaf locktime";
            return false;
        }
        int64_t tip_mtp{0};
        const bool time_lock = *refund_lock >= LOCKTIME_THRESHOLD;
        if (time_lock) {
            const uint256 tip_hash = WITH_LOCK(wallet.cs_wallet, return wallet.GetLastBlockHash());
            if (tip_hash.IsNull() ||
                !wallet.chain().findBlock(tip_hash, interfaces::FoundBlock().mtpTime(tip_mtp))) {
                err = "unable to determine tip median time past; refusing to reveal the preimage";
                return false;
            }
        }
        const bool refund_final = time_lock ? *refund_lock < tip_mtp : *refund_lock <= tip;
        if (refund_final) {
            err = "refund path is already final; refusing to reveal the preimage";
            return false;
        }
    }
    const CTxOut prev_txout = prev_coin.out;
    if (prev_txout.scriptPubKey != plan.output_script) {
        err = "outpoint scriptPubKey does not match the descriptor";
        return false;
    }
    if (plan.principal_atoms > 0 && prev_txout.nValue != plan.principal_atoms) {
        err = "principal changed";
        return false;
    }
    if (plan.principal_atoms <= 0) plan.principal_atoms = prev_txout.nValue;
    const CAmount out_value = prev_txout.nValue - fee;
    if (out_value <= 0) {
        err = "fee exceeds the funding amount";
        return false;
    }
    const CTxOut spend_out{out_value, GetScriptForDestination(dest)};
    if (IsDust(spend_out, wallet.chain().relayDustFee())) {
        err = "fee leaves a dust output";
        return false;
    }
    if (fee > wallet.m_default_max_tx_fee) {
        err = "fee exceeds -maxtxfee";
        return false;
    }

    CMutableTransaction mtx;
    mtx.version = CTransaction::CURRENT_VERSION;
    mtx.nLockTime = locktime;
    constexpr uint32_t seq_final{0xffffffff};
    constexpr uint32_t seq_nonfinal{seq_final - 1};
    mtx.vin.emplace_back(outpoint, CScript(), claim ? seq_final : seq_nonfinal);
    mtx.vout.emplace_back(out_value, GetScriptForDestination(dest));

    PartiallySignedTransaction psbt(mtx);
    PSBTInput& input = psbt.inputs[0];
    input.witness_utxo = prev_txout;
    input.m_p2mr_merkle_root = merkle;
    if (path == BountySpendPath::REFUND) {
        input.m_p2mr_leaf_script = refund_leaf;
        input.m_p2mr_control_block = refund_ctrl;
    } else {
        input.m_p2mr_leaf_script = award_leaf;
        input.m_p2mr_control_block = award_ctrl;
    }
    if (claim && sign) {
        uint256 digest;
        CSHA256().Write(plan.claim_preimage.data(), plan.claim_preimage.size()).Finalize(digest.begin());
        input.sha256_preimages[digest] = plan.claim_preimage;
    }

    std::vector<std::vector<unsigned char>> want;
    int need = 1;
    if (path == BountySpendPath::REFUND) {
        want.push_back(refund_pk);
        need = 1;
    } else if (claim) {
        need = 1;
        if (!plan.claimant_key.empty()) {
            std::string n;
            if (!NormalizeKey(plan.claimant_key, n, err)) return false;
            std::vector<unsigned char> bytes;
            if (!KeyBytesFromNormalized(n, bytes, err)) return false;
            want.push_back(std::move(bytes));
        } else {
            size_t i = 0;
            while (i < award_leaf.size()) {
                PQAlgorithm algo{PQAlgorithm::ML_DSA_44};
                Span<const unsigned char> pk;
                size_t consumed{0};
                if (ParseP2MRAnyPubkeyPush(award_leaf, i, algo, pk, consumed)) {
                    want.emplace_back(pk.begin(), pk.end());
                    i += consumed;
                    continue;
                }
                ++i;
            }
        }
    } else {
        need = plan.threshold > 0 ? plan.threshold : 2;
        if (!plan.council_keys.empty()) {
            for (const auto& k : plan.council_keys) {
                std::string n;
                if (!NormalizeKey(k, n, err)) return false;
                std::vector<unsigned char> bytes;
                if (!KeyBytesFromNormalized(n, bytes, err)) return false;
                want.push_back(std::move(bytes));
            }
        } else {
            size_t i = 0;
            while (i < award_leaf.size()) {
                PQAlgorithm algo{PQAlgorithm::ML_DSA_44};
                Span<const unsigned char> pk;
                size_t consumed{0};
                if (ParseP2MRAnyPubkeyPush(award_leaf, i, algo, pk, consumed)) {
                    want.emplace_back(pk.begin(), pk.end());
                    i += consumed;
                    continue;
                }
                ++i;
            }
        }
    }

    EnsureWalletIsUnlocked(wallet);
    FlatSigningProvider provider;
    int found = 0;
    {
        LOCK(wallet.cs_wallet);
        found = CollectWalletPQKeys(wallet, want, provider);
    }
    // Council members keep their keys in their own wallets: one key is enough
    // to take part in an award.
    const bool award = path == BountySpendPath::AWARD;
    if (found < (award ? 1 : need)) {
        const char* which = path == BountySpendPath::AWARD ? "council" :
                            (claim ? "claimant" : "refund");
        err = strprintf("wallet holds %d of %d required %s keys", found, need, which);
        return false;
    }

    UniValue insp;
    if (!InspectBountySpend(plan, mtx, insp, err)) return false;
    if (!sign) {
        // Prepare RPCs stop here. The witness stays empty; complete is not implied.
        plan.complete = false;
        plan.signed_hex.clear();
        plan.psbt.clear();
        plan.unsigned_hex = EncodeHexTx(CTransaction(mtx));
        plan.unsigned_txid = mtx.GetHash().ToUint256();
        if (plan.plan_id.empty()) plan.plan_id = plan.unsigned_txid.GetHex();
        if (!plan.claim_preimage.empty()) {
            memory_cleanse(plan.claim_preimage.data(), plan.claim_preimage.size());
            plan.claim_preimage.clear();
        }
        return true;
    }

    const bool slhdsa_fips205 = wallet.SlhdsaFips205ForNextBlock();
    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbt);
    if (award && !plan.psbt.empty()) {
        // Signatures of other council wallets, for exactly this spend. Take
        // nothing else from the caller's PSBT, and drop those that are not valid.
        PartiallySignedTransaction given;
        std::string psbt_err;
        if (!DecodeBase64PSBT(given, plan.psbt, psbt_err)) {
            err = "psbt: " + psbt_err;
            return false;
        }
        if (!given.tx || given.inputs.size() != 1 || given.tx->GetHash() != mtx.GetHash()) {
            err = "psbt is not for this award: outpoint, destination, fee_atoms and award_height must be the same for every council member";
            return false;
        }
        const uint256 leaf_hash = ComputeP2MRLeafHash(P2MR_LEAF_VERSION, award_leaf);
        for (const auto& [key, sig] : given.inputs[0].m_p2mr_pq_sigs) {
            if (key.first == leaf_hash && std::find(want.begin(), want.end(), key.second) != want.end() &&
                IsValidP2MRPartialSigForInput(psbt, /*input_index=*/0, key, sig, txdata, slhdsa_fips205)) {
                input.m_p2mr_pq_sigs.emplace(key, sig);
            }
        }
    }
    plan.psbt.clear();

    const bool complete = SignPSBTInput(provider, psbt, /*index=*/0, &txdata, SIGHASH_ALL,
                                        /*out_sigdata=*/nullptr, /*finalize=*/true, slhdsa_fips205);
    plan.complete = complete;
    if (!complete && award && !input.m_p2mr_pq_sigs.empty()) {
        DataStream ss{};
        ss << psbt;
        plan.psbt = EncodeBase64(ss.str());
        plan.signatures = static_cast<int>(input.m_p2mr_pq_sigs.size());
        plan.signed_hex.clear();
        plan.unsigned_hex = EncodeHexTx(CTransaction(mtx));
        plan.unsigned_txid = mtx.GetHash().ToUint256();
        if (plan.plan_id.empty()) plan.plan_id = plan.unsigned_txid.GetHex();
        return true;
    }
    if (!complete) {
        err = "failed to sign/finalize bounty leaf spend; check locktime, destination, and that this wallet holds the required keys";
        plan.complete = false;
        return false;
    }
    CMutableTransaction signed_mtx;
    if (!FinalizeAndExtractPSBT(psbt, signed_mtx, slhdsa_fips205)) {
        err = "failed to extract finalized bounty spend";
        plan.complete = false;
        return false;
    }
    if (!InspectBountySpend(plan, signed_mtx, insp, err)) {
        plan.complete = false;
        return false;
    }
    plan.signed_hex = EncodeHexTx(CTransaction(signed_mtx));
    plan.unsigned_hex = EncodeHexTx(CTransaction(mtx));
    plan.unsigned_txid = mtx.GetHash().ToUint256();
    if (plan.plan_id.empty()) plan.plan_id = plan.unsigned_txid.GetHex();
    if (!plan.claim_preimage.empty()) {
        memory_cleanse(plan.claim_preimage.data(), plan.claim_preimage.size());
        plan.claim_preimage.clear();
    }
    return true;
}

} // namespace wallet
