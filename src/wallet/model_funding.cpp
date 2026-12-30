// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <wallet/model_funding.h>

#include <deque>
#include <addresstype.h>
#include <coins.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <modelnet/release.h>
#include <modelnet/types.h>
#include <pqkey.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <script/descriptor.h>
#include <script/pqm.h>
#include <script/interpreter.h>
#include <script/signingprovider.h>
#include <span.h>
#include <txmempool.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <initializer_list>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <tinyformat.h>
#include <vector>
#include <uint256.h>

namespace wallet {
namespace {

const UniValue* FindField(const UniValue& o, std::initializer_list<const char*> names)
{
    if (!o.isObject()) return nullptr;
    for (const char* name : names) {
        if (o.exists(name) && !o[name].isNull()) return &o[name];
    }
    return nullptr;
}

bool ContainsForbiddenHtlcToken(const std::string& s)
{
    return s.find("htlc_sha256_tx") != std::string::npos ||
           s.find("htlc_tx(") != std::string::npos ||
           s.find("buildmodelhtlcclaim") != std::string::npos;
}

struct StoredFundingSkeleton {
    CScript output_script;
    uint256 unsigned_txid;
    int64_t amount_atoms{0};
};

constexpr size_t MAX_FUNDING_SKELETONS = 1024;
std::mutex g_funding_skeletons_mu;
std::map<std::string, StoredFundingSkeleton> g_funding_skeletons;
std::deque<std::string> g_funding_skeleton_order;

bool RefundKeyBytes(const std::string& normalized, std::vector<unsigned char>& out, std::string& err)
{
    if (normalized.rfind("pk_slh(", 0) == 0) {
        const auto close = normalized.find(')');
        if (close == std::string::npos) {
            err = "PQ key";
            return false;
        }
        out = ParseHex(normalized.substr(7, close - 7));
        return out.size() == SLHDSA128S_PUBKEY_SIZE;
    }
    if (normalized.rfind("pqhd(", 0) == 0) {
        err = "refund pubkey must be a concrete key this wallet can sign";
        return false;
    }
    if (!IsHex(normalized)) {
        err = "PQ key";
        return false;
    }
    out = ParseHex(normalized);
    return out.size() == MLDSA44_PUBKEY_SIZE || out.size() == SLHDSA128S_PUBKEY_SIZE;
}

bool WalletHoldsPQKey(CWallet& wallet, const std::vector<unsigned char>& pk)
{
    AssertLockHeld(wallet.cs_wallet);
    for (ScriptPubKeyMan* spk_man : wallet.GetAllScriptPubKeyMans()) {
        auto* desc_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
        if (desc_man == nullptr) continue;
        std::unique_ptr<FlatSigningProvider> keys = desc_man->GetSigningProvider(Span<const unsigned char>{pk});
        if (keys && keys->GetPQKey(pk) != nullptr) return true;
    }
    return false;
}

std::string FundingSkeletonKey(const CWallet& wallet, const FrozenFundingQuote& q)
{
    return strprintf("%p|%s|%s|%s|%s|%u|%d",
                     static_cast<const void*>(&wallet),
                     wallet.GetName(),
                     q.key_hash_hex,
                     q.claimant_key,
                     q.refund_key,
                     q.refund_height,
                     q.amount_atoms);
}

void RememberFundingSkeleton(const CWallet& wallet, const FrozenFundingQuote& q)
{
    if (q.unsigned_txid.IsNull() || q.output_script.empty()) return;
    StoredFundingSkeleton stored;
    stored.output_script = q.output_script;
    stored.unsigned_txid = q.unsigned_txid;
    stored.amount_atoms = q.amount_atoms;
    std::lock_guard<std::mutex> lock(g_funding_skeletons_mu);
    const std::string key = FundingSkeletonKey(wallet, q);
    const bool inserted = g_funding_skeletons.find(key) == g_funding_skeletons.end();
    g_funding_skeletons[key] = std::move(stored);
    if (inserted) {
        g_funding_skeleton_order.push_back(key);
        while (g_funding_skeleton_order.size() > MAX_FUNDING_SKELETONS) {
            g_funding_skeletons.erase(g_funding_skeleton_order.front());
            g_funding_skeleton_order.pop_front();
        }
    }
}

std::optional<StoredFundingSkeleton> LookupFundingSkeleton(const CWallet& wallet, const FrozenFundingQuote& q)
{
    std::lock_guard<std::mutex> lock(g_funding_skeletons_mu);
    const auto it = g_funding_skeletons.find(FundingSkeletonKey(wallet, q));
    if (it == g_funding_skeletons.end()) return std::nullopt;
    return it->second;
}

} // namespace

bool RequireModelRefundKey(CWallet& wallet, std::string& refund_key, std::string& err)
{
    if (refund_key.empty()) {
        err = "refund pubkey is not a key this wallet can sign";
        return false;
    }
    std::string normalized;
    if (!NormalizePqDescriptorKey(refund_key, normalized, err)) return false;
    refund_key = normalized;
    std::vector<unsigned char> bytes;
    if (!RefundKeyBytes(refund_key, bytes, err)) return false;
    LOCK(wallet.cs_wallet);
    if (!WalletHoldsPQKey(wallet, bytes)) {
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
                if (!WalletHoldsPQKey(wallet, pk)) continue;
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
    return RequireModelRefundKey(wallet, refund_key, err);
}

bool EnsureModelRefundKey(CWallet& wallet, FrozenFundingQuote& q, std::string& err)
{
    if (q.refund_key.empty()) {
        if (!GenerateWalletRefundKey(wallet, q.refund_key, err)) return false;
    }
    return RequireModelRefundKey(wallet, q.refund_key, err);
}

bool RejectForbiddenHtlc(const UniValue& options, std::string& err)
{
    if (!options.isObject()) return true;
    if (const UniValue* htlc = FindField(options, {"htlc", "template", "htlc_template"})) {
        if (!htlc->isStr()) {
            err = "htlc must be the string \"htlc_sha256\"";
            return false;
        }
        if (htlc->get_str() != "htlc_sha256") {
            err = "new model funding must use htlc_sha256; HASH160 htlc_tx is recovery-only";
            return false;
        }
    }
    for (const char* name : {"htlc_sha256_tx", "htlc_tx", "hash160", "secret", "secret32", "secret32_hex", "seed", "mnemonic", "service_sk"}) {
        if (options.exists(name) && !options[name].isNull()) {
            err = "HASH160 htlc_tx / secrets are not accepted on preparemodelfunding; reuse 0.34.6 htlc_sha256";
            return false;
        }
    }
    if (options.exists("descriptor") && options["descriptor"].isStr() &&
        ContainsForbiddenHtlcToken(options["descriptor"].get_str())) {
        err = "HASH160 htlc_tx is recovery-only; model funding uses htlc_sha256";
        return false;
    }
    return true;
}

bool RejectAutoPay(const UniValue& options, std::string& err)
{
    if (!options.isObject()) return true;
    // Inspect every alias. The old first-match lookup let auto_pay=false hide
    // a second nonzero automatic_spend field, and accepted string "true".
    for (const char* name : {"auto_pay", "autopay", "automatic_spend", "automatic_spend_atoms"}) {
        if (!options.exists(name)) continue;
        const UniValue& v = options[name];
        const bool zero = (v.isBool() && !v.get_bool()) ||
                          ((v.isNum() || v.isStr()) && v.getValStr() == "0");
        if (!zero) {
            err = "auto_pay is refused; automatic BTX spend is zero; explicit prepare/sign/submit required";
            return false;
        }
    }
    return true;
}

bool ParseFundingAtoms(const UniValue& value, int64_t& atoms, std::string& err)
{
    if (!value.isStr() && !value.isNum()) {
        err = "atoms must be a canonical decimal integer";
        return false;
    }
    const std::string& text = value.getValStr();
    if (text.empty() || (text.size() > 1 && text.front() == '0')) {
        err = "atoms must be a canonical decimal integer";
        return false;
    }
    if (text.front() == '-') {
        err = "atoms must not be negative";
        return false;
    }
    int64_t n = 0;
    for (const char c : text) {
        if (c < '0' || c > '9' || n > (std::numeric_limits<int64_t>::max() - (c - '0')) / 10) {
            err = "atoms must be a canonical decimal integer in range";
            return false;
        }
        n = n * 10 + (c - '0');
    }
    if (!MoneyRange(n)) {
        err = "atoms out of MoneyRange";
        return false;
    }
    atoms = n;
    return true;
}

bool ValidateFundingAmount(int64_t amount_atoms, std::string& err)
{
    if (amount_atoms < 0) {
        err = "amount_atoms must not be negative";
        return false;
    }
    if (amount_atoms == 0) {
        err = "amount_atoms must be positive";
        return false;
    }
    if (!MoneyRange(amount_atoms)) {
        err = "amount_atoms out of MoneyRange";
        return false;
    }
    return true;
}

bool NormalizePqDescriptorKey(const std::string& in, std::string& out, std::string& err)
{
    std::string s = in;
    if (s.empty()) {
        err = "PQ key is empty";
        return false;
    }
    if (s.rfind("pk_slh(", 0) == 0) {
        out = s;
        return true;
    }
    if (s.rfind("pqhd(", 0) == 0) {
        out = s;
        return true;
    }
    if (IsHex(s)) {
        s = ToLower(s);
        const std::vector<unsigned char> key = ParseHex(s);
        if (key.size() == MLDSA44_PUBKEY_SIZE) {
            out = HexStr(key);
            return true;
        }
        if (key.size() == SLHDSA128S_PUBKEY_SIZE) {
            out = strprintf("pk_slh(%s)", HexStr(key));
            return true;
        }
        err = strprintf("claimant/refund key must be ML-DSA (%u bytes) or SLH-DSA (%u bytes), got %u",
                        MLDSA44_PUBKEY_SIZE, SLHDSA128S_PUBKEY_SIZE, key.size());
        return false;
    }
    std::string dest_err;
    const CTxDestination dest = DecodeDestination(s, dest_err);
    if (IsValidDestination(dest)) {
        err = "htlc_sha256 leaves require a PQ pubkey hex (or pk_slh(...)), not a payment address";
        return false;
    }
    err = dest_err.empty() ? "claimant/refund key is not a PQ pubkey hex" : dest_err;
    return false;
}

bool ExpandHtlcSha256Descriptor(const std::string& descriptor, CScript& script_pubkey, std::string& canonical, std::string& err)
{
    if (ContainsForbiddenHtlcToken(descriptor)) {
        err = "HASH160 htlc_tx is recovery-only; model funding uses htlc_sha256";
        return false;
    }
    FlatSigningProvider provider;
    std::string parse_err;
    auto parsed = Parse(descriptor, provider, parse_err, /*require_checksum=*/false);
    if (parsed.empty() || !parsed[0]) {
        err = parse_err.empty() ? "descriptor parse failed" : parse_err;
        return false;
    }
    canonical = parsed[0]->ToString();
    if (canonical.find("htlc_sha256(") == std::string::npos) {
        err = "descriptor must be mr(htlc_sha256(<SHA256>,<claimer>),refund(<height>,<sender>))";
        return false;
    }
    if (ContainsForbiddenHtlcToken(canonical)) {
        err = "HASH160 htlc_tx is recovery-only; model funding uses htlc_sha256";
        return false;
    }
    std::vector<CScript> scripts;
    FlatSigningProvider out;
    if (!parsed[0]->Expand(/*pos=*/0, DUMMY_SIGNING_PROVIDER, scripts, out) || scripts.size() != 1) {
        err = "descriptor expand failed";
        return false;
    }
    script_pubkey = scripts[0];
    int witver{-1};
    std::vector<unsigned char> program;
    if (!script_pubkey.IsWitnessProgram(witver, program) || witver != 2 || program.size() != uint256::size()) {
        err = "descriptor must expand to a P2MR htlc_sha256 output";
        return false;
    }
    P2MRSpendData spend;
    if (!out.GetP2MRSpendData(WitnessV2P2MR{uint256{program}}, spend) || spend.scripts.size() != 2) {
        err = "descriptor must be exactly one htlc_sha256 leaf and one refund leaf";
        return false;
    }
    int sha256_leaves{0};
    int refund_leaves{0};
    for (const auto& kv : spend.scripts) {
        std::vector<unsigned char> hash, pk;
        PQAlgorithm algo{PQAlgorithm::ML_DSA_44};
        if (ParseP2MRHTLCSha256Leaf(kv.first, hash, algo, pk)) {
            ++sha256_leaves;
            continue;
        }
        int64_t refund_lock{0};
        if (!ParseP2MRRefundLeaf(kv.first, refund_lock, algo, pk)) {
            err = "descriptor must be exactly one htlc_sha256 leaf and one refund leaf";
            return false;
        }
        ++refund_leaves;
    }
    if (sha256_leaves != 1 || refund_leaves != 1) {
        err = "descriptor must be exactly one htlc_sha256 leaf and one refund leaf";
        return false;
    }
    return true;
}

bool BuildHtlcSha256Descriptor(FrozenFundingQuote& q, std::string& err)
{
    if (q.key_hash_hex.empty() || q.claimant_key.empty() || q.refund_key.empty()) {
        err = "key_hash, claimant pubkey, and refund_pubkey are required";
        return false;
    }
    if (q.refund_height == 0 || q.refund_height >= LOCKTIME_THRESHOLD) {
        err = "refund_height must be a block height below 500000000 (larger values are a Unix time to CLTV)";
        return false;
    }
    modelnet::Hash32 key_hash;
    std::string hash_err;
    if (!modelnet::Hash32::FromHex(ToLower(q.key_hash_hex), key_hash, hash_err)) {
        err = hash_err.empty() ? "key_hash must be 32-byte SHA-256 hex" : hash_err;
        return false;
    }
    q.key_hash_hex = key_hash.Hex();
    std::string claimant;
    std::string refund;
    if (!NormalizePqDescriptorKey(q.claimant_key, claimant, err)) return false;
    if (!NormalizePqDescriptorKey(q.refund_key, refund, err)) return false;
    q.claimant_key = claimant;
    q.refund_key = refund;
    const std::string body = strprintf("mr(htlc_sha256(%s,%s),refund(%u,%s))",
                                        q.key_hash_hex, q.claimant_key, q.refund_height, q.refund_key);
    const std::string with_checksum = AddChecksum(body);
    std::string canonical;
    if (!ExpandHtlcSha256Descriptor(with_checksum, q.output_script, canonical, err)) return false;
    q.descriptor = canonical;
    return true;
}

bool ParseFrozenFundingQuote(const UniValue& options, FrozenFundingQuote& q, std::string& err)
{
    if (options.isNull() || options.empty()) return true;
    if (!options.isObject()) {
        err = "options must be an object";
        return false;
    }
    if (!RejectForbiddenHtlc(options, err)) return false;
    if (!RejectAutoPay(options, err)) return false;

    auto read_str_field = [&](std::initializer_list<const char*> names, const char* label, std::string& out_str, bool lower = false) -> bool {
        if (const UniValue* v = FindField(options, names)) {
            if (!v->isStr()) {
                err = std::string(label) + " must be a string";
                return false;
            }
            out_str = lower ? ToLower(v->get_str()) : v->get_str();
        }
        return true;
    };
    if (!read_str_field({"release_id"}, "release_id", q.release_id)) return false;
    if (!read_str_field({"key_hash"}, "key_hash", q.key_hash_hex, /*lower=*/true)) return false;
    if (!read_str_field({"claimant", "claimant_pubkey"}, "claimant", q.claimant_key)) return false;
    if (!read_str_field({"refund_pubkey", "refund_key"}, "refund_pubkey", q.refund_key)) return false;
    if (!read_str_field({"descriptor"}, "descriptor", q.descriptor)) return false;
    if (!read_str_field({"unsigned_hex"}, "unsigned_hex", q.unsigned_hex)) return false;

    if (const UniValue* v = FindField(options, {"refund_height"})) {
        if (!v->isNum()) {
            err = "refund_height must be an integer";
            return false;
        }
        int64_t h = 0;
        try {
            h = v->getInt<int64_t>();
        } catch (const std::exception&) {
            err = "refund_height must be an integer";
            return false;
        }
        if (h <= 0 || h > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
            err = "refund_height out of range";
            return false;
        }
        q.refund_height = static_cast<uint32_t>(h);
    }
    if (const UniValue* v = FindField(options, {"amount_atoms", "max_atoms"})) {
        if (!ParseFundingAtoms(*v, q.amount_atoms, err)) return false;
        if (!ValidateFundingAmount(q.amount_atoms, err)) return false;
    }
    if (options.exists("amount_atoms") && options.exists("max_atoms")) {
        int64_t ceiling = 0;
        if (!ParseFundingAtoms(options["max_atoms"], ceiling, err)) return false;
        if (q.amount_atoms > ceiling) {
            err = "amount_atoms exceeds max_atoms";
            return false;
        }
    }
    if (const UniValue* v = FindField(options, {"fee_cap_atoms"})) {
        if (!ParseFundingAtoms(*v, q.fee_cap_atoms, err)) return false;
        q.fee_cap_set = true;
    }
    if (const UniValue* v = FindField(options, {"fee_atoms"})) {
        if (!ParseFundingAtoms(*v, q.fee_atoms, err)) return false;
    }
    if (const UniValue* v = FindField(options, {"output_script"})) {
        if (!v->isStr() || !IsHex(v->get_str())) {
            err = "output_script must be hex";
            return false;
        }
        const auto raw = ParseHex(v->get_str());
        q.output_script = CScript(raw.begin(), raw.end());
    }
    if (const UniValue* v = FindField(options, {"unsigned_txid"})) {
        if (!v->isStr()) {
            err = "unsigned_txid must be 32-byte hex";
            return false;
        }
        const auto parsed = uint256::FromHex(v->get_str());
        if (!parsed) {
            err = "unsigned_txid must be 32-byte hex";
            return false;
        }
        q.unsigned_txid = *parsed;
    }

    if (!q.unsigned_hex.empty()) {
        CMutableTransaction tx;
        if (!DecodeFundingTxHex(q.unsigned_hex, tx, err)) return false;
        if (q.unsigned_txid.IsNull()) q.unsigned_txid = tx.GetHash().ToUint256();
    }
    if (!q.descriptor.empty() && q.output_script.empty()) {
        std::string canonical;
        if (!ExpandHtlcSha256Descriptor(q.descriptor, q.output_script, canonical, err)) return false;
        q.descriptor = canonical;
    }
    return true;
}

bool MergeHelperCampaign(const UniValue& helper, const std::string& release_id, FrozenFundingQuote& q)
{
    // The static campaign signature covers refund_height. It does not cover a
    // claimant key or a refund key, so those stay caller-supplied. An unsigned
    // helper object changes nothing.
    if (!helper.isObject()) return true;
    modelnet::Digest48 want;
    std::string err;
    const bool filter = !release_id.empty();
    if (filter && !modelnet::Digest48::FromHex(release_id, want, err)) return true;

    std::vector<const UniValue*> candidates;
    if (helper.exists("campaigns") && helper["campaigns"].isArray()) {
        for (size_t i = 0; i < helper["campaigns"].size(); ++i) {
            const UniValue& item = helper["campaigns"][i];
            if (item.isObject()) candidates.push_back(&item);
        }
    } else if (helper.exists("release_id") && helper["release_id"].isStr()) {
        candidates.push_back(&helper);
    }

    int verified = 0;
    modelnet::ReleaseCampaign kept;
    for (const UniValue* item : candidates) {
        modelnet::ReleaseCampaign parsed;
        std::string perr;
        if (!modelnet::CampaignFromJson(*item, parsed, perr)) continue;
        if (filter && parsed.release_id != want) continue;
        if (!modelnet::VerifyReleaseCampaign(parsed, perr)) continue;
        kept = std::move(parsed);
        ++verified;
    }
    if (verified != 1 || kept.refund_height == 0) return true;
    if (q.refund_height == 0) {
        q.refund_height = kept.refund_height;
        return true;
    }
    return q.refund_height == kept.refund_height;
}

bool DecodeFundingTxHex(const std::string& hex, CMutableTransaction& tx, std::string& err)
{
    if (!DecodeHexTx(tx, hex, /*try_no_witness=*/true, /*try_witness=*/true)) {
        err = "TX decode failed. Make sure the hex is a serialized transaction.";
        return false;
    }
    if (tx.vout.empty()) {
        err = "funding transaction has no outputs";
        return false;
    }
    return true;
}

bool MatchFrozenTemplate(const FrozenFundingQuote& frozen, const CMutableTransaction& tx, std::string& err)
{
    if (frozen.unsigned_txid.IsNull() && frozen.output_script.empty()) {
        err = "frozen funding template required; pass preparemodelfunding result as options";
        return false;
    }
    // Signing fills scriptSig/witness and therefore the txid. Freeze the
    // unsigned skeleton (prevouts, sequences, outputs, version, locktime).
    CMutableTransaction skeleton = tx;
    for (auto& in : skeleton.vin) {
        in.scriptSig.clear();
        in.scriptWitness.SetNull();
    }
    const uint256 txid = tx.GetHash().ToUint256();
    const uint256 skeleton_txid = skeleton.GetHash().ToUint256();
    if (!frozen.unsigned_txid.IsNull() && txid != frozen.unsigned_txid && skeleton_txid != frozen.unsigned_txid) {
        err = "funding template txid mutated; run preparemodelfunding again";
        return false;
    }
    if (!frozen.output_script.empty()) {
        bool found = false;
        for (const auto& out : tx.vout) {
            if (out.scriptPubKey == frozen.output_script) {
                if (frozen.amount_atoms > 0 && out.nValue != frozen.amount_atoms) {
                    err = "HTLC output amount changed; run preparemodelfunding again";
                    return false;
                }
                found = true;
                break;
            }
        }
        if (!found) {
            err = "HTLC output script missing or changed; run preparemodelfunding again";
            return false;
        }
    }
    return true;
}

UniValue FrozenQuoteToJson(const FrozenFundingQuote& q)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("frozen", true);
    if (!q.release_id.empty()) o.pushKV("release_id", q.release_id);
    if (!q.key_hash_hex.empty()) o.pushKV("key_hash", q.key_hash_hex);
    if (!q.claimant_key.empty()) o.pushKV("claimant", q.claimant_key);
    if (!q.refund_key.empty()) o.pushKV("refund_pubkey", q.refund_key);
    if (q.refund_height > 0) o.pushKV("refund_height", static_cast<int64_t>(q.refund_height));
    if (q.amount_atoms > 0) o.pushKV("amount_atoms", q.amount_atoms);
    o.pushKV("fee_cap_atoms", q.fee_cap_atoms);
    o.pushKV("fee_atoms", q.fee_atoms);
    if (!q.descriptor.empty()) o.pushKV("descriptor", q.descriptor);
    if (!q.output_script.empty()) o.pushKV("output_script", HexStr(q.output_script));
    if (!q.unsigned_hex.empty()) o.pushKV("unsigned_hex", q.unsigned_hex);
    if (!q.unsigned_txid.IsNull()) o.pushKV("unsigned_txid", q.unsigned_txid.GetHex());
    o.pushKV("automatic_spend", 0);
    o.pushKV("htlc", "htlc_sha256");
    o.pushKV("note", "Never signed here. signmodelfunding then submitmodelfunding. Claim/refund via buildhtlcclaim / buildhtlcrefund.");
    return o;
}

UniValue ExportModelRecoveryJson(const FrozenFundingQuote& q)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    if (!q.release_id.empty()) o.pushKV("release_id", q.release_id);
    if (!q.descriptor.empty()) o.pushKV("descriptor", q.descriptor);
    if (!q.key_hash_hex.empty()) o.pushKV("key_hash", q.key_hash_hex);
    if (q.refund_height > 0) o.pushKV("refund_height", static_cast<int64_t>(q.refund_height));
    if (!q.output_script.empty()) {
        o.pushKV("output_script", HexStr(q.output_script));
        CTxDestination dest;
        if (ExtractDestination(q.output_script, dest) && IsValidDestination(dest)) {
            o.pushKV("address", EncodeDestination(dest));
        }
    }
    if (!q.claimant_key.empty()) o.pushKV("claimant", q.claimant_key);
    if (!q.refund_key.empty()) o.pushKV("refund_pubkey", q.refund_key);
    o.pushKV("automatic_spend", 0);
    o.pushKV("htlc", "htlc_sha256");
    o.pushKV("secrets", false);
    o.pushKV("wallet_seed", false);
    o.pushKV("service_sk", false);
    o.pushKV("use_claim", "buildhtlcclaim");
    o.pushKV("use_refund", "buildhtlcrefund");
    o.pushKV("note", "Public recovery material only. HASH160 htlc_tx is recovery-only and is not selected.");
    return o;
}

bool MatchRebuiltHtlc(FrozenFundingQuote& q, const CMutableTransaction& tx, const CWallet* change_wallet, std::string& err)
{
    // Terms are the authority. A caller-supplied output_script or unsigned_txid is discarded.
    q.output_script.clear();
    q.descriptor.clear();
    if (!BuildHtlcSha256Descriptor(q, err)) return false;
    if (!ValidateFundingAmount(q.amount_atoms, err)) return false;
    int matches = 0;
    for (const auto& out : tx.vout) {
        if (out.scriptPubKey == q.output_script) {
            if (out.nValue != q.amount_atoms) {
                err = "HTLC output amount changed; run preparemodelfunding again";
                return false;
            }
            ++matches;
            continue;
        }
        if (change_wallet == nullptr) {
            err = "unauthorized extra output";
            return false;
        }
        LOCK(change_wallet->cs_wallet);
        if (!OutputIsChange(*change_wallet, out)) {
            err = "unauthorized extra output";
            return false;
        }
    }
    if (matches != 1) {
        err = matches == 0 ? "HTLC output script missing or changed; run preparemodelfunding again"
                           : "more than one HTLC output";
        return false;
    }
    return true;
}

bool CompareStoredSkeleton(const CWallet& wallet, const FrozenFundingQuote& q, const CMutableTransaction& tx, std::string& err)
{
    const std::optional<StoredFundingSkeleton> stored = LookupFundingSkeleton(wallet, q);
    if (!stored) {
        // No prepare record in this process. The rebuilt script above is the authority;
        // do not accept a skeleton whose script was only echoed by the caller.
        return true;
    }
    if (stored->output_script != q.output_script || stored->amount_atoms != q.amount_atoms) {
        err = "stored funding skeleton does not match rebuilt terms";
        return false;
    }
    CMutableTransaction skeleton = tx;
    for (auto& in : skeleton.vin) {
        in.scriptSig.clear();
        in.scriptWitness.SetNull();
    }
    if (skeleton.GetHash().ToUint256() != stored->unsigned_txid && tx.GetHash().ToUint256() != stored->unsigned_txid) {
        err = "funding template txid mutated; run preparemodelfunding again";
        return false;
    }
    return true;
}

bool CreateUnsignedFunding(CWallet& wallet, FrozenFundingQuote& q, std::string& err)
{
    if (!ValidateFundingAmount(q.amount_atoms, err)) return false;
    if (!EnsureModelRefundKey(wallet, q, err)) return false;
    const CScript supplied = q.output_script;
    q.output_script.clear();
    q.descriptor.clear();
    if (!BuildHtlcSha256Descriptor(q, err)) return false;
    if (!supplied.empty() && supplied != q.output_script) {
        err = "output_script does not match the derived htlc_sha256 script";
        return false;
    }

    CTxDestination dest;
    if (!ExtractDestination(q.output_script, dest)) {
        dest = CNoDestination(q.output_script);
    }
    const std::vector<CRecipient> recipients{{dest, q.amount_atoms, /*fSubtractFeeFromAmount=*/false}};
    CCoinControl coin_control;
    wallet.BlockUntilSyncedToCurrentChain();
    LOCK(wallet.cs_wallet);
    if (wallet.GetLastBlockHeight() >= static_cast<int64_t>(q.refund_height)) {
        err = "refund height has already expired";
        return false;
    }
    auto res = CreateTransaction(wallet, recipients, /*change_pos=*/std::nullopt, coin_control, /*sign=*/false);
    if (!res) {
        err = util::ErrorString(res).original;
        return false;
    }
    if (q.fee_cap_set && res->fee > q.fee_cap_atoms) {
        err = strprintf("funding fee %d exceeds fee_cap_atoms %d", res->fee, q.fee_cap_atoms);
        return false;
    }
    // The prepared quote always freezes a finite fee ceiling. Omitting the
    // ceiling uses this wallet-estimated fee; explicit zero permits zero only.
    if (!q.fee_cap_set) q.fee_cap_atoms = res->fee;
    q.fee_cap_set = true;
    q.fee_atoms = res->fee;
    q.unsigned_hex = EncodeHexTx(*res->tx);
    q.unsigned_txid = res->tx->GetHash().ToUint256();
    bool found = false;
    for (const auto& out : res->tx->vout) {
        if (out.scriptPubKey == q.output_script && out.nValue == q.amount_atoms) {
            found = true;
            break;
        }
    }
    if (!found) {
        err = "wallet funded transaction is missing the frozen HTLC output";
        return false;
    }
    RememberFundingSkeleton(wallet, q);
    return true;
}

namespace {

bool CheckFundingInputsAndFee(CWallet& wallet, const FrozenFundingQuote& q,
                              const CMutableTransaction& tx, bool already_known,
                              std::map<COutPoint, Coin>& coins, std::string& err)
{
    AssertLockHeld(wallet.cs_wallet);
    if (tx.vin.empty() || tx.vout.empty()) {
        err = "funding transaction requires inputs and outputs";
        return false;
    }
    if (!q.fee_cap_set || !MoneyRange(q.fee_cap_atoms)) {
        err = "finite fee_cap_atoms from preparemodelfunding is required";
        return false;
    }
    if (!already_known && wallet.GetLastBlockHeight() >= static_cast<int64_t>(q.refund_height)) {
        err = "refund height has already expired";
        return false;
    }
    for (const CTxIn& input : tx.vin) {
        if (!coins.emplace(input.prevout, Coin()).second) {
            err = "duplicate funding input";
            return false;
        }
    }
    wallet.chain().findCoins(coins);
    CAmount input_atoms = 0;
    for (auto& [outpoint, coin] : coins) {
        // A known broadcast has spent its inputs. Its locally recorded parent
        // outputs remain usable for fee verification of an idempotent retry.
        if (coin.IsSpent() && already_known) {
            const CWalletTx* parent = wallet.GetWalletTx(outpoint.hash.ToUint256());
            if (parent && parent->tx && outpoint.n < parent->tx->vout.size()) {
                coin = Coin(parent->tx->vout[outpoint.n], 0, false);
            }
        }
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
    CAmount output_atoms = 0;
    for (const CTxOut& output : tx.vout) {
        if (!MoneyRange(output.nValue) || output_atoms > MAX_MONEY - output.nValue) {
            err = "funding output total out of MoneyRange";
            return false;
        }
        output_atoms += output.nValue;
    }
    if (input_atoms < output_atoms || input_atoms - output_atoms > q.fee_cap_atoms) {
        err = "funding fee exceeds the frozen fee_cap_atoms";
        return false;
    }
    // fee_cap_atoms comes from the caller's quote. The prepared skeleton binds
    // it only while this process still holds the prepare record, so also cap
    // the fee at this wallet's -maxtxfee.
    if (input_atoms - output_atoms > wallet.m_default_max_tx_fee) {
        err = "funding fee exceeds -maxtxfee";
        return false;
    }
    return true;
}

} // namespace

bool SignFrozenFunding(CWallet& wallet, const FrozenFundingQuote& quote, CMutableTransaction& mtx, bool& complete, std::string& err)
{
    complete = false;
    FrozenFundingQuote checked = quote;
    if (!RequireModelRefundKey(wallet, checked.refund_key, err)) return false;
    if (!MatchRebuiltHtlc(checked, mtx, &wallet, err)) return false;
    if (!CompareStoredSkeleton(wallet, checked, mtx, err)) return false;
    EnsureWalletIsUnlocked(wallet);
    wallet.BlockUntilSyncedToCurrentChain();
    LOCK(wallet.cs_wallet);
    std::map<COutPoint, Coin> coins;
    if (!CheckFundingInputsAndFee(wallet, checked, mtx, false, coins, err)) return false;
    std::map<int, bilingual_str> input_errors;
    complete = wallet.SignTransaction(mtx, coins, SIGHASH_DEFAULT, input_errors);
    if (!complete && !input_errors.empty()) err = input_errors.begin()->second.original;
    else err.clear();
    return true;
}

bool ValidateFrozenFundingSubmission(CWallet& wallet, FrozenFundingQuote& quote, const CMutableTransaction& tx,
                                     bool already_known, std::string& err)
{
    if (!RequireModelRefundKey(wallet, quote.refund_key, err)) return false;
    if (!MatchRebuiltHtlc(quote, tx, &wallet, err)) return false;
    if (!CompareStoredSkeleton(wallet, quote, tx, err)) return false;
    wallet.BlockUntilSyncedToCurrentChain();
    LOCK(wallet.cs_wallet);
    std::map<COutPoint, Coin> coins;
    return CheckFundingInputsAndFee(wallet, quote, tx, already_known, coins, err);
}

UniValue ObserveReleaseFunding(const std::vector<CWallet*>& wallets, const std::string& key_hash_hex,
                               uint32_t refund_height, const std::vector<CScript>& output_scripts,
                               const std::vector<COutPoint>& funding_outpoints)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("confirmed_known", false);
    o.pushKV("confirmed_funded_atoms", 0);
    o.pushKV("pending_funded_atoms", 0);
    o.pushKV("wallet_contributor", false);
    o.pushKV("funding_source", "CHAIN_OBSERVATION");
    o.pushKV("helper_observation", false);
    o.pushKV("chain_observation", true);
    const std::string needle = ToLower(key_hash_hex);
    const bool needle_ok = needle.size() == 64 && IsHex(needle);
    std::vector<CScript> scripts;
    for (const CScript& s : output_scripts) {
        if (!s.empty()) scripts.push_back(s);
    }
    std::set<COutPoint> wanted_ops(funding_outpoints.begin(), funding_outpoints.end());
    if (scripts.empty() && wanted_ops.empty() && !needle_ok) {
        o.pushKV("note", "output_script or funding outpoint required to join chain UTXOs");
        return o;
    }

    struct Seen {
        CAmount value{0};
        bool confirmed{false};
    };
    std::map<COutPoint, Seen> seen;
    auto add = [&](const COutPoint& op, CAmount value, bool is_confirmed) {
        if (value <= 0) return;
        auto it = seen.find(op);
        if (it == seen.end()) {
            seen.emplace(op, Seen{value, is_confirmed});
            return;
        }
        if (is_confirmed && !it->second.confirmed) {
            it->second.confirmed = true;
            it->second.value = value;
        }
    };

    bool contributor = false;
    std::string claim_txid;
    int tip = 0;
    bool saw_wallet = false;
    for (CWallet* wallet : wallets) {
        if (!wallet) continue;
        LOCK(wallet->cs_wallet);
        saw_wallet = true;
        tip = std::max(tip, wallet->GetLastBlockHeight());
        for (const auto& [txid_key, wtx] : wallet->mapWallet) {
            (void)txid_key;
            if (!wtx.tx) continue;
            const int depth = wallet->GetTxDepthInMainChain(wtx);
            const Txid txid = wtx.tx->GetHash();
            std::vector<CScript> tx_scripts = scripts;
            bool key_hit = false;
            if (needle_ok) {
                const auto kh = wtx.mapValue.find("model_key_hash");
                if (kh != wtx.mapValue.end() && ToLower(kh->second) == needle) key_hit = true;
            }
            if (key_hit) {
                const auto sit = wtx.mapValue.find("model_output_script");
                if (sit != wtx.mapValue.end() && IsHex(sit->second)) {
                    const auto raw = ParseHex(sit->second);
                    tx_scripts.emplace_back(raw.begin(), raw.end());
                }
                const auto vit = wtx.mapValue.find("model_output_vout");
                if (vit != wtx.mapValue.end()) {
                    const int n = LocaleIndependentAtoi<int>(vit->second);
                    if (n >= 0) wanted_ops.emplace(txid, static_cast<uint32_t>(n));
                }
            }
            for (size_t i = 0; i < wtx.tx->vout.size(); ++i) {
                const COutPoint op{txid, static_cast<uint32_t>(i)};
                const CTxOut& out = wtx.tx->vout[i];
                bool match = wanted_ops.count(op) > 0;
                if (!match) {
                    for (const CScript& s : tx_scripts) {
                        if (out.scriptPubKey == s) {
                            match = true;
                            break;
                        }
                    }
                }
                if (!match) continue;
                contributor = true;
                if (depth > 0) add(op, out.nValue, true);
                else if (depth == 0) add(op, out.nValue, false);
            }
            if (needle_ok) {
                for (const auto& in : wtx.tx->vin) {
                    for (const auto& item : in.scriptWitness.stack) {
                        if (item.size() != 32) continue;
                        unsigned char digest[32];
                        CSHA256().Write(item.data(), item.size()).Finalize(digest);
                        if (ToLower(HexStr(Span<const unsigned char>{digest, 32})) == needle) {
                            contributor = true;
                            claim_txid = txid.GetHex();
                        }
                    }
                }
            }
        }
    }
    if (saw_wallet) {
        o.pushKV("chain_height", tip);
        o.pushKV("chain_height_known", true);
    }
    if (!wallets.empty() && wallets[0] && !wanted_ops.empty()) {
        std::map<COutPoint, Coin> coins;
        for (const COutPoint& op : wanted_ops) {
            if (!seen.count(op) || !seen[op].confirmed) coins.emplace(op, Coin());
        }
        if (!coins.empty()) {
            wallets[0]->chain().findCoins(coins);
            for (const auto& [op, coin] : coins) {
                if (coin.IsSpent() || coin.out.nValue <= 0) continue;
                if (coin.nHeight == MEMPOOL_HEIGHT) {
                    add(op, coin.out.nValue, /*is_confirmed=*/false);
                    continue;
                }
                // Recorded outpoints are matched by outpoint. The P2MR program
                // does not contain the hashlock, so a script substring search is not used.
                int depth = 0;
                if (coin.nHeight > 0 && (tip <= 0 || static_cast<int>(coin.nHeight) <= tip)) {
                    depth = tip > 0 ? (tip - static_cast<int>(coin.nHeight) + 1) : 1;
                }
                add(op, coin.out.nValue, depth > 0);
            }
        }
    }

    int64_t confirmed = 0;
    int64_t pending = 0;
    for (const auto& [op, s] : seen) {
        (void)op;
        if (s.confirmed) confirmed += s.value;
        else pending += s.value;
    }
    // Only a matched output with a positive confirmed value is known.
    // Finding nothing, or only an unconfirmed output, is not a known zero.
    const bool known = confirmed > 0;
    o.pushKV("confirmed_known", known);
    o.pushKV("confirmed_funded_atoms", known ? confirmed : 0);
    o.pushKV("pending_funded_atoms", pending);
    o.pushKV("wallet_contributor", contributor);
    if (!known) {
        o.pushKV("note", scripts.empty() && funding_outpoints.empty() && seen.empty()
                            ? "output_script or funding outpoint required to join chain UTXOs"
                            : "no confirmed funding output matched");
    }
    const bool mature = refund_height > 0 && tip > 0 && static_cast<uint32_t>(tip) >= refund_height;
    o.pushKV("refund_available_locally", contributor && mature && claim_txid.empty() && known);
    if (!claim_txid.empty()) {
        o.pushKV("claim_txid", claim_txid);
        o.pushKV("refund_status", "CLAIM_COMPETING");
    } else if (refund_height == 0) {
        o.pushKV("refund_status", "UNKNOWN");
    } else if (!mature) {
        o.pushKV("refund_status", "NOT_MATURE");
    } else if (contributor && known) {
        o.pushKV("refund_status", "AVAILABLE");
    } else {
        o.pushKV("refund_status", "NOT_MATURE");
    }
    return o;
}

UniValue ObserveReleaseFunding(CWallet& wallet, const std::string& key_hash_hex, uint32_t refund_height,
                               const std::string& output_script_hex)
{
    std::vector<CScript> scripts;
    if (!output_script_hex.empty() && IsHex(output_script_hex)) {
        const auto raw = ParseHex(ToLower(output_script_hex));
        scripts.emplace_back(raw.begin(), raw.end());
    }
    std::vector<CWallet*> wallets{&wallet};
    return ObserveReleaseFunding(wallets, key_hash_hex, refund_height, scripts, {});
}

} // namespace wallet
