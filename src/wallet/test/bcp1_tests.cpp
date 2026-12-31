// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <coins.h>
#include <common/args.h>
#include <core_io.h>
#include <key_io.h>
#include <policy/policy.h>
#include <pq/pq_keyderivation.h>
#include <pqkey.h>
#include <rpc/request.h>
#include <rpc/util.h>
#include <script/interpreter.h>
#include <script/pqm.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/bcp1_deposit.h>
#include <wallet/bcp1_package.h>
#include <wallet/bcp1_watchonly.h>
#include <wallet/context.h>
#include <wallet/rpc/bcp1.h>
#include <wallet/signer_provider.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>

#include <tinyformat.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <fstream>
#include <iterator>
#include <map>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace wallet {
RPCHelpMan buildhtlcclaim();
RPCHelpMan dumpprivkey();
RPCHelpMan signrawtransactionwithwallet();
RPCHelpMan signmessage();

namespace {

constexpr unsigned int BCP1_SCRIPT_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS};

fs::path Bcp1VectorDir()
{
    std::vector<fs::path> candidates;
    // -fmacro-prefix-map rewrites __FILE__ to a path relative to src/, so the
    // compile-time source root is what a sibling build directory can rely on.
#ifdef BCP1_SOURCE_DIR
    candidates.push_back(fs::PathFromString(BCP1_SOURCE_DIR) / "src" / "test" / "data" / "bcp1-vectors");
#endif
    const fs::path file_dir = fs::PathFromString(std::string{__FILE__}).parent_path();
    candidates.push_back(file_dir / ".." / ".." / "test" / "data" / "bcp1-vectors");
    candidates.push_back(file_dir / ".." / ".." / ".." / "test" / "data" / "bcp1-vectors");
    fs::path cwd = fs::absolute(fs::current_path());
    for (int i = 0; i < 8; ++i) {
        candidates.push_back(cwd / "src" / "test" / "data" / "bcp1-vectors");
        if (!cwd.has_parent_path() || cwd.parent_path() == cwd) break;
        cwd = cwd.parent_path();
    }
    auto found = [&]() -> fs::path {
        for (const auto& c : candidates) {
            if (fs::exists(c / "manifest.json")) return fs::absolute(c);
        }
        return {};
    };
    if (fs::path direct = found(); !direct.empty()) return direct;
    // No sibling search. A directory next to the build can contain one checkout
    // and hide others under it, and those vectors are a different corpus.
    BOOST_FAIL("src/test/data/bcp1-vectors/manifest.json not found");
    return {};
}

UniValue ReadBcp1Json(const std::string& name)
{
    const fs::path path = Bcp1VectorDir() / fs::PathFromString(name);
    std::ifstream in{path};
    BOOST_REQUIRE_MESSAGE(in.good(), "missing vector " + fs::PathToString(path));
    const std::string raw{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    UniValue v;
    BOOST_REQUIRE_MESSAGE(v.read(raw), "invalid JSON " + name);
    return v;
}

std::array<unsigned char, 32> MasterSeedFromDerivation()
{
    const UniValue der = ReadBcp1Json("derivation.json");
    const auto bytes = ParseHex(der["master_seed_hex"].get_str());
    BOOST_REQUIRE_EQUAL(bytes.size(), 32U);
    std::array<unsigned char, 32> seed{};
    std::copy(bytes.begin(), bytes.end(), seed.begin());
    return seed;
}

uint32_t CoinTypeForParams()
{
    return Params().IsTestChain() ? 1 : 0;
}

std::string DepositPath(uint32_t index)
{
    return strprintf("m/87h/%uh/0h/%u/%u", CoinTypeForParams(), bcp1::BRANCH_DEPOSIT, index);
}

std::string ChangePath(uint32_t index)
{
    return strprintf("m/87h/%uh/0h/%u/%u", CoinTypeForParams(), bcp1::BRANCH_CHANGE, index);
}

std::string P2MRAddressFromMlDsaKey(const CPQKey& key)
{
    const auto leaf = BuildP2MRScript(PQAlgorithm::ML_DSA_44, key.GetPubKey());
    const uint256 root = ComputeP2MRMerkleRoot({ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf)});
    return EncodeDestination(WitnessV2P2MR{root});
}

CScript P2MRScriptPubKeyFromMlDsaKey(const CPQKey& key)
{
    const auto leaf = BuildP2MRScript(PQAlgorithm::ML_DSA_44, key.GetPubKey());
    const uint256 root = ComputeP2MRMerkleRoot({ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf)});
    return GetScriptForDestination(WitnessV2P2MR{root});
}

CPQKey DeriveMlDsa(Span<const unsigned char> seed, uint32_t branch, uint32_t index)
{
    auto key = pq::DerivePQKeyFromBIP39(seed, PQAlgorithm::ML_DSA_44, CoinTypeForParams(),
                                        /*account=*/0, branch, index);
    BOOST_REQUIRE(key.has_value());
    BOOST_REQUIRE(key->IsValid());
    return *key;
}

std::optional<uint256> IndependentP2MRSighash(const CMutableTransaction& tx_spend,
                                              const CTxOut& prevout,
                                              Span<const unsigned char> leaf_script)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx_spend, {prevout}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_annex_present = false;
    execdata.m_annex_init = true;
    execdata.m_tapleaf_hash = ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf_script);
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFFU;
    execdata.m_codeseparator_pos_init = true;
    uint256 sighash;
    if (!SignatureHashSchnorr(sighash, execdata, tx_spend, /*in_pos=*/0, SIGHASH_DEFAULT,
                              SigVersion::P2MR, txdata, MissingDataBehavior::FAIL)) {
        return std::nullopt;
    }
    return sighash;
}

bool VerifyP2MRWitness(const CMutableTransaction& tx, const CTxOut& prevout, const CScriptWitness& witness)
{
    CMutableTransaction spend{tx};
    spend.vin.at(0).scriptWitness = witness;
    const CTransaction tx_const{spend};
    PrecomputedTransactionData txdata;
    txdata.Init(tx_const, {prevout}, /*force=*/true);
    ScriptError serror = SCRIPT_ERR_OK;
    return VerifyScript(spend.vin.at(0).scriptSig, prevout.scriptPubKey, &spend.vin.at(0).scriptWitness,
                        BCP1_SCRIPT_FLAGS,
                        TransactionSignatureChecker(&tx_const, 0, prevout.nValue, txdata, MissingDataBehavior::FAIL),
                        &serror) &&
           serror == SCRIPT_ERR_OK;
}

struct Bcp1Spend {
    CPQKey deposit_key;
    CPQKey change_key;
    std::vector<unsigned char> leaf;
    std::vector<unsigned char> control;
    uint256 merkle_root;
    CScript deposit_spk;
    CScript change_spk;
    CScript withdraw_spk;
    COutPoint prevout;
    CTxOut prev_txout;
    CMutableTransaction unsigned_tx;
    uint256 digest;
    CAmount amount{125000000};
    CAmount withdraw_amount{50000000};
    CAmount change_amount{74900000};
};

Bcp1Spend MakeSpend(Span<const unsigned char> seed)
{
    Bcp1Spend s;
    s.deposit_key = DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, /*index=*/0);
    s.change_key = DeriveMlDsa(seed, bcp1::BRANCH_CHANGE, /*index=*/0);
    s.leaf = BuildP2MRScript(PQAlgorithm::ML_DSA_44, s.deposit_key.GetPubKey());
    s.control = {P2MR_LEAF_VERSION};
    const uint256 leaf_hash = ComputeP2MRLeafHash(P2MR_LEAF_VERSION, s.leaf);
    s.merkle_root = ComputeP2MRMerkleRoot({leaf_hash});
    s.deposit_spk = GetScriptForDestination(WitnessV2P2MR{s.merkle_root});
    const auto change_leaf = BuildP2MRScript(PQAlgorithm::ML_DSA_44, s.change_key.GetPubKey());
    const uint256 change_root = ComputeP2MRMerkleRoot({ComputeP2MRLeafHash(P2MR_LEAF_VERSION, change_leaf)});
    s.change_spk = GetScriptForDestination(WitnessV2P2MR{change_root});
    s.withdraw_spk = GetScriptForDestination(WitnessV2P2MR{uint256{0x51}});

    const auto prev_txid = uint256::FromHex("b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1");
    BOOST_REQUIRE(prev_txid);
    s.prevout = COutPoint{Txid::FromUint256(*prev_txid), 0};
    s.prev_txout = CTxOut{s.amount, s.deposit_spk};

    s.unsigned_tx.vin.emplace_back(s.prevout);
    s.unsigned_tx.vout.emplace_back(s.withdraw_amount, s.withdraw_spk);
    s.unsigned_tx.vout.emplace_back(s.change_amount, s.change_spk);

    const auto digest = IndependentP2MRSighash(s.unsigned_tx, s.prev_txout, s.leaf);
    BOOST_REQUIRE(digest);
    s.digest = *digest;
    return s;
}

bcp1::Package PackageFromSpend(const Bcp1Spend& spend)
{
    bcp1::Package pkg;
    std::string err;
    BOOST_REQUIRE_MESSAGE(bcp1::FromUnsignedTx(spend.unsigned_tx, {spend.prev_txout},
                                               Params().GetChainTypeString(), pkg, err),
                          err);
    BOOST_REQUIRE_EQUAL(pkg.inputs.size(), 1U);
    pkg.inputs[0].p2mr = bcp1::P2MRSpend{spend.leaf, spend.control, P2MR_LEAF_VERSION};
    pkg.inputs[0].pubkey = spend.deposit_key.GetPubKey();
    pkg.inputs[0].algo = PQAlgorithm::ML_DSA_44;
    pkg.inputs[0].derivation_path = DepositPath(0);
    if (!pkg.change.empty()) {
        pkg.change[0].derivation_path = ChangePath(0);
    }
    BOOST_REQUIRE_MESSAGE(bcp1::FillCanonicalDigests(pkg, err), err);
    BOOST_REQUIRE(pkg.inputs[0].digest.has_value());
    BOOST_CHECK(*pkg.inputs[0].digest == spend.digest);
    return pkg;
}

void FillVectorAliases(UniValue& json, const Bcp1Spend& spend)
{
    const std::string tx_hex = EncodeHexTx(CTransaction{spend.unsigned_tx});
    json.pushKV("unsigned_tx", tx_hex);
    json.pushKV("unsigned_tx_hex", tx_hex);
    json.pushKV("txid", CTransaction{spend.unsigned_tx}.GetHash().GetHex());
    json.pushKV("network", Params().GetChainTypeString());
    BOOST_REQUIRE(json["inputs"].isArray() && json["inputs"].size() >= 1);
    UniValue in = json["inputs"][0];
    in.pushKV("script_pubkey", HexStr(spend.deposit_spk));
    in.pushKV("scriptPubKey", HexStr(spend.deposit_spk));
    in.pushKV("amount_atoms", spend.amount);
    in.pushKV("leaf_script", HexStr(spend.leaf));
    in.pushKV("pubkey", HexStr(spend.deposit_key.GetPubKey()));
    in.pushKV("path", DepositPath(0));
    in.pushKV("digest", spend.digest.GetHex());
    UniValue p2mr = in.exists("p2mr") && in["p2mr"].isObject() ? in["p2mr"] : UniValue(UniValue::VOBJ);
    p2mr.pushKV("merkle_root", spend.merkle_root.GetHex());
    p2mr.pushKV("leaf_script", HexStr(spend.leaf));
    p2mr.pushKV("leaf_version", static_cast<int>(P2MR_LEAF_VERSION));
    p2mr.pushKV("leaf_hash", ComputeP2MRLeafHash(P2MR_LEAF_VERSION, spend.leaf).GetHex());
    p2mr.pushKV("control_block", HexStr(spend.control));
    in.pushKV("p2mr", p2mr);
    UniValue pubkeys(UniValue::VARR);
    UniValue pk(UniValue::VOBJ);
    pk.pushKV("algo", "ML-DSA-44");
    pk.pushKV("pubkey", HexStr(spend.deposit_key.GetPubKey()));
    pubkeys.push_back(pk);
    in.pushKV("pubkeys", pubkeys);
    UniValue inputs(UniValue::VARR);
    inputs.push_back(in);
    json.pushKV("inputs", inputs);
    if (json.exists("outputs") && json["outputs"].isArray() && json["outputs"].size() >= 2) {
        UniValue outs(UniValue::VARR);
        UniValue withdrawal = json["outputs"][0];
        withdrawal.pushKV("script_pubkey", HexStr(spend.withdraw_spk));
        withdrawal.pushKV("address", EncodeDestination(WitnessV2P2MR{uint256{0x51}}));
        outs.push_back(withdrawal);
        UniValue change = json["outputs"][1];
        change.pushKV("script_pubkey", HexStr(spend.change_spk));
        const uint256 change_root = ComputeP2MRMerkleRoot({ComputeP2MRLeafHash(
            P2MR_LEAF_VERSION, BuildP2MRScript(PQAlgorithm::ML_DSA_44, spend.change_key.GetPubKey()))});
        change.pushKV("address", EncodeDestination(WitnessV2P2MR{change_root}));
        outs.push_back(change);
        json.pushKV("outputs", outs);
    }
}

std::shared_ptr<CWallet> MakeWatchOnlyDescriptorWallet(const WalletTestingSetup& setup, const std::string& name)
{
    auto wallet = std::make_shared<CWallet>(setup.m_node.chain.get(), name, CreateMockableWalletDatabase());
    {
        LOCK(wallet->cs_wallet);
        wallet->SetMinVersion(FEATURE_LATEST);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    }
    return wallet;
}

JSONRPCRequest WalletRpc(WalletContext& context, UniValue params = UniValue(UniValue::VARR))
{
    JSONRPCRequest req;
    req.context = &context;
    req.m_wallet_restriction = "";
    req.params = std::move(params);
    return req;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(bcp1_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(vector_manifest_profile_and_sizes)
{
    const UniValue manifest = ReadBcp1Json("manifest.json");
    BOOST_CHECK_EQUAL(manifest["profile"].get_str(), bcp1::PROFILE_ID);
    BOOST_CHECK_EQUAL(manifest["format"].get_str(), bcp1::FORMAT_ID);
    BOOST_CHECK_EQUAL(manifest["version"].getInt<int>(), static_cast<int>(bcp1::PACKAGE_VERSION));
    BOOST_CHECK_EQUAL(manifest["p2mr_leaf_version"].getInt<int>(), static_cast<int>(P2MR_LEAF_VERSION));
    BOOST_CHECK_EQUAL(manifest["sizes"]["mldsa44_pubkey_bytes"].getInt<int>(), static_cast<int>(MLDSA44_PUBKEY_SIZE));
    BOOST_CHECK_EQUAL(manifest["sizes"]["mldsa44_signature_bytes"].getInt<int>(), static_cast<int>(MLDSA44_SIGNATURE_SIZE));
    BOOST_CHECK(!manifest["public_bip32_child_derivation"].get_bool());
    BOOST_CHECK_EQUAL(manifest["public_child_error"].get_str(), SignerProvider::ERR_PUBLIC_CHILD_UNSUPPORTED);
    BOOST_CHECK_EQUAL(manifest["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(manifest["derivation"]["branch_deposit"].getInt<int>(), static_cast<int>(bcp1::BRANCH_DEPOSIT));
    BOOST_CHECK_EQUAL(manifest["derivation"]["branch_change"].getInt<int>(), static_cast<int>(bcp1::BRANCH_CHANGE));
}

BOOST_AUTO_TEST_CASE(derive_path_branch_deposit_change)
{
    BOOST_CHECK_EQUAL(bcp1::BRANCH_DEPOSIT, 0U);
    BOOST_CHECK_EQUAL(bcp1::BRANCH_CHANGE, 1U);

    const UniValue der = ReadBcp1Json("derivation.json");
    const UniValue manifest = ReadBcp1Json("manifest.json");
    BOOST_CHECK_EQUAL(der["branch_deposit"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(der["branch_change"].getInt<int>(), 1);
    BOOST_CHECK(!der["public_bip32_child_derivation"].get_bool());

    const auto seed = MasterSeedFromDerivation();
    const CPQKey deposit0 = DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, 0);
    const CPQKey deposit1 = DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, 1);
    const CPQKey change0 = DeriveMlDsa(seed, bcp1::BRANCH_CHANGE, 0);
    BOOST_CHECK(deposit0.GetPubKey() != change0.GetPubKey());
    BOOST_CHECK(deposit0.GetPubKey() != deposit1.GetPubKey());
    BOOST_CHECK_EQUAL(deposit0.GetPubKey().size(), MLDSA44_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(change0.GetPubKey().size(), MLDSA44_PUBKEY_SIZE);

    BOOST_CHECK_EQUAL(der["public_child_error"].get_str(), SignerProvider::ERR_PUBLIC_CHILD_UNSUPPORTED);
    BOOST_CHECK_EQUAL(der["public_child_error"].get_str(), manifest["public_child_error"].get_str());

    const std::string deposit_addr = P2MRAddressFromMlDsaKey(deposit0);
    const std::string change_addr = P2MRAddressFromMlDsaKey(change0);
    BOOST_CHECK(!deposit_addr.empty());
    BOOST_CHECK(!change_addr.empty());
    BOOST_CHECK(deposit_addr != change_addr);

    CTxDestination deposit_dest = DecodeDestination(deposit_addr);
    CTxDestination change_dest = DecodeDestination(change_addr);
    BOOST_REQUIRE(IsValidDestination(deposit_dest));
    BOOST_REQUIRE(IsValidDestination(change_dest));
    BOOST_REQUIRE(std::holds_alternative<WitnessV2P2MR>(deposit_dest));
    BOOST_REQUIRE(std::holds_alternative<WitnessV2P2MR>(change_dest));
    const auto& deposit_p2mr = std::get<WitnessV2P2MR>(deposit_dest);
    const auto& change_p2mr = std::get<WitnessV2P2MR>(change_dest);
    BOOST_CHECK(P2MRScriptPubKeyFromMlDsaKey(deposit0) == GetScriptForDestination(deposit_p2mr));
    BOOST_CHECK(P2MRScriptPubKeyFromMlDsaKey(change0) == GetScriptForDestination(change_p2mr));
    BOOST_CHECK_EQUAL(GetScriptForDestination(deposit_p2mr).size(), 34U);

    if (Params().IsTestChain()) {
        BOOST_CHECK_EQUAL(der["path_deposit_test"].get_str(), DepositPath(0));
        BOOST_CHECK_EQUAL(der["path_change_test"].get_str(), ChangePath(0));
    } else {
        BOOST_CHECK_EQUAL(der["path_deposit_main"].get_str(), DepositPath(0));
        BOOST_CHECK_EQUAL(der["path_change_main"].get_str(), ChangePath(0));
    }

    auto signer = MakeSoftwareSignerForTests(seed);
    BOOST_REQUIRE(signer);
    std::string child_err;
    std::vector<unsigned char> parent_pk;
    BOOST_REQUIRE(signer->GetPublicKey(DepositPath(0), PQAlgorithm::ML_DSA_44, parent_pk, child_err));
    BOOST_CHECK_EQUAL(HexStr(parent_pk), HexStr(deposit0.GetPubKey()));
    std::vector<unsigned char> derived_child;
    BOOST_CHECK(!signer->DerivePublicKey(parent_pk, DepositPath(1), PQAlgorithm::ML_DSA_44, derived_child, child_err));
    BOOST_CHECK_EQUAL(child_err, SignerProvider::ERR_PUBLIC_CHILD_UNSUPPORTED);

    std::vector<uint32_t> path;
    BOOST_REQUIRE(bcp1::ParseDerivationPath(DepositPath(0), path));
    BOOST_REQUIRE_EQUAL(path.size(), 5U);
    BOOST_CHECK_EQUAL(path[0], bcp1::PURPOSE | bcp1::HARDENED);
    BOOST_CHECK_EQUAL(path[1], CoinTypeForParams() | bcp1::HARDENED);
    BOOST_CHECK_EQUAL(path[2], 0U | bcp1::HARDENED);
    BOOST_CHECK_EQUAL(path[3], bcp1::BRANCH_DEPOSIT);
    BOOST_CHECK_EQUAL(path[4], 0U);

    BOOST_REQUIRE(bcp1::ParseDerivationPath(ChangePath(0), path));
    BOOST_CHECK_EQUAL(path[3], bcp1::BRANCH_CHANGE);

    BOOST_CHECK(!bcp1::ParseDerivationPath("m/4294967296", path));
    BOOST_CHECK(!bcp1::ParseDerivationPath("m/5000000000", path));
    BOOST_CHECK(!bcp1::ParseDerivationPath("m/2147483648", path));
    BOOST_CHECK(!bcp1::ParseDerivationPath("m/2147483648'", path));
    BOOST_CHECK(!bcp1::ParseDerivationPath("m/2147483648h", path));
    BOOST_REQUIRE(bcp1::ParseDerivationPath("m/2147483647", path));
    BOOST_REQUIRE_EQUAL(path.size(), 1U);
    BOOST_CHECK_EQUAL(path[0], 2147483647U);
    BOOST_REQUIRE(bcp1::ParseDerivationPath("m/2147483647'", path));
    BOOST_REQUIRE_EQUAL(path.size(), 1U);
    BOOST_CHECK_EQUAL(path[0], 2147483647U | bcp1::HARDENED);
    BOOST_REQUIRE(bcp1::ParseDerivationPath("m/0'", path));
    BOOST_REQUIRE_EQUAL(path.size(), 1U);
    BOOST_CHECK_EQUAL(path[0], bcp1::HARDENED);
}

BOOST_AUTO_TEST_CASE(package_roundtrip)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);

    std::string err;
    BOOST_REQUIRE_MESSAGE(bcp1::ValidateStructure(pkg, err), err);
    BOOST_CHECK_EQUAL(pkg.profile, bcp1::PROFILE_ID);
    BOOST_CHECK_EQUAL(pkg.format, bcp1::FORMAT_ID);
    BOOST_CHECK_EQUAL(pkg.network, Params().GetChainTypeString());
    BOOST_CHECK_EQUAL(pkg.inputs[0].amount, spend.amount);

    const UniValue encoded = bcp1::Encode(pkg);
    BOOST_REQUIRE(encoded.isObject());
    BOOST_CHECK(!encoded.exists("automatic_spend_atoms"));
    BOOST_CHECK_EQUAL(encoded["format"].get_str(), bcp1::FORMAT_ID);

    bcp1::Package decoded;
    BOOST_REQUIRE_MESSAGE(bcp1::Decode(encoded, decoded, err), err);
    BOOST_CHECK_EQUAL(bcp1::Encode(decoded).write(), encoded.write());
    BOOST_CHECK_EQUAL(decoded.inputs[0].amount, spend.amount);
    BOOST_CHECK_EQUAL(decoded.inputs[0].vout, 0U);

    UniValue vector_json = ReadBcp1Json("unsigned-package.json");
    FillVectorAliases(vector_json, spend);
    bcp1::Package from_vector;
    BOOST_REQUIRE_MESSAGE(bcp1::Decode(vector_json, from_vector, err), err);
    BOOST_REQUIRE_MESSAGE(bcp1::ValidateStructure(from_vector, err), err);
    BOOST_CHECK_EQUAL(from_vector.inputs[0].amount, spend.amount);
}

BOOST_AUTO_TEST_CASE(decode_rejects_automatic_spend_fields_recursively)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    const UniValue encoded = bcp1::Encode(PackageFromSpend(spend));

    // A valid package and unrelated extension metadata must remain accepted.
    const auto check_accepted = [&](const UniValue& json) {
        bcp1::Package decoded;
        std::string err;
        BOOST_REQUIRE_MESSAGE(bcp1::Decode(json, decoded, err), err);
        BOOST_REQUIRE_MESSAGE(bcp1::ValidateStructure(decoded, err), err);
        BOOST_CHECK_EQUAL(bcp1::Encode(decoded).write(), encoded.write());
    };
    check_accepted(encoded);
    UniValue metadata(UniValue::VOBJ);
    metadata.pushKV("note", "unit-test extension");
    UniValue benign = encoded;
    benign.pushKV("metadata", metadata);
    check_accepted(benign);

    const auto check_rejected = [&](const UniValue& json, const char* location) {
        BOOST_TEST_CONTEXT(location) {
            bcp1::Package decoded;
            std::string err;
            BOOST_CHECK(!bcp1::Decode(json, decoded, err));
            BOOST_CHECK_EQUAL(err, bcp1::ERR_AUTOMATIC_SPEND_FORBIDDEN);
        }
    };

    // Rejection is based on field presence, including a zero or null value.
    UniValue top = encoded;
    top.pushKV("automatic_spend_atoms", 0);
    check_rejected(top, "top-level zero");
    UniValue null_value = encoded;
    null_value.pushKV("automatic_spend_atoms", UniValue());
    check_rejected(null_value, "top-level null");

    UniValue forbidden(UniValue::VOBJ);
    forbidden.pushKV("automatic_spend_atoms", 0);
    UniValue nested = encoded;
    nested.pushKV("metadata", forbidden);
    check_rejected(nested, "nested object");

    UniValue array(UniValue::VARR);
    array.push_back(metadata);
    benign = encoded;
    benign.pushKV("metadata", array);
    check_accepted(benign);

    array.push_back(forbidden);
    nested = encoded;
    nested.pushKV("metadata", array);
    check_rejected(nested, "object inside array");
}

BOOST_AUTO_TEST_CASE(corrupt_mldsa_signature_rejected)
{
    const UniValue corrupt_v = ReadBcp1Json("negative-corrupt-signature.json");
    BOOST_CHECK_EQUAL(corrupt_v["expect"].get_str(), "reject");

    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
    BOOST_REQUIRE_EQUAL(sig.size(), MLDSA44_SIGNATURE_SIZE);

    CScriptWitness good_wit;
    good_wit.stack = {sig, spend.leaf, spend.control};
    BOOST_REQUIRE(VerifyP2MRWitness(spend.unsigned_tx, spend.prev_txout, good_wit));

    std::vector<unsigned char> corrupt = sig;
    corrupt.front() ^= 0x01;
    CScriptWitness bad_wit;
    bad_wit.stack = {corrupt, spend.leaf, spend.control};
    BOOST_CHECK(!VerifyP2MRWitness(spend.unsigned_tx, spend.prev_txout, bad_wit));

    std::string err;
    BOOST_REQUIRE_MESSAGE(bcp1::InsertSignature(pkg, 0, sig, err), err);
    BOOST_REQUIRE_MESSAGE(bcp1::PackageReadyToBroadcast(pkg, err), err);

    bcp1::Package corrupt_pkg = PackageFromSpend(spend);
    const bool inserted_corrupt = bcp1::InsertSignature(corrupt_pkg, 0, corrupt, err);
    const std::string insert_err = err;
    const bool ready_corrupt = bcp1::PackageReadyToBroadcast(corrupt_pkg, err);
    BOOST_CHECK_MESSAGE(!inserted_corrupt,
                        "InsertSignature must fail closed on a corrupt ML-DSA-44 signature");
    BOOST_CHECK_MESSAGE(!ready_corrupt,
                        "PackageReadyToBroadcast must not accept a corrupt ML-DSA-44 signature");
    if (!inserted_corrupt) {
        BOOST_CHECK(insert_err.find("CORRUPT") != std::string::npos || insert_err == bcp1::ERR_CORRUPT_SIGNATURE);
    }
}

BOOST_AUTO_TEST_CASE(leaf_pubkey_mismatch_rejected)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);

    std::array<unsigned char, 32> other_seed{};
    other_seed.fill(0x22);
    auto other = pq::DerivePQKeyFromBIP39(other_seed, PQAlgorithm::ML_DSA_44, CoinTypeForParams(),
                                          /*account=*/0, /*branch=*/0, /*index=*/1);
    BOOST_REQUIRE(other && other->IsValid());
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(other->Sign(*pkg.inputs[0].digest, sig));
    std::string err;
    BOOST_CHECK_MESSAGE(!bcp1::InsertSignature(pkg, 0, other->GetPubKey(), sig, err),
                        "InsertSignature must not accept a key that is not in the P2MR leaf");
    BOOST_CHECK(err.find("CORRUPT") != std::string::npos || err == bcp1::ERR_CORRUPT_SIGNATURE);
}

// A signature with one byte appended passed the package check, which dropped
// that byte, and went into the witness whole. Consensus reads the byte as the
// hash type: 0x00 signs the package digest (SIGHASH_DEFAULT), any other value
// signs another digest. The package check must accept exactly what consensus
// accepts, so a transaction it reports as complete can be mined.
BOOST_AUTO_TEST_CASE(trailing_hashtype_byte_follows_consensus)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
    for (const unsigned char hashtype : {0x00, 0x01, 0x02, 0x03, 0x81}) {
        bcp1::Package pkg = PackageFromSpend(spend);
        std::vector<unsigned char> with_byte = sig;
        with_byte.push_back(hashtype);
        CScriptWitness wit;
        wit.stack = {with_byte, spend.leaf, spend.control};
        const bool consensus_ok{VerifyP2MRWitness(spend.unsigned_tx, spend.prev_txout, wit)};
        BOOST_CHECK_EQUAL(consensus_ok, hashtype == 0x00);
        std::string err;
        BOOST_CHECK_MESSAGE(bcp1::InsertSignature(pkg, 0, with_byte, err) == consensus_ok,
                            "InsertSignature disagrees with consensus for trailing byte " << int{hashtype});
        CMutableTransaction tx;
        BOOST_CHECK_MESSAGE(bcp1::TryExtractSignedTx(pkg, tx, err) == consensus_ok,
                            "TryExtractSignedTx disagrees with consensus for trailing byte " << int{hashtype});
    }
}

BOOST_AUTO_TEST_CASE(wrong_prevout_rejected)
{
    const UniValue wrong_v = ReadBcp1Json("negative-wrong-prevout.json");
    BOOST_CHECK_EQUAL(wrong_v["expect"].get_str(), "reject");

    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
    std::string err;
    BOOST_REQUIRE(bcp1::InsertSignature(pkg, 0, sig, err));
    BOOST_REQUIRE(bcp1::PackageReadyToBroadcast(pkg, err));

    pkg.unsigned_tx.vin[0].prevout.n = 1;
    BOOST_CHECK_MESSAGE(!bcp1::PackageReadyToBroadcast(pkg, err),
                        "PackageReadyToBroadcast must reject a wrong prevout");

    UniValue vector_json = ReadBcp1Json("unsigned-package.json");
    FillVectorAliases(vector_json, spend);
    const UniValue wrong = ReadBcp1Json("negative-wrong-prevout.json");
    {
        UniValue in = vector_json["inputs"][0];
        in.pushKV("txid", wrong["wrong_txid"].get_str());
        if (in.exists("prevout") && in["prevout"].isObject()) {
            UniValue prev = in["prevout"];
            prev.pushKV("txid", wrong["wrong_txid"].get_str());
            in.pushKV("prevout", prev);
        }
        UniValue inputs(UniValue::VARR);
        inputs.push_back(in);
        vector_json.pushKV("inputs", inputs);
    }
    bcp1::Package mutated;
    const bool decoded = bcp1::Decode(vector_json, mutated, err);
    const bool valid = decoded && bcp1::ValidateStructure(mutated, err);
    const bool ready = valid && bcp1::FillCanonicalDigests(mutated, err) &&
                       bcp1::InsertSignature(mutated, 0, sig, err) &&
                       bcp1::PackageReadyToBroadcast(mutated, err);
    BOOST_CHECK_MESSAGE(!ready, "wrong prevout BTXPSBT must not finalize");
}

BOOST_AUTO_TEST_CASE(wrong_amount_rejected)
{
    const UniValue wrong_v = ReadBcp1Json("negative-wrong-amount.json");
    BOOST_CHECK_EQUAL(wrong_v["expect"].get_str(), "reject");

    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
    std::string err;
    BOOST_REQUIRE(bcp1::InsertSignature(pkg, 0, sig, err));
    BOOST_REQUIRE(bcp1::PackageReadyToBroadcast(pkg, err));

    const CAmount original = pkg.inputs[0].amount;
    const CAmount wrong_amount = wrong_v["wrong_amount_atoms"].getInt<int64_t>();
    BOOST_CHECK(wrong_amount != original);
    pkg.inputs[0].amount = wrong_amount;
    BOOST_CHECK_MESSAGE(!bcp1::PackageReadyToBroadcast(pkg, err),
                        "PackageReadyToBroadcast must reject a wrong prevout amount");

    CTxOut wrong_out = spend.prev_txout;
    wrong_out.nValue = wrong_amount;
    const auto wrong_digest = IndependentP2MRSighash(spend.unsigned_tx, wrong_out, spend.leaf);
    BOOST_REQUIRE(wrong_digest);
    BOOST_CHECK(*wrong_digest != spend.digest);
    BOOST_CHECK(!spend.deposit_key.GetPubKey().empty());
    CPQPubKey pub{PQAlgorithm::ML_DSA_44, spend.deposit_key.GetPubKey()};
    BOOST_CHECK(!pub.Verify(*wrong_digest, sig));

    UniValue vector_json = ReadBcp1Json("unsigned-package.json");
    FillVectorAliases(vector_json, spend);
    {
        UniValue in = vector_json["inputs"][0];
        in.pushKV("amount_atoms", wrong_amount);
        UniValue inputs(UniValue::VARR);
        inputs.push_back(in);
        vector_json.pushKV("inputs", inputs);
    }
    bcp1::Package mutated;
    const bool decoded = bcp1::Decode(vector_json, mutated, err);
    bool ready = false;
    if (decoded && bcp1::ValidateStructure(mutated, err) && bcp1::FillCanonicalDigests(mutated, err)) {
        ready = bcp1::InsertSignature(mutated, 0, sig, err) && bcp1::PackageReadyToBroadcast(mutated, err);
    }
    BOOST_CHECK_MESSAGE(!ready, "wrong amount_atoms BTXPSBT must not finalize");
}

BOOST_AUTO_TEST_CASE(missing_prevout_or_amount_rejected)
{
    const UniValue missing_v = ReadBcp1Json("negative-missing-amount.json");
    BOOST_CHECK_EQUAL(missing_v["expect"].get_str(), "reject");

    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);
    std::string err;

    pkg.inputs[0].amount = -1;
    BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
    BOOST_CHECK(err.find("AMOUNT") != std::string::npos || err == bcp1::ERR_MISSING_AMOUNT);

    pkg = PackageFromSpend(spend);
    pkg.inputs[0].script_pub_key = CScript{};
    BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
    BOOST_CHECK(err.find("PREVOUT") != std::string::npos || err == bcp1::ERR_MISSING_PREVOUT ||
                err == bcp1::ERR_INVALID_STRUCTURE);

    UniValue missing = ReadBcp1Json("unsigned-package.json");
    FillVectorAliases(missing, spend);
    {
        UniValue in = missing["inputs"][0];
        in.pushKV("amount_atoms", UniValue());
        UniValue inputs(UniValue::VARR);
        inputs.push_back(in);
        missing.pushKV("inputs", inputs);
    }
    bcp1::Package decoded;
    const bool ok = bcp1::Decode(missing, decoded, err) && bcp1::ValidateStructure(decoded, err);
    BOOST_CHECK_MESSAGE(!ok, "missing amount_atoms must fail closed");
}

BOOST_AUTO_TEST_CASE(wrong_network_rejected)
{
    const UniValue vector = ReadBcp1Json("negative-wrong-network.json");
    BOOST_CHECK_EQUAL(vector["expect"].get_str(), "reject");

    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);
    const std::string local = Params().GetChainTypeString();
    BOOST_CHECK_EQUAL(pkg.network, local);
    pkg.network = vector["wrong_network"].get_str();
    BOOST_REQUIRE(pkg.network != local);
    const UniValue encoded = bcp1::Encode(pkg);
    BOOST_CHECK_EQUAL(encoded["network"].get_str(), pkg.network);

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-wrong-net");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);
    UniValue params(UniValue::VARR);
    params.push_back(encoded);
    JSONRPCRequest req = WalletRpc(context, params);
    try {
        const UniValue result = finalizeexternalsign().HandleRequest(req);
        const bool complete = result.exists("complete") && result["complete"].get_bool();
        BOOST_CHECK_MESSAGE(!complete, "finalizeexternalsign must reject a BTXPSBT for another network");
    } catch (const UniValue&) {
    }
    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(public_bip32_child_unsupported_for_mldsa)
{
    const UniValue vector = ReadBcp1Json("negative-public-child.json");
    BOOST_CHECK(!vector["public_bip32_child_derivation"].get_bool());
    BOOST_CHECK_EQUAL(vector["error"].get_str(), SignerProvider::ERR_PUBLIC_CHILD_UNSUPPORTED);

    const auto seed = MasterSeedFromDerivation();
    auto signer = MakeSoftwareSignerForTests(seed);
    BOOST_REQUIRE(signer);

    const UniValue health = signer->Health();
    BOOST_REQUIRE(health.isObject());
    BOOST_REQUIRE(health.exists("p2mr"));
    BOOST_CHECK(health["p2mr"].get_bool());
    BOOST_REQUIRE(health.exists("pq_algorithms"));

    const std::string path = DepositPath(0);
    std::string err;
    std::vector<unsigned char> parent;
    BOOST_REQUIRE_MESSAGE(signer->GetPublicKey(path, PQAlgorithm::ML_DSA_44, parent, err), err);
    BOOST_CHECK_EQUAL(parent.size(), MLDSA44_PUBKEY_SIZE);

    std::vector<unsigned char> child;
    BOOST_CHECK(!signer->DerivePublicKey(parent, path, PQAlgorithm::ML_DSA_44, child, err));
    BOOST_CHECK_EQUAL(err, SignerProvider::ERR_PUBLIC_CHILD_UNSUPPORTED);
    BOOST_CHECK(child.empty());

    std::string prod_err;
    auto prod_main = MakeSoftwareSigner(ChainType::MAIN, seed, m_args, prod_err);
    BOOST_CHECK_MESSAGE(!prod_main, "in-process software signer must not construct on main");

    auto prod_regtest = MakeSoftwareSigner(ChainType::REGTEST, seed, m_args, prod_err);
    BOOST_CHECK_MESSAGE(!prod_regtest, "software signer requires -bcp1software=1 even on regtest");
}

BOOST_AUTO_TEST_CASE(watchonly_refuses_dumpprivkey_and_wallet_sign)
{
    m_args.ForceSetArg("-exchange-watchonly", "1");
    if (m_node.args) m_node.args->ForceSetArg("-exchange-watchonly", "1");

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-watchonly");
    BOOST_CHECK(ExchangeWatchOnlyActive(*wallet));
    bilingual_str ensure_err;
    BOOST_REQUIRE(EnsureExchangeWatchOnly(*wallet, ensure_err));

    bilingual_str refuse_err;
    BOOST_CHECK(RefusePrivateSign(*wallet, refuse_err));
    BOOST_CHECK(!refuse_err.empty());

    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    const std::string address = EncodeDestination(WitnessV2P2MR{spend.merkle_root});

    UniValue pool(UniValue::VARR);
    UniValue entry(UniValue::VOBJ);
    entry.pushKV("index", 0);
    entry.pushKV("address", address);
    pool.push_back(entry);
    bilingual_str import_err;
    BOOST_REQUIRE_MESSAGE(ImportDepositPool(*wallet, pool, import_err), import_err.original);

    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    {
        UniValue params(UniValue::VARR);
        params.push_back(address);
        JSONRPCRequest req = WalletRpc(context, params);
        try {
            const UniValue dumped = dumpprivkey().HandleRequest(req);
            BOOST_FAIL("dumpprivkey must not succeed on a BCP/1 watch-only wallet, got " + dumped.write());
        } catch (const UniValue&) {
        }
    }

    {
        LOCK(wallet->cs_wallet);
        std::map<COutPoint, Coin> coins;
        coins.emplace(spend.prevout, Coin{spend.prev_txout, /*nHeight=*/1, /*fCoinBase=*/false});
        std::map<int, bilingual_str> input_errors;
        CMutableTransaction tx = spend.unsigned_tx;
        const bool signed_ok = wallet->SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors);
        BOOST_CHECK_MESSAGE(!signed_ok, "watch-only wallet must not sign with wallet keys");
    }

    {
        UniValue params(UniValue::VARR);
        params.push_back(EncodeHexTx(CTransaction{spend.unsigned_tx}));
        JSONRPCRequest req = WalletRpc(context, params);
        try {
            const UniValue result = signrawtransactionwithwallet().HandleRequest(req);
            const bool complete = result.exists("complete") && result["complete"].get_bool();
            BOOST_CHECK_MESSAGE(!complete, "signrawtransactionwithwallet must not complete on watch-only");
        } catch (const UniValue&) {
        }
    }

    {
        UniValue params(UniValue::VARR);
        params.push_back(address);
        params.push_back("bcp1 watch-only must not sign messages in-process");
        JSONRPCRequest req = WalletRpc(context, params);
        bool threw{false};
        bool saw_bcp1_refusal{false};
        try {
            const UniValue signed_msg = signmessage().HandleRequest(req);
            BOOST_FAIL("signmessage must not succeed on a BCP/1 watch-only wallet, got " + signed_msg.write());
        } catch (const UniValue& rpc_err) {
            threw = true;
            saw_bcp1_refusal = rpc_err.write().find("BCP/1 exchange watch-only") != std::string::npos;
        }
        BOOST_CHECK(threw);
        BOOST_CHECK_MESSAGE(saw_bcp1_refusal,
                            "signmessage must refuse with the BCP/1 private-sign message, not a generic key error");
    }

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(importdepositpool_watchonly)
{
    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-pool");
    BOOST_CHECK(!WalletHasDepositMaterial(*wallet));
    {
        const Bcp1Readiness empty = EvaluateBcp1Readiness(*wallet, gArgs);
        BOOST_CHECK(empty.descriptors_ok);
        BOOST_CHECK(empty.watchonly_ok);
        BOOST_CHECK(!empty.deposits_ok);
        BOOST_CHECK(!empty.signer_ok);
        BOOST_CHECK(!empty.Ready());
    }
    const auto seed = MasterSeedFromDerivation();
    const UniValue spec = ReadBcp1Json("deposit-pool.json");
    BOOST_REQUIRE(spec["entries"].isArray());

    UniValue pool(UniValue::VARR);
    std::string first_address;
    for (size_t i = 0; i < spec["entries"].size(); ++i) {
        const uint32_t index = static_cast<uint32_t>(spec["entries"][i]["index"].getInt<int>());
        BOOST_CHECK_EQUAL(spec["entries"][i]["branch"].getInt<int>(), static_cast<int>(bcp1::BRANCH_DEPOSIT));
        const CPQKey key = DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, index);
        const auto leaf = BuildP2MRScript(PQAlgorithm::ML_DSA_44, key.GetPubKey());
        const uint256 root = ComputeP2MRMerkleRoot({ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf)});
        const std::string address = EncodeDestination(WitnessV2P2MR{root});
        if (first_address.empty()) first_address = address;
        UniValue item(UniValue::VOBJ);
        item.pushKV("index", static_cast<int>(index));
        item.pushKV("branch", 0);
        item.pushKV("address", address);
        item.pushKV("pubkey", HexStr(key.GetPubKey()));
        item.pushKV("label", spec["entries"][i]["label"].get_str());
        pool.push_back(item);
    }

    bilingual_str err;
    BOOST_REQUIRE_MESSAGE(ImportDepositPool(*wallet, pool, err), err.original);
    BOOST_CHECK(WalletHasDepositMaterial(*wallet));
    {
        const Bcp1Readiness ready = EvaluateBcp1Readiness(*wallet, gArgs);
        BOOST_CHECK(ready.descriptors_ok);
        BOOST_CHECK(ready.watchonly_ok);
        BOOST_CHECK(ready.deposits_ok);
        BOOST_CHECK(!ready.signer_ok);
        BOOST_CHECK(!ready.pkcs11_live);
        BOOST_CHECK(!ready.kmip_live);
        BOOST_CHECK_EQUAL(ready.Ready(), ready.synced_ok);
    }

    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    {
        UniValue params(UniValue::VARR);
        params.push_back(pool);
        JSONRPCRequest req = WalletRpc(context, params);
        try {
            importdepositpool().HandleRequest(req);
        } catch (const UniValue& rpc_err) {
            // Re-import of the same scripts may be rejected; the C++ import above is the lock.
            BOOST_TEST_MESSAGE(rpc_err.write());
        }
    }

    {
        UniValue params(UniValue::VARR);
        params.push_back(0);
        JSONRPCRequest req = WalletRpc(context, params);
        try {
            const UniValue derived = deriveexchangeaddress().HandleRequest(req);
            if (derived.isStr()) {
                BOOST_CHECK_EQUAL(derived.get_str(), first_address);
            } else if (derived.isObject() && derived.exists("address")) {
                BOOST_CHECK_EQUAL(derived["address"].get_str(), first_address);
            }
        } catch (const UniValue& rpc_err) {
            BOOST_TEST_MESSAGE(rpc_err.write());
        }
    }

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(importdepositpool_result_matches_help)
{
    // One solvable pubkey entry and two address-only entries.
    const auto seed = MasterSeedFromDerivation();
    UniValue pool(UniValue::VARR);
    UniValue solvable_entry(UniValue::VOBJ);
    solvable_entry.pushKV("index", 0);
    solvable_entry.pushKV("pubkey", HexStr(DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, /*index=*/0).GetPubKey()));
    pool.push_back(solvable_entry);
    for (const uint32_t index : {1U, 2U}) {
        pool.push_back(P2MRAddressFromMlDsaKey(DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, index)));
    }

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-pool-help");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    UniValue params(UniValue::VARR);
    params.push_back(pool);
    JSONRPCRequest req = WalletRpc(context, params);
    // Check the result against its documentation in every build type, as
    // debug builds and the functional tests do.
    const bool doc_check{gArgs.GetBoolArg("-rpcdoccheck", DEFAULT_RPC_DOC_CHECK)};
    gArgs.ForceSetArg("-rpcdoccheck", "1");
    UniValue result;
    BOOST_CHECK_NO_THROW(result = importdepositpool().HandleRequest(req));
    gArgs.ForceSetArg("-rpcdoccheck", doc_check ? "1" : "0");
    BOOST_REQUIRE(result.isObject());

    BOOST_CHECK_EQUAL(result["imported"].getInt<int>(), 3);
    BOOST_CHECK_EQUAL(result["address_only"].getInt<int>(), 2);
    BOOST_CHECK(!result["solvable"].get_bool());
    BOOST_CHECK(result["warning"].isStr());

    // help importdepositpool must name every returned key with the type returned.
    const std::string help{importdepositpool().ToString()};
    for (const std::string& key : result.getKeys()) {
        const UniValue& value{result[key]};
        const std::string type{value.isBool() ? "(boolean" : value.isNum() ? "(numeric" : value.isStr() ? "(string" : "(json"};
        const size_t pos{help.find("\"" + key + "\" : ")};
        BOOST_CHECK_MESSAGE(pos != std::string::npos, strprintf("help importdepositpool does not document \"%s\"", key));
        if (pos == std::string::npos) continue;
        const std::string line{help.substr(pos, help.find('\n', pos) - pos)};
        BOOST_CHECK_MESSAGE(line.find(type) != std::string::npos,
                            strprintf("help importdepositpool documents %s, but the RPC returned %s", line, value.write()));
    }

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(finalizeexternalsign_rejects_corrupt_signature)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
    std::vector<unsigned char> corrupt = sig;
    corrupt.front() ^= 0x01;

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-finalize");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    UniValue params(UniValue::VARR);
    params.push_back(bcp1::Encode(pkg));
    UniValue sigs(UniValue::VARR);
    UniValue sig_obj(UniValue::VOBJ);
    sig_obj.pushKV("algo", "ML-DSA-44");
    sig_obj.pushKV("pubkey", HexStr(spend.deposit_key.GetPubKey()));
    sig_obj.pushKV("signature", HexStr(corrupt));
    sigs.push_back(sig_obj);
    params.push_back(sigs);
    JSONRPCRequest req = WalletRpc(context, params);
    try {
        const UniValue result = finalizeexternalsign().HandleRequest(req);
        const bool complete = result.exists("complete") && result["complete"].get_bool();
        BOOST_CHECK_MESSAGE(!complete, "finalizeexternalsign must not accept a corrupt ML-DSA signature");
        if (result.exists("hex") && result["hex"].isStr() && !result["hex"].get_str().empty()) {
            CMutableTransaction mtx;
            BOOST_REQUIRE(DecodeHexTx(mtx, result["hex"].get_str()));
            BOOST_CHECK(!VerifyP2MRWitness(mtx, spend.prev_txout, mtx.vin[0].scriptWitness));
        }
    } catch (const UniValue&) {
        // Fail closed.
    }

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(structure_rejects_duplicate_noncanonical_p2mr_wrong_change)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    std::string err;

    {
        bcp1::Package pkg = PackageFromSpend(spend);
        pkg.inputs.push_back(pkg.inputs[0]);
        pkg.unsigned_tx.vin.push_back(pkg.unsigned_tx.vin[0]);
        BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_DUPLICATE_INPUT);
        const UniValue vector = ReadBcp1Json("negative-duplicate-input.json");
        BOOST_CHECK_EQUAL(vector["expect"].get_str(), "reject");
    }

    {
        const UniValue vector = ReadBcp1Json("negative-noncanonical.json");
        BOOST_CHECK_EQUAL(vector["expect"].get_str(), "reject");
        bcp1::Package pkg = PackageFromSpend(spend);
        pkg.sighash = 0x83;
        BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_NONCANONICAL);

        std::vector<unsigned char> sig;
        BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
        CScriptWitness extra_wit;
        extra_wit.stack = {ParseHex("00"), sig, spend.leaf, spend.control};
        BOOST_CHECK_MESSAGE(!VerifyP2MRWitness(spend.unsigned_tx, spend.prev_txout, extra_wit),
                            "extra witness stack item must not verify");
    }

    {
        const UniValue vector = ReadBcp1Json("negative-invalid-p2mr-branch.json");
        BOOST_CHECK_EQUAL(vector["expect"].get_str(), "reject");
        bcp1::Package pkg = PackageFromSpend(spend);
        BOOST_REQUIRE(pkg.inputs[0].p2mr.has_value());
        pkg.inputs[0].p2mr->control_block[0] = 0xc0;
        BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_INVALID_P2MR);

        pkg = PackageFromSpend(spend);
        BOOST_REQUIRE(pkg.inputs[0].p2mr.has_value());
        pkg.inputs[0].p2mr->control_block[0] = 0xc3;
        BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_INVALID_P2MR);

        pkg = PackageFromSpend(spend);
        BOOST_REQUIRE(pkg.inputs[0].p2mr.has_value());
        const auto bogus_ctrl =
            ParseHex("c2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        BOOST_REQUIRE_EQUAL(bogus_ctrl.size(), 33U);
        pkg.inputs[0].p2mr->control_block = bogus_ctrl;
        BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_INVALID_P2MR);
    }

    {
        bcp1::Package pkg = PackageFromSpend(spend);
        bcp1::ChangeOutput wrong;
        wrong.vout = 1;
        wrong.amount = spend.change_amount;
        wrong.script_pub_key = spend.withdraw_spk;
        pkg.change.push_back(wrong);
        BOOST_CHECK(!bcp1::ValidateStructure(pkg, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_WRONG_CHANGE);
        const UniValue vector = ReadBcp1Json("negative-wrong-change.json");
        BOOST_CHECK_EQUAL(vector["expect"].get_str(), "reject");
    }

}

BOOST_AUTO_TEST_CASE(decode_change_vout_not_wrapped)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);
    pkg.change.clear();
    bcp1::ChangeOutput change;
    change.vout = 1;
    change.amount = spend.change_amount;
    change.script_pub_key = spend.change_spk;
    pkg.change.push_back(change);
    std::string err;
    BOOST_REQUIRE_MESSAGE(bcp1::ValidateStructure(pkg, err), err);
    const UniValue encoded = bcp1::Encode(pkg);
    BOOST_REQUIRE(encoded["change"].isArray());
    BOOST_REQUIRE_EQUAL(encoded["change"].size(), 1U);

    // Control: the in-range index decodes and validates.
    bcp1::Package decoded;
    BOOST_REQUIRE_MESSAGE(bcp1::Decode(encoded, decoded, err), err);
    BOOST_REQUIRE_EQUAL(decoded.change.size(), 1U);
    BOOST_CHECK_EQUAL(decoded.change[0].vout, 1U);
    BOOST_CHECK_MESSAGE(bcp1::ValidateStructure(decoded, err), err);

    // 2^32 + 1 decoded as change output 1, which then validated.
    const int64_t wrapped{(int64_t{1} << 32) + 1};
    {
        UniValue c = encoded["change"][0];
        c.pushKV("vout", wrapped);
        UniValue arr(UniValue::VARR);
        arr.push_back(c);
        UniValue json = encoded;
        json.pushKV("change", arr);
        bcp1::Package out;
        BOOST_CHECK(!bcp1::Decode(json, out, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_WRONG_CHANGE);
    }
    // The same index in "outputs" with role "change", read when "change" is empty.
    {
        UniValue o(UniValue::VOBJ);
        o.pushKV("role", "change");
        o.pushKV("vout", wrapped);
        o.pushKV("amount_atoms", spend.change_amount);
        o.pushKV("scriptPubKey", HexStr(spend.change_spk));
        UniValue outputs(UniValue::VARR);
        outputs.push_back(o);
        UniValue json = encoded;
        json.pushKV("change", UniValue(UniValue::VARR));
        json.pushKV("outputs", outputs);
        bcp1::Package out;
        BOOST_CHECK(!bcp1::Decode(json, out, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_WRONG_CHANGE);
    }
}

// Decode read a change entry's amount without looking at the parse result,
// dropped an entry whose scriptPubKey was not hex and read a negative or
// missing vout as 0. ValidateStructure compared the change script with the
// output but not the amount, and did not bound the output values or the
// input and output totals.
BOOST_AUTO_TEST_CASE(change_entry_and_totals_are_checked)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);
    pkg.change.clear();
    bcp1::ChangeOutput change;
    change.vout = 1;
    change.amount = spend.change_amount;
    change.script_pub_key = spend.change_spk;
    pkg.change.push_back(change);
    std::string err;
    BOOST_REQUIRE_MESSAGE(bcp1::ValidateStructure(pkg, err), err);
    const UniValue encoded = bcp1::Encode(pkg);

    // A change entry with the given fields, read from "change" or from
    // "outputs" with role "change". Returns "ok" or the Decode error.
    auto decode = [&](const UniValue& vout, const UniValue& amount, const std::string& spk, bool as_output) {
        UniValue c(UniValue::VOBJ);
        if (as_output) c.pushKV("role", "change");
        if (!vout.isNull()) c.pushKV("vout", vout);
        if (!amount.isNull()) c.pushKV("amount_atoms", amount);
        c.pushKV("scriptPubKey", spk);
        UniValue arr(UniValue::VARR);
        arr.push_back(c);
        UniValue json = encoded;
        json.pushKV("change", as_output ? UniValue(UniValue::VARR) : arr);
        if (as_output) json.pushKV("outputs", arr);
        bcp1::Package out;
        std::string derr;
        if (!bcp1::Decode(json, out, derr)) return derr;
        if (out.change.size() != 1) return std::string{"dropped"};
        return std::string{"ok"};
    };
    const UniValue one{1};
    const UniValue amount{spend.change_amount};
    const std::string spk = HexStr(spend.change_spk);
    for (const bool as_output : {false, true}) {
        BOOST_TEST_MESSAGE("as_output=" << as_output);
        BOOST_CHECK_EQUAL(decode(one, amount, spk, as_output), "ok");
        BOOST_CHECK_EQUAL(decode(one, UniValue{MAX_MONEY + 1}, spk, as_output), bcp1::ERR_WRONG_CHANGE);
        BOOST_CHECK_EQUAL(decode(one, UniValue{-1}, spk, as_output), bcp1::ERR_WRONG_CHANGE);
        BOOST_CHECK_EQUAL(decode(one, UniValue{"1.5"}, spk, as_output), bcp1::ERR_WRONG_CHANGE);
        BOOST_CHECK_EQUAL(decode(one, UniValue{}, spk, as_output), bcp1::ERR_WRONG_CHANGE);
        BOOST_CHECK_EQUAL(decode(UniValue{-1}, amount, spk, as_output), bcp1::ERR_WRONG_CHANGE);
        BOOST_CHECK_EQUAL(decode(UniValue{}, amount, spk, as_output), bcp1::ERR_WRONG_CHANGE);
        BOOST_CHECK_EQUAL(decode(one, amount, "zz", as_output), bcp1::ERR_WRONG_CHANGE);
    }

    // The largest vout Decode takes is encoded so that it decodes again.
    {
        bcp1::Package top = pkg;
        top.inputs[0].vout = std::numeric_limits<uint32_t>::max();
        top.change[0].vout = std::numeric_limits<uint32_t>::max();
        const UniValue top_json = bcp1::Encode(top);
        bcp1::Package back;
        const bool decoded{bcp1::Decode(top_json, back, err)};
        BOOST_CHECK_MESSAGE(decoded, err);
        if (decoded && back.inputs.size() == 1 && back.change.size() == 1) {
            BOOST_CHECK_EQUAL(back.inputs[0].vout, std::numeric_limits<uint32_t>::max());
            BOOST_CHECK_EQUAL(back.change[0].vout, std::numeric_limits<uint32_t>::max());
            BOOST_CHECK_EQUAL(bcp1::Encode(back).write(), top_json.write());
        }
    }

    // The change amount must be the amount of the output it names.
    {
        bcp1::Package bad = pkg;
        bad.change[0].amount = spend.change_amount - 1;
        BOOST_CHECK(!bcp1::ValidateStructure(bad, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_WRONG_CHANGE);
    }
    // Each output and the outputs together stay within MoneyRange.
    {
        bcp1::Package bad = pkg;
        bad.unsigned_tx.vout[0].nValue = MAX_MONEY + 1;
        BOOST_CHECK(!bcp1::ValidateStructure(bad, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_INVALID_STRUCTURE);
        bad = pkg;
        bad.unsigned_tx.vout[1].nValue = -1;
        bad.change[0].amount = -1;
        BOOST_CHECK(!bcp1::ValidateStructure(bad, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_INVALID_STRUCTURE);
        bad = pkg;
        bad.unsigned_tx.vout[0].nValue = MAX_MONEY;
        bad.unsigned_tx.vout[1].nValue = MAX_MONEY;
        bad.change[0].amount = MAX_MONEY;
        BOOST_CHECK(!bcp1::ValidateStructure(bad, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_INVALID_STRUCTURE);
    }
    // So do the inputs together.
    {
        bcp1::Package two = pkg;
        bcp1::Input second = two.inputs[0];
        second.txid = Txid::FromUint256(uint256{0x7c});
        two.inputs.push_back(second);
        two.unsigned_tx.vin.emplace_back(COutPoint{second.txid, second.vout});
        BOOST_REQUIRE_MESSAGE(bcp1::ValidateStructure(two, err), err);
        bcp1::Package bad = two;
        bad.inputs[0].amount = MAX_MONEY;
        bad.inputs[1].amount = MAX_MONEY;
        BOOST_CHECK(!bcp1::ValidateStructure(bad, err));
        BOOST_CHECK_EQUAL(err, bcp1::ERR_MISSING_AMOUNT);
    }
}

BOOST_AUTO_TEST_CASE(negative_spent_input_vector)
{
    const UniValue spent = ReadBcp1Json("negative-spent-input.json");
    BOOST_CHECK_EQUAL(spent["expect"].get_str(), "reject");
    BOOST_CHECK_EQUAL(spent["status"].get_str(), "SPENT");
    BOOST_CHECK(spent["note"].get_str().find("UTXO") != std::string::npos ||
                spent["note"].get_str().find("SPENT") != std::string::npos);

    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);
    std::string err;
    BOOST_REQUIRE_MESSAGE(bcp1::ValidateStructure(pkg, err), err);

    const auto txid = uint256::FromHex(spent["txid"].get_str());
    BOOST_REQUIRE(txid);
    BOOST_CHECK_EQUAL(spend.prevout.hash.ToUint256(), *txid);
    BOOST_CHECK_EQUAL(spend.prevout.n, static_cast<uint32_t>(spent["vout"].getInt<int>()));
}

BOOST_AUTO_TEST_CASE(p2mr_script_digest_and_txid_vectors)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    const UniValue script = ReadBcp1Json("p2mr-script.json");
    BOOST_CHECK_EQUAL(script["witness_version"].getInt<int>(), 2);
    BOOST_CHECK_EQUAL(script["leaf_version"].getInt<int>(), static_cast<int>(P2MR_LEAF_VERSION));
    BOOST_CHECK_EQUAL(script["pubkey_size"].getInt<int>(), static_cast<int>(MLDSA44_PUBKEY_SIZE));
    BOOST_CHECK_EQUAL(script["signature_size"].getInt<int>(), static_cast<int>(MLDSA44_SIGNATURE_SIZE));
    BOOST_CHECK_EQUAL(script["script_pubkey_size"].getInt<int>(), 34);
    BOOST_CHECK_EQUAL(HexStr(spend.deposit_spk), HexStr(P2MRScriptPubKeyFromMlDsaKey(spend.deposit_key)));
    BOOST_CHECK_EQUAL(P2MRAddressFromMlDsaKey(spend.deposit_key),
                      EncodeDestination(WitnessV2P2MR{spend.merkle_root}));
    BOOST_CHECK_EQUAL(HexStr(spend.control), script["control_block"].get_str());

    const UniValue digest_v = ReadBcp1Json("signing-digest.json");
    BOOST_CHECK_EQUAL(digest_v["sighash"].get_str(), "DEFAULT");

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
    const UniValue sig_v = ReadBcp1Json("mldsa-signature.json");
    BOOST_CHECK(sig_v["synthetic"].get_bool());

    const UniValue txid_v = ReadBcp1Json("txid-inclusion.json");
    BOOST_CHECK(txid_v["p2mr_signatures_in_witness"].get_bool() ||
                txid_v["txid_stable_across_witness"].get_bool() ||
                txid_v.exists("txid_serialization"));
    CMutableTransaction wit_tx = spend.unsigned_tx;
    wit_tx.vin[0].scriptWitness.stack = {sig, spend.leaf, spend.control};
    BOOST_CHECK(CTransaction{wit_tx}.GetHash() == CTransaction{spend.unsigned_tx}.GetHash());
}

BOOST_AUTO_TEST_CASE(kmip_and_pkcs11_fail_closed)
{
    std::string err;
    auto kmip = MakeKmipSigner("kmip://127.0.0.1:5696", err);
    BOOST_REQUIRE(kmip);
    BOOST_CHECK_EQUAL(kmip->Backend(), "kmip");
    std::vector<unsigned char> pubkey;
    BOOST_CHECK(!kmip->GetPublicKey("m/87h/1h/0h/0/0", PQAlgorithm::ML_DSA_44, pubkey, err));
    BOOST_CHECK_EQUAL(err, SignerProvider::ERR_KMIP_LIB_MISSING);
    std::vector<unsigned char> child;
    BOOST_CHECK(!kmip->DerivePublicKey(pubkey, "m/87h/1h/0h/0/1", PQAlgorithm::ML_DSA_44, child, err));
    BOOST_CHECK_EQUAL(err, SignerProvider::ERR_PUBLIC_CHILD_UNSUPPORTED);
    std::vector<unsigned char> signature;
    BOOST_CHECK(!kmip->SignDigest("m/87h/1h/0h/0/0", PQAlgorithm::ML_DSA_44, uint256(), signature, err));
    BOOST_CHECK_EQUAL(err, SignerProvider::ERR_KMIP_UNAVAILABLE);

    auto pkcs = MakePkcs11Signer("/nonexistent/libpkcs11.so", err);
    BOOST_REQUIRE(pkcs);
    BOOST_CHECK_EQUAL(pkcs->Backend(), "pkcs11");
    BOOST_CHECK(!pkcs->GetPublicKey("m/87h/1h/0h/0/0", PQAlgorithm::ML_DSA_44, pubkey, err));

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-readiness-stubs");
    const Bcp1Readiness eval = EvaluateBcp1Readiness(*wallet, gArgs);
    BOOST_CHECK(!eval.pkcs11_live);
    BOOST_CHECK(!eval.kmip_live);
    BOOST_CHECK(!eval.https_live);
    BOOST_CHECK(!eval.signer_ok);
    BOOST_CHECK(!eval.Ready());
    const UniValue health = CommandSignerHealthReport(gArgs);
    BOOST_CHECK_EQUAL(health["pkcs11_live"].get_bool(), false);
    BOOST_CHECK_EQUAL(health["kmip_live"].get_bool(), false);
    BOOST_CHECK_EQUAL(health["https_live"].get_bool(), false);
    BOOST_CHECK_EQUAL(health["available"].get_bool(), false);
}

BOOST_AUTO_TEST_CASE(readiness_without_chain_is_not_synced)
{
    const CWallet no_chain{/*chain=*/nullptr, "", CreateMockableWalletDatabase()};
    BOOST_CHECK(!EvaluateBcp1Readiness(no_chain, gArgs).synced_ok);
}

BOOST_AUTO_TEST_CASE(deposit_events_json_and_zmq_map)
{
    BOOST_CHECK_EQUAL(std::string(Bcp1EventForZmqTopic("hashblock")), "block.connected");
    BOOST_CHECK_EQUAL(std::string(Bcp1EventForZmqTopic("sequence:D")), "block.disconnected");
    BOOST_CHECK_EQUAL(std::string(Bcp1EventForZmqTopic("hashtx")), "transaction.mempool");
    BOOST_CHECK_EQUAL(std::string(Bcp1EventForZmqTopic("hashwallettx-block")), "transaction.confirmed");
    BOOST_CHECK(Bcp1EventForZmqTopic("unknown").empty());

    const auto txid = uint256::FromHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    BOOST_REQUIRE(txid);

    DepositStatusResult mempool;
    mempool.status = DepositStatus::MEMPOOL;
    mempool.txid = *txid;
    mempool.vout = 1;
    mempool.address = "btx1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2n9w0h";
    mempool.amount_atoms = 125000000;
    mempool.confirmations = 0;
    const auto first = EventsForDepositTransition(std::nullopt, mempool);
    BOOST_REQUIRE(std::find(first.begin(), first.end(), DepositEventType::DepositDetected) != first.end());
    BOOST_REQUIRE(std::find(first.begin(), first.end(), DepositEventType::UtxoCreated) != first.end());
    BOOST_REQUIRE(std::find(first.begin(), first.end(), DepositEventType::TransactionMempool) != first.end());

    const UniValue detected = EmitDepositEvent(DepositEventType::DepositDetected, mempool);
    BOOST_CHECK_EQUAL(detected["event"].get_str(), "deposit.detected");
    BOOST_CHECK_EQUAL(detected["profile"].get_str(), std::string{BCP1_PROFILE_ID});
    BOOST_CHECK_EQUAL(detected["chain"].get_str(), "BTX");
    BOOST_CHECK_EQUAL(detected["txid"].get_str(), txid->GetHex());
    BOOST_CHECK_EQUAL(detected["vout"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(detected["amount_atoms"].getInt<int64_t>(), 125000000);
    BOOST_CHECK(!detected.exists("deposit.finalized"));

    DepositStatusResult confirmed = mempool;
    confirmed.status = DepositStatus::CONFIRMED;
    confirmed.confirmations = 7;
    confirmed.block_height = 253184;
    const auto conf_events = EventsForDepositTransition(mempool, confirmed);
    BOOST_REQUIRE(std::find(conf_events.begin(), conf_events.end(), DepositEventType::TransactionConfirmed) != conf_events.end());
    BOOST_REQUIRE(std::find(conf_events.begin(), conf_events.end(), DepositEventType::DepositConfirmationsChanged) != conf_events.end());

    DepositStatusResult reorged = confirmed;
    reorged.status = DepositStatus::REORGED;
    reorged.confirmations = 0;
    const auto reorg_events = EventsForDepositTransition(confirmed, reorged);
    BOOST_REQUIRE(std::find(reorg_events.begin(), reorg_events.end(), DepositEventType::TransactionReorged) != reorg_events.end());

    const UniValue chain_ev = EmitChainEvent(DepositEventType::BlockDisconnected, *txid, 253184);
    BOOST_CHECK_EQUAL(chain_ev["event"].get_str(), "block.disconnected");
    BOOST_CHECK_EQUAL(chain_ev["block_height"].getInt<int>(), 253184);
}

BOOST_AUTO_TEST_CASE(two_leaf_address_mismatch_pool_refused)
{
    const auto seed = MasterSeedFromDerivation();
    const CPQKey ml = DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, 0);
    auto slh = pq::DerivePQKeyFromBIP39(seed, PQAlgorithm::SLH_DSA_128S, CoinTypeForParams(),
                                        /*account=*/0, bcp1::BRANCH_DEPOSIT, /*index=*/0);
    BOOST_REQUIRE(slh.has_value());
    const std::string two_leaf = bcp1::EncodeP2MRFromPubkeys(ml.GetPubKey(), slh->GetPubKey());
    const std::string single = bcp1::EncodeP2MRFromPubkeys(ml.GetPubKey(), {});
    BOOST_CHECK(two_leaf != single);
    BOOST_CHECK(!two_leaf.empty());

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-two-leaf");
    UniValue bad(UniValue::VARR);
    UniValue item(UniValue::VOBJ);
    item.pushKV("index", 0);
    item.pushKV("address", two_leaf);
    item.pushKV("pubkey", HexStr(ml.GetPubKey()));
    bad.push_back(item);
    bilingual_str err;
    BOOST_CHECK(!ImportDepositPool(*wallet, bad, err));
    BOOST_CHECK(err.original.find("two-leaf") != std::string::npos ||
                err.original.find("pubkey_slh") != std::string::npos);

    UniValue good(UniValue::VARR);
    UniValue ok_item(UniValue::VOBJ);
    ok_item.pushKV("index", 0);
    ok_item.pushKV("address", two_leaf);
    ok_item.pushKV("pubkey", HexStr(ml.GetPubKey()));
    ok_item.pushKV("pubkey_slh", HexStr(slh->GetPubKey()));
    good.push_back(ok_item);
    UniValue details;
    BOOST_REQUIRE_MESSAGE(ImportDepositPool(*wallet, good, err, details), err.original);
    BOOST_CHECK(details["solvable"].get_bool());
    BOOST_CHECK_EQUAL(details["imported"].getInt<int>(), 1);
}

BOOST_AUTO_TEST_CASE(finalizeexternalsign_accepts_valid_software_signature)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    bcp1::Package pkg = PackageFromSpend(spend);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, sig));
    BOOST_REQUIRE_EQUAL(sig.size(), MLDSA44_SIGNATURE_SIZE);

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-finalize-good");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    UniValue params(UniValue::VARR);
    params.push_back(bcp1::Encode(pkg));
    UniValue sigs(UniValue::VARR);
    UniValue sig_obj(UniValue::VOBJ);
    sig_obj.pushKV("algo", "ML-DSA-44");
    sig_obj.pushKV("pubkey", HexStr(spend.deposit_key.GetPubKey()));
    sig_obj.pushKV("signature", HexStr(sig));
    sigs.push_back(sig_obj);
    params.push_back(sigs);
    JSONRPCRequest req = WalletRpc(context, params);
    const UniValue result = finalizeexternalsign().HandleRequest(req);
    BOOST_REQUIRE(result.isObject());
    BOOST_CHECK(result.exists("complete") && result["complete"].get_bool());
    BOOST_CHECK(result.exists("broadcast") && result["broadcast"].isFalse());
    BOOST_REQUIRE(result.exists("hex") && result["hex"].isStr() && !result["hex"].get_str().empty());
    CMutableTransaction mtx;
    BOOST_REQUIRE(DecodeHexTx(mtx, result["hex"].get_str()));
    BOOST_CHECK(VerifyP2MRWitness(mtx, spend.prev_txout, mtx.vin[0].scriptWitness));

    // The documented {"package", "signatures"} object form must give the same
    // result. Its parser used to assign the "package" member back over the
    // wrapper object, which copies out of storage the assignment frees.
    UniValue wrapped(UniValue::VOBJ);
    wrapped.pushKV("package", bcp1::Encode(pkg));
    wrapped.pushKV("signatures", sigs);
    UniValue wrapped_params(UniValue::VARR);
    wrapped_params.push_back(wrapped);
    JSONRPCRequest wrapped_req = WalletRpc(context, wrapped_params);
    BOOST_CHECK_EQUAL(finalizeexternalsign().HandleRequest(wrapped_req).write(), result.write());

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(reorg_observation_cache_keeps_wallet_txs_only)
{
    ResetDepositObservationCache();
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    BOOST_CHECK_EQUAL(wallet->LoadWallet(), DBErrors::LOAD_OK);
    LOCK(wallet->cs_wallet);
    wallet->m_keypool_size = 1;
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();

    const auto dest = wallet->GetNewDestination(OutputType::P2MR, "");
    BOOST_REQUIRE(dest);
    const CScript owned_script = GetScriptForDestination(*dest);

    CMutableTransaction parent;
    parent.nLockTime = 1;
    parent.vout.emplace_back(COIN, owned_script);
    const uint256 parent_txid = parent.GetHash().ToUint256();
    wallet->mapWallet.emplace(std::piecewise_construct,
                              std::forward_as_tuple(parent_txid),
                              std::forward_as_tuple(MakeTransactionRef(std::move(parent)), TxStateInactive{}));

    CMutableTransaction foreign;
    foreign.nLockTime = 2;
    foreign.vout.emplace_back(COIN, CScript() << OP_TRUE);
    const uint256 foreign_txid = foreign.GetHash().ToUint256();

    NoteBlockConnected(*wallet, uint256{1}, /*height=*/1, std::vector<uint256>{parent_txid, foreign_txid, uint256{8}});
    BOOST_CHECK_EQUAL(CountDepositObservations(*wallet), 1U);

    CMutableTransaction pays_wallet;
    pays_wallet.nLockTime = 3;
    pays_wallet.vout.emplace_back(2 * COIN, owned_script);
    const uint256 pay_txid = pays_wallet.GetHash().ToUint256();
    BOOST_CHECK_EQUAL(wallet->mapWallet.count(pay_txid), 0U);

    CMutableTransaction spends_wallet;
    spends_wallet.nLockTime = 4;
    spends_wallet.vin.emplace_back(COutPoint{Txid::FromUint256(parent_txid), 0});
    spends_wallet.vout.emplace_back(COIN / 2, CScript() << OP_TRUE);
    const uint256 spend_txid = spends_wallet.GetHash().ToUint256();
    BOOST_CHECK_EQUAL(wallet->mapWallet.count(spend_txid), 0U);

    NoteBlockConnected(*wallet, uint256{2}, /*height=*/2, std::vector<CTransactionRef>{
        MakeTransactionRef(std::move(pays_wallet)),
        MakeTransactionRef(std::move(spends_wallet)),
        MakeTransactionRef(std::move(foreign)),
    });
    BOOST_CHECK_EQUAL(CountDepositObservations(*wallet), 3U);

    NoteBlockDisconnected(*wallet, uint256{9}, /*height=*/9, std::vector<uint256>{foreign_txid, uint256{10}});
    BOOST_CHECK_EQUAL(CountDepositObservations(*wallet), 3U);

    const unsigned int window = std::max(wallet->GetReorgSafetyDepth(), wallet->GetReorgHoldBlocks());
    BOOST_REQUIRE_GT(window, 0U);
    const int expire_height = 2 + static_cast<int>(window);
    NoteBlockConnected(*wallet, uint256{11}, expire_height, std::vector<uint256>{});
    BOOST_CHECK_EQUAL(CountDepositObservations(*wallet), 0U);

    ResetDepositObservationCache();
}

BOOST_AUTO_TEST_CASE(reorg_observation_cache_caps_and_evicts_oldest)
{
    ResetDepositObservationCache();
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);

    const size_t extra = 5;
    const size_t wallet_tx_count = MAX_REORG_OBSERVATIONS_PER_WALLET + extra;
    std::vector<uint256> inserted;
    std::vector<CTransactionRef> block_txs;
    inserted.reserve(wallet_tx_count);
    block_txs.reserve(wallet_tx_count + 1);
    for (size_t i = 0; i < wallet_tx_count; ++i) {
        CMutableTransaction tx;
        tx.nLockTime = static_cast<uint32_t>(i + 1);
        tx.vout.emplace_back(COIN, CScript() << OP_TRUE);
        const uint256 txid = tx.GetHash().ToUint256();
        const CTransactionRef ref = MakeTransactionRef(std::move(tx));
        wallet->mapWallet.emplace(std::piecewise_construct,
                                  std::forward_as_tuple(txid),
                                  std::forward_as_tuple(ref, TxStateInactive{}));
        inserted.push_back(txid);
        block_txs.push_back(ref);
    }

    CMutableTransaction unrelated;
    unrelated.nLockTime = 0;
    unrelated.vout.emplace_back(COIN, CScript() << OP_RETURN);
    const uint256 unrelated_txid = unrelated.GetHash().ToUint256();
    BOOST_CHECK(wallet->mapWallet.count(unrelated_txid) == 0);
    block_txs.push_back(MakeTransactionRef(std::move(unrelated)));

    NoteBlockDisconnected(*wallet, uint256{42}, /*height=*/20, block_txs);

    BOOST_CHECK_EQUAL(CountDepositObservations(*wallet), MAX_REORG_OBSERVATIONS_PER_WALLET);
    BOOST_CHECK(!DepositReorgCacheContains(*wallet, unrelated_txid));
    for (size_t i = 0; i < extra; ++i) {
        BOOST_CHECK(!DepositReorgCacheContains(*wallet, inserted[i]));
    }
    BOOST_CHECK(DepositReorgCacheContains(*wallet, inserted[extra]));
    BOOST_CHECK(DepositReorgCacheContains(*wallet, inserted.back()));

    ResetDepositObservationCache();
}

// D1: FindWalletSpender must report the right spender of a deposit through the
// spends index: the confirmed spender wins, and an abandoned or conflicted one
// does not count, exactly as the old mapWallet walk did.
BOOST_AUTO_TEST_CASE(deposit_spender_states)
{
    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-spender");
    const auto seed = MasterSeedFromDerivation();
    const CPQKey key = DeriveMlDsa(seed, bcp1::BRANCH_DEPOSIT, 0);
    const auto leaf = BuildP2MRScript(PQAlgorithm::ML_DSA_44, key.GetPubKey());
    const uint256 root = ComputeP2MRMerkleRoot({ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf)});
    const WitnessV2P2MR dest{root};
    UniValue pool(UniValue::VARR);
    UniValue item(UniValue::VOBJ);
    item.pushKV("index", 0);
    item.pushKV("branch", 0);
    item.pushKV("address", EncodeDestination(dest));
    item.pushKV("pubkey", HexStr(key.GetPubKey()));
    item.pushKV("label", "bcp1-deposit-0");
    pool.push_back(item);
    bilingual_str ierr;
    BOOST_REQUIRE_MESSAGE(ImportDepositPool(*wallet, pool, ierr), ierr.original);
    const CScript spk = GetScriptForDestination(dest);

    LOCK(wallet->cs_wallet);
    // One funding tx with four deposit outputs.
    CMutableTransaction fund;
    fund.vin.emplace_back(COutPoint(Txid::FromUint256(m_rng.rand256()), 0));
    for (int i = 0; i < 4; ++i) fund.vout.emplace_back(10'000 + i, spk);
    const CTransactionRef fund_ref = MakeTransactionRef(fund);
    BOOST_REQUIRE(wallet->AddToWallet(fund_ref, TxStateInactive{}));
    const uint256 fund_txid = fund_ref->GetHash().ToUint256();

    auto spend = [&](uint32_t vout) {
        CMutableTransaction sp;
        sp.vin.emplace_back(COutPoint(fund_ref->GetHash(), vout));
        sp.vout.emplace_back(500, CScript() << OP_RETURN);
        return MakeTransactionRef(sp);
    };
    const uint256 fake_block = uint256::ONE;
    // vout0: confirmed spender.
    const CTransactionRef a = spend(0);
    BOOST_REQUIRE(wallet->AddToWallet(a, TxStateConfirmed{fake_block, 1, 0}));
    // vout1: unconfirmed (mempool) spender.
    const CTransactionRef b = spend(1);
    BOOST_REQUIRE(wallet->AddToWallet(b, TxStateInMempool{}));
    // vout2: abandoned spender only.
    const CTransactionRef c = spend(2);
    BOOST_REQUIRE(wallet->AddToWallet(c, TxStateInactive{/*abandoned=*/true}));
    // vout3: a block-conflicted spender and a confirmed spender of the same output.
    const CTransactionRef d = spend(3);
    BOOST_REQUIRE(wallet->AddToWallet(d, TxStateBlockConflicted{fake_block, 1}));
    CMutableTransaction e_mut;
    e_mut.vin.emplace_back(COutPoint(fund_ref->GetHash(), 3));
    e_mut.vout.emplace_back(400, CScript() << OP_RETURN);
    const CTransactionRef e = MakeTransactionRef(e_mut);
    BOOST_REQUIRE(wallet->AddToWallet(e, TxStateConfirmed{fake_block, 2, 0}));

    const auto s0 = GetDepositStatus(*wallet, fund_txid, 0);
    BOOST_CHECK(s0.status == DepositStatus::SPENT);
    BOOST_CHECK_EQUAL(s0.spent_by, a->GetHash().ToUint256());

    const auto s1 = GetDepositStatus(*wallet, fund_txid, 1);
    BOOST_CHECK(s1.status == DepositStatus::SPENT);
    BOOST_CHECK_EQUAL(s1.spent_by, b->GetHash().ToUint256());

    const auto s2 = GetDepositStatus(*wallet, fund_txid, 2);
    BOOST_CHECK(s2.status != DepositStatus::SPENT);
    BOOST_CHECK(s2.spent_by.IsNull());

    const auto s3 = GetDepositStatus(*wallet, fund_txid, 3);
    BOOST_CHECK(s3.status == DepositStatus::SPENT);
    BOOST_CHECK_EQUAL(s3.spent_by, e->GetHash().ToUint256());
}

BOOST_AUTO_TEST_CASE(insert_signature_atomic_on_failure_and_self_span)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);

    std::vector<unsigned char> valid_sig;
    BOOST_REQUIRE(spend.deposit_key.Sign(spend.digest, valid_sig));
    std::vector<unsigned char> corrupt_sig = valid_sig;
    corrupt_sig.front() ^= 0x01;

    std::array<unsigned char, 32> other_seed{};
    other_seed.fill(0x33);
    auto other = pq::DerivePQKeyFromBIP39(other_seed, PQAlgorithm::ML_DSA_44, CoinTypeForParams(),
                                          /*account=*/0, /*branch=*/0, /*index=*/1);
    BOOST_REQUIRE(other && other->IsValid());
    std::vector<unsigned char> other_sig;
    BOOST_REQUIRE(other->Sign(spend.digest, other_sig));

    std::string err;

    // 1. Failing on invalid pubkey size must not mutate pubkey, algo, digest, or signature.
    bcp1::Package pkg_unfilled = PackageFromSpend(spend);
    pkg_unfilled.inputs[0].algo.reset();
    pkg_unfilled.inputs[0].digest.reset();
    const std::vector<unsigned char> orig_pubkey = pkg_unfilled.inputs[0].pubkey;
    const std::vector<unsigned char> bad_size_pubkey{0x01, 0x02, 0x03, 0x04, 0x05};
    BOOST_CHECK(!bcp1::InsertSignature(pkg_unfilled, 0, bad_size_pubkey, valid_sig, err));
    BOOST_CHECK_EQUAL(err, bcp1::ERR_CORRUPT_SIGNATURE);
    BOOST_CHECK(pkg_unfilled.inputs[0].pubkey == orig_pubkey);
    BOOST_CHECK(!pkg_unfilled.inputs[0].algo.has_value());
    BOOST_CHECK(!pkg_unfilled.inputs[0].digest.has_value());
    BOOST_CHECK(pkg_unfilled.inputs[0].signature.empty());

    // 2. Failing on mismatched leaf pubkey must not overwrite input pubkey or mutate algo/digest/signature.
    bcp1::Package pkg_wrong_key = PackageFromSpend(spend);
    BOOST_CHECK(!bcp1::InsertSignature(pkg_wrong_key, 0, other->GetPubKey(), other_sig, err));
    BOOST_CHECK_EQUAL(err, bcp1::ERR_CORRUPT_SIGNATURE);
    BOOST_CHECK(pkg_wrong_key.inputs[0].pubkey == orig_pubkey);
    BOOST_CHECK(pkg_wrong_key.inputs[0].algo == PQAlgorithm::ML_DSA_44);
    BOOST_CHECK(pkg_wrong_key.inputs[0].digest == spend.digest);
    BOOST_CHECK(pkg_wrong_key.inputs[0].signature.empty());

    // 3. 4-arg overload (self-span over in.pubkey) succeeds cleanly, and subsequent
    //    rejected InsertSignature calls leave the existing valid signature and pubkey intact.
    bcp1::Package pkg_signed = PackageFromSpend(spend);
    BOOST_REQUIRE_MESSAGE(bcp1::InsertSignature(pkg_signed, 0, valid_sig, err), err);
    BOOST_REQUIRE_MESSAGE(bcp1::PackageReadyToBroadcast(pkg_signed, err), err);
    BOOST_CHECK(pkg_signed.inputs[0].pubkey == orig_pubkey);
    BOOST_CHECK(pkg_signed.inputs[0].signature == valid_sig);

    BOOST_CHECK(!bcp1::InsertSignature(pkg_signed, 0, corrupt_sig, err));
    BOOST_CHECK(pkg_signed.inputs[0].pubkey == orig_pubkey);
    BOOST_CHECK(pkg_signed.inputs[0].signature == valid_sig);
    BOOST_CHECK_MESSAGE(bcp1::PackageReadyToBroadcast(pkg_signed, err), err);

    BOOST_CHECK(!bcp1::InsertSignature(pkg_signed, 0, other->GetPubKey(), other_sig, err));
    BOOST_CHECK(pkg_signed.inputs[0].pubkey == orig_pubkey);
    BOOST_CHECK(pkg_signed.inputs[0].signature == valid_sig);
    BOOST_CHECK_MESSAGE(bcp1::PackageReadyToBroadcast(pkg_signed, err), err);
}

BOOST_AUTO_TEST_CASE(buildhtlcclaim_null_options_treated_as_unset)
{
    const auto seed = MasterSeedFromDerivation();
    const Bcp1Spend spend = MakeSpend(seed);
    const std::string dest_addr = P2MRAddressFromMlDsaKey(spend.deposit_key);

    auto wallet = MakeWatchOnlyDescriptorWallet(*this, "bcp1-htlc-null-opts");
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    auto make_params = [&](const UniValue& options) {
        UniValue params(UniValue::VARR);
        params.push_back("not-a-valid-htlc-descriptor");
        UniValue prevout(UniValue::VOBJ);
        prevout.pushKV("txid", std::string(64, '1'));
        prevout.pushKV("vout", 0);
        params.push_back(prevout);
        params.push_back(std::string(64, '2'));
        params.push_back(dest_addr);
        params.push_back(1000);
        params.push_back(options);
        return params;
    };

    auto invoke = [&](const UniValue& options, std::string& out_msg) {
        JSONRPCRequest req = WalletRpc(context, make_params(options));
        try {
            (void)buildhtlcclaim().HandleRequest(req);
            BOOST_FAIL("buildhtlcclaim unexpectedly succeeded with invalid descriptor");
        } catch (const UniValue& rpc_err) {
            BOOST_CHECK_EQUAL(rpc_err["code"].getInt<int>(), RPC_INVALID_PARAMETER);
            out_msg = rpc_err["message"].get_str();
            return true;
        } catch (const std::exception& e) {
            BOOST_FAIL("buildhtlcclaim threw non-JSONRPC exception on null option: " << e.what());
        }
        return false;
    };

    const std::vector<std::string> null_keys{
        "allow_unconfirmed_funding",
        "allow_late_claim",
        "min_refund_margin",
        "min_confirmations",
    };

    for (const std::string& key : null_keys) {
        UniValue opts(UniValue::VOBJ);
        opts.pushKV(key, UniValue{});
        std::string msg;
        BOOST_REQUIRE(invoke(opts, msg));
        BOOST_CHECK_MESSAGE(msg.find("min_confirmations") == std::string::npos &&
                            msg.find("allow_unconfirmed_funding") == std::string::npos &&
                            msg.find("min_refund_margin") == std::string::npos,
                            "null option '" << key << "' should be treated as unset, got: " << msg);
    }

    {
        UniValue all_null(UniValue::VOBJ);
        for (const std::string& key : null_keys) all_null.pushKV(key, UniValue{});
        std::string msg;
        BOOST_REQUIRE(invoke(all_null, msg));
        BOOST_CHECK_MESSAGE(msg.find("min_confirmations") == std::string::npos &&
                            msg.find("allow_unconfirmed_funding") == std::string::npos &&
                            msg.find("min_refund_margin") == std::string::npos,
                            "all-null options should be treated as unset, got: " << msg);
    }

    {
        UniValue opts(UniValue::VOBJ);
        opts.pushKV("allow_unconfirmed_funding", true);
        opts.pushKV("min_confirmations", UniValue{});
        std::string msg;
        BOOST_REQUIRE(invoke(opts, msg));
        BOOST_CHECK_MESSAGE(msg.find("cannot be combined with min_confirmations") == std::string::npos,
                            "null min_confirmations must not conflict with allow_unconfirmed_funding, got: " << msg);
    }

    {
        UniValue opts(UniValue::VOBJ);
        opts.pushKV("allow_unconfirmed_funding", true);
        opts.pushKV("min_confirmations", 2);
        std::string msg;
        BOOST_REQUIRE(invoke(opts, msg));
        BOOST_CHECK_MESSAGE(msg.find("allow_unconfirmed_funding cannot be combined with min_confirmations") != std::string::npos,
                            "non-null min_confirmations must still conflict with allow_unconfirmed_funding, got: " << msg);
    }

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
