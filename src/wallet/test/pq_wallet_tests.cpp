// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <common/signmessage.h>
#include <consensus/tx_check.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <key.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <pqkey.h>
#include <psbt.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/pqm.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <shielded/smile2/ct_proof.h>
#include <streams.h>
#include <sync.h>
#include <test/util/shielded_v2_egress_fixture.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <univalue.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/context.h>
#include <wallet/rpc/wallet.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/coincontrol.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/spend.h>
#include <wallet/walletutil.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace wallet {
RPCHelpMan gethdkeys();
UniValue ProcessDescriptorImport(CWallet& wallet, const UniValue& data, const int64_t timestamp, const std::vector<CExtKey>& master_keys, const std::vector<std::array<unsigned char, 32>>& pq_master_seeds) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
UniValue ProcessDescriptorImport(CWallet& wallet, const UniValue& data, const int64_t timestamp, const std::vector<CExtKey>& master_keys = {}) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);
namespace {

static constexpr int64_t P2MR_TEST_RANGE_END{2};
static constexpr unsigned int SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_SLHDSA_FIPS205};

std::array<unsigned char, 32> MakePQSeed(unsigned char seed)
{
    std::array<unsigned char, 32> out{};
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<unsigned char>(seed + i);
    }
    return out;
}

std::vector<unsigned char> MakePattern(size_t size, unsigned char seed)
{
    std::vector<unsigned char> out(size);
    for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<unsigned char>(seed + i);
    return out;
}

std::string MakeP2MRKeyPathExpr(const std::array<unsigned char, 32>& seed, bool internal)
{
    std::string expr = "pqhd(" + HexStr(seed);
    expr += Params().IsTestChain() ? "/1h" : "/0h";
    expr += "/0h";
    expr += internal ? "/1" : "/0";
    expr += "/*)";
    return expr;
}

std::string MakeP2MRKeyPathExprWithBranch(const std::array<unsigned char, 32>& seed, uint32_t branch, bool internal)
{
    std::string expr = "pqhd(" + HexStr(seed);
    expr += Params().IsTestChain() ? "/1h" : "/0h";
    expr += strprintf("/%uh", branch);
    expr += internal ? "/1" : "/0";
    expr += "/*)";
    return expr;
}

WalletDescriptor MakeRangedDescriptor(const std::array<unsigned char, 32>& seed, bool internal)
{
    WalletDescriptor base = GeneratePQWalletDescriptor(seed, internal);
    return WalletDescriptor(base.descriptor, base.creation_time, /*range_start=*/0, /*range_end=*/P2MR_TEST_RANGE_END, /*next_index=*/0);
}

std::shared_ptr<CWallet> CreateP2MRDescriptorWalletFromStrings(const WalletTestingSetup& setup,
                                                               const std::string& receive_desc_str,
                                                               const std::string& change_desc_str,
                                                               const DescriptorCache* receive_cache = nullptr,
                                                               const DescriptorCache* change_cache = nullptr)
{
    auto wallet = std::make_shared<CWallet>(setup.m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->m_keypool_size = P2MR_TEST_RANGE_END;

    FlatSigningProvider receive_keys;
    std::string receive_error;
    auto receive_parsed = Parse(receive_desc_str, receive_keys, receive_error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!receive_parsed.empty(), "receive descriptor parse failed: " + receive_error + " desc=" + receive_desc_str);
    BOOST_REQUIRE_EQUAL(receive_parsed.size(), 1U);
    WalletDescriptor receive_desc{std::move(receive_parsed[0]), static_cast<uint64_t>(GetTime()), /*range_start=*/0, /*range_end=*/P2MR_TEST_RANGE_END, /*next_index=*/0};
    if (receive_cache) receive_desc.cache = *receive_cache;
    ScriptPubKeyMan* receive_spkm = wallet->AddWalletDescriptor(receive_desc, receive_keys, "", /*internal=*/false);

    FlatSigningProvider change_keys;
    std::string change_error;
    auto change_parsed = Parse(change_desc_str, change_keys, change_error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!change_parsed.empty(), "change descriptor parse failed: " + change_error + " desc=" + change_desc_str);
    BOOST_REQUIRE_EQUAL(change_parsed.size(), 1U);
    WalletDescriptor change_desc{std::move(change_parsed[0]), static_cast<uint64_t>(GetTime()), /*range_start=*/0, /*range_end=*/P2MR_TEST_RANGE_END, /*next_index=*/0};
    if (change_cache) change_desc.cache = *change_cache;
    ScriptPubKeyMan* change_spkm = wallet->AddWalletDescriptor(change_desc, change_keys, "", /*internal=*/true);

    BOOST_REQUIRE(receive_spkm);
    BOOST_REQUIRE(change_spkm);
    wallet->AddActiveScriptPubKeyMan(receive_spkm->GetID(), OutputType::P2MR, /*internal=*/false);
    wallet->AddActiveScriptPubKeyMan(change_spkm->GetID(), OutputType::P2MR, /*internal=*/true);
    return wallet;
}

std::shared_ptr<CWallet> CreateP2MRDescriptorWallet(const WalletTestingSetup& setup, bool include_internal = true)
{
    const auto seed = MakePQSeed(0x01);
    WalletDescriptor receive = MakeRangedDescriptor(seed, /*internal=*/false);
    std::string receive_desc_priv;
    BOOST_REQUIRE(receive.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, receive_desc_priv));
    if (!include_internal) {
        auto wallet = std::make_shared<CWallet>(setup.m_node.chain.get(), "", CreateMockableWalletDatabase());
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->m_keypool_size = P2MR_TEST_RANGE_END;

        FlatSigningProvider receive_keys;
        std::string receive_error;
        auto receive_parsed = Parse(receive_desc_priv, receive_keys, receive_error, /*require_checksum=*/true);
        BOOST_REQUIRE_MESSAGE(!receive_parsed.empty(), "receive descriptor parse failed: " + receive_error);
        WalletDescriptor receive_desc{std::move(receive_parsed[0]), static_cast<uint64_t>(GetTime()), /*range_start=*/0, /*range_end=*/P2MR_TEST_RANGE_END, /*next_index=*/0};
        ScriptPubKeyMan* receive_spkm = wallet->AddWalletDescriptor(receive_desc, receive_keys, "", /*internal=*/false);
        BOOST_REQUIRE(receive_spkm);
        wallet->AddActiveScriptPubKeyMan(receive_spkm->GetID(), OutputType::P2MR, /*internal=*/false);
        return wallet;
    }
    WalletDescriptor change = MakeRangedDescriptor(seed, /*internal=*/true);
    std::string change_desc_priv;
    BOOST_REQUIRE(change.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, change_desc_priv));
    return CreateP2MRDescriptorWalletFromStrings(
        setup,
        receive_desc_priv,
        change_desc_priv);
}

bool SignAndCheckP2MRTransaction(const std::shared_ptr<CWallet>& wallet, CMutableTransaction& tx, const Coin& prev_coin)
{
    std::map<COutPoint, Coin> coins;
    coins.emplace(tx.vin[0].prevout, prev_coin);
    std::map<int, bilingual_str> input_errors;
    if (!wallet->SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors, /*inputs_amount_sum=*/nullptr)) return false;
    if (!input_errors.empty()) return false;

    const CTransaction tx_const{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx_const, {prev_coin.out}, /*force=*/true);
    ScriptError serror = SCRIPT_ERR_OK;
    if (!VerifyScript(
            tx.vin[0].scriptSig,
            prev_coin.out.scriptPubKey,
            &tx.vin[0].scriptWitness,
            STANDARD_SCRIPT_VERIFY_FLAGS,
            TransactionSignatureChecker(&tx_const, 0, prev_coin.out.nValue, txdata, MissingDataBehavior::FAIL),
            &serror)) {
        return false;
    }
    return serror == SCRIPT_ERR_OK;
}

struct DirectP2MRSpendFixture {
    FlatSigningProvider provider;
    Coin prev_coin;
    CMutableTransaction tx;
    std::map<COutPoint, Coin> coins;
};

struct P2MRWeightFixture {
    FlatSigningProvider provider;
    CScript script_pubkey;
    std::vector<unsigned char> control;
};

P2MRWeightFixture MakeP2MRWeightFixture(const std::vector<unsigned char>& leaf_script, size_t depth)
{
    BOOST_REQUIRE_LE(depth, (P2MR_CONTROL_MAX_SIZE - P2MR_CONTROL_BASE_SIZE) / P2MR_CONTROL_NODE_SIZE);
    std::vector<unsigned char> control{P2MR_LEAF_VERSION};
    uint256 root{ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf_script)};
    for (size_t i{0}; i < depth; ++i) {
        uint256 node;
        node.begin()[0] = static_cast<unsigned char>(i + 1);
        root = ComputeP2MRBranchHash(root, node);
        control.insert(control.end(), node.begin(), node.end());
    }

    const WitnessV2P2MR output{root};
    FlatSigningProvider provider;
    provider.p2mr_spends[output].scripts[leaf_script].insert(control);
    return {std::move(provider), GetScriptForDestination(output), std::move(control)};
}

DirectP2MRSpendFixture MakeDirectP2MRSpendFixture(const std::string& desc_str, unsigned char prev_txid_seed)
{
    FlatSigningProvider descriptor_keys;
    std::string error;
    auto parsed = Parse(desc_str, descriptor_keys, error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!parsed.empty(), "descriptor parse failed: " + error + " desc=" + desc_str);
    BOOST_REQUIRE_EQUAL(parsed.size(), 1U);

    FlatSigningProvider provider;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(parsed[0]->Expand(0, descriptor_keys, scripts, provider));
    parsed[0]->ExpandPrivate(0, descriptor_keys, provider);
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);

    const COutPoint prevout{Txid::FromUint256(uint256{prev_txid_seed}), 0};
    const CAmount input_value{25 * COIN};
    Coin prev_coin{CTxOut{input_value, scripts[0]}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1000, scripts[0]);

    std::map<COutPoint, Coin> coins;
    coins.emplace(prevout, prev_coin);

    return {std::move(provider), std::move(prev_coin), std::move(tx), std::move(coins)};
}

bool SignDirectP2MRSpend(DirectP2MRSpendFixture& fixture,
                         bool slhdsa_fips205,
                         std::optional<PQAlgorithm> preferred_pq_signing_algo = std::nullopt)
{
    std::map<int, bilingual_str> input_errors;
    const bool signed_ok = ::SignTransaction(fixture.tx,
                                             &fixture.provider,
                                             fixture.coins,
                                             SIGHASH_DEFAULT,
                                             input_errors,
                                             /*inputs_amount_sum=*/nullptr,
                                             preferred_pq_signing_algo,
                                             slhdsa_fips205);
    return signed_ok && input_errors.empty();
}

bool VerifyDirectP2MRSpend(const CMutableTransaction& tx, const Coin& prev_coin, unsigned int flags, ScriptError* serror_out = nullptr)
{
    const CTransaction tx_const{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx_const, {prev_coin.out}, /*force=*/true);
    ScriptError serror = SCRIPT_ERR_OK;
    const bool ok = VerifyScript(tx.vin[0].scriptSig,
                                 prev_coin.out.scriptPubKey,
                                 &tx.vin[0].scriptWitness,
                                 flags,
                                 TransactionSignatureChecker(&tx_const, 0, prev_coin.out.nValue, txdata, MissingDataBehavior::FAIL),
                                 &serror);
    if (serror_out) *serror_out = serror;
    return ok;
}

unsigned char SignedP2MRLeafOpcode(const CMutableTransaction& tx)
{
    BOOST_REQUIRE(tx.vin[0].scriptSig.empty());
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 3U);
    const auto& leaf_script = tx.vin[0].scriptWitness.stack[1];
    BOOST_REQUIRE(!leaf_script.empty());
    return leaf_script.back();
}

/** Forwards to another provider and counts the PQ private keys it hands out.
 *  The signer asks for the private key once per PQ signature it computes, and
 *  does not ask when it reuses a signature it already holds. */
class CountingPQKeyProvider final : public HidingSigningProvider
{
public:
    mutable int m_pq_keys_handed_out{0};

    explicit CountingPQKeyProvider(const SigningProvider* provider)
        : HidingSigningProvider(provider, /*hide_secret=*/false, /*hide_origin=*/false) {}

    const CPQKey* GetPQKey(Span<const unsigned char> pubkey) const override
    {
        const CPQKey* key{HidingSigningProvider::GetPQKey(pubkey)};
        if (key != nullptr) ++m_pq_keys_handed_out;
        return key;
    }
};

bool VerifyAllDirectP2MRInputs(const CMutableTransaction& tx, const Coin& prev_coin, unsigned int flags)
{
    const CTransaction tx_const{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx_const, std::vector<CTxOut>(tx_const.vin.size(), prev_coin.out), /*force=*/true);
    for (unsigned int i = 0; i < tx_const.vin.size(); ++i) {
        ScriptError serror = SCRIPT_ERR_OK;
        if (!VerifyScript(tx_const.vin[i].scriptSig,
                          prev_coin.out.scriptPubKey,
                          &tx_const.vin[i].scriptWitness,
                          flags,
                          TransactionSignatureChecker(&tx_const, i, prev_coin.out.nValue, txdata, MissingDataBehavior::FAIL),
                          &serror)) {
            BOOST_TEST_MESSAGE(strprintf("input %u: %s", i, ScriptErrorString(serror)));
            return false;
        }
    }
    return true;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_wallet_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(generate_wallet_descriptor_p2mr)
{
    const auto seed = MakePQSeed(0x11);
    const WalletDescriptor desc = GeneratePQWalletDescriptor(seed, /*internal=*/false);
    const std::string desc_str = desc.descriptor->ToString();

    BOOST_CHECK_EQUAL(desc.descriptor->GetOutputType(), OutputType::P2MR);
    BOOST_CHECK(desc_str.rfind("mr(", 0) == 0);
    BOOST_CHECK(desc_str.find("pqhd(") != std::string::npos);
    BOOST_CHECK(desc_str.find("pk_slh(") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(create_wallet_p2mr_destination)
{
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    const auto dest = wallet->GetNewDestination(OutputType::P2MR, "");
    BOOST_REQUIRE(dest);
    BOOST_REQUIRE(std::holds_alternative<WitnessV2P2MR>(*dest));

    const std::string addr = EncodeDestination(*dest);
    BOOST_CHECK(addr.rfind(std::string(Params().Bech32HRP()) + "1z", 0) == 0);
}

BOOST_AUTO_TEST_CASE(wallet_creates_p2mr_only_descriptors)
{
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/false));
    BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/true));
    BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false));
    BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::P2SH_SEGWIT, /*internal=*/false));
    BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false));
    BOOST_CHECK(!wallet->GetScriptPubKeyMan(OutputType::BECH32M, /*internal=*/false));
}

BOOST_AUTO_TEST_CASE(sign_p2mr_transaction_mldsa)
{
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));

    const COutPoint prevout{Txid::FromUint256(uint256{1}), 0};
    const CAmount input_value{50 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1000, GetScriptForDestination(to_dest));

    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));

    BOOST_REQUIRE(tx.vin[0].scriptSig.empty());
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 3U);
    const auto& sig = tx.vin[0].scriptWitness.stack[0];
    const auto& leaf_script = tx.vin[0].scriptWitness.stack[1];
    const auto& control = tx.vin[0].scriptWitness.stack[2];
    BOOST_CHECK(!leaf_script.empty());
    const unsigned char checksig_opcode = leaf_script.back();
    if (checksig_opcode == static_cast<unsigned char>(OP_CHECKSIG_MLDSA)) {
        BOOST_CHECK_EQUAL(sig.size(), MLDSA44_SIGNATURE_SIZE);
        BOOST_CHECK_EQUAL(leaf_script.size(), MLDSA44_PUBKEY_SIZE + 4U);
    } else if (checksig_opcode == static_cast<unsigned char>(OP_CHECKSIG_SLHDSA)) {
        BOOST_CHECK_EQUAL(sig.size(), SLHDSA128S_SIGNATURE_SIZE);
        BOOST_CHECK_EQUAL(leaf_script.size(), SLHDSA128S_PUBKEY_SIZE + 2U);
    } else {
        BOOST_FAIL("unexpected P2MR checksig opcode");
    }
    BOOST_CHECK(!control.empty());
    BOOST_CHECK_EQUAL(control[0], P2MR_LEAF_VERSION);
    BOOST_CHECK_EQUAL(control.size(), 33U);
}

BOOST_AUTO_TEST_CASE(sign_p2mr_transaction_slhdsa_backup)
{
    const auto seed = MakePQSeed(0x21);
    const std::vector<unsigned char> fixed_mldsa = MakePattern(MLDSA44_PUBKEY_SIZE, 0x51);
    const std::string receive_desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "))");
    const std::string change_desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/true) + "))");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(*this, receive_desc, change_desc);

    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const COutPoint prevout{Txid::FromUint256(uint256{2}), 0};
    const CAmount input_value{25 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1000, GetScriptForDestination(to_dest));

    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 3U);
    const auto& sig = tx.vin[0].scriptWitness.stack[0];
    const auto& leaf_script = tx.vin[0].scriptWitness.stack[1];
    const auto& control = tx.vin[0].scriptWitness.stack[2];
    BOOST_CHECK_EQUAL(sig.size(), SLHDSA128S_SIGNATURE_SIZE);
    BOOST_CHECK(!leaf_script.empty());
    BOOST_CHECK_EQUAL(leaf_script.back(), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));
    BOOST_CHECK_EQUAL(leaf_script.size(), SLHDSA128S_PUBKEY_SIZE + 2U);
    BOOST_CHECK_EQUAL(control.size(), 33U);
}

BOOST_AUTO_TEST_CASE(sign_p2mr_slhdsa_uses_matching_c002_signature_mode)
{
    BOOST_CHECK(!((smile2::SmileCTProof::C002_ACTIVATION_HEIGHT - 1) >= smile2::SmileCTProof::C002_ACTIVATION_HEIGHT));
    BOOST_CHECK(123000 >= smile2::SmileCTProof::C002_ACTIVATION_HEIGHT);
    BOOST_CHECK(123001 >= smile2::SmileCTProof::C002_ACTIVATION_HEIGHT);

    const auto seed = MakePQSeed(0x24);
    const std::vector<unsigned char> fixed_mldsa = MakePattern(MLDSA44_PUBKEY_SIZE, 0x64);
    const std::string desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "))");

    auto legacy_fixture = MakeDirectP2MRSpendFixture(desc, /*prev_txid_seed=*/40);
    BOOST_REQUIRE(SignDirectP2MRSpend(legacy_fixture, /*slhdsa_fips205=*/false));
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(legacy_fixture.tx), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));
    BOOST_CHECK_EQUAL(legacy_fixture.tx.vin[0].scriptWitness.stack[0].size(), SLHDSA128S_SIGNATURE_SIZE);
    BOOST_CHECK(VerifyDirectP2MRSpend(legacy_fixture.tx, legacy_fixture.prev_coin, STANDARD_SCRIPT_VERIFY_FLAGS));
    BOOST_CHECK(!VerifyDirectP2MRSpend(legacy_fixture.tx, legacy_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));

    auto fips_fixture = MakeDirectP2MRSpendFixture(desc, /*prev_txid_seed=*/41);
    BOOST_REQUIRE(SignDirectP2MRSpend(fips_fixture, /*slhdsa_fips205=*/true));
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(fips_fixture.tx), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));
    BOOST_CHECK_EQUAL(fips_fixture.tx.vin[0].scriptWitness.stack[0].size(), SLHDSA128S_SIGNATURE_SIZE);
    BOOST_CHECK(VerifyDirectP2MRSpend(fips_fixture.tx, fips_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));
    BOOST_CHECK(!VerifyDirectP2MRSpend(fips_fixture.tx, fips_fixture.prev_coin, STANDARD_SCRIPT_VERIFY_FLAGS));

    BOOST_CHECK(!VerifyDirectP2MRSpend(legacy_fixture.tx, legacy_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));
    BOOST_CHECK(VerifyDirectP2MRSpend(fips_fixture.tx, fips_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));
}

BOOST_AUTO_TEST_CASE(psbt_sign_p2mr_slhdsa_uses_c002_signature_mode)
{
    const auto seed = MakePQSeed(0x25);
    const std::vector<unsigned char> fixed_mldsa = MakePattern(MLDSA44_PUBKEY_SIZE, 0x65);
    const std::string desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "))");
    auto fixture = MakeDirectP2MRSpendFixture(desc, /*prev_txid_seed=*/42);

    PartiallySignedTransaction psbt{fixture.tx};
    psbt.inputs.at(0).witness_utxo = fixture.prev_coin.out;
    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbt);

    BOOST_REQUIRE(SignPSBTInput(fixture.provider,
                                psbt,
                                /*index=*/0,
                                &txdata,
                                SIGHASH_DEFAULT,
                                /*out_sigdata=*/nullptr,
                                /*finalize=*/true,
                                /*slhdsa_fips205=*/true));
    BOOST_CHECK(PSBTInputSignedAndVerified(psbt, /*input_index=*/0, &txdata, /*slhdsa_fips205=*/true));
    BOOST_CHECK(!PSBTInputSignedAndVerified(psbt, /*input_index=*/0, &txdata, /*slhdsa_fips205=*/false));

    CMutableTransaction extracted;
    BOOST_REQUIRE(FinalizeAndExtractPSBT(psbt, extracted, /*slhdsa_fips205=*/true));
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(extracted), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));
    BOOST_CHECK(VerifyDirectP2MRSpend(extracted, fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));
    BOOST_CHECK(!VerifyDirectP2MRSpend(extracted, fixture.prev_coin, STANDARD_SCRIPT_VERIFY_FLAGS));
}

BOOST_AUTO_TEST_CASE(sign_p2mr_prefers_mldsa_when_available_and_slhdsa_fallback_when_needed)
{
    const auto dual_seed = MakePQSeed(0x26);
    WalletDescriptor dual_desc = GeneratePQWalletDescriptor(dual_seed, /*internal=*/false);
    std::string dual_desc_str;
    BOOST_REQUIRE(dual_desc.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, dual_desc_str));

    auto dual_fixture = MakeDirectP2MRSpendFixture(dual_desc_str, /*prev_txid_seed=*/43);
    BOOST_REQUIRE(SignDirectP2MRSpend(dual_fixture, /*slhdsa_fips205=*/true, PQAlgorithm::ML_DSA_44));
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(dual_fixture.tx), static_cast<unsigned char>(OP_CHECKSIG_MLDSA));
    BOOST_CHECK_EQUAL(dual_fixture.tx.vin[0].scriptWitness.stack[0].size(), MLDSA44_SIGNATURE_SIZE);
    BOOST_CHECK(VerifyDirectP2MRSpend(dual_fixture.tx, dual_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));

    const auto slh_seed = MakePQSeed(0x27);
    const std::vector<unsigned char> fixed_mldsa = MakePattern(MLDSA44_PUBKEY_SIZE, 0x67);
    const std::string slh_fallback_desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(slh_seed, /*internal=*/false) + "))");
    auto slh_fixture = MakeDirectP2MRSpendFixture(slh_fallback_desc, /*prev_txid_seed=*/44);
    BOOST_REQUIRE(SignDirectP2MRSpend(slh_fixture, /*slhdsa_fips205=*/true, PQAlgorithm::ML_DSA_44));
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(slh_fixture.tx), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));
    BOOST_CHECK_EQUAL(slh_fixture.tx.vin[0].scriptWitness.stack[0].size(), SLHDSA128S_SIGNATURE_SIZE);
    BOOST_CHECK(VerifyDirectP2MRSpend(slh_fixture.tx, slh_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));
}

BOOST_AUTO_TEST_CASE(sign_p2mr_transaction_signs_each_input_once)
{
    // SignTransaction first runs every input through the signer to learn the
    // selected leaf, then signs. The second pass must reuse the signatures of
    // the first one instead of computing a new PQ signature for every input.
    const auto dual_seed = MakePQSeed(0x32);
    WalletDescriptor dual_desc = GeneratePQWalletDescriptor(dual_seed, /*internal=*/false);
    std::string dual_desc_str;
    BOOST_REQUIRE(dual_desc.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, dual_desc_str));

    auto dual_fixture = MakeDirectP2MRSpendFixture(dual_desc_str, /*prev_txid_seed=*/50);
    for (const uint8_t prev_txid_seed : {uint8_t{51}, uint8_t{52}}) {
        const COutPoint prevout{Txid::FromUint256(uint256{prev_txid_seed}), 0};
        dual_fixture.tx.vin.emplace_back(prevout);
        dual_fixture.coins.emplace(prevout, dual_fixture.prev_coin);
    }
    BOOST_REQUIRE_EQUAL(dual_fixture.tx.vin.size(), 3U);

    CountingPQKeyProvider dual_provider{&dual_fixture.provider};
    std::map<int, bilingual_str> input_errors;
    BOOST_REQUIRE(::SignTransaction(dual_fixture.tx, &dual_provider, dual_fixture.coins, SIGHASH_DEFAULT, input_errors,
                                    /*inputs_amount_sum=*/nullptr, PQAlgorithm::ML_DSA_44, /*slhdsa_fips205=*/true));
    BOOST_CHECK(input_errors.empty());
    BOOST_CHECK_EQUAL(dual_provider.m_pq_keys_handed_out, 3);
    for (const CTxIn& txin : dual_fixture.tx.vin) {
        BOOST_REQUIRE_EQUAL(txin.scriptWitness.stack.size(), 3U);
        BOOST_CHECK_EQUAL(txin.scriptWitness.stack[1].back(), static_cast<unsigned char>(OP_CHECKSIG_MLDSA));
    }
    BOOST_CHECK(VerifyAllDirectP2MRInputs(dual_fixture.tx, dual_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));

    // SLH-DSA is where a second signature costs the most.
    const auto slh_seed = MakePQSeed(0x33);
    const std::vector<unsigned char> fixed_mldsa = MakePattern(MLDSA44_PUBKEY_SIZE, 0x68);
    const std::string slh_desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(slh_seed, /*internal=*/false) + "))");
    auto slh_fixture = MakeDirectP2MRSpendFixture(slh_desc, /*prev_txid_seed=*/53);
    CountingPQKeyProvider slh_provider{&slh_fixture.provider};
    input_errors.clear();
    BOOST_REQUIRE(::SignTransaction(slh_fixture.tx, &slh_provider, slh_fixture.coins, SIGHASH_DEFAULT, input_errors,
                                    /*inputs_amount_sum=*/nullptr, PQAlgorithm::ML_DSA_44, /*slhdsa_fips205=*/true));
    BOOST_CHECK(input_errors.empty());
    BOOST_CHECK_EQUAL(slh_provider.m_pq_keys_handed_out, 1);
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(slh_fixture.tx), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));
    BOOST_CHECK(VerifyDirectP2MRSpend(slh_fixture.tx, slh_fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));
}

BOOST_AUTO_TEST_CASE(sign_p2mr_transaction_resigns_after_timelock_adjustment)
{
    // Raising nLockTime and nSequence for a CLTV leaf changes the sighash, so
    // signatures from the leaf-selection pass must not end up in the witness.
    const auto seed = MakePQSeed(0x34);
    const std::string desc = AddChecksum(
        "mr(cltv_multi_pq(700,2,"
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/0, /*internal=*/false) + ","
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/1, /*internal=*/false) + "))");
    auto fixture = MakeDirectP2MRSpendFixture(desc, /*prev_txid_seed=*/54);
    BOOST_REQUIRE_EQUAL(fixture.tx.nLockTime, 0U);

    std::map<int, bilingual_str> input_errors;
    P2MRTimelockAdjustment adjustment;
    BOOST_REQUIRE(::SignTransaction(fixture.tx, &fixture.provider, fixture.coins, SIGHASH_DEFAULT, input_errors,
                                    /*inputs_amount_sum=*/nullptr, /*preferred_pq_signing_algo=*/std::nullopt,
                                    /*slhdsa_fips205=*/true, /*adjust_timelocks=*/true, &adjustment));
    BOOST_CHECK(input_errors.empty());
    BOOST_CHECK(adjustment.changed);
    BOOST_CHECK_EQUAL(adjustment.locktime_after, 700U);
    BOOST_CHECK_EQUAL(fixture.tx.nLockTime, 700U);
    BOOST_CHECK(VerifyDirectP2MRSpend(fixture.tx, fixture.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));
}

BOOST_AUTO_TEST_CASE(p2mr_metadata_weight_estimator_matches_selected_algorithm)
{
    const auto seed = MakePQSeed(0x28);
    WalletDescriptor wallet_desc = GeneratePQWalletDescriptor(seed, /*internal=*/false);
    std::string desc;
    BOOST_REQUIRE(wallet_desc.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, desc));

    auto ml_fixture = MakeDirectP2MRSpendFixture(desc, /*prev_txid_seed=*/45);
    const auto selected_ml = CalculateSelectedP2MRInputWeight(
        ml_fixture.prev_coin.out.scriptPubKey, ml_fixture.provider, PQAlgorithm::ML_DSA_44);
    const auto selected_slh = CalculateSelectedP2MRInputWeight(
        ml_fixture.prev_coin.out.scriptPubKey, ml_fixture.provider, PQAlgorithm::SLH_DSA_128S);
    const auto maximum = CalculateMaximumP2MRInputWeight(
        ml_fixture.prev_coin.out.scriptPubKey, ml_fixture.provider);
    BOOST_REQUIRE(selected_ml);
    BOOST_REQUIRE(selected_slh);
    BOOST_REQUIRE(maximum);
    BOOST_CHECK_LT(*selected_ml, *selected_slh);
    BOOST_CHECK_GE(*maximum, *selected_slh);

    BOOST_REQUIRE(SignDirectP2MRSpend(
        ml_fixture, /*slhdsa_fips205=*/true, PQAlgorithm::ML_DSA_44));
    BOOST_CHECK_GE(*selected_ml, GetTransactionInputWeight(ml_fixture.tx.vin[0]));

    auto slh_fixture = MakeDirectP2MRSpendFixture(desc, /*prev_txid_seed=*/46);
    BOOST_REQUIRE(SignDirectP2MRSpend(
        slh_fixture, /*slhdsa_fips205=*/true, PQAlgorithm::SLH_DSA_128S));
    BOOST_CHECK_GE(*selected_slh, GetTransactionInputWeight(slh_fixture.tx.vin[0]));

    // Public metadata remains enough for a conservative maximum, but never
    // pretends that a signing path is available.
    HidingSigningProvider public_only{&ml_fixture.provider, /*hide_secret=*/true, /*hide_origin=*/false};
    BOOST_CHECK(!CalculateSelectedP2MRInputWeight(
        ml_fixture.prev_coin.out.scriptPubKey, public_only, PQAlgorithm::ML_DSA_44));
    BOOST_CHECK(CalculateMaximumP2MRInputWeight(
        ml_fixture.prev_coin.out.scriptPubKey, public_only));

    // If the preferred ML key is absent, selection must fall back to the
    // available SLH leaf without underestimating it.
    const auto fallback_seed = MakePQSeed(0x29);
    const std::vector<unsigned char> fixed_mldsa = MakePattern(MLDSA44_PUBKEY_SIZE, 0x69);
    const std::string fallback_desc = AddChecksum(
        "mr(" + HexStr(fixed_mldsa) + ",pk_slh(" +
        MakeP2MRKeyPathExpr(fallback_seed, /*internal=*/false) + "))");
    auto fallback_fixture = MakeDirectP2MRSpendFixture(fallback_desc, /*prev_txid_seed=*/47);
    const auto fallback_weight = CalculateSelectedP2MRInputWeight(
        fallback_fixture.prev_coin.out.scriptPubKey,
        fallback_fixture.provider,
        PQAlgorithm::ML_DSA_44);
    BOOST_REQUIRE(fallback_weight);
    BOOST_CHECK_GE(*fallback_weight, *selected_slh);
}

BOOST_AUTO_TEST_CASE(p2mr_metadata_weight_estimator_is_fail_closed_and_covers_policy_maxima)
{
    std::vector<std::pair<PQAlgorithm, std::vector<unsigned char>>> slh_keys;
    for (size_t i{0}; i < MAX_PQ_PUBKEYS_PER_MULTISIG; ++i) {
        slh_keys.emplace_back(
            PQAlgorithm::SLH_DSA_128S,
            std::vector<unsigned char>(SLHDSA128S_PUBKEY_SIZE, static_cast<unsigned char>(i + 1)));
    }
    const auto multisig_script = BuildP2MRMultisigCTVScript(
        uint256{}, MAX_PQ_PUBKEYS_PER_MULTISIG, slh_keys);
    BOOST_REQUIRE(!multisig_script.empty());
    auto maximum_fixture = MakeP2MRWeightFixture(
        multisig_script,
        (P2MR_CONTROL_MAX_SIZE - P2MR_CONTROL_BASE_SIZE) / P2MR_CONTROL_NODE_SIZE);

    const auto maximum = CalculateMaximumP2MRInputWeight(
        maximum_fixture.script_pubkey, maximum_fixture.provider);
    BOOST_REQUIRE(maximum);
    BOOST_CHECK_GT(*maximum, 33'000);
    BOOST_CHECK_EQUAL(*maximum, GetMaximumStandardP2MRInputWeight());
    BOOST_CHECK(!HasGenericP2MRSigningPath(
        maximum_fixture.script_pubkey, maximum_fixture.provider));

    // Explicit non-default sighash bytes and empty multisig slots are part of
    // the serialized witness bound. The all-signature case exercises the
    // former; a mixed 2-of-3 leaf exercises the latter.
    CTxIn expected_maximum;
    expected_maximum.scriptWitness.stack.assign(
        MAX_PQ_PUBKEYS_PER_MULTISIG,
        std::vector<unsigned char>(SLHDSA128S_SIGNATURE_SIZE + 1));
    expected_maximum.scriptWitness.stack.push_back(multisig_script);
    expected_maximum.scriptWitness.stack.push_back(maximum_fixture.control);
    BOOST_CHECK_EQUAL(*maximum, GetTransactionInputWeight(expected_maximum));

    const std::vector<std::pair<PQAlgorithm, std::vector<unsigned char>>> mixed_keys{
        {PQAlgorithm::ML_DSA_44, MakePattern(MLDSA44_PUBKEY_SIZE, 0x10)},
        {PQAlgorithm::SLH_DSA_128S, MakePattern(SLHDSA128S_PUBKEY_SIZE, 0x20)},
        {PQAlgorithm::ML_DSA_44, MakePattern(MLDSA44_PUBKEY_SIZE, 0x30)},
    };
    const auto mixed_script = BuildP2MRMultisigScript(/*threshold=*/2, mixed_keys);
    auto mixed_fixture = MakeP2MRWeightFixture(mixed_script, /*depth=*/1);
    const auto mixed_maximum = CalculateMaximumP2MRInputWeight(
        mixed_fixture.script_pubkey, mixed_fixture.provider);
    BOOST_REQUIRE(mixed_maximum);
    CTxIn expected_mixed;
    expected_mixed.scriptWitness.stack = {
        std::vector<unsigned char>(SLHDSA128S_SIGNATURE_SIZE + 1),
        std::vector<unsigned char>(MLDSA44_SIGNATURE_SIZE + 1),
        {},
        mixed_script,
        mixed_fixture.control,
    };
    BOOST_CHECK_EQUAL(*mixed_maximum, GetTransactionInputWeight(expected_mixed));

    // Standard CSFS/HTLC message or preimage bounds are 520 bytes; CSFS
    // signatures carry no transaction-sighash suffix.
    const auto csfs_pubkey = MakePattern(SLHDSA128S_PUBKEY_SIZE, 0x40);
    const auto csfs_script = BuildP2MRCSFSScript(PQAlgorithm::SLH_DSA_128S, csfs_pubkey);
    auto csfs_fixture = MakeP2MRWeightFixture(csfs_script, /*depth=*/0);
    const auto csfs_maximum = CalculateMaximumP2MRInputWeight(
        csfs_fixture.script_pubkey, csfs_fixture.provider);
    BOOST_REQUIRE(csfs_maximum);
    CTxIn expected_csfs;
    expected_csfs.scriptWitness.stack = {
        std::vector<unsigned char>(SLHDSA128S_SIGNATURE_SIZE),
        std::vector<unsigned char>(MAX_SCRIPT_ELEMENT_SIZE),
        csfs_script,
        csfs_fixture.control,
    };
    BOOST_CHECK_EQUAL(*csfs_maximum, GetTransactionInputWeight(expected_csfs));
    BOOST_CHECK(!HasGenericP2MRSigningPath(
        csfs_fixture.script_pubkey, csfs_fixture.provider));
    BOOST_CHECK_EQUAL(
        CalculateMaximumSignedInputSize(
            CTxOut{COIN, csfs_fixture.script_pubkey},
            COutPoint{},
            &csfs_fixture.provider,
            /*can_grind_r=*/false,
            /*coin_control=*/nullptr),
        -1);

    const auto htlc_script = BuildP2MRHTLCLeaf(
        std::vector<unsigned char>(20, 0x41), PQAlgorithm::SLH_DSA_128S, csfs_pubkey);
    BOOST_REQUIRE(!htlc_script.empty());
    auto htlc_fixture = MakeP2MRWeightFixture(htlc_script, /*depth=*/0);
    BOOST_CHECK(CalculateMaximumP2MRInputWeight(
        htlc_fixture.script_pubkey, htlc_fixture.provider));
    BOOST_CHECK(!HasGenericP2MRSigningPath(
        htlc_fixture.script_pubkey, htlc_fixture.provider));
    BOOST_CHECK_EQUAL(
        CalculateMaximumSignedInputSize(
            CTxOut{COIN, htlc_fixture.script_pubkey},
            COutPoint{},
            &htlc_fixture.provider,
            /*can_grind_r=*/false,
            /*coin_control=*/nullptr),
        -1);

    // The transaction-bound HTLC claim uses a normal PQ sighash signature and
    // the RPC's exact 32-byte preimage. Metadata can bound its maximum witness,
    // but a provider alone still cannot select the leaf without that preimage.
    const auto htlc_tx_script = BuildP2MRHTLCTxLeaf(
        std::vector<unsigned char>(20, 0x42), PQAlgorithm::SLH_DSA_128S, csfs_pubkey);
    BOOST_REQUIRE(!htlc_tx_script.empty());
    auto htlc_tx_fixture = MakeP2MRWeightFixture(htlc_tx_script, /*depth=*/0);
    const auto htlc_tx_maximum = CalculateMaximumP2MRInputWeight(
        htlc_tx_fixture.script_pubkey, htlc_tx_fixture.provider);
    BOOST_REQUIRE(htlc_tx_maximum);
    CTxIn expected_htlc_tx;
    expected_htlc_tx.scriptWitness.stack = {
        std::vector<unsigned char>(SLHDSA128S_SIGNATURE_SIZE + 1),
        std::vector<unsigned char>(32),
        htlc_tx_script,
        htlc_tx_fixture.control,
    };
    BOOST_CHECK_EQUAL(*htlc_tx_maximum, GetTransactionInputWeight(expected_htlc_tx));
    BOOST_CHECK(!CalculateSelectedP2MRInputWeight(
        htlc_tx_fixture.script_pubkey, htlc_tx_fixture.provider, PQAlgorithm::SLH_DSA_128S));
    BOOST_CHECK(!HasGenericP2MRSigningPath(
        htlc_tx_fixture.script_pubkey, htlc_tx_fixture.provider));
    BOOST_CHECK_EQUAL(
        CalculateMaximumSignedInputSize(
            CTxOut{COIN, htlc_tx_fixture.script_pubkey},
            COutPoint{},
            &htlc_tx_fixture.provider,
            /*can_grind_r=*/false,
            /*coin_control=*/nullptr),
        -1);

    const auto htlc_sha256_script = BuildP2MRHTLCSha256Leaf(
        std::vector<unsigned char>(32, 0x43), PQAlgorithm::SLH_DSA_128S, csfs_pubkey);
    BOOST_REQUIRE(!htlc_sha256_script.empty());
    auto htlc_sha256_fixture = MakeP2MRWeightFixture(htlc_sha256_script, /*depth=*/0);
    const auto htlc_sha256_maximum = CalculateMaximumP2MRInputWeight(
        htlc_sha256_fixture.script_pubkey, htlc_sha256_fixture.provider);
    BOOST_REQUIRE(htlc_sha256_maximum);
    CTxIn expected_htlc_sha256;
    expected_htlc_sha256.scriptWitness.stack = {
        std::vector<unsigned char>(SLHDSA128S_SIGNATURE_SIZE + 1),
        std::vector<unsigned char>(32),
        htlc_sha256_script,
        htlc_sha256_fixture.control,
    };
    BOOST_CHECK_EQUAL(*htlc_sha256_maximum, GetTransactionInputWeight(expected_htlc_sha256));
    BOOST_CHECK(!CalculateSelectedP2MRInputWeight(
        htlc_sha256_fixture.script_pubkey, htlc_sha256_fixture.provider, PQAlgorithm::SLH_DSA_128S));
    BOOST_CHECK(!HasGenericP2MRSigningPath(
        htlc_sha256_fixture.script_pubkey, htlc_sha256_fixture.provider));

    // Missing, malformed, or root-inconsistent provider metadata must never
    // turn an unknown P2MR output into a solvable one.
    FlatSigningProvider empty_provider;
    BOOST_CHECK(!CalculateMaximumP2MRInputWeight(
        maximum_fixture.script_pubkey, empty_provider));

    FlatSigningProvider wrong_version{maximum_fixture.provider};
    auto& wrong_version_spend = wrong_version.p2mr_spends.begin()->second;
    const auto script_it = wrong_version_spend.scripts.begin();
    std::vector<unsigned char> bad_version_control{*script_it->second.begin()};
    wrong_version_spend.scripts.clear();
    bad_version_control[0] = 0x00;
    wrong_version_spend.scripts[multisig_script].insert(bad_version_control);
    BOOST_CHECK(!CalculateMaximumP2MRInputWeight(
        maximum_fixture.script_pubkey, wrong_version));

    FlatSigningProvider odd_version{maximum_fixture.provider};
    auto& odd_version_spend = odd_version.p2mr_spends.begin()->second;
    std::vector<unsigned char> odd_version_control{*odd_version_spend.scripts.begin()->second.begin()};
    odd_version_spend.scripts.clear();
    odd_version_control[0] = 0xc3;
    odd_version_spend.scripts[multisig_script].insert(odd_version_control);
    BOOST_CHECK(!CalculateMaximumP2MRInputWeight(
        maximum_fixture.script_pubkey, odd_version));

    FlatSigningProvider wrong_commitment{maximum_fixture.provider};
    auto& wrong_commitment_spend = wrong_commitment.p2mr_spends.begin()->second;
    std::vector<unsigned char> bad_commitment_control{*wrong_commitment_spend.scripts.begin()->second.begin()};
    wrong_commitment_spend.scripts.clear();
    bad_commitment_control.back() ^= 0x01;
    wrong_commitment_spend.scripts[multisig_script].insert(bad_commitment_control);
    BOOST_CHECK(!CalculateMaximumP2MRInputWeight(
        maximum_fixture.script_pubkey, wrong_commitment));
}

BOOST_AUTO_TEST_CASE(p2mr_specialized_leaf_is_not_automatically_selected)
{
    const auto seed = MakePQSeed(0x2a);
    const std::string hash160(40, '4');
    const std::string receive_desc = AddChecksum(
        "mr(htlc(" + hash160 + "," +
        MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "))");
    const std::string change_desc = AddChecksum(
        "mr(htlc(" + hash160 + "," +
        MakeP2MRKeyPathExpr(seed, /*internal=*/true) + "))");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(
        *this, receive_desc, change_desc);

    const CTxDestination dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    CMutableTransaction funding;
    funding.vout.emplace_back(5 * COIN, GetScriptForDestination(dest));

    LOCK(wallet->cs_wallet);
    BOOST_REQUIRE(wallet->AddToWallet(
        MakeTransactionRef(funding), TxStateInactive{}, /*update_wtx=*/nullptr,
        /*fFlushOnClose=*/false));

    CCoinControl include_unsafe;
    include_unsafe.m_include_unsafe_inputs = true;
    const CoinsResult selectable = *Assert(AvailableCoins(
        *wallet, &include_unsafe, /*feerate=*/std::nullopt));
    BOOST_CHECK_EQUAL(selectable.Size(), 0U);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(
        funding.vout[0], wallet.get(), &include_unsafe), -1);
}

BOOST_AUTO_TEST_CASE(p2mr_mixed_tree_requires_an_available_generic_key)
{
    const auto seed = MakePQSeed(0x2b);
    const std::string hash160(40, '5');
    const std::string unavailable_refund_key =
        HexStr(MakePattern(MLDSA44_PUBKEY_SIZE, 0x52));
    const std::string receive_desc = AddChecksum(
        "mr(htlc(" + hash160 + "," +
        MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "),refund(500," +
        unavailable_refund_key + "))");
    const std::string change_desc = AddChecksum(
        "mr(htlc(" + hash160 + "," +
        MakeP2MRKeyPathExpr(seed, /*internal=*/true) + "),refund(500," +
        unavailable_refund_key + "))");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(
        *this, receive_desc, change_desc);

    const CTxDestination dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    CMutableTransaction funding;
    funding.vout.emplace_back(5 * COIN, GetScriptForDestination(dest));

    LOCK(wallet->cs_wallet);
    BOOST_CHECK((wallet->IsMine(funding.vout[0]) & ISMINE_SPENDABLE) != ISMINE_NO);
    BOOST_REQUIRE(wallet->AddToWallet(
        MakeTransactionRef(funding), TxStateInactive{}, /*update_wtx=*/nullptr,
        /*fFlushOnClose=*/false));

    CCoinControl include_unsafe;
    include_unsafe.m_include_unsafe_inputs = true;
    const CoinsResult selectable = *Assert(AvailableCoins(
        *wallet, &include_unsafe, /*feerate=*/std::nullopt));
    BOOST_CHECK_EQUAL(selectable.Size(), 0U);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(
        funding.vout[0], wallet.get(), &include_unsafe), -1);

    // Explicit watch-only funding may use the committed tree's conservative
    // maximum so that a separate signer can later satisfy the transaction.
    include_unsafe.fAllowWatchOnly = true;
    BOOST_CHECK_GT(CalculateMaximumSignedInputSize(
        funding.vout[0], wallet.get(), &include_unsafe), 0);
}

BOOST_AUTO_TEST_CASE(p2mr_commitment_leaf_does_not_hide_the_key_leaf)
{
    // An mr() commit() leaf is OP_RETURN <hash>. It can never be spent, but
    // the key leaf next to it must still be sized, selected, and signed.
    const auto seed = MakePQSeed(0x2c);
    const uint256 commitment_hash{MakePattern(32, 0x6c)};
    const std::string commit_expr = "commit(" + HexStr(commitment_hash) + ")";
    const std::string key_expr = MakeP2MRKeyPathExpr(seed, /*internal=*/false);

    auto plain = MakeDirectP2MRSpendFixture(
        AddChecksum("mr(" + key_expr + ")"), /*prev_txid_seed=*/48);
    auto committed = MakeDirectP2MRSpendFixture(
        AddChecksum("mr(" + key_expr + "," + commit_expr + ")"), /*prev_txid_seed=*/49);
    const CScript& committed_spk = committed.prev_coin.out.scriptPubKey;

    // The commitment leaf only adds one merkle node to the key leaf's control
    // block, so both estimates grow by exactly that node.
    const auto plain_maximum = CalculateMaximumP2MRInputWeight(
        plain.prev_coin.out.scriptPubKey, plain.provider);
    const auto plain_selected = CalculateSelectedP2MRInputWeight(
        plain.prev_coin.out.scriptPubKey, plain.provider, PQAlgorithm::ML_DSA_44);
    BOOST_REQUIRE(plain_maximum);
    BOOST_REQUIRE(plain_selected);
    const auto committed_maximum = CalculateMaximumP2MRInputWeight(committed_spk, committed.provider);
    const auto committed_selected = CalculateSelectedP2MRInputWeight(
        committed_spk, committed.provider, PQAlgorithm::ML_DSA_44);
    BOOST_REQUIRE(committed_maximum);
    BOOST_REQUIRE(committed_selected);
    const int64_t node_size{static_cast<int64_t>(P2MR_CONTROL_NODE_SIZE)};
    BOOST_CHECK_EQUAL(*committed_maximum, *plain_maximum + node_size);
    BOOST_CHECK_EQUAL(*committed_selected, *plain_selected + node_size);
    BOOST_CHECK(HasGenericP2MRSigningPath(committed_spk, committed.provider));
    BOOST_CHECK_GT(
        CalculateMaximumSignedInputSize(
            committed.prev_coin.out,
            COutPoint{},
            &committed.provider,
            /*can_grind_r=*/false,
            /*coin_control=*/nullptr),
        0);

    BOOST_REQUIRE(SignDirectP2MRSpend(committed, /*slhdsa_fips205=*/true, PQAlgorithm::ML_DSA_44));
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(committed.tx), static_cast<unsigned char>(OP_CHECKSIG_MLDSA));
    BOOST_CHECK_GE(*committed_selected, GetTransactionInputWeight(committed.tx.vin[0]));
    BOOST_CHECK(VerifyDirectP2MRSpend(committed.tx, committed.prev_coin, SLHDSA_FIPS205_SCRIPT_VERIFY_FLAGS));

    // A tree whose only leaf is a commitment has nothing to spend.
    CScript commitment_leaf;
    commitment_leaf << OP_RETURN << ToByteVector(commitment_hash);
    auto commitment_only = MakeP2MRWeightFixture(
        {commitment_leaf.begin(), commitment_leaf.end()}, /*depth=*/0);
    BOOST_CHECK(!CalculateMaximumP2MRInputWeight(
        commitment_only.script_pubkey, commitment_only.provider));
    BOOST_CHECK(!CalculateSelectedP2MRInputWeight(
        commitment_only.script_pubkey, commitment_only.provider, PQAlgorithm::ML_DSA_44));
    BOOST_CHECK(!HasGenericP2MRSigningPath(
        commitment_only.script_pubkey, commitment_only.provider));

    // A wallet coin on such a descriptor is offered to coin selection.
    const std::string receive_desc = AddChecksum("mr(" + key_expr + "," + commit_expr + ")");
    const std::string change_desc = AddChecksum(
        "mr(" + MakeP2MRKeyPathExpr(seed, /*internal=*/true) + "," + commit_expr + ")");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(
        *this, receive_desc, change_desc);

    const CTxDestination dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    CMutableTransaction funding;
    funding.vout.emplace_back(5 * COIN, GetScriptForDestination(dest));

    LOCK(wallet->cs_wallet);
    BOOST_REQUIRE(wallet->AddToWallet(
        MakeTransactionRef(funding), TxStateInMempool{}, /*update_wtx=*/nullptr,
        /*fFlushOnClose=*/false));

    CCoinControl include_unsafe;
    include_unsafe.m_include_unsafe_inputs = true;
    BOOST_CHECK_GT(CalculateMaximumSignedInputSize(
        funding.vout[0], wallet.get(), &include_unsafe), 0);
    const CoinsResult selectable = *Assert(AvailableCoins(
        *wallet, &include_unsafe, /*feerate=*/std::nullopt));
    BOOST_CHECK_EQUAL(selectable.Size(), 1U);
}

BOOST_AUTO_TEST_CASE(sign_p2mr_transaction_multisig_leaf)
{
    const auto seed = MakePQSeed(0x31);
    const std::string receive_desc = AddChecksum(
        "mr(multi_pq(2,"
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/0, /*internal=*/false) + ","
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/1, /*internal=*/false) + ",pk_slh("
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/2, /*internal=*/false) + ")))");
    const std::string change_desc = AddChecksum(
        "mr(multi_pq(2,"
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/0, /*internal=*/true) + ","
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/1, /*internal=*/true) + ",pk_slh("
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/2, /*internal=*/true) + ")))");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(*this, receive_desc, change_desc);

    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const COutPoint prevout{Txid::FromUint256(uint256{3}), 0};
    const CAmount input_value{30 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1200, GetScriptForDestination(to_dest));

    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 5U);

    const auto& sig3 = tx.vin[0].scriptWitness.stack[0];
    const auto& sig2 = tx.vin[0].scriptWitness.stack[1];
    const auto& sig1 = tx.vin[0].scriptWitness.stack[2];
    const auto& leaf_script = tx.vin[0].scriptWitness.stack[3];
    const auto& control = tx.vin[0].scriptWitness.stack[4];
    const size_t non_empty_sigs = (!sig1.empty() ? 1U : 0U) + (!sig2.empty() ? 1U : 0U) + (!sig3.empty() ? 1U : 0U);
    BOOST_CHECK_EQUAL(non_empty_sigs, 2U);
    BOOST_CHECK(!leaf_script.empty());
    BOOST_CHECK(leaf_script.size() > 3U);
    BOOST_CHECK_EQUAL(leaf_script[leaf_script.size() - 1], static_cast<unsigned char>(OP_NUMEQUAL));
    BOOST_CHECK_EQUAL(leaf_script[leaf_script.size() - 2], static_cast<unsigned char>(OP_2));
    BOOST_CHECK_EQUAL(control.size(), 1U);
    BOOST_CHECK_EQUAL(control[0], P2MR_LEAF_VERSION);
}

BOOST_AUTO_TEST_CASE(sign_p2mr_fee_bearing_rebalance_preserves_shielded_bundle)
{
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));

    const COutPoint prevout{Txid::FromUint256(uint256{44}), 0};
    const CAmount input_value{20 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/150, /*fCoinBase=*/true};

    auto fixture = test::shielded::BuildV2RebalanceFixture();
    fixture.tx.vin = {CTxIn{prevout}};
    fixture.tx.vout = {CTxOut{input_value - 1000, GetScriptForDestination(to_dest)}};

    std::map<COutPoint, Coin> coins;
    coins.emplace(prevout, prev_coin);
    std::map<int, bilingual_str> input_errors;
    BOOST_REQUIRE(wallet->SignTransaction(fixture.tx, coins, SIGHASH_ALL, input_errors, /*inputs_amount_sum=*/nullptr));
    BOOST_CHECK(input_errors.empty());

    const CTransaction signed_tx{fixture.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(signed_tx, {prev_coin.out}, /*force=*/true);
    ScriptError serror = SCRIPT_ERR_OK;
    BOOST_REQUIRE(VerifyScript(fixture.tx.vin[0].scriptSig,
                               prev_coin.out.scriptPubKey,
                               &fixture.tx.vin[0].scriptWitness,
                               STANDARD_SCRIPT_VERIFY_FLAGS,
                               TransactionSignatureChecker(&signed_tx, 0, prev_coin.out.nValue, txdata, MissingDataBehavior::FAIL),
                               &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

    DataStream stream;
    stream << TX_WITH_WITNESS(fixture.tx);
    CMutableTransaction decoded;
    stream >> TX_WITH_WITNESS(decoded);

    BOOST_REQUIRE(decoded.HasShieldedBundle());
    BOOST_REQUIRE(decoded.HasWitness());
    BOOST_REQUIRE(decoded.GetShieldedBundle().CheckStructure());

    TxValidationState state;
    BOOST_CHECK(CheckTransaction(CTransaction{decoded}, state));
    BOOST_CHECK(state.IsValid());
}

BOOST_AUTO_TEST_CASE(p2mr_backup_estimator_covers_actual_weight)
{
    const auto seed = MakePQSeed(0x41);
    const std::vector<unsigned char> fixed_mldsa = MakePattern(MLDSA44_PUBKEY_SIZE, 0x61);
    const std::string receive_desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "))");
    const std::string change_desc = AddChecksum("mr(" + HexStr(fixed_mldsa) + ",pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/true) + "))");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(*this, receive_desc, change_desc);

    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const COutPoint prevout{Txid::FromUint256(uint256{22}), 0};
    const CAmount input_value{25 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1500, GetScriptForDestination(to_dest));

    const std::unique_ptr<SigningProvider> provider{wallet->GetSolvingProvider(prev_coin.out.scriptPubKey)};
    BOOST_REQUIRE(provider);
    const int provider_estimate = CalculateMaximumSignedInputSize(
        prev_coin.out, prevout, provider.get(), wallet->CanGrindR(), /*coin_control=*/nullptr);
    BOOST_REQUIRE_GT(provider_estimate, 0);

    const TxSize estimated = CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), std::vector<CTxOut>{prev_coin.out});
    BOOST_REQUIRE(estimated.weight > 0);
    BOOST_REQUIRE(estimated.vsize > 0);

    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));

    const CTransaction tx_signed{tx};
    const int64_t actual_weight = GetTransactionWeight(tx_signed);
    const int64_t actual_vsize = GetVirtualTransactionSize(tx_signed);
    // Only the SLH-DSA key is available, and its 500 sigops set the input's
    // policy vsize, so compare with the sigop-adjusted size.
    const int64_t actual_sigops = CountWitnessSigOps(
        tx.vin[0].scriptSig, prev_coin.out.scriptPubKey, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS);
    const int64_t actual_input_vsize = GetVirtualTransactionSize(GetTransactionInputWeight(tx.vin[0]), actual_sigops, DEFAULT_BYTES_PER_SIGOP);
    BOOST_CHECK_GE(provider_estimate, actual_input_vsize);
    BOOST_CHECK_LT(provider_estimate - actual_input_vsize, 100);
    BOOST_CHECK_GE(estimated.weight, actual_weight);
    BOOST_CHECK_GE(estimated.vsize, actual_vsize);
    BOOST_CHECK_LT(estimated.weight - actual_weight, 5000);
}

BOOST_AUTO_TEST_CASE(p2mr_primary_estimator_covers_actual_weight)
{
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const COutPoint prevout{Txid::FromUint256(uint256{23}), 0};
    const CAmount input_value{50 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    const auto spkmans = wallet->GetScriptPubKeyMans(prev_coin.out.scriptPubKey);
    BOOST_REQUIRE_EQUAL(spkmans.size(), 1);
    const auto* desc_spkman = dynamic_cast<const DescriptorScriptPubKeyMan*>(*spkmans.begin());
    BOOST_REQUIRE(desc_spkman != nullptr);
    const auto sizing_provider = desc_spkman->GetP2MRSizingProvider(prev_coin.out.scriptPubKey);
    BOOST_REQUIRE(sizing_provider);
    BOOST_CHECK(sizing_provider->pq_keys.empty());
    BOOST_CHECK(!sizing_provider->pq_signing_key_availability.empty());
    BOOST_CHECK(CalculateSelectedP2MRInputWeight(
        prev_coin.out.scriptPubKey, *sizing_provider, PQAlgorithm::ML_DSA_44));

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 2000, GetScriptForDestination(to_dest));

    const std::unique_ptr<SigningProvider> provider{wallet->GetSolvingProvider(prev_coin.out.scriptPubKey)};
    BOOST_REQUIRE(provider);
    const int provider_estimate = CalculateMaximumSignedInputSize(
        prev_coin.out, prevout, provider.get(), wallet->CanGrindR(), /*coin_control=*/nullptr);
    BOOST_REQUIRE_GT(provider_estimate, 0);

    const TxSize estimated = CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), std::vector<CTxOut>{prev_coin.out});
    BOOST_REQUIRE(estimated.weight > 0);
    BOOST_REQUIRE(estimated.vsize > 0);

    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));

    const CTransaction tx_signed{tx};
    const int64_t actual_weight = GetTransactionWeight(tx_signed);
    const int64_t actual_vsize = GetVirtualTransactionSize(tx_signed);
    const int64_t actual_input_vsize = GetVirtualTransactionSize(GetTransactionInputWeight(tx.vin[0]), 0, 0);
    BOOST_CHECK_GE(provider_estimate, actual_input_vsize);
    // Provider-only sizing deliberately covers the SLH-DSA leaf when key
    // availability is unknown. That leaf's 500 sigops outweigh its witness,
    // so the bound is its sigop-adjusted vsize; the wallet-aware estimator
    // above selects the actual default ML-DSA path.
    BOOST_CHECK_EQUAL(provider_estimate, VALIDATION_WEIGHT_PER_SLHDSA_SIGOP * DEFAULT_BYTES_PER_SIGOP);
    BOOST_CHECK_GE(estimated.weight, actual_weight);
    BOOST_CHECK_GE(estimated.vsize, actual_vsize);
    // The estimator intentionally uses a conservative worst-case P2MR input bound.
    BOOST_CHECK_LT(estimated.weight - actual_weight, 5000);
}

BOOST_AUTO_TEST_CASE(p2mr_fee_sizing_counts_pq_sigops)
{
    // One SLH-DSA checksig costs 500 sigops, i.e. 10,000 vbytes under the
    // default -bytespersigop, while the signed input weighs about 8,000. Fee
    // sizing must cover the vsize the mempool charges, or the spend pays about
    // 80% of the requested rate and is refused near the relay floor.
    const auto seed = MakePQSeed(0x5f);
    const std::string receive_desc = AddChecksum("mr(pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "))");
    const std::string change_desc = AddChecksum("mr(pk_slh(" + MakeP2MRKeyPathExpr(seed, /*internal=*/true) + "))");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(*this, receive_desc, change_desc);

    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const COutPoint prevout{Txid::FromUint256(uint256{24}), 0};
    const CAmount input_value{10 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 20000, GetScriptForDestination(to_dest));

    const int input_estimate = WITH_LOCK(wallet->cs_wallet,
        return CalculateMaximumSignedInputSize(prev_coin.out, wallet.get(), /*coin_control=*/nullptr));
    const TxSize estimated = CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), std::vector<CTxOut>{prev_coin.out});
    BOOST_REQUIRE(estimated.vsize > 0);

    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));
    BOOST_CHECK_EQUAL(SignedP2MRLeafOpcode(tx), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));

    const CTransaction tx_signed{tx};
    const int64_t sigops = CountWitnessSigOps(
        tx.vin[0].scriptSig, prev_coin.out.scriptPubKey, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS);
    BOOST_CHECK_EQUAL(sigops, VALIDATION_WEIGHT_PER_SLHDSA_SIGOP);
    const int64_t weight = GetTransactionWeight(tx_signed);
    const int64_t policy_vsize = GetVirtualTransactionSize(weight, sigops, DEFAULT_BYTES_PER_SIGOP);
    // The sigop term, not the weight, sets this spend's vsize.
    BOOST_CHECK_GT(policy_vsize, weight);
    BOOST_CHECK_GE(estimated.vsize, policy_vsize);
    BOOST_CHECK_LT(estimated.vsize - policy_vsize, 100);
    BOOST_CHECK_GE(estimated.weight, weight);
    BOOST_CHECK_GE(input_estimate, sigops * DEFAULT_BYTES_PER_SIGOP);
}

BOOST_AUTO_TEST_CASE(p2mr_watch_only_fee_sizing_counts_pq_sigops)
{
    // The wallet holds one key of a 2-of-3 ML-DSA multisig, so it has no
    // signing path and watch-only funding sizes the input from the committed
    // tree's structural maximum. The leaf costs 1,050 sigops, i.e. 21,000
    // vbytes under the default -bytespersigop, far more than its weight, so
    // that maximum must count sigops the way the mempool does.
    const auto seed = MakePQSeed(0x63);
    const std::string cosigner_a = HexStr(MakePattern(MLDSA44_PUBKEY_SIZE, 0x71));
    const std::string cosigner_b = HexStr(MakePattern(MLDSA44_PUBKEY_SIZE, 0x72));
    const std::string receive_desc = AddChecksum("mr(multi_pq(2," + cosigner_a + "," + cosigner_b + "," + MakeP2MRKeyPathExpr(seed, /*internal=*/false) + "))");
    const std::string change_desc = AddChecksum("mr(multi_pq(2," + cosigner_a + "," + cosigner_b + "," + MakeP2MRKeyPathExpr(seed, /*internal=*/true) + "))");
    const auto wallet = CreateP2MRDescriptorWalletFromStrings(*this, receive_desc, change_desc);

    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const COutPoint prevout{Txid::FromUint256(uint256{25}), 0};
    const CAmount input_value{10 * COIN};
    const CTxOut prev_out{input_value, GetScriptForDestination(from_dest)};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 30000, GetScriptForDestination(to_dest));

    // One OP_CHECKSIG_MLDSA and two OP_CHECKSIGADD_MLDSA.
    const int64_t sigops{VALIDATION_WEIGHT_PER_MLDSA_SIGOP + 2 * VALIDATION_WEIGHT_PER_MLDSA_MULTISIG_SIGOP};
    const int64_t policy_vsize{sigops * DEFAULT_BYTES_PER_SIGOP};

    CCoinControl watch_only;
    watch_only.fAllowWatchOnly = true;
    LOCK(wallet->cs_wallet);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(prev_out, wallet.get(), /*coin_control=*/nullptr), -1);

    const int input_estimate{CalculateMaximumSignedInputSize(prev_out, wallet.get(), &watch_only)};
    const TxSize estimated{CalculateMaximumSignedTxSize(CTransaction{tx}, wallet.get(), std::vector<CTxOut>{prev_out}, &watch_only)};
    BOOST_REQUIRE_GT(input_estimate, 0);
    BOOST_REQUIRE_GT(estimated.vsize, 0);
    // The sigop term, not the weight, sets this spend's vsize.
    BOOST_CHECK_LT(estimated.weight, policy_vsize);
    BOOST_CHECK_EQUAL(input_estimate, policy_vsize);
    BOOST_CHECK_EQUAL(estimated.vsize, policy_vsize);

    // An external input with the same solving data is sized the same way.
    const std::unique_ptr<SigningProvider> provider{wallet->GetSolvingProvider(prev_out.scriptPubKey)};
    BOOST_REQUIRE(provider);
    BOOST_CHECK_EQUAL(CalculateMaximumSignedInputSize(
        prev_out, prevout, provider.get(), wallet->CanGrindR(), &watch_only), policy_vsize);
}

BOOST_AUTO_TEST_CASE(p2mr_transaction_weight_calculation)
{
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    const CTxDestination from_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest_1 = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest_2 = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));

    const COutPoint prevout{Txid::FromUint256(uint256{3}), 0};
    const CAmount input_value{50 * COIN};
    const CAmount output_1{25 * COIN};
    const CAmount fee{2000};
    const CAmount output_2{input_value - output_1 - fee};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(output_1, GetScriptForDestination(to_dest_1));
    tx.vout.emplace_back(output_2, GetScriptForDestination(to_dest_2));

    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 3U);

    const CTransaction tx_const{tx};
    const int64_t weight = GetTransactionWeight(tx_const);
    const int64_t total_size = tx_const.GetTotalSize();
    const int64_t sig_size = tx.vin[0].scriptWitness.stack[0].size();
    const int64_t sig_delta = sig_size - MLDSA44_SIGNATURE_SIZE;
    const int64_t expected_weight = 4294 + sig_delta;
    const int64_t expected_total_size = 3883 + sig_delta;

    BOOST_CHECK(weight > 3500);
    BOOST_CHECK(weight < 12000);
    BOOST_CHECK(total_size > 3000);
    BOOST_CHECK(total_size < 11000);
    BOOST_CHECK(std::llabs(weight - expected_weight) < 1500);
    BOOST_CHECK(std::llabs(total_size - expected_total_size) < 1500);
}

BOOST_AUTO_TEST_CASE(wallet_rejects_non_p2mr_address_type)
{
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    const auto bech32_dest = wallet->GetNewDestination(OutputType::BECH32, "");
    BOOST_CHECK(!bech32_dest);
}

BOOST_AUTO_TEST_CASE(watch_only_p2mr_wallet_with_cache_cannot_sign)
{
    const auto seed = MakePQSeed(0x51);
    WalletDescriptor receive = MakeRangedDescriptor(seed, /*internal=*/false);
    WalletDescriptor change = MakeRangedDescriptor(seed, /*internal=*/true);
    const std::string receive_desc_str = receive.descriptor->ToString();
    const std::string change_desc_str = change.descriptor->ToString();

    std::string receive_desc_priv;
    std::string change_desc_priv;
    BOOST_REQUIRE(receive.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, receive_desc_priv));
    BOOST_REQUIRE(change.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, change_desc_priv));

    // Build caches based on a parsed descriptor so key expression indices match what the wallet will use.
    FlatSigningProvider receive_parse_out;
    std::string receive_parse_error;
    auto receive_parsed = Parse(receive_desc_priv, receive_parse_out, receive_parse_error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!receive_parsed.empty(), "receive descriptor parse failed: " + receive_parse_error);
    BOOST_REQUIRE_EQUAL(receive_parsed.size(), 1U);

    FlatSigningProvider change_parse_out;
    std::string change_parse_error;
    auto change_parsed = Parse(change_desc_priv, change_parse_out, change_parse_error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!change_parsed.empty(), "change descriptor parse failed: " + change_parse_error);
    BOOST_REQUIRE_EQUAL(change_parsed.size(), 1U);

    DescriptorCache receive_cache;
    DescriptorCache change_cache;
    for (int pos = 0; pos < P2MR_TEST_RANGE_END; ++pos) {
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts;
        DescriptorCache tmp_cache;
        BOOST_REQUIRE(receive_parsed[0]->Expand(pos, DUMMY_SIGNING_PROVIDER, scripts, out_keys, &tmp_cache));
        receive_cache.MergeAndDiff(tmp_cache);
    }
    for (int pos = 0; pos < P2MR_TEST_RANGE_END; ++pos) {
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts;
        DescriptorCache tmp_cache;
        BOOST_REQUIRE(change_parsed[0]->Expand(pos, DUMMY_SIGNING_PROVIDER, scripts, out_keys, &tmp_cache));
        change_cache.MergeAndDiff(tmp_cache);
    }

    // Sanity: a separately parsed descriptor must be able to expand from the populated cache for each range index.
    FlatSigningProvider receive_parse_again;
    std::string receive_parse_again_err;
    auto receive_parsed_again = Parse(receive_desc_str, receive_parse_again, receive_parse_again_err, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!receive_parsed_again.empty(), "receive descriptor parse failed: " + receive_parse_again_err);
    BOOST_REQUIRE_EQUAL(receive_parsed_again.size(), 1U);
    FlatSigningProvider change_parse_again;
    std::string change_parse_again_err;
    auto change_parsed_again = Parse(change_desc_str, change_parse_again, change_parse_again_err, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!change_parsed_again.empty(), "change descriptor parse failed: " + change_parse_again_err);
    BOOST_REQUIRE_EQUAL(change_parsed_again.size(), 1U);

    for (int pos = 0; pos < P2MR_TEST_RANGE_END; ++pos) {
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts;
        BOOST_REQUIRE(receive_parsed_again[0]->ExpandFromCache(pos, receive_cache, scripts, out_keys));
        BOOST_REQUIRE(!scripts.empty());
    }
    for (int pos = 0; pos < P2MR_TEST_RANGE_END; ++pos) {
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts;
        BOOST_REQUIRE(change_parsed_again[0]->ExpandFromCache(pos, change_cache, scripts, out_keys));
        BOOST_REQUIRE(!scripts.empty());
    }

    // Create a watch-only wallet (no private keys), but seed it with the PQ pubkey caches so it can derive addresses.
    const auto watch_wallet = CreateP2MRDescriptorWalletFromStrings(*this,
                                                                    receive_desc_str,
                                                                    change_desc_str,
                                                                    &receive_cache,
                                                                    &change_cache);
    const CTxDestination from_dest = *Assert(watch_wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination to_dest = *Assert(watch_wallet->GetNewDestination(OutputType::P2MR, ""));

    const COutPoint prevout{Txid::FromUint256(uint256{123}), 0};
    const CAmount input_value{10 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(from_dest)}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1000, GetScriptForDestination(to_dest));

    std::map<COutPoint, Coin> coins;
    coins.emplace(tx.vin[0].prevout, prev_coin);
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(!watch_wallet->SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors, /*inputs_amount_sum=*/nullptr));
    BOOST_CHECK(!input_errors.empty());

    const CTransaction tx_const{tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx_const, {prev_coin.out}, /*force=*/true);
    ScriptError serror = SCRIPT_ERR_OK;
    BOOST_CHECK(!VerifyScript(
        tx.vin[0].scriptSig,
        prev_coin.out.scriptPubKey,
        &tx.vin[0].scriptWitness,
        STANDARD_SCRIPT_VERIFY_FLAGS,
        TransactionSignatureChecker(&tx_const, 0, prev_coin.out.nValue, txdata, MissingDataBehavior::FAIL),
        &serror));
    BOOST_CHECK(serror != SCRIPT_ERR_OK);
}

// ============================================================================
// PQ-native wallet tests (no ECDSA key involved)
// ============================================================================

BOOST_AUTO_TEST_CASE(pq_native_generate_descriptor)
{
    // Test that GeneratePQWalletDescriptor creates a valid PQ-native descriptor
    std::array<unsigned char, 32> pq_seed{};
    for (size_t i = 0; i < 32; ++i) pq_seed[i] = static_cast<unsigned char>(i + 0xA0);

    auto w_desc = GeneratePQWalletDescriptor(pq_seed, /*internal=*/false);
    BOOST_CHECK(w_desc.descriptor);

    // Descriptor string should contain pqhd()
    std::string desc_str = w_desc.descriptor->ToString();
    BOOST_CHECK(desc_str.find("pqhd(") != std::string::npos);
    BOOST_CHECK(desc_str.find("mr(") != std::string::npos);
    BOOST_CHECK(desc_str.find("pk_slh(") != std::string::npos);
    BOOST_CHECK(desc_str.find("pqhd([") != std::string::npos);
    BOOST_CHECK(desc_str.find("87h") != std::string::npos);

    const std::string compat_str = w_desc.descriptor->ToString(/*compat_format=*/true);
    BOOST_CHECK(compat_str.find("pqhd(") != std::string::npos);
    BOOST_CHECK(compat_str.find("pqhd([") == std::string::npos);

    // Seed must NOT appear in public form
    std::string seed_hex = HexStr(pq_seed);
    BOOST_CHECK(desc_str.find(seed_hex) == std::string::npos);

    FlatSigningProvider roundtrip_keys;
    std::string roundtrip_error;
    auto roundtrip = Parse(desc_str, roundtrip_keys, roundtrip_error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!roundtrip.empty(), "public pqhd origin form failed to re-parse: " + roundtrip_error);
    BOOST_CHECK_EQUAL(roundtrip[0]->ToString(), desc_str);

    // Internal descriptor should be different
    auto w_desc_int = GeneratePQWalletDescriptor(pq_seed, /*internal=*/true);
    BOOST_CHECK(w_desc_int.descriptor);
    BOOST_CHECK(w_desc.id != w_desc_int.id);
}

BOOST_AUTO_TEST_CASE(pq_native_descriptor_expansion)
{
    // Test that PQ-native descriptors can expand to produce valid scripts
    std::array<unsigned char, 32> pq_seed{};
    for (size_t i = 0; i < 32; ++i) pq_seed[i] = static_cast<unsigned char>(i + 0xB0);

    auto w_desc = GeneratePQWalletDescriptor(pq_seed, /*internal=*/false);
    BOOST_CHECK(w_desc.descriptor);

    // Expand at position 0
    FlatSigningProvider keys;
    std::vector<CScript> scripts;
    w_desc.descriptor->Expand(0, keys, scripts, keys);
    BOOST_REQUIRE(!scripts.empty());

    // Script should be a valid P2MR output (OP_2 + 32 bytes)
    BOOST_CHECK_EQUAL(scripts[0].size(), 34u); // 1 (OP_2) + 1 (push 32) + 32 (merkle root)

    // Expand at position 1 should produce a different script
    std::vector<CScript> scripts1;
    w_desc.descriptor->Expand(1, keys, scripts1, keys);
    BOOST_REQUIRE(!scripts1.empty());
    BOOST_CHECK(scripts[0] != scripts1[0]);

    // ExpandPrivate should produce PQ keys
    FlatSigningProvider priv_keys;
    w_desc.descriptor->Expand(0, keys, scripts, priv_keys);
    w_desc.descriptor->ExpandPrivate(0, keys, priv_keys);
    BOOST_CHECK(!priv_keys.pq_keys.empty());
}

BOOST_AUTO_TEST_CASE(pq_seed_survives_descriptor_import_roundtrip)
{
    // Verify that PQ seeds persist through the AddWalletDescriptor path
    // (simulating importdescriptors). Previously, the seed embedded in
    // pqhd(hexseed/...) was lost because WalletDescriptor serialization
    // uses the fingerprint-only public form.
    std::array<unsigned char, 32> pq_seed = MakePQSeed(0xC0);

    // Generate descriptor from seed (private form embeds full seed)
    auto w_desc = GeneratePQWalletDescriptor(pq_seed, /*internal=*/false);
    BOOST_REQUIRE(w_desc.descriptor);

    // Verify seed is present in the parsed descriptor
    auto extracted = w_desc.descriptor->ExtractPQSeed();
    BOOST_REQUIRE(extracted.has_value());
    BOOST_CHECK(extracted.value() == pq_seed);

    // Get private descriptor string (should contain full hex seed)
    FlatSigningProvider dummy_provider;
    std::string priv_str;
    BOOST_REQUIRE(w_desc.descriptor->ToPrivateString(dummy_provider, priv_str));
    std::string seed_hex = HexStr(pq_seed);
    BOOST_CHECK_MESSAGE(priv_str.find(seed_hex) != std::string::npos,
                        "Private descriptor string should contain the full hex seed");

    // Simulate import: parse the private string back
    FlatSigningProvider import_keys;
    std::string parse_error;
    auto reparsed = Parse(priv_str, import_keys, parse_error, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(!reparsed.empty(), "Failed to re-parse private descriptor: " + parse_error);

    // Verify the re-parsed descriptor still has the seed
    auto reparsed_seed = reparsed[0]->ExtractPQSeed();
    BOOST_REQUIRE(reparsed_seed.has_value());
    BOOST_CHECK(reparsed_seed.value() == pq_seed);

    // Create wallet and import via AddWalletDescriptor
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->m_keypool_size = 2;

        WalletDescriptor import_desc{std::move(reparsed[0]),
                                     static_cast<uint64_t>(GetTime()),
                                     /*range_start=*/0, /*range_end=*/2, /*next_index=*/0};
        auto* spkm = wallet->AddWalletDescriptor(import_desc, import_keys, "", /*internal=*/false);
        BOOST_REQUIRE(spkm != nullptr);

        // Verify the PQ seed was persisted to the database
        WalletBatch batch(wallet->GetDatabase());
        std::vector<unsigned char> db_seed;
        bool have_seed = batch.ReadPQDescriptorSeed(spkm->GetID(), db_seed);
        BOOST_CHECK_MESSAGE(have_seed, "PQ seed should be persisted in database after import");
        if (have_seed) {
            BOOST_CHECK_EQUAL(db_seed.size(), 32u);
            BOOST_CHECK(std::equal(db_seed.begin(), db_seed.end(), pq_seed.begin()));
            memory_cleanse(db_seed.data(), db_seed.size());
        }
    }
}

BOOST_AUTO_TEST_CASE(encrypted_import_persists_pq_seed_as_ciphertext)
{
    // Importing a pqhd() descriptor into an already-encrypted wallet must not
    // leave a raw WALLETDESCRIPTORPQSEED / WALLETDESCRIPTORPQSEEDMAP record.
    // Reloading that wallet and unlocking it must still recover the seed.
    const std::array<unsigned char, 32> pq_seed = MakePQSeed(0xC3);
    auto w_desc = GeneratePQWalletDescriptor(pq_seed, /*internal=*/false);
    BOOST_REQUIRE(w_desc.descriptor);

    FlatSigningProvider dummy_provider;
    std::string priv_str;
    BOOST_REQUIRE(w_desc.descriptor->ToPrivateString(dummy_provider, priv_str));

    FlatSigningProvider import_keys;
    std::string parse_error;
    auto reparsed = Parse(priv_str, import_keys, parse_error, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(!reparsed.empty(), "Failed to re-parse private descriptor: " + parse_error);

    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    uint256 desc_id;
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->SetWalletFlag(WALLET_FLAG_BLANK_WALLET);
        wallet->m_keypool_size = 2;
        BOOST_REQUIRE(wallet->EncryptWallet("encrypt"));
        BOOST_REQUIRE(wallet->Unlock("encrypt"));

        WalletDescriptor import_desc{std::move(reparsed[0]),
                                     static_cast<uint64_t>(GetTime()),
                                     /*range_start=*/0, /*range_end=*/2, /*next_index=*/0};
        auto* spkm = wallet->AddWalletDescriptor(import_desc, import_keys, "", /*internal=*/false);
        BOOST_REQUIRE(spkm != nullptr);
        desc_id = spkm->GetID();

        WalletBatch batch(wallet->GetDatabase());
        std::vector<unsigned char> plain_seed;
        BOOST_CHECK(!batch.ReadPQDescriptorSeed(desc_id, plain_seed));
        if (!plain_seed.empty()) memory_cleanse(plain_seed.data(), plain_seed.size());

        std::vector<std::pair<std::array<unsigned char, 4>, std::vector<unsigned char>>> plain_map;
        const bool have_plain_map = batch.ReadPQDescriptorSeedMap(desc_id, plain_map);
        BOOST_CHECK(!have_plain_map || plain_map.empty());
        for (auto& entry : plain_map) {
            if (!entry.second.empty()) memory_cleanse(entry.second.data(), entry.second.size());
        }

        uint256 iv;
        std::vector<unsigned char> crypted_seed;
        BOOST_REQUIRE(batch.ReadCryptedPQDescriptorSeed(desc_id, iv, crypted_seed));
        BOOST_CHECK_GT(crypted_seed.size(), pq_seed.size());
        BOOST_CHECK(std::search(crypted_seed.begin(), crypted_seed.end(), pq_seed.begin(), pq_seed.end()) == crypted_seed.end());
        memory_cleanse(crypted_seed.data(), crypted_seed.size());

        uint256 map_iv;
        std::vector<unsigned char> crypted_map;
        BOOST_REQUIRE(batch.ReadCryptedPQDescriptorSeedMap(desc_id, map_iv, crypted_map));
        BOOST_CHECK_GT(crypted_map.size(), pq_seed.size());
        BOOST_CHECK(std::search(crypted_map.begin(), crypted_map.end(), pq_seed.begin(), pq_seed.end()) == crypted_map.end());
        memory_cleanse(crypted_map.data(), crypted_map.size());

        bool saw_crypted_seed{false};
        bool saw_crypted_map{false};
        for (const auto& [key, value] : GetMockableDatabase(*wallet).m_records) {
            (void)value;
            DataStream key_stream{};
            key_stream.write(key);
            std::string type;
            key_stream >> type;
            BOOST_CHECK(type != DBKeys::WALLETDESCRIPTORPQSEED);
            BOOST_CHECK(type != DBKeys::WALLETDESCRIPTORPQSEEDMAP);
            if (type == DBKeys::WALLETDESCRIPTORPQSEEDCRYPT) saw_crypted_seed = true;
            if (type == DBKeys::WALLETDESCRIPTORPQSEEDMAPCRYPT) saw_crypted_map = true;
        }
        BOOST_CHECK(saw_crypted_seed);
        BOOST_CHECK(saw_crypted_map);
    }

    const auto records = GetMockableDatabase(*wallet).m_records;
    auto loaded = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase(records));
    BOOST_REQUIRE_EQUAL(loaded->LoadWallet(), DBErrors::LOAD_OK);
    {
        LOCK(loaded->cs_wallet);
        auto* spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(loaded->GetScriptPubKeyMan(desc_id));
        BOOST_REQUIRE(spkm != nullptr);
        LOCK(spkm->cs_desc_man);
        const WalletDescriptor loaded_desc = spkm->GetWalletDescriptor();
        BOOST_REQUIRE(loaded_desc.descriptor);
        BOOST_CHECK(!loaded_desc.descriptor->ExtractPQSeed().has_value());
    }
    BOOST_REQUIRE(loaded->Unlock("encrypt"));
    {
        LOCK(loaded->cs_wallet);
        auto* spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(loaded->GetScriptPubKeyMan(desc_id));
        BOOST_REQUIRE(spkm != nullptr);
        LOCK(spkm->cs_desc_man);
        const WalletDescriptor loaded_desc = spkm->GetWalletDescriptor();
        BOOST_REQUIRE(loaded_desc.descriptor);
        const auto recovered = loaded_desc.descriptor->ExtractPQSeed();
        BOOST_REQUIRE(recovered.has_value());
        BOOST_CHECK(*recovered == pq_seed);
    }
}

BOOST_AUTO_TEST_CASE(mismatched_pq_cache_does_not_leave_wallet_unlocked)
{
    // CWallet::Unlock() runs UpgradeDescriptorCache() after the master key is
    // already in memory. For a wallet whose cached index-0 ML-DSA pubkey is not
    // the one its seed derives, that upgrade used to throw from
    // DescriptorCache::MergeAndDiff(), and the exception left Unlock() with the
    // wallet unlocked: EncryptWallet() skipped its final Lock(), and the
    // walletpassphrase and exportwalletbundle callers skipped their relock.
    // EncryptWallet() must finish with the wallet locked, and Unlock() must
    // succeed.
    const std::array<unsigned char, 32> pq_seed = MakePQSeed(0xD5);

    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->m_keypool_size = 2;
        for (const bool internal : {false, true}) {
            WalletDescriptor w_desc = GeneratePQWalletDescriptor(pq_seed, internal);
            BOOST_REQUIRE(w_desc.descriptor);

            // Cache index 0 as the seed derives it, then change the cached
            // ML-DSA pubkey so that re-deriving index 0 no longer matches.
            FlatSigningProvider out_keys;
            std::vector<CScript> scripts;
            BOOST_REQUIRE(w_desc.descriptor->Expand(0, DUMMY_SIGNING_PROVIDER, scripts, out_keys, &w_desc.cache));
            size_t changed{0};
            for (const auto& [key_exp_pos, by_index] : w_desc.cache.GetCachedDerivedPQPubKeys(PQAlgorithm::ML_DSA_44)) {
                for (const auto& [der_index, pubkey] : by_index) {
                    std::vector<unsigned char> other_pubkey{pubkey};
                    other_pubkey.back() ^= 0x01;
                    w_desc.cache.CacheDerivedPQPubKey(PQAlgorithm::ML_DSA_44, key_exp_pos, der_index, other_pubkey);
                    ++changed;
                }
            }
            BOOST_REQUIRE_EQUAL(changed, 1U);

            auto* spkm = wallet->AddWalletDescriptor(w_desc, FlatSigningProvider{}, "", internal);
            BOOST_REQUIRE(spkm != nullptr);
            wallet->AddActiveScriptPubKeyMan(spkm->GetID(), OutputType::P2MR, internal);
        }
        // The descriptor cache upgrade has not run yet, so the next unlock runs it.
        BOOST_REQUIRE(!wallet->IsWalletFlagSet(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED));
    }

    // EncryptWallet() commits the master key, then locks and unlocks again.
    // It must still finish and leave the wallet locked.
    bool encrypted{false};
    BOOST_CHECK_NO_THROW(encrypted = wallet->EncryptWallet("encrypt"));
    BOOST_CHECK(encrypted);
    BOOST_CHECK(wallet->IsCrypted());
    BOOST_CHECK(wallet->IsLocked());

    // The right passphrase unlocks without an error, and the wallet locks again.
    bool unlocked{false};
    BOOST_CHECK_NO_THROW(unlocked = wallet->Unlock("encrypt"));
    BOOST_CHECK(unlocked);
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK(wallet->Lock());
    BOOST_CHECK(wallet->IsLocked());

    // A wrong passphrase is still rejected.
    BOOST_CHECK(!wallet->Unlock("wrong passphrase"));
    BOOST_CHECK(wallet->IsLocked());
}

BOOST_AUTO_TEST_CASE(wallet_lock_drops_pq_seeds_and_private_signing_cache)
{
    // CWallet::Lock() used to wipe only the master key. The PQ seeds stayed in
    // the descriptors and the cached signing providers kept the derived PQ
    // secret keys, so CWallet::SignTransaction() still signed after a lock.
    const auto wallet = CreateP2MRDescriptorWallet(*this);
    const CTxDestination coin_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination change_dest = *Assert(wallet->GetNewChangeDestination(OutputType::P2MR));
    const CAmount coin_value{3 * COIN};
    const Coin prev_coin{CTxOut{coin_value, GetScriptForDestination(coin_dest)}, /*nHeight=*/7, /*fCoinBase=*/false};

    const auto can_sign = [&] {
        // Hold cs_wallet like the signing RPCs (cs_wallet before cs_desc_man).
        LOCK(wallet->cs_wallet);
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{0x4c}), 1});
        tx.vout.emplace_back(coin_value - 5000, GetScriptForDestination(change_dest));
        return SignAndCheckP2MRTransaction(wallet, tx, prev_coin);
    };
    const auto pq_seed_loaded = [&] {
        for (ScriptPubKeyMan* spkm : wallet->GetAllScriptPubKeyMans()) {
            auto* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
            BOOST_REQUIRE(desc_spkm != nullptr);
            LOCK(desc_spkm->cs_desc_man);
            if (!desc_spkm->GetWalletDescriptor().descriptor->ExtractAllPQSeeds().empty()) return true;
        }
        return false;
    };

    // Sign once before encrypting, so a private signing provider is cached.
    BOOST_REQUIRE(pq_seed_loaded());
    BOOST_REQUIRE(can_sign());

    // EncryptWallet() locks, unlocks and locks the wallet again.
    BOOST_REQUIRE(wallet->EncryptWallet("lock test"));
    BOOST_REQUIRE(wallet->IsLocked());
    BOOST_CHECK(!pq_seed_loaded());
    BOOST_CHECK(!can_sign());

    BOOST_REQUIRE(wallet->Unlock("lock test"));
    BOOST_CHECK(pq_seed_loaded());
    BOOST_CHECK(can_sign());

    BOOST_REQUIRE(wallet->Lock());
    BOOST_REQUIRE(wallet->IsLocked());
    BOOST_CHECK(!pq_seed_loaded());
    BOOST_CHECK(!can_sign());

    // The next unlock decrypts the seeds again.
    BOOST_REQUIRE(wallet->Unlock("lock test"));
    BOOST_CHECK(pq_seed_loaded());
    BOOST_CHECK(can_sign());
}

// =============================================================================
// Cross-descriptor PQ key merge tests
// =============================================================================

// Helper: derive ML-DSA public key from a seed at a given position using a solo
// descriptor.  Returns the raw 1312-byte ML-DSA pubkey, or the 32-byte SLH-DSA
// pubkey of the same solo descriptor when pubkey_size asks for it.
static std::vector<unsigned char> DerivePQPubkeyAtPos(
    const std::array<unsigned char, 32>& seed, uint32_t branch, int pos, size_t pubkey_size = MLDSA44_PUBKEY_SIZE)
{
    const std::string key_expr = MakeP2MRKeyPathExprWithBranch(seed, branch, /*internal=*/false);
    const std::string desc_str = AddChecksum("mr(" + key_expr + ",pk_slh(" + key_expr + "))");
    FlatSigningProvider parse_keys;
    std::string error;
    auto parsed = Parse(desc_str, parse_keys, error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!parsed.empty(), "DerivePQPubkeyAtPos: parse failed: " + error);

    FlatSigningProvider out_keys;
    std::vector<CScript> scripts;
    parsed[0]->Expand(pos, DUMMY_SIGNING_PROVIDER, scripts, out_keys);
    parsed[0]->ExpandPrivate(pos, parse_keys, out_keys);

    for (const auto& [pub, key] : out_keys.pq_keys) {
        if (pub.size() == pubkey_size) return pub;
    }
    BOOST_FAIL("DerivePQPubkeyAtPos: no pubkey of the requested size found");
    return {};
}

BOOST_AUTO_TEST_CASE(cross_descriptor_pq_key_merge_signs_multisig)
{
    // Scenario: A wallet has a sortedmulti_pq(2,...) multisig descriptor with
    // FIXED inline public keys (no seeds).  Separately, the wallet also holds
    // solo descriptors whose seeds can derive the private keys for 2 of the 3
    // fixed pubkeys.  The cross-descriptor merge in CWallet::SignTransaction
    // should find those private keys and allow signing.

    const auto seed_a = MakePQSeed(0xA1);
    const auto seed_b = MakePQSeed(0xB1);
    const auto seed_c = MakePQSeed(0xC1);

    // Derive the ML-DSA pubkeys at position 0 from each seed (branch 0).
    const auto pubkey_a = DerivePQPubkeyAtPos(seed_a, /*branch=*/0, /*pos=*/0);
    const auto pubkey_b = DerivePQPubkeyAtPos(seed_b, /*branch=*/0, /*pos=*/0);
    const auto pubkey_c = DerivePQPubkeyAtPos(seed_c, /*branch=*/0, /*pos=*/0);

    BOOST_REQUIRE_EQUAL(pubkey_a.size(), MLDSA44_PUBKEY_SIZE);
    BOOST_REQUIRE_EQUAL(pubkey_b.size(), MLDSA44_PUBKEY_SIZE);
    BOOST_REQUIRE_EQUAL(pubkey_c.size(), MLDSA44_PUBKEY_SIZE);

    // Build fixed-pubkey multisig descriptor (no seeds — public only).
    const std::string multisig_desc = AddChecksum(
        "mr(sortedmulti_pq(2," + HexStr(pubkey_a) + "," + HexStr(pubkey_b) + "," + HexStr(pubkey_c) + "))");

    // Expand the multisig descriptor at position 0 to get the scriptPubKey.
    // Fixed-pubkey descriptors are non-ranged, so we expand manually rather
    // than using GetNewDestination().
    CScript multisig_spk;
    {
        FlatSigningProvider keys;
        std::string error;
        auto parsed = Parse(multisig_desc, keys, error, /*require_checksum=*/true);
        BOOST_REQUIRE_MESSAGE(!parsed.empty(), "multisig expand parse failed: " + error);
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts;
        BOOST_REQUIRE(parsed[0]->Expand(0, DUMMY_SIGNING_PROVIDER, scripts, out_keys));
        BOOST_REQUIRE(!scripts.empty());
        multisig_spk = scripts[0];
    }

    // Build the wallet with three descriptors:
    //   1. multisig (non-ranged, no seeds, fixed pubkeys)
    //   2. solo for seed_a (can derive pubkey_a)
    //   3. solo for seed_b (can derive pubkey_b)
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->m_keypool_size = P2MR_TEST_RANGE_END;

    // 1. Add multisig descriptor (non-ranged: range_end=0)
    {
        FlatSigningProvider keys;
        std::string error;
        auto parsed = Parse(multisig_desc, keys, error, /*require_checksum=*/true);
        BOOST_REQUIRE_MESSAGE(!parsed.empty(), "multisig parse failed: " + error);
        WalletDescriptor wd{std::move(parsed[0]), static_cast<uint64_t>(GetTime()),
                            /*range_start=*/0, /*range_end=*/0, /*next_index=*/0};
        auto* spkm = wallet->AddWalletDescriptor(wd, keys, "", /*internal=*/false);
        BOOST_REQUIRE(spkm);
    }
    // 2. Solo descriptor for seed_a (provides PQ private key for pubkey_a)
    {
        const std::string key_expr = MakeP2MRKeyPathExprWithBranch(seed_a, /*branch=*/0, /*internal=*/false);
        const std::string solo_desc = AddChecksum("mr(" + key_expr + ",pk_slh(" + key_expr + "))");
        FlatSigningProvider keys;
        std::string error;
        auto parsed = Parse(solo_desc, keys, error, /*require_checksum=*/true);
        BOOST_REQUIRE_MESSAGE(!parsed.empty(), "solo A parse failed: " + error);
        WalletDescriptor wd{std::move(parsed[0]), static_cast<uint64_t>(GetTime()),
                            /*range_start=*/0, /*range_end=*/P2MR_TEST_RANGE_END, /*next_index=*/0};
        wallet->AddWalletDescriptor(wd, keys, "", /*internal=*/false);
    }
    // 3. Solo descriptor for seed_b (provides PQ private key for pubkey_b)
    {
        const std::string key_expr = MakeP2MRKeyPathExprWithBranch(seed_b, /*branch=*/0, /*internal=*/false);
        const std::string solo_desc = AddChecksum("mr(" + key_expr + ",pk_slh(" + key_expr + "))");
        FlatSigningProvider keys;
        std::string error;
        auto parsed = Parse(solo_desc, keys, error, /*require_checksum=*/true);
        BOOST_REQUIRE_MESSAGE(!parsed.empty(), "solo B parse failed: " + error);
        WalletDescriptor wd{std::move(parsed[0]), static_cast<uint64_t>(GetTime()),
                            /*range_start=*/0, /*range_end=*/P2MR_TEST_RANGE_END, /*next_index=*/0};
        wallet->AddWalletDescriptor(wd, keys, "", /*internal=*/false);
    }

    const COutPoint prevout{Txid::FromUint256(uint256{99}), 0};
    const CAmount input_value{20 * COIN};
    Coin prev_coin{CTxOut{input_value, multisig_spk}, /*nHeight=*/1, /*fCoinBase=*/false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1500, multisig_spk);

    // Without the cross-descriptor merge, this would fail because the multisig
    // descriptor has no PQ seeds.  With the merge, private keys from the solo
    // descriptors are located and signing succeeds.
    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));

    // Verify the witness has the expected multisig structure (5 stack items:
    // sig3, sig2, sig1, leaf_script, control).
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 5U);
    const auto& sig3 = tx.vin[0].scriptWitness.stack[0];
    const auto& sig2 = tx.vin[0].scriptWitness.stack[1];
    const auto& sig1 = tx.vin[0].scriptWitness.stack[2];
    const size_t non_empty_sigs = (!sig1.empty() ? 1U : 0U) + (!sig2.empty() ? 1U : 0U) + (!sig3.empty() ? 1U : 0U);
    BOOST_CHECK_GE(non_empty_sigs, 2U);
}

BOOST_AUTO_TEST_CASE(cross_descriptor_merge_fails_without_enough_keys)
{
    // Same setup but only 1 solo descriptor (need 2 of 3 for threshold).
    // Signing should fail.
    const auto seed_a = MakePQSeed(0xA2);
    const auto seed_b = MakePQSeed(0xB2);
    const auto seed_c = MakePQSeed(0xC2);

    const auto pubkey_a = DerivePQPubkeyAtPos(seed_a, /*branch=*/0, /*pos=*/0);
    const auto pubkey_b = DerivePQPubkeyAtPos(seed_b, /*branch=*/0, /*pos=*/0);
    const auto pubkey_c = DerivePQPubkeyAtPos(seed_c, /*branch=*/0, /*pos=*/0);

    const std::string multisig_desc = AddChecksum(
        "mr(sortedmulti_pq(2," + HexStr(pubkey_a) + "," + HexStr(pubkey_b) + "," + HexStr(pubkey_c) + "))");

    // Expand multisig descriptor to get the scriptPubKey.
    CScript multisig_spk;
    {
        FlatSigningProvider keys;
        std::string error;
        auto parsed = Parse(multisig_desc, keys, error, /*require_checksum=*/true);
        BOOST_REQUIRE(!parsed.empty());
        FlatSigningProvider out_keys;
        std::vector<CScript> scripts;
        BOOST_REQUIRE(parsed[0]->Expand(0, DUMMY_SIGNING_PROVIDER, scripts, out_keys));
        BOOST_REQUIRE(!scripts.empty());
        multisig_spk = scripts[0];
    }

    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->m_keypool_size = P2MR_TEST_RANGE_END;

    // Add multisig (non-ranged)
    {
        FlatSigningProvider keys;
        std::string error;
        auto parsed = Parse(multisig_desc, keys, error, /*require_checksum=*/true);
        BOOST_REQUIRE(!parsed.empty());
        WalletDescriptor wd{std::move(parsed[0]), static_cast<uint64_t>(GetTime()), 0, 0, 0};
        auto* spkm = wallet->AddWalletDescriptor(wd, keys, "", /*internal=*/false);
        BOOST_REQUIRE(spkm);
    }
    // Only add ONE solo descriptor (seed_a)
    {
        const std::string key_expr = MakeP2MRKeyPathExprWithBranch(seed_a, /*branch=*/0, /*internal=*/false);
        const std::string solo_desc = AddChecksum("mr(" + key_expr + ",pk_slh(" + key_expr + "))");
        FlatSigningProvider keys;
        std::string error;
        auto parsed = Parse(solo_desc, keys, error, /*require_checksum=*/true);
        BOOST_REQUIRE(!parsed.empty());
        WalletDescriptor wd{std::move(parsed[0]), static_cast<uint64_t>(GetTime()), 0, P2MR_TEST_RANGE_END, 0};
        wallet->AddWalletDescriptor(wd, keys, "", /*internal=*/false);
    }

    const COutPoint prevout{Txid::FromUint256(uint256{100}), 0};
    const CAmount input_value{15 * COIN};
    Coin prev_coin{CTxOut{input_value, multisig_spk}, 1, false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1500, multisig_spk);

    // Should fail: only 1 of 2 required private keys available
    std::map<COutPoint, Coin> coins;
    coins.emplace(tx.vin[0].prevout, prev_coin);
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(!wallet->SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors, /*inputs_amount_sum=*/nullptr));
}

// Regtest with C-002 active from block 1, so the next block requires FIPS-205
// SLH-DSA signatures.
struct C002WalletTestingSetup : public TestingSetup {
    C002WalletTestingSetup()
        : TestingSetup{ChainType::REGTEST, {.extra_args = {"-regtestshieldedc002activationheight=1"}}} {}
};

// Helper: add a descriptor to the wallet and return its destination at position 0.
static CTxDestination AddDescriptorAtPosZero(CWallet& wallet, const std::string& desc_str, int32_t range_end)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    FlatSigningProvider keys;
    std::string error;
    auto parsed = Parse(desc_str, keys, error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!parsed.empty(), "descriptor parse failed: " + error + " desc=" + desc_str);
    FlatSigningProvider out_keys;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(parsed[0]->Expand(0, DUMMY_SIGNING_PROVIDER, scripts, out_keys));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(scripts[0], dest));
    WalletDescriptor wd{std::move(parsed[0]), static_cast<uint64_t>(GetTime()),
                        /*range_start=*/0, range_end, /*next_index=*/0};
    BOOST_REQUIRE(wallet.AddWalletDescriptor(wd, keys, "", /*internal=*/false));
    return dest;
}

BOOST_FIXTURE_TEST_CASE(signmessage_slhdsa_verifies_after_c002, C002WalletTestingSetup)
{
    // MessageVerify checks SLH-DSA without SCRIPT_VERIFY_SLHDSA_FIPS205 at any
    // height. After C-002 both CWallet::SignMessage paths must still sign that
    // way:
    //  - per-descriptor: the descriptor that provides the script holds the key;
    //  - wallet-wide fallback: a fixed watch-only mr(pk_slh(...)) provides the
    //    script and a ranged descriptor holds the key (the contrib/otc refund
    //    attestation shape).
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->m_keypool_size = P2MR_TEST_RANGE_END;
    BOOST_REQUIRE(wallet->SlhdsaFips205ForNextBlock());

    const auto seed_holder = MakePQSeed(0xD1);
    const auto seed_direct = MakePQSeed(0xD2);
    const std::string holder_key = MakeP2MRKeyPathExprWithBranch(seed_holder, /*branch=*/0, /*internal=*/false);
    const std::string direct_key = MakeP2MRKeyPathExprWithBranch(seed_direct, /*branch=*/0, /*internal=*/false);
    const auto slh_pubkey = DerivePQPubkeyAtPos(seed_holder, /*branch=*/0, /*pos=*/0, SLHDSA128S_PUBKEY_SIZE);
    BOOST_REQUIRE_EQUAL(slh_pubkey.size(), SLHDSA128S_PUBKEY_SIZE);

    AddDescriptorAtPosZero(*wallet, AddChecksum("mr(" + holder_key + ",pk_slh(" + holder_key + "))"), P2MR_TEST_RANGE_END);
    const CTxDestination fallback_dest = AddDescriptorAtPosZero(*wallet, AddChecksum("mr(pk_slh(" + HexStr(slh_pubkey) + "))"), /*range_end=*/0);
    const CTxDestination direct_dest = AddDescriptorAtPosZero(*wallet, AddChecksum("mr(pk_slh(" + direct_key + "))"), P2MR_TEST_RANGE_END);
    BOOST_REQUIRE(std::holds_alternative<WitnessV2P2MR>(fallback_dest));
    BOOST_REQUIRE(std::holds_alternative<WitnessV2P2MR>(direct_dest));

    const std::string message{"SLH-DSA message proof after C-002"};
    const std::vector<std::pair<std::string, CTxDestination>> paths{{"per-descriptor", direct_dest}, {"fallback", fallback_dest}};
    for (const auto& [path, dest] : paths) {
        std::string signature;
        BOOST_REQUIRE_MESSAGE(wallet->SignMessage(MessageSignatureFormat::SIMPLE, message, dest, signature) == SigningResult::OK,
                              "signmessage failed (" + path + " path)");
        BOOST_CHECK_MESSAGE(MessageVerify(EncodeDestination(dest), signature, message) == MessageVerificationResult::OK,
                            "signmessage output does not verify (" + path + " path) for " + EncodeDestination(dest));
    }
}

BOOST_AUTO_TEST_CASE(extract_pq_seed_returns_nullopt_for_fingerprint_only)
{
    // Fingerprint-only (public) descriptor should NOT have an extractable seed
    std::array<unsigned char, 32> pq_seed = MakePQSeed(0xD0);
    auto w_desc = GeneratePQWalletDescriptor(pq_seed, /*internal=*/false);

    // Public form string (fingerprint only)
    std::string pub_str = w_desc.descriptor->ToString();

    FlatSigningProvider keys;
    std::string error;
    auto parsed = Parse(pub_str, keys, error, /*require_checksum=*/false);
    BOOST_REQUIRE(!parsed.empty());

    auto extracted = parsed[0]->ExtractPQSeed();
    BOOST_CHECK_MESSAGE(!extracted.has_value(),
                        "Public-form descriptor should not yield an extractable PQ seed");
}

// =============================================================================
// Multisig PQ seed persistence tests
// =============================================================================

BOOST_AUTO_TEST_CASE(multisig_pq_seed_persistence_roundtrip)
{
    // A multisig descriptor with pqhd() providers using DIFFERENT seeds
    // must persist ALL seeds and restore them on reload. Previously only
    // one seed was persisted, breaking key derivation for providers that
    // used a different seed.

    const auto seed_a = MakePQSeed(0xE1);
    const auto seed_b = MakePQSeed(0xE2);

    // Build a multi_pq(2,...) descriptor with 2 keys from different seeds
    // and a third SLH-DSA key from seed_a (branch 2).
    const std::string desc_str = AddChecksum(
        "mr(multi_pq(2,"
        + MakeP2MRKeyPathExprWithBranch(seed_a, /*branch=*/0, /*internal=*/false) + ","
        + MakeP2MRKeyPathExprWithBranch(seed_b, /*branch=*/0, /*internal=*/false) + ","
        "pk_slh(" + MakeP2MRKeyPathExprWithBranch(seed_a, /*branch=*/2, /*internal=*/false) + ")))");

    // Parse the descriptor (with full seeds).
    FlatSigningProvider parse_keys;
    std::string parse_error;
    auto parsed = Parse(desc_str, parse_keys, parse_error, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(!parsed.empty(), "parse failed: " + parse_error);

    // Verify ExtractAllPQSeeds returns both seeds.
    auto all_seeds = parsed[0]->ExtractAllPQSeeds();
    BOOST_REQUIRE_GE(all_seeds.size(), 2U);

    // Build a wallet, import the descriptor, which persists seeds.
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->m_keypool_size = P2MR_TEST_RANGE_END;

        WalletDescriptor wd{std::move(parsed[0]), static_cast<uint64_t>(GetTime()),
                            /*range_start=*/0, /*range_end=*/P2MR_TEST_RANGE_END, /*next_index=*/0};
        auto* spkm = wallet->AddWalletDescriptor(wd, parse_keys, "", /*internal=*/false);
        BOOST_REQUIRE(spkm);
        wallet->AddActiveScriptPubKeyMan(spkm->GetID(), OutputType::P2MR, /*internal=*/false);
    }

    // Get an address and expand the descriptor to verify it works.
    CTxDestination dest;
    {
        LOCK(wallet->cs_wallet);
        auto dest_result = wallet->GetNewDestination(OutputType::P2MR, "");
        BOOST_REQUIRE_MESSAGE(dest_result, util::ErrorString(dest_result).original);
        dest = *dest_result;
    }

    // Build a UTXO and sign it — this proves the seeds are available.
    const COutPoint prevout{Txid::FromUint256(uint256{200}), 0};
    const CAmount input_value{10 * COIN};
    Coin prev_coin{CTxOut{input_value, GetScriptForDestination(dest)}, 1, false};

    CMutableTransaction tx;
    tx.vin.emplace_back(prevout);
    tx.vout.emplace_back(input_value - 1000, GetScriptForDestination(dest));
    BOOST_REQUIRE(SignAndCheckP2MRTransaction(wallet, tx, prev_coin));

    // Now verify that the seed map was written to the DB.
    {
        LOCK(wallet->cs_wallet);
        WalletBatch batch(wallet->GetDatabase());

        // Read the seed map.
        auto* spkm = wallet->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/false);
        BOOST_REQUIRE(spkm);
        std::vector<std::pair<std::array<unsigned char, 4>, std::vector<unsigned char>>> seed_map;
        bool have_map = batch.ReadPQDescriptorSeedMap(spkm->GetID(), seed_map);
        BOOST_CHECK_MESSAGE(have_map, "Seed map should be persisted for multisig descriptor");
        if (have_map) {
            BOOST_CHECK_GE(seed_map.size(), 2U);
            // Verify each seed is 32 bytes.
            for (const auto& [fp, seed_vec] : seed_map) {
                BOOST_CHECK_EQUAL(seed_vec.size(), 32U);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(extract_all_pq_seeds_deduplicates_by_fingerprint)
{
    // When the same seed is used with different branches (common in tests),
    // ExtractAllPQSeeds should return it only once.
    const auto seed = MakePQSeed(0xF1);

    const std::string desc_str = AddChecksum(
        "mr(multi_pq(2,"
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/0, /*internal=*/false) + ","
        + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/1, /*internal=*/false) + ","
        "pk_slh(" + MakeP2MRKeyPathExprWithBranch(seed, /*branch=*/2, /*internal=*/false) + ")))");

    FlatSigningProvider keys;
    std::string error;
    auto parsed = Parse(desc_str, keys, error, /*require_checksum=*/true);
    BOOST_REQUIRE(!parsed.empty());

    auto all_seeds = parsed[0]->ExtractAllPQSeeds();
    // Same seed used for all 3 keys → should be deduplicated to 1 entry.
    BOOST_CHECK_EQUAL(all_seeds.size(), 1U);
    BOOST_CHECK(all_seeds[0].second == seed);
}

JSONRPCRequest WalletRpc(WalletContext& context, UniValue params = UniValue(UniValue::VARR))
{
    JSONRPCRequest req;
    req.context = &context;
    req.m_wallet_restriction = "";
    req.params = std::move(params);
    return req;
}

UniValue CallWalletCommand(const std::string& name, const JSONRPCRequest& req)
{
    for (const CRPCCommand& cmd : GetWalletRPCCommands()) {
        if (cmd.name == name) {
            UniValue result;
            BOOST_REQUIRE(cmd.actor(req, result, /*last_handler=*/true));
            return result;
        }
    }
    BOOST_FAIL("wallet RPC " + name + " is not registered");
    return UniValue::VNULL;
}

// A backupwalletbundle that fails part way removes the directory it created,
// so the same destination can be used again.
BOOST_AUTO_TEST_CASE(failed_bundle_backup_leaves_no_directory)
{
    const std::shared_ptr<CWallet> wallet = CreateP2MRDescriptorWallet(*this);
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);
    const fs::path bundle_dir = m_args.GetDataDirBase() / "failed_bundle";
    UniValue params(UniValue::VARR);
    params.push_back(fs::PathToString(bundle_dir));
    for (int attempt = 0; attempt < 2; ++attempt) {
        bool threw{false};
        try {
            CallWalletCommand("backupwalletbundle", WalletRpc(context, params));
        } catch (const UniValue& e) {
            threw = true;
            BOOST_TEST_MESSAGE("backupwalletbundle failed: " << e.write());
            BOOST_CHECK(e["message"].get_str().find("already exists") == std::string::npos);
        }
        BOOST_REQUIRE_MESSAGE(threw, "backupwalletbundle was expected to fail for this wallet");
        BOOST_CHECK(!fs::exists(bundle_dir));
    }
    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(gethdkeys_and_createwalletdescriptor_p2mr)
{
    const std::shared_ptr<CWallet> wallet = CreateP2MRDescriptorWallet(*this, /*include_internal=*/false);
    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    const UniValue keys = gethdkeys().HandleRequest(WalletRpc(context));
    BOOST_REQUIRE(keys.isArray());
    BOOST_REQUIRE_MESSAGE(keys.size() >= 1, "fresh P2MR wallet gethdkeys must not be empty");
    BOOST_CHECK(keys[0].exists("fingerprint"));
    BOOST_CHECK(keys[0].exists("pq_seed_id"));
    BOOST_CHECK(!keys[0].exists("xpub"));
    BOOST_CHECK_EQUAL(keys[0]["fingerprint"].get_str().size(), 8U);
    BOOST_CHECK_EQUAL(keys[0]["pq_seed_id"].get_str(), "pqhd/" + keys[0]["fingerprint"].get_str());
    BOOST_CHECK(keys[0]["has_private"].get_bool());
    BOOST_REQUIRE(keys[0]["descriptors"].isArray());
    BOOST_CHECK_GE(keys[0]["descriptors"].size(), 1U);

    UniValue params(UniValue::VARR);
    params.push_back("p2mr");
    UniValue options(UniValue::VOBJ);
    options.pushKV("internal", true);
    options.pushKV("hdkey", keys[0]["pq_seed_id"].get_str());
    params.push_back(options);

    const UniValue created = CallWalletCommand("createwalletdescriptor", WalletRpc(context, params));
    BOOST_REQUIRE(created.exists("descs"));
    BOOST_REQUIRE(created["descs"].isArray());
    BOOST_REQUIRE_EQUAL(created["descs"].size(), 1U);
    BOOST_CHECK(created["descs"][0].get_str().find("pqhd(") != std::string::npos);
    BOOST_CHECK(created["descs"][0].get_str().find("pqhd([") != std::string::npos);
    {
        LOCK(wallet->cs_wallet);
        BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::P2MR, /*internal=*/true) != nullptr);
    }

    bool already_exists{false};
    try {
        UniValue again_params(UniValue::VARR);
        again_params.push_back("p2mr");
        UniValue again_opts(UniValue::VOBJ);
        again_opts.pushKV("hdkey", keys[0]["fingerprint"].get_str());
        again_params.push_back(again_opts);
        CallWalletCommand("createwalletdescriptor", WalletRpc(context, again_params));
    } catch (const UniValue& err) {
        already_exists = err.write().find("Descriptor already exists") != std::string::npos;
    }
    BOOST_CHECK_MESSAGE(already_exists, "createwalletdescriptor must accept the gethdkeys fingerprint after the descriptor exists");

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(importdescriptors_rejects_wpkh_on_enforcing_chain)
{
    BOOST_REQUIRE(Params().GetConsensus().fEnforceP2MROnlyOutputs);

    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);

        const auto expect_pq_reject = [&](const std::string& desc) {
            UniValue data(UniValue::VOBJ);
            data.pushKV("desc", AddChecksum(desc));
            const UniValue result = ProcessDescriptorImport(*wallet, data, /*timestamp=*/1);
            BOOST_CHECK_MESSAGE(!result["success"].get_bool(), "expected fail-closed import for " + desc);
            BOOST_REQUIRE(result.exists("error"));
            const std::string message = result["error"]["message"].get_str();
            BOOST_CHECK_MESSAGE(message.find("BTX PQ policy") != std::string::npos, message);
            BOOST_CHECK_MESSAGE(message.find("P2MR") != std::string::npos, message);
            BOOST_CHECK(!result.exists("warnings"));
        };

        expect_pq_reject("wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)");
        expect_pq_reject("pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)");
        expect_pq_reject("sh(wpkh(03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556))");
        expect_pq_reject("pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)");
        expect_pq_reject("tr(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)");

        BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false) == nullptr);
        BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/false) == nullptr);
        BOOST_CHECK(wallet->GetScriptPubKeyMan(OutputType::BECH32M, /*internal=*/false) == nullptr);

        UniValue p2mr_addr(UniValue::VOBJ);
        p2mr_addr.pushKV("desc", AddChecksum("addr(" + EncodeDestination(WitnessV2P2MR{uint256{1}}) + ")"));
        const UniValue p2mr_result = ProcessDescriptorImport(*wallet, p2mr_addr, /*timestamp=*/1);
        BOOST_CHECK(p2mr_result["success"].get_bool());
    }

    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    AddWallet(context, wallet);

    UniValue import_req(UniValue::VOBJ);
    import_req.pushKV("scriptPubKey", "76a914011111111111111111111111111111111111111188ac");
    import_req.pushKV("timestamp", "now");
    UniValue requests(UniValue::VARR);
    requests.push_back(import_req);
    UniValue params(UniValue::VARR);
    params.push_back(requests);

    bool importmulti_rejected{false};
    try {
        CallWalletCommand("importmulti", WalletRpc(context, params));
    } catch (const UniValue& err) {
        const std::string message = err["message"].get_str();
        importmulti_rejected = message.find("BTX PQ policy") != std::string::npos &&
                               message.find("importmulti is disabled") != std::string::npos;
    }
    BOOST_CHECK(importmulti_rejected);

    RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt);
}

BOOST_AUTO_TEST_CASE(importdescriptors_refuses_pq_seed_when_private_keys_disabled)
{
    // A wallet with private keys disabled must not take a PQ seed, neither
    // from pqhd(<seed>) nor from pq_master_seeds for a fingerprint descriptor.
    const auto embedded_seed = MakePQSeed(0x61);
    const auto injected_seed = MakePQSeed(0x62);
    const WalletDescriptor embedded = MakeRangedDescriptor(embedded_seed, /*internal=*/false);
    const WalletDescriptor by_fingerprint = MakeRangedDescriptor(injected_seed, /*internal=*/false);
    std::string embedded_desc;
    BOOST_REQUIRE(embedded.descriptor->ToPrivateString(DUMMY_SIGNING_PROVIDER, embedded_desc));
    BOOST_REQUIRE(embedded_desc.find(HexStr(embedded_seed)) != std::string::npos);
    const std::string fingerprint_desc = by_fingerprint.descriptor->ToString();
    BOOST_REQUIRE(fingerprint_desc.find(HexStr(injected_seed)) == std::string::npos);

    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    wallet->m_keypool_size = P2MR_TEST_RANGE_END;

    const auto expect_refused = [&](const std::string& desc,
                                    const std::vector<std::array<unsigned char, 32>>& pq_master_seeds,
                                    const uint256& desc_id) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet) {
        UniValue data(UniValue::VOBJ);
        data.pushKV("desc", desc);
        data.pushKV("range", P2MR_TEST_RANGE_END - 1);
        const UniValue result = ProcessDescriptorImport(*wallet, data, /*timestamp=*/1, /*master_keys=*/{}, pq_master_seeds);
        BOOST_CHECK(!result["success"].get_bool());
        BOOST_CHECK_EQUAL(result["error"]["message"].getValStr(), "Cannot import private keys to a wallet with private keys disabled");
        BOOST_CHECK(wallet->GetAllScriptPubKeyMans().empty());

        WalletBatch batch(wallet->GetDatabase());
        std::vector<unsigned char> seed;
        std::vector<std::pair<std::array<unsigned char, 4>, std::vector<unsigned char>>> seed_map;
        BOOST_CHECK(!batch.ReadPQDescriptorSeed(desc_id, seed));
        BOOST_CHECK(!batch.ReadPQDescriptorSeedMap(desc_id, seed_map));
    };

    expect_refused(embedded_desc, /*pq_master_seeds=*/{}, embedded.id);
    expect_refused(fingerprint_desc, /*pq_master_seeds=*/{injected_seed}, by_fingerprint.id);

    // A fixed public key carries no seed and still imports.
    const size_t spkm_count{wallet->GetAllScriptPubKeyMans().size()};
    UniValue public_data(UniValue::VOBJ);
    public_data.pushKV("desc", AddChecksum("mr(" + HexStr(MakePattern(MLDSA44_PUBKEY_SIZE, 0x63)) + ")"));
    const UniValue public_result = ProcessDescriptorImport(*wallet, public_data, /*timestamp=*/1);
    BOOST_CHECK(public_result["success"].get_bool());
    BOOST_CHECK_EQUAL(wallet->GetAllScriptPubKeyMans().size(), spkm_count + 1);
}

BOOST_AUTO_TEST_CASE(shielded_relay_vsize_and_required_fee_include_transparent_sigops)
{
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet->cs_wallet);

    CPQKey k1, k2;
    k1.MakeNewKey(PQAlgorithm::SLH_DSA_128S);
    k2.MakeNewKey(PQAlgorithm::SLH_DSA_128S);
    const std::vector<unsigned char> leaf = BuildP2MRMultisigScript(
        2, {{PQAlgorithm::SLH_DSA_128S, k1.GetPubKey()}, {PQAlgorithm::SLH_DSA_128S, k2.GetPubKey()}});
    const uint256 leaf_hash = ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf);
    const CScript ext_spk = GetScriptForDestination(WitnessV2P2MR{leaf_hash});

    CMutableTransaction fund_mtx;
    fund_mtx.vout.emplace_back(10 * COIN, ext_spk);
    const CTransactionRef fund_tx = MakeTransactionRef(fund_mtx);
    BOOST_REQUIRE(wallet->AddToWallet(fund_tx, TxStateInactive{}));

    auto fixture = test::shielded::BuildV2RebalanceFixture();
    fixture.tx.vin = {CTxIn{COutPoint{fund_tx->GetHash(), 0}}};
    fixture.tx.vout = {CTxOut{9 * COIN, GetScriptForDestination(WitnessV2P2MR(uint256::ONE))}};

    FlatSigningProvider provider;
    provider.pq_keys.emplace(k1.GetPubKey(), k1);
    provider.pq_keys.emplace(k2.GetPubKey(), k2);
    P2MRSpendData sd;
    sd.scripts[leaf].insert({P2MR_LEAF_VERSION});
    provider.p2mr_spends.emplace(WitnessV2P2MR{leaf_hash}, std::move(sd));
    {
        PrecomputedTransactionData txdata;
        txdata.Init(fixture.tx, {fund_tx->vout.at(0)}, /*force=*/true);
        MutableTransactionSignatureCreator creator(fixture.tx, 0, fund_tx->vout.at(0).nValue, &txdata, SIGHASH_DEFAULT);
        SignatureData sigdata;
        BOOST_REQUIRE(ProduceSignature(provider, creator, ext_spk, sigdata));
        UpdateInput(fixture.tx.vin[0], sigdata);
    }

    const CTransactionRef tx = MakeTransactionRef(fixture.tx);
    const int64_t sigops = CountWitnessSigOps(tx->vin[0].scriptSig, ext_spk, &tx->vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS);
    BOOST_REQUIRE_GE(sigops, 5000);

    const int64_t raw_vsize = GetShieldedRelayVirtualSize(*tx);
    const int64_t wallet_vsize = wallet->GetShieldedRelayVirtualSizeWithSigOps(*tx);
    const int64_t expected_vsize = std::max<int64_t>(
        raw_vsize,
        GetVirtualTransactionSize(GetTransactionWeight(*tx), sigops, wallet->chain().bytesPerSigOp()));
    BOOST_CHECK_EQUAL(wallet_vsize, expected_vsize);
    BOOST_CHECK_GT(wallet_vsize, raw_vsize);

    const CFeeRate floor_rate = wallet->chain().relayMinFee();
    const CAmount sigop_req_fee = floor_rate.GetFee(wallet_vsize) + MIN_SHIELDED_RELAY_FEE_PREMIUM;
    const CAmount raw_req_fee = floor_rate.GetFee(raw_vsize) + MIN_SHIELDED_RELAY_FEE_PREMIUM;
    BOOST_CHECK_GT(sigop_req_fee, raw_req_fee);
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace wallet
