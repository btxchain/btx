// Copyright (c) 2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <node/types.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <pqkey.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/pqm.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <util/rbf.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/feebumper.h>
#include <wallet/spend.h>
#include <wallet/context.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>

#include <boost/test/unit_test.hpp>

#include <array>

namespace wallet {
namespace feebumper {
BOOST_FIXTURE_TEST_SUITE(feebumper_tests, WalletTestingSetup)

static void CheckMaxWeightComputation(const std::string& script_str, const std::vector<std::string>& witness_str_stack, const std::string& prevout_script_str, int64_t expected_max_weight)
{
    std::vector script_data(ParseHex(script_str));
    CScript script(script_data.begin(), script_data.end());
    CTxIn input(Txid{}, 0, script);

    for (const auto& s : witness_str_stack) {
        input.scriptWitness.stack.push_back(ParseHex(s));
    }

    std::vector prevout_script_data(ParseHex(prevout_script_str));
    CScript prevout_script(prevout_script_data.begin(), prevout_script_data.end());

    int64_t weight = GetTransactionInputWeight(input);
    SignatureWeights weights;
    SignatureWeightChecker size_checker(weights, DUMMY_CHECKER);
    bool script_ok = VerifyScript(input.scriptSig, prevout_script, &input.scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, size_checker);
    BOOST_CHECK(script_ok);
    weight += weights.GetWeightDiffToMax();
    BOOST_CHECK_EQUAL(weight, expected_max_weight);
}

BOOST_AUTO_TEST_CASE(external_max_weight_test)
{
    const int64_t p2pkh_expected = WITNESS_SCALE_FACTOR == 1 ? 149 : 593;
    const int64_t p2sh_p2wpkh_expected = WITNESS_SCALE_FACTOR == 1 ? 172 : 364;
    const int64_t p2wpkh_expected = WITNESS_SCALE_FACTOR == 1 ? 149 : 272;
    const int64_t p2wsh_expected = WITNESS_SCALE_FACTOR == 1 ? 195 : 318;

    // P2PKH
    CheckMaxWeightComputation("453042021f03c8957c5ce12940ee6e3333ecc3f633d9a1ac53a55b3ce0351c617fa96abe021f0dccdcce3ef45a63998be9ec748b561baf077b8e862941d0cd5ec08f5afe68012102fccfeb395f0ecd3a77e7bc31c3bc61dc987418b18e395d441057b42ca043f22c", {}, "76a914f60dcfd3392b28adc7662669603641f578eed72d88ac", p2pkh_expected);
    // P2SH-P2WPKH
    CheckMaxWeightComputation("160014001dca1b22c599b5a56a87c78417ad2ff39552f1", {"3042021f5443c58eaf45f3e5ef46f8516f966b334a7d497cedda4edb2b9fad57c90c3b021f63a77cb56cde848e2e2dd20b487eec2f53101f634193786083f60b4d23a82301", "026cfe86116f161057deb240201d6b82ebd4f161e0200d63dc9aca65a1d6b38bb7"}, "a9147c8ab5ad7708b97ccb6b483d57aba48ee85214df87", p2sh_p2wpkh_expected);
    // P2WPKH
    CheckMaxWeightComputation("", {"3042021f0f8906f0394979d5b737134773e5b88bf036c7d63542301d600ab677ba5a59021f0e9fe07e62c113045fa1c1532e2914720e8854d189c4f5b8c88f57956b704401", "0359edba11ed1a0568094a6296a16c4d5ee4c8cfe2f5e2e6826871b5ecf8188f79"}, "00149961a78658030cc824af4c54fbf5294bec0cabdd", p2wpkh_expected);
    // P2WSH HTLC
    CheckMaxWeightComputation("", {"3042021f5c4c29e6b686aae5b6d0751e90208592ea96d26bc81d78b0d3871a94a21fa8021f74dc2f971e438ccece8699c8fd15704c41df219ab37b63264f2147d15c34d801", "01", "6321024cf55e52ec8af7866617dc4e7ff8433758e98799906d80e066c6f32033f685f967029000b275210214827893e2dcbe4ad6c20bd743288edad21100404eb7f52ccd6062fd0e7808f268ac"}, "002089e84892873c679b1129edea246e484fd914c2601f776d4f2f4a001eb8059703", p2wsh_expected);
}

BOOST_FIXTURE_TEST_CASE(psbtbumpfee_counts_external_p2mr_witness_sigops, TestChain100Setup)
{
    CPQKey slh_key;
    slh_key.MakeNewKey(PQAlgorithm::SLH_DSA_128S);
    const std::vector<unsigned char> leaf = BuildP2MRScript(PQAlgorithm::SLH_DSA_128S, slh_key.GetPubKey());
    const uint256 leaf_hash = ComputeP2MRLeafHash(P2MR_LEAF_VERSION, leaf);
    const CScript ext_spk = GetScriptForDestination(WitnessV2P2MR{leaf_hash});

    // Fund the external SLH-DSA P2MR output using coinbase 0 and confirm it in a block.
    CMutableTransaction fund_mtx;
    fund_mtx.vin.emplace_back(m_coinbase_txns.at(0)->GetHash(), 0);
    const CAmount ext_value = 10 * COIN;
    fund_mtx.vout.emplace_back(ext_value, ext_spk);
    fund_mtx.vout.emplace_back(m_coinbase_txns.at(0)->vout.at(0).nValue - ext_value - 2000,
                               GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    {
        FillableSigningProvider fund_provider;
        BOOST_REQUIRE(fund_provider.AddKey(coinbaseKey));
        MutableTransactionSignatureCreator creator(fund_mtx, 0, m_coinbase_txns.at(0)->vout.at(0).nValue, SIGHASH_ALL);
        SignatureData sigdata;
        BOOST_REQUIRE(ProduceSignature(fund_provider, creator, m_coinbase_txns.at(0)->vout.at(0).scriptPubKey, sigdata));
        UpdateInput(fund_mtx.vin[0], sigdata);
    }
    const CTransactionRef fund_tx = MakeTransactionRef(fund_mtx);
    CreateAndProcessBlock({fund_mtx}, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));

    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    const CTxDestination change_dest = *Assert(wallet->GetNewChangeDestination(OutputType::P2MR));

    // Build an unconfirmed collaborative tx: external SLH-DSA P2MR input + wallet coinbase 1 -> wallet change.
    // The SLH-DSA leaf charges 500 witness sigops = 10,000 vbytes under default -bytespersigop=20,
    // well above its ~1,980-vbyte serialized weight. Pay 120,000 sats (~12 sat/vB).
    const CAmount orig_fee_target = 120'000;
    const COutPoint wallet_prevout{m_coinbase_txns.at(1)->GetHash(), 0};
    const CAmount wallet_in_value = m_coinbase_txns.at(1)->vout.at(0).nValue;

    CMutableTransaction orig_mtx;
    orig_mtx.vin.emplace_back(COutPoint{fund_tx->GetHash(), 0}, CScript{}, MAX_BIP125_RBF_SEQUENCE);
    orig_mtx.vin.emplace_back(wallet_prevout, CScript{}, MAX_BIP125_RBF_SEQUENCE);
    orig_mtx.vout.emplace_back(ext_value + wallet_in_value - orig_fee_target, GetScriptForDestination(change_dest));

    FlatSigningProvider ext_provider;
    ext_provider.pq_keys.emplace(slh_key.GetPubKey(), slh_key);
    P2MRSpendData sd;
    sd.scripts[leaf].insert({P2MR_LEAF_VERSION});
    ext_provider.p2mr_spends.emplace(WitnessV2P2MR{leaf_hash}, std::move(sd));
    {
        PrecomputedTransactionData txdata;
        txdata.Init(orig_mtx, {fund_tx->vout.at(0), m_coinbase_txns.at(1)->vout.at(0)}, /*force=*/true);
        MutableTransactionSignatureCreator creator(orig_mtx, 0, ext_value, &txdata, SIGHASH_DEFAULT);
        SignatureData sigdata;
        BOOST_REQUIRE(ProduceSignature(ext_provider, creator, ext_spk, sigdata));
        UpdateInput(orig_mtx.vin[0], sigdata);
    }
    {
        LOCK(wallet->cs_wallet);
        std::map<COutPoint, Coin> coins;
        coins[COutPoint{fund_tx->GetHash(), 0}] = Coin{fund_tx->vout.at(0), 1, false};
        coins[wallet_prevout] = Coin{m_coinbase_txns.at(1)->vout.at(0), 1, true};
        std::map<int, bilingual_str> input_errors;
        BOOST_REQUIRE(wallet->SignTransaction(orig_mtx, coins, SIGHASH_ALL, input_errors));
    }

    const CTransactionRef orig_tx = MakeTransactionRef(orig_mtx);
    {
        LOCK(::cs_main);
        const MempoolAcceptResult mem_res = m_node.chainman->ProcessTransaction(orig_tx);
        BOOST_REQUIRE_MESSAGE(mem_res.m_result_type == MempoolAcceptResult::ResultType::VALID, mem_res.m_state.ToString());
    }
    wallet->transactionAddedToMempool(orig_tx);

    const int64_t slh_sigops = static_cast<int64_t>(CountWitnessSigOps(orig_tx->vin[0].scriptSig, ext_spk, &orig_tx->vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS));
    BOOST_REQUIRE_EQUAL(slh_sigops, 500);
    const int64_t bytes_per_sigop = wallet->chain().bytesPerSigOp();
    const int64_t min_sigop_vsize = slh_sigops * bytes_per_sigop;

    LOCK(wallet->cs_wallet);
    // Case 1: psbtbumpfee-style call without fee_rate must raise total fee above old_fee and cover sigop-vsize.
    {
        CCoinControl cc;
        cc.m_signal_bip125_rbf = true;
        std::vector<bilingual_str> errors;
        CAmount old_fee = 0;
        CAmount new_fee = 0;
        CMutableTransaction bumped;
        const auto res = CreateRateBumpTransaction(*wallet, orig_tx->GetHash(), cc, errors, old_fee, new_fee, bumped, /*require_mine=*/false, {});
        BOOST_REQUIRE_MESSAGE(res == Result::OK, (errors.empty() ? std::string("unknown error") : errors[0].original));
        BOOST_CHECK_EQUAL(old_fee, orig_fee_target);
        BOOST_CHECK_MESSAGE(new_fee > old_fee, "bump without fee_rate must exceed old_fee=" << old_fee << ", got new_fee=" << new_fee);
    }

    // Case 2: explicit 15 sat/vB (> ~12 sat/vB original) must succeed and size external SLH-DSA input at >= 10,000 vbytes.
    {
        CCoinControl cc;
        cc.m_signal_bip125_rbf = true;
        cc.m_feerate = CFeeRate(15'000);
        cc.fOverrideFeeRate = true;
        std::vector<bilingual_str> errors;
        CAmount old_fee = 0;
        CAmount new_fee = 0;
        CMutableTransaction bumped;
        const auto res = CreateRateBumpTransaction(*wallet, orig_tx->GetHash(), cc, errors, old_fee, new_fee, bumped, /*require_mine=*/false, {});
        BOOST_REQUIRE_MESSAGE(res == Result::OK, (errors.empty() ? std::string("unknown error") : errors[0].original));
        BOOST_CHECK_GE(new_fee, CFeeRate(15'000).GetFee(min_sigop_vsize));
    }
}

BOOST_FIXTURE_TEST_CASE(wallet_interface_bump_keeps_slhdsa_leaf, TestChain100Setup)
{
    std::array<unsigned char, 32> seed{};
    seed.fill(0x3c);
    auto wallet = std::make_shared<CWallet>(m_node.chain.get(), "", CreateMockableWalletDatabase());
    {
        LOCK2(wallet->cs_wallet, ::cs_main);
        wallet->SetLastBlockProcessed(WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height()),
                                      WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()));
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        wallet->m_default_address_type = OutputType::P2MR;
        wallet->m_keypool_size = 2;
    }
    {
        LOCK(wallet->cs_wallet);
        for (const bool internal : {false, true}) {
            WalletDescriptor desc = GeneratePQWalletDescriptor(seed, internal);
            ScriptPubKeyMan* spkm = wallet->AddWalletDescriptor(desc, FlatSigningProvider{}, "", internal);
            BOOST_REQUIRE(spkm);
            wallet->AddActiveScriptPubKeyMan(spkm->GetID(), OutputType::P2MR, internal);
        }
    }

    const CTxDestination wallet_dest = *Assert(wallet->GetNewDestination(OutputType::P2MR, ""));
    const CTxDestination pay_dest = *Assert(wallet->GetNewChangeDestination(OutputType::P2MR));
    CMutableTransaction fund_mtx;
    fund_mtx.vin.emplace_back(m_coinbase_txns.at(0)->GetHash(), 0);
    const CAmount fund_value = m_coinbase_txns.at(0)->vout.at(0).nValue - 2000;
    fund_mtx.vout.emplace_back(fund_value, GetScriptForDestination(wallet_dest));
    {
        FillableSigningProvider fund_provider;
        BOOST_REQUIRE(fund_provider.AddKey(coinbaseKey));
        MutableTransactionSignatureCreator creator(fund_mtx, 0, m_coinbase_txns.at(0)->vout.at(0).nValue, SIGHASH_ALL);
        SignatureData sigdata;
        BOOST_REQUIRE(ProduceSignature(fund_provider, creator, m_coinbase_txns.at(0)->vout.at(0).scriptPubKey, sigdata));
        UpdateInput(fund_mtx.vin[0], sigdata);
    }
    const CBlock fund_block = CreateAndProcessBlock({fund_mtx}, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    {
        // The rescan stops at the wallet's last processed block.
        const int fund_height = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height());
        WITH_LOCK(wallet->cs_wallet, wallet->SetLastBlockProcessed(fund_height, fund_block.GetHash()));
        WalletRescanReserver reserver(*wallet);
        BOOST_REQUIRE(reserver.reserve());
        const CWallet::ScanResult scan = wallet->ScanForWalletTransactions(
            fund_block.GetHash(), fund_height, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_REQUIRE(scan.status == CWallet::ScanResult::SUCCESS);
    }

    CMutableTransaction orig_mtx;
    orig_mtx.vin.emplace_back(COutPoint{fund_mtx.GetHash(), 0}, CScript{}, MAX_BIP125_RBF_SEQUENCE);
    orig_mtx.vout.emplace_back(fund_value - 120'000, GetScriptForDestination(pay_dest));
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->SignTransaction(orig_mtx, PQAlgorithm::SLH_DSA_128S));
    }
    BOOST_REQUIRE_EQUAL(orig_mtx.vin[0].scriptWitness.stack.size(), 3U);
    const size_t orig_sig_size = orig_mtx.vin[0].scriptWitness.stack[0].size();
    BOOST_CHECK(orig_sig_size == SLHDSA128S_SIGNATURE_SIZE || orig_sig_size == SLHDSA128S_SIGNATURE_SIZE + 1);
    BOOST_CHECK_EQUAL(orig_mtx.vin[0].scriptWitness.stack[1].back(), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));

    const CTransactionRef orig_tx = MakeTransactionRef(orig_mtx);
    {
        LOCK(::cs_main);
        const MempoolAcceptResult mem_res = m_node.chainman->ProcessTransaction(orig_tx);
        BOOST_REQUIRE_MESSAGE(mem_res.m_result_type == MempoolAcceptResult::ResultType::VALID, mem_res.m_state.ToString());
    }
    wallet->transactionAddedToMempool(orig_tx);

    const auto preferred = PreferredPQSigningAlgoForBump(*wallet, orig_tx->GetHash());
    BOOST_REQUIRE(preferred.has_value());
    BOOST_CHECK(*preferred == PQAlgorithm::SLH_DSA_128S);

    CCoinControl cc;
    cc.m_signal_bip125_rbf = true;
    cc.m_feerate = CFeeRate(15'000);
    cc.fOverrideFeeRate = true;
    std::vector<bilingual_str> errors;
    CAmount old_fee = 0;
    CAmount new_fee = 0;
    CMutableTransaction bumped;
    {
        const auto res = CreateRateBumpTransaction(*wallet, orig_tx->GetHash(), cc, errors, old_fee, new_fee, bumped, /*require_mine=*/true, {});
        BOOST_REQUIRE_MESSAGE(res == Result::OK, (errors.empty() ? std::string("unknown error") : errors[0].original));
    }

    WalletContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    const auto iface = interfaces::MakeWallet(context, wallet);

    CMutableTransaction unsigned_bump = bumped;
    BOOST_REQUIRE(iface->signBumpTransaction(orig_tx->GetHash(), bumped));
    BOOST_REQUIRE_EQUAL(bumped.vin[0].scriptWitness.stack.size(), 3U);
    const size_t bump_sig_size = bumped.vin[0].scriptWitness.stack[0].size();
    BOOST_CHECK(bump_sig_size == SLHDSA128S_SIGNATURE_SIZE || bump_sig_size == SLHDSA128S_SIGNATURE_SIZE + 1);
    BOOST_CHECK_EQUAL(bumped.vin[0].scriptWitness.stack[1].back(), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));

    PartiallySignedTransaction psbtx(unsigned_bump);
    bool complete = false;
    BOOST_REQUIRE(!iface->fillBumpPSBT(orig_tx->GetHash(), psbtx, complete));
    BOOST_CHECK(!complete);
    BOOST_REQUIRE(!psbtx.inputs.empty());
    BOOST_CHECK(!psbtx.inputs[0].m_p2mr_leaf_script.empty());
    BOOST_CHECK_EQUAL(psbtx.inputs[0].m_p2mr_leaf_script.back(), static_cast<unsigned char>(OP_CHECKSIG_SLHDSA));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace feebumper
} // namespace wallet
