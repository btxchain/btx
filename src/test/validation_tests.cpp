// Copyright (c) 2014-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <hash.h>
#include <kernel/chainstatemanager_opts.h>
#include <net.h>
#include <signet.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <algorithm>
#include <limits>
#include <string>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(validation_tests, TestingSetup)

static void TestBlockSubsidyHalvings(const Consensus::Params& consensusParams)
{
    const int maxHalvings{64};
    const CAmount nInitialSubsidy{consensusParams.nInitialSubsidy};

    CAmount nPreviousSubsidy = nInitialSubsidy * 2; // for height == 0
    BOOST_CHECK_EQUAL(nPreviousSubsidy, nInitialSubsidy * 2);
    for (int nHalvings = 0; nHalvings < maxHalvings; nHalvings++) {
        int nHeight = nHalvings * consensusParams.nSubsidyHalvingInterval;
        CAmount nSubsidy = GetBlockSubsidy(nHeight, consensusParams);
        BOOST_CHECK(nSubsidy <= nInitialSubsidy);
        BOOST_CHECK_EQUAL(nSubsidy, nPreviousSubsidy / 2);
        nPreviousSubsidy = nSubsidy;
    }
    BOOST_CHECK_EQUAL(GetBlockSubsidy(maxHalvings * consensusParams.nSubsidyHalvingInterval, consensusParams), 0);
}

static void TestBlockSubsidyHalvings(int nSubsidyHalvingInterval)
{
    Consensus::Params consensusParams;
    consensusParams.nSubsidyHalvingInterval = nSubsidyHalvingInterval;
    TestBlockSubsidyHalvings(consensusParams);
}

BOOST_AUTO_TEST_CASE(checkpoint_sanity)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto& checkpoints = chainParams->Checkpoints();
    const auto& checkpoint_map = checkpoints.mapCheckpoints;
    BOOST_REQUIRE(!checkpoint_map.empty());

    for (const auto& [height, hash] : checkpoint_map) {
        BOOST_CHECK(checkpoints.CheckBlock(height, hash));

        uint256 wrong_hash{1};
        if (wrong_hash == hash) wrong_hash = uint256{2};
        BOOST_CHECK(!checkpoints.CheckBlock(height, wrong_hash));

        int non_checkpoint_height{height + 1};
        while (checkpoint_map.count(non_checkpoint_height) != 0) ++non_checkpoint_height;
        BOOST_CHECK(checkpoints.CheckBlock(non_checkpoint_height, wrong_hash));
    }
}

BOOST_AUTO_TEST_CASE(checkpoint_height_empty_defaults_to_zero)
{
    CCheckpointData checkpoints;
    BOOST_CHECK_EQUAL(checkpoints.GetHeight(), 0);
}

BOOST_AUTO_TEST_CASE(block_subsidy_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    TestBlockSubsidyHalvings(chainParams->GetConsensus()); // As in main
    TestBlockSubsidyHalvings(150); // As in regtest
    TestBlockSubsidyHalvings(1000); // Just another interval
}

BOOST_AUTO_TEST_CASE(subsidy_limit_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto& consensus{chainParams->GetConsensus()};

    // Sum block subsidies over each halving interval. Total supply is slightly less than
    // nMaxMoney due to integer rounding during halvings.
    CAmount nSum{0};
    for (int halving = 0; halving < 64; ++halving) {
        nSum += (consensus.nInitialSubsidy >> halving) * consensus.nSubsidyHalvingInterval;
        BOOST_CHECK(MoneyRange(nSum));
    }
    BOOST_CHECK(nSum <= consensus.nMaxMoney);
    BOOST_CHECK_EQUAL(nSum, CAmount{2099999993175000});
}

BOOST_AUTO_TEST_CASE(mldsa_mempool_policy_window)
{
    Consensus::Params consensus_params;
    consensus_params.nMLDSADisableHeight = 2000;

    BOOST_CHECK(!IsMLDSADisallowedForMempool(consensus_params, 1039));
    BOOST_CHECK(IsMLDSADisallowedForMempool(consensus_params, 1040));
    BOOST_CHECK(IsMLDSADisallowedForMempool(consensus_params, 2000));
    BOOST_CHECK(IsMLDSADisallowedForMempool(consensus_params, 5000));
}

BOOST_AUTO_TEST_CASE(mldsa_mempool_policy_disabled_without_cutover_height)
{
    Consensus::Params consensus_params;
    consensus_params.nMLDSADisableHeight = std::numeric_limits<int32_t>::max();

    BOOST_CHECK(!IsMLDSADisallowedForMempool(consensus_params, 0));
    BOOST_CHECK(!IsMLDSADisallowedForMempool(consensus_params, std::numeric_limits<int>::max()));
}

BOOST_AUTO_TEST_CASE(mldsa_mempool_recheck_gate)
{
    Consensus::Params consensus_params;
    consensus_params.nMLDSADisableHeight = 2000;

    // The window opens at next-block height 1040; only that step is a crossing.
    BOOST_CHECK(CrossesMLDSAMempoolHeightGate(consensus_params, 1039, 1040));
    BOOST_CHECK(!CrossesMLDSAMempoolHeightGate(consensus_params, 1038, 1039));
    BOOST_CHECK(!CrossesMLDSAMempoolHeightGate(consensus_params, 1040, 1041));
    BOOST_CHECK(!CrossesMLDSAMempoolHeightGate(consensus_params, 1999, 2000));

    // A disable height closer than the window to genesis disallows from height 0: nothing to cross.
    consensus_params.nMLDSADisableHeight = 500;
    BOOST_CHECK(!CrossesMLDSAMempoolHeightGate(consensus_params, 0, 1));

    consensus_params.nMLDSADisableHeight = std::numeric_limits<int32_t>::max();
    BOOST_CHECK(!CrossesMLDSAMempoolHeightGate(consensus_params, 1039, 1040));
    BOOST_CHECK(!CrossesMLDSAMempoolHeightGate(consensus_params, std::numeric_limits<int>::max() - 1, std::numeric_limits<int>::max()));
}

BOOST_AUTO_TEST_CASE(regtest_mldsa_disable_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-mldsadisableheight", "321");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nMLDSADisableHeight, 321);
}

BOOST_AUTO_TEST_CASE(regtest_mldsa_disable_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-mldsadisableheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_tx_binding_activation_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedtxbindingactivationheight", "132");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedTxBindingActivationHeight, 132);
    BOOST_CHECK(!params->GetConsensus().IsShieldedTxBindingActive(131));
    BOOST_CHECK(params->GetConsensus().IsShieldedTxBindingActive(132));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_tx_binding_activation_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedtxbindingactivationheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_bridge_tag_activation_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedbridgetagactivationheight", "132");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedBridgeTagActivationHeight, 132);
    BOOST_CHECK(!params->GetConsensus().IsShieldedBridgeTagUpgradeActive(131));
    BOOST_CHECK(params->GetConsensus().IsShieldedBridgeTagUpgradeActive(132));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_bridge_tag_activation_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedbridgetagactivationheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_smile_rice_codec_disable_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedsmilericecodecdisableheight", "132");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedSmileRiceCodecDisableHeight, 132);
    BOOST_CHECK(!params->GetConsensus().IsShieldedSmileRiceCodecDisabled(131));
    BOOST_CHECK(params->GetConsensus().IsShieldedSmileRiceCodecDisabled(132));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_smile_rice_codec_disable_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedsmilericecodecdisableheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_matrict_disable_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedmatrictdisableheight", "132");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedMatRiCTDisableHeight, 132);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_matrict_disable_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedmatrictdisableheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_pool_disable_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedpooldisableheight", "201");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedPoolDisableHeight, 201);
    BOOST_CHECK(!params->GetConsensus().IsShieldedPoolDisabled(200));
    BOOST_CHECK(params->GetConsensus().IsShieldedPoolDisabled(201));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_pool_disable_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedpooldisableheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(mainnet_shielded_pool_disable_height_is_199300)
{
    ArgsManager args;
    const auto params = CreateChainParams(args, ChainType::MAIN);
    BOOST_REQUIRE(params);
    const auto& consensus = params->GetConsensus();
    BOOST_CHECK_EQUAL(consensus.nShieldedPoolDisableHeight, 199'300);
    BOOST_CHECK(!consensus.IsShieldedPoolDisabled(199'299));
    BOOST_CHECK(consensus.IsShieldedPoolDisabled(199'300));
    BOOST_CHECK(consensus.IsShieldedPoolDisabled(199'301));
}

BOOST_AUTO_TEST_CASE(closed_shielded_snapshot_pin_matches_mainnet_assumeutxo)
{
    ArgsManager args;
    const auto params = CreateChainParams(args, ChainType::MAIN);
    BOOST_REQUIRE(params);
    // 0.34.5 withdrew the 199300 assumeutxo entry. 201500 carries the same
    // closed-pool shielded commitment as 191266 (94343b76…).
    const auto au = params->AssumeutxoForHeight(201'500);
    BOOST_REQUIRE(au.has_value());
    BOOST_CHECK_EQUAL(
        au->shielded_state_commitment.GetHex(),
        "94343b766b39c0ea2d92d83323f77b5ccc5e775d99b34b01f5fa6400f2354541");
    BOOST_REQUIRE(params->AssumeutxoForHeight(191'266));
    BOOST_CHECK_EQUAL(
        params->AssumeutxoForHeight(191'266)->shielded_state_commitment.GetHex(),
        au->shielded_state_commitment.GetHex());
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedPoolDisableHeight, 199'300);
    BOOST_REQUIRE(params->AssumeutxoForHeight(191'266));
    BOOST_CHECK(!params->AssumeutxoForHeight(199'299));
    BOOST_CHECK(!params->AssumeutxoForHeight(199'300));
}

BOOST_AUTO_TEST_CASE(non_mainnet_shielded_pool_disable_height_is_unset)
{
    ArgsManager args;
    for (const auto chain : {ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET,
                             ChainType::REGTEST, ChainType::SHIELDEDV2DEV}) {
        const auto params = CreateChainParams(args, chain);
        BOOST_REQUIRE(params);
        const auto& consensus = params->GetConsensus();
        BOOST_CHECK_EQUAL(consensus.nShieldedPoolDisableHeight, std::numeric_limits<int32_t>::max());
        BOOST_CHECK(!consensus.IsShieldedPoolDisabled(199'300));
        BOOST_CHECK(!consensus.IsShieldedPoolDisabled(std::numeric_limits<int32_t>::max()));
    }
}

BOOST_AUTO_TEST_CASE(regtest_shielded_spend_path_recovery_activation_height_default)
{
    ArgsManager args;

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedSpendPathRecoveryActivationHeight, 0);
    BOOST_CHECK(params->GetConsensus().IsShieldedSpendPathRecoveryActive(0));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_spend_path_recovery_activation_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedspendpathrecoveryactivationheight", "245");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedSpendPathRecoveryActivationHeight, 245);
    BOOST_CHECK(!params->GetConsensus().IsShieldedSpendPathRecoveryActive(244));
    BOOST_CHECK(params->GetConsensus().IsShieldedSpendPathRecoveryActive(245));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_spend_path_recovery_activation_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedspendpathrecoveryactivationheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_c002_activation_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedc002activationheight", "110");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedC002ActivationHeight, 110);
    BOOST_CHECK(!params->GetConsensus().IsShieldedC002Active(109));
    BOOST_CHECK(params->GetConsensus().IsShieldedC002Active(110));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_c002_activation_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedc002activationheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_v2_send_zero_output_exit_activation_height_default)
{
    ArgsManager args;

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedV2SendZeroOutputExitActivationHeight,
                      std::numeric_limits<int32_t>::max());
    BOOST_CHECK(!params->GetConsensus().IsShieldedV2SendZeroOutputExitActive(0));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_v2_send_zero_output_exit_activation_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedv2sendzerooutputexitactivationheight", "142");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedV2SendZeroOutputExitActivationHeight, 142);
    BOOST_CHECK(!params->GetConsensus().IsShieldedV2SendZeroOutputExitActive(141));
    BOOST_CHECK(params->GetConsensus().IsShieldedV2SendZeroOutputExitActive(142));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_v2_send_zero_output_exit_activation_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedv2sendzerooutputexitactivationheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(slh_dsa_fips205_mempool_policy_uses_next_block_height)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedc002activationheight", "110");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    const auto& consensus = params->GetConsensus();
    BOOST_CHECK(!IsSLHDSAFips205RequiredForMempool(consensus, 109));
    BOOST_CHECK(IsSLHDSAFips205RequiredForMempool(consensus, 110));
    BOOST_CHECK(IsSLHDSAFips205RequiredForMempool(consensus, 111));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_pq128_upgrade_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedpq128upgradeheight", "612");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedPQ128UpgradeHeight, 612);
    BOOST_CHECK(!params->GetConsensus().IsShieldedPQ128UpgradeActive(611));
    BOOST_CHECK(params->GetConsensus().IsShieldedPQ128UpgradeActive(612));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_pq128_upgrade_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedpq128upgradeheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_pool_credit_disable_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedpoolcreditdisableheight", "123");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedPoolCreditDisableHeight, 123);
    BOOST_CHECK(!params->GetConsensus().IsShieldedPoolCreditDisabled(122));
    BOOST_CHECK(params->GetConsensus().IsShieldedPoolCreditDisabled(123));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_pool_credit_disable_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedpoolcreditdisableheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_sunset_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedsunsetheight", "126");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedSunsetHeight, 126);
    BOOST_CHECK(!params->GetConsensus().IsShieldedSunsetActive(125));
    BOOST_CHECK(params->GetConsensus().IsShieldedSunsetActive(126));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_direct_send_public_flow_disable_height_override)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldeddirectsendpublicflowdisableheight", "128");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    BOOST_CHECK_EQUAL(params->GetConsensus().nShieldedDirectSendPublicFlowDisableHeight, 128);
    BOOST_CHECK(!params->GetConsensus().IsShieldedDirectSendPublicFlowDisabled(127));
    BOOST_CHECK(params->GetConsensus().IsShieldedDirectSendPublicFlowDisabled(128));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_direct_send_public_flow_disable_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldeddirectsendpublicflowdisableheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(regtest_shielded_height_128000_upgrade_gate_overrides)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedpoolcreditdisableheight", "128000");
    args.ForceSetArg("-regtestshieldedsunsetheight", "128000");
    args.ForceSetArg("-regtestshieldeddirectsendpublicflowdisableheight", "128000");
    args.ForceSetArg("-regtestshieldedrecoveryexitactivationheight", "128000");

    const auto params = CreateChainParams(args, ChainType::REGTEST);
    BOOST_REQUIRE(params);
    const auto& consensus = params->GetConsensus();
    BOOST_CHECK_EQUAL(consensus.nShieldedPoolCreditDisableHeight, 128'000);
    BOOST_CHECK_EQUAL(consensus.nShieldedSunsetHeight, 128'000);
    BOOST_CHECK_EQUAL(consensus.nShieldedDirectSendPublicFlowDisableHeight, 128'000);
    BOOST_CHECK_EQUAL(consensus.nShieldedRecoveryExitActivationHeight, 128'000);
    BOOST_CHECK(!consensus.IsShieldedPoolCreditDisabled(127'999));
    BOOST_CHECK(!consensus.IsShieldedSunsetActive(127'999));
    BOOST_CHECK(!consensus.IsShieldedDirectSendPublicFlowDisabled(127'999));
    BOOST_CHECK(!consensus.IsShieldedRecoveryExitActive(127'999));
    BOOST_CHECK(consensus.IsShieldedPoolCreditDisabled(128'000));
    BOOST_CHECK(consensus.IsShieldedSunsetActive(128'000));
    BOOST_CHECK(consensus.IsShieldedDirectSendPublicFlowDisabled(128'000));
    BOOST_CHECK(consensus.IsShieldedRecoveryExitActive(128'000));
}

BOOST_AUTO_TEST_CASE(regtest_shielded_sunset_height_rejects_negative)
{
    ArgsManager args;
    args.ForceSetArg("-regtestshieldedsunsetheight", "-1");
    BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(ds3_unpinned_shielded_snapshot_fails_closed_by_default)
{
    // Shielded snapshot sections are consensus-sensitive state. Default to rejecting unpinned
    // shielded snapshots; operators can still opt into explicitly trusted repair/bootstrap
    // material with -allowunpinnedshieldedsnapshot=1.
    BOOST_CHECK_EQUAL(DEFAULT_ALLOW_UNPINNED_SHIELDED_SNAPSHOT, false);
}

BOOST_AUTO_TEST_CASE(recovery_proof_verify_cost_consensus_gate_defaults_unset)
{
    Consensus::Params consensus;
    BOOST_CHECK_EQUAL(consensus.nShieldedRecoveryProofVerifyCostHeight,
                      std::numeric_limits<int32_t>::max());
    BOOST_CHECK(!consensus.IsShieldedRecoveryProofVerifyCostActive(88'000));
    BOOST_CHECK(!consensus.IsShieldedRecoveryProofVerifyCostActive(std::numeric_limits<int32_t>::max()));
    consensus.nShieldedRecoveryProofVerifyCostHeight = 90'000;
    BOOST_CHECK(!consensus.IsShieldedRecoveryProofVerifyCostActive(89'999));
    BOOST_CHECK(consensus.IsShieldedRecoveryProofVerifyCostActive(90'000));

    ArgsManager args;
    const auto mainnet = CreateChainParams(args, ChainType::MAIN);
    BOOST_CHECK_EQUAL(mainnet->GetConsensus().nShieldedRecoveryProofVerifyCostHeight, 244'000);
    BOOST_CHECK_EQUAL(mainnet->GetConsensus().nP2MRHTLCPreimage32Height, 244'000);
    BOOST_CHECK_EQUAL(mainnet->GetConsensus().nMatMulPhase1HeaderNotMostWorkHeight, 244'000);
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::REGTEST)->GetConsensus().nMatMulPhase1HeaderNotMostWorkHeight,
                      std::numeric_limits<int32_t>::max());
    // Non-mainnet networks enforce the 32-byte preimage rule from genesis.
    // Mainnet stays at 244000. A zero-initialized params object matches that.
    Consensus::Params preimage_default;
    BOOST_CHECK_EQUAL(preimage_default.nP2MRHTLCPreimage32Height, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::TESTNET)->GetConsensus().nP2MRHTLCPreimage32Height, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::TESTNET4)->GetConsensus().nP2MRHTLCPreimage32Height, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::SIGNET)->GetConsensus().nP2MRHTLCPreimage32Height, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::REGTEST)->GetConsensus().nP2MRHTLCPreimage32Height, 0);
}

BOOST_AUTO_TEST_CASE(mainnet_velocity_cap_active_at_sunset_and_expires_at_v03212_height)
{
    // DS-4 hardening: the unshield velocity cap must activate no later than the sunset height, so the
    // transparent-outflow exit (the ONLY permitted shielded operation at/after the sunset) is rate
    // -limited from its first block. This guards against regressing the velocity activation back above
    // the sunset, which would reopen the previously-uncapped window between them.
    ArgsManager args;
    const auto params = CreateChainParams(args, ChainType::MAIN);
    BOOST_REQUIRE(params);
    const auto& consensus = params->GetConsensus();
    // Pool-credit shutdown is part of the 125,000 sunset package. It must not
    // fire at the older C-002 proof-hardening height, or live nodes reject the
    // pre-sunset chain with bad-shielded-pool-credit-disabled.
    BOOST_CHECK_EQUAL(consensus.nShieldedPoolCreditDisableHeight,
                      consensus.nShieldedSunsetHeight);
    BOOST_CHECK(!consensus.IsShieldedPoolCreditDisabled(123'307));
    BOOST_CHECK(!consensus.IsShieldedPoolCreditDisabled(consensus.nShieldedSunsetHeight - 1));
    BOOST_CHECK(consensus.IsShieldedPoolCreditDisabled(consensus.nShieldedSunsetHeight));
    BOOST_CHECK_EQUAL(consensus.nShieldedUnshieldVelocityActivationHeight,
                      consensus.nShieldedSunsetHeight);
    BOOST_CHECK_EQUAL(consensus.nShieldedUnshieldVelocityEndHeight, 135'000);
    BOOST_CHECK_EQUAL(consensus.nShieldedUnshieldVelocityMinCapHeight, 132'000);
    BOOST_CHECK_EQUAL(consensus.nShieldedUnshieldVelocityMinCap, 10'000 * COIN);
    BOOST_CHECK_EQUAL(consensus.ShieldedUnshieldVelocityMinCapForHeight(131'999), 0);
    BOOST_CHECK_EQUAL(consensus.ShieldedUnshieldVelocityMinCapForHeight(132'000), 10'000 * COIN);
    BOOST_CHECK_EQUAL(consensus.ShieldedUnshieldVelocityMinCapForHeight(134'999), 10'000 * COIN);
    BOOST_CHECK_EQUAL(consensus.ShieldedUnshieldVelocityMinCapForHeight(135'000), 0);
    // At the sunset block the sunset gate and the velocity cap are simultaneously in force.
    BOOST_CHECK(consensus.IsShieldedSunsetActive(consensus.nShieldedSunsetHeight));
    BOOST_CHECK(consensus.IsShieldedUnshieldVelocityCapActive(consensus.nShieldedSunsetHeight));
    BOOST_CHECK(consensus.IsShieldedUnshieldVelocityCapActive(131'999));
    BOOST_CHECK(consensus.IsShieldedUnshieldVelocityCapActive(132'000));
    BOOST_CHECK(consensus.IsShieldedUnshieldVelocityCapActive(134'999));
    BOOST_CHECK(!consensus.IsShieldedUnshieldVelocityCapActive(135'000));
    // Cap loosened to 50%/day so a large legitimate holder can fully exit in ~1 week while a residual
    // drain is still throttled to half the pool per day. Locks the policy against silent regression.
    BOOST_CHECK_EQUAL(consensus.nShieldedUnshieldVelocityCapBps, 5'000u);
    BOOST_CHECK_EQUAL(consensus.nShieldedUnshieldVelocityWindowBlocks, 960u);
}

BOOST_AUTO_TEST_CASE(production_shielded_pool_credit_disable_aligns_with_sunset)
{
    // v0.32.0 was announced and deployed as the 125,000 activation release. Do not retroactively
    // invalidate already-mined 123,000..124,999 history with the pool-credit gate.
    ArgsManager args;
    for (const ChainType net : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET}) {
        const auto params = CreateChainParams(args, net);
        BOOST_REQUIRE(params);
        const auto& consensus = params->GetConsensus();
        BOOST_CHECK_EQUAL(consensus.nShieldedPoolCreditDisableHeight, consensus.nShieldedSunsetHeight);
        BOOST_CHECK(!consensus.IsShieldedPoolCreditDisabled(consensus.nShieldedSunsetHeight - 1));
        BOOST_CHECK(consensus.IsShieldedPoolCreditDisabled(consensus.nShieldedSunsetHeight));
    }
}

BOOST_AUTO_TEST_CASE(recovery_exit_activates_with_shielded_sunset_on_production_networks)
{
    // RECOVERY_EXIT is part of the 125,000 shielded sunset hardening on production-like networks. The
    // frozen-root field may remain null at release time; validation then uses the immutable live tree
    // root after the zero-output sunset rule freezes the commitment tree.
    ArgsManager args;
    for (const ChainType net : {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET}) {
        const auto params = CreateChainParams(args, net);
        BOOST_REQUIRE(params);
        const auto& consensus = params->GetConsensus();
        BOOST_CHECK_EQUAL(consensus.nShieldedRecoveryExitActivationHeight, consensus.nShieldedSunsetHeight);
        BOOST_CHECK(!consensus.IsShieldedRecoveryExitActive(consensus.nShieldedSunsetHeight - 1));
        BOOST_CHECK(consensus.IsShieldedRecoveryExitActive(consensus.nShieldedSunsetHeight));
    }
}

BOOST_AUTO_TEST_CASE(signet_parse_tests)
{
    ArgsManager signet_argsman;
    signet_argsman.ForceSetArg("-signetchallenge", "51"); // set challenge to OP_TRUE
    const auto signet_params = CreateChainParams(signet_argsman, ChainType::SIGNET);
    CBlock block;
    BOOST_CHECK(signet_params->GetConsensus().signet_challenge == std::vector<uint8_t>{OP_TRUE});
    CScript challenge{OP_TRUE};

    // empty block is invalid
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no witness commitment
    CMutableTransaction cb;
    cb.vout.emplace_back(0, CScript{});
    block.vtx.push_back(MakeTransactionRef(cb));
    block.vtx.push_back(MakeTransactionRef(cb)); // Add dummy tx to exercise merkle root code
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no header is treated valid
    std::vector<uint8_t> witness_commitment_section_141{0xaa, 0x21, 0xa9, 0xed};
    for (int i = 0; i < 32; ++i) {
        witness_commitment_section_141.push_back(0xff);
    }
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no data after header, valid
    std::vector<uint8_t> witness_commitment_section_325{0xec, 0xc7, 0xda, 0xa2};
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Premature end of data, invalid
    witness_commitment_section_325.push_back(0x01);
    witness_commitment_section_325.push_back(0x51);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // has data, valid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Extraneous data, invalid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));
}

//! Test retrieval of valid regtest assumeutxo values.
BOOST_AUTO_TEST_CASE(test_regtest_assumeutxo)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);
    const auto snapshot_heights = params->GetAvailableSnapshotHeights();
    const std::vector<int> expected_snapshot_heights{110, 299, 61'010};
    struct SnapshotExpectation {
        int height;
        const char* hash_serialized;
        int chain_tx_count;
        const char* blockhash;
    };
    const std::vector<SnapshotExpectation> expected_snapshots{
        {
            110,
            "c35580bfd4f6c2ab69a8b1ac446962e5aacb164dc13e237867bd2170b91d7c98",
            111,
            "b610281aaeb8d64d4739e848a47c0a6ae226a0e26e29e5a3d735825e34cc2e65",
        },
        {
            299,
            "2e5dcf9f04328141c721b5615a32dc265da783050ba7bd3e436a48b5a2013ae1",
            300,
            "7202d1341554184806cfb25c74ee0aa41f680c42ea9fdb965685962b8e8e148b",
        },
        {
            61'010,
            "0000000000000000000000000000000000000000000000000000000000000000",
            61'011,
            "0000000000000000000000000000000000000000000000000000000000000000",
        },
    };

    // These heights don't have assumeutxo configurations associated, per the contents
    // of kernel/chainparams.cpp.
    const std::vector<int> bad_heights{0, 100, 111, 115, 209, 211};

    BOOST_REQUIRE_EQUAL(snapshot_heights.size(), expected_snapshot_heights.size());
    BOOST_CHECK_EQUAL_COLLECTIONS(snapshot_heights.begin(),
                                  snapshot_heights.end(),
                                  expected_snapshot_heights.begin(),
                                  expected_snapshot_heights.end());

    for (const auto& expected_snapshot : expected_snapshots) {
        const auto out = params->AssumeutxoForHeight(expected_snapshot.height);
        BOOST_REQUIRE(out);
        const auto expected_hash = uint256::FromHex(expected_snapshot.hash_serialized);
        BOOST_REQUIRE(expected_hash.has_value());
        BOOST_CHECK_EQUAL(out->height, expected_snapshot.height);
        BOOST_CHECK_EQUAL(out->hash_serialized.ToString(), expected_snapshot.hash_serialized);
        BOOST_CHECK_EQUAL(out->m_chain_tx_count, expected_snapshot.chain_tx_count);
        BOOST_CHECK_EQUAL(out->blockhash.GetHex(), expected_snapshot.blockhash);
        BOOST_CHECK(params->AssumeutxoHashMatches(*out, *expected_hash));
        BOOST_CHECK_EQUAL(params->AssumeutxoHashMatches(*out, uint256{1}),
                          expected_snapshot.height == 61'010);

        const auto out_by_hash = params->AssumeutxoForBlockhash(out->blockhash);
        BOOST_REQUIRE(out_by_hash);

        BOOST_CHECK_EQUAL(out_by_hash->height, out->height);
        BOOST_CHECK_EQUAL(out_by_hash->hash_serialized.ToString(), out->hash_serialized.ToString());
        BOOST_CHECK_EQUAL(out_by_hash->m_chain_tx_count, out->m_chain_tx_count);
    }

    for (const auto empty : bad_heights) {
        if (std::find(snapshot_heights.begin(), snapshot_heights.end(), empty) != snapshot_heights.end()) continue;
        BOOST_CHECK(!params->AssumeutxoForHeight(empty));
    }
    BOOST_CHECK(!params->AssumeutxoForBlockhash(uint256{1}));
}

BOOST_AUTO_TEST_CASE(assumeutxo_snapshot_header_compatibility)
{
    CBlockIndex base;
    base.nHeight = 0;
    base.nChainWork = 1;
    base.nAuthenticatedChainWork = 1;

    CBlockIndex snapshot;
    snapshot.pprev = &base;
    snapshot.nHeight = 1;
    snapshot.nChainWork = 3;
    snapshot.nAuthenticatedChainWork = 3;
    snapshot.BuildSkip();

    CBlockIndex descendant;
    descendant.pprev = &snapshot;
    descendant.nHeight = 2;
    descendant.nChainWork = 4;
    descendant.nAuthenticatedChainWork = 4;
    descendant.BuildSkip();

    CBlockIndex lower_work_fork;
    lower_work_fork.nHeight = 1;
    lower_work_fork.nChainWork = 2;
    lower_work_fork.nAuthenticatedChainWork = 2;

    CBlockIndex equal_work_fork;
    equal_work_fork.nHeight = 1;
    equal_work_fork.nChainWork = snapshot.nChainWork;
    equal_work_fork.nAuthenticatedChainWork = snapshot.nChainWork;

    CBlockIndex higher_work_fork;
    higher_work_fork.nHeight = 2;
    higher_work_fork.nChainWork = 4;
    higher_work_fork.nAuthenticatedChainWork = 4;

    BOOST_CHECK(IsAssumeUtxoSnapshotHeaderCompatible(
        &snapshot, &snapshot, false));
    BOOST_CHECK(IsAssumeUtxoSnapshotHeaderCompatible(
        &descendant, &snapshot, false));
    BOOST_CHECK(!IsAssumeUtxoSnapshotHeaderCompatible(
        &base, &snapshot, false));
    BOOST_CHECK(IsAssumeUtxoSnapshotHeaderCompatible(
        &base, &snapshot, true));
    BOOST_CHECK(IsAssumeUtxoSnapshotHeaderCompatible(
        &lower_work_fork, &snapshot, true));
    BOOST_CHECK(!IsAssumeUtxoSnapshotHeaderCompatible(
        &equal_work_fork, &snapshot, true));
    BOOST_CHECK(!IsAssumeUtxoSnapshotHeaderCompatible(
        &higher_work_fork, &snapshot, true));
    BOOST_CHECK(!IsAssumeUtxoSnapshotHeaderCompatible(
        nullptr, &snapshot, true));
}

BOOST_AUTO_TEST_CASE(attested_snapshot_header_compatibility)
{
    const uint256 h_genesis{
        uint256::FromHex(std::string(64, '1')).value()};
    const uint256 h_fork{
        uint256::FromHex(std::string(64, '2')).value()};
    const uint256 h_snap{
        uint256::FromHex(std::string(64, '3')).value()};
    const uint256 h_comp{
        uint256::FromHex(std::string(64, '4')).value()};

    CBlockIndex genesis;
    genesis.phashBlock = &h_genesis;
    genesis.nHeight = 0;
    genesis.nChainWork = 1;
    genesis.nAuthenticatedChainWork = 1;

    CBlockIndex fork;
    fork.phashBlock = &h_fork;
    fork.pprev = &genesis;
    fork.nHeight = 1;
    fork.nChainWork = 5;
    fork.nAuthenticatedChainWork = 5;
    fork.BuildSkip();

    CBlockIndex snapshot;
    snapshot.phashBlock = &h_snap;
    snapshot.pprev = &fork;
    snapshot.nHeight = 2;
    snapshot.nChainWork = 8;
    snapshot.nAuthenticatedChainWork = 5;
    snapshot.BuildSkip();

    CBlockIndex competing;
    competing.phashBlock = &h_comp;
    competing.pprev = &fork;
    competing.nHeight = 2;
    competing.nChainWork = 100;
    competing.nAuthenticatedChainWork = 5;
    competing.BuildSkip();

    BOOST_CHECK(IsAttestedSnapshotHeaderCompatible(&snapshot, &snapshot));
    BOOST_CHECK(IsAttestedSnapshotHeaderCompatible(&snapshot, &fork));
    // Live shape: claimed-heaviest competing headers, same authenticated
    // work as the fork, no quorum.
    BOOST_CHECK(IsAttestedSnapshotHeaderCompatible(&competing, &snapshot));
    BOOST_CHECK(!IsAttestedSnapshotHeaderCompatible(nullptr, &snapshot));

    CBlockIndex auth_competing;
    auth_competing.phashBlock = &h_comp;
    auth_competing.pprev = &fork;
    auth_competing.nHeight = 2;
    auth_competing.nChainWork = 100;
    auth_competing.nAuthenticatedChainWork = 40;
    auth_competing.BuildSkip();
    BOOST_CHECK(!IsAttestedSnapshotHeaderCompatible(&auth_competing, &snapshot));
}

BOOST_AUTO_TEST_CASE(test_regtest_assumeutxo_functional_harness_override)
{
    ArgsManager harness_args;
    harness_args.ForceSetArg("-regtestmatmulltsealaspow", "0");
    const auto harness_params = CreateChainParams(harness_args, ChainType::REGTEST);

    // Phase A keeps only its deterministic height-299 fixture and the
    // explicitly mockable height-61,010 fast-start fixture. The height-110
    // snapshot is committed to the default Phase-B chain and must not leak
    // across this consensus override.
    BOOST_CHECK(!harness_params->AssumeutxoForHeight(110));
    BOOST_REQUIRE(harness_params->AssumeutxoForHeight(299));
    BOOST_REQUIRE(harness_params->AssumeutxoForHeight(61'010));
    const std::vector<int> expected_harness_heights{299, 61'010};
    const auto harness_heights = harness_params->GetAvailableSnapshotHeights();
    BOOST_CHECK_EQUAL_COLLECTIONS(
        harness_heights.begin(), harness_heights.end(),
        expected_harness_heights.begin(), expected_harness_heights.end());

    ArgsManager custom_args;
    custom_args.ForceSetArg("-regtestmatmulltsealaspow", "0");
    custom_args.ForceSetArg("-regtestmatmulv4dimension", "128");
    const auto custom_params = CreateChainParams(custom_args, ChainType::REGTEST);

    // Combining the harness seal choice with any other consensus override
    // invalidates the canned chain and must still fail closed.
    BOOST_CHECK(custom_params->GetAvailableSnapshotHeights().empty());
    BOOST_CHECK(!custom_params->AssumeutxoForHeight(299));
}

BOOST_AUTO_TEST_CASE(test_mainnet_assumeutxo_snapshot_metadata)
{
    // Mainnet snapshots are anchored again; verify the published heights and a
    // few positive/negative lookups.
    const auto params = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto snapshot_heights = params->GetAvailableSnapshotHeights();
    const std::vector<int> expected_snapshot_heights{
        55'000,
        60'760,
        64'900,
        71'260,
        71'435,
        85'850,
        105'550,
        106'875,
        118'225,
        120'900,
        123'225,
        126'800,
        128'605,
        130'089,
        130'501,
        132'142,
        132'173,
        132'209,
        155'700,
        176'600,
        179'000,
        189'307,
        190'467,
        190'507,
        191'266,
        201'500,
        203'000,
        219'000,
        228'000,
    };

    BOOST_REQUIRE_EQUAL(snapshot_heights.size(), expected_snapshot_heights.size());
    BOOST_CHECK_EQUAL_COLLECTIONS(snapshot_heights.begin(),
                                  snapshot_heights.end(),
                                  expected_snapshot_heights.begin(),
                                  expected_snapshot_heights.end());

    BOOST_CHECK(params->AssumeutxoForHeight(55'000));
    BOOST_CHECK(params->AssumeutxoForHeight(60'760));
    BOOST_CHECK(params->AssumeutxoForHeight(64'900));
    BOOST_CHECK(params->AssumeutxoForHeight(71'260));
    BOOST_CHECK(params->AssumeutxoForHeight(71'435));
    BOOST_CHECK(params->AssumeutxoForHeight(85'850));
    BOOST_CHECK(params->AssumeutxoForHeight(105'550));
    BOOST_CHECK(params->AssumeutxoForHeight(106'875));
    BOOST_CHECK(params->AssumeutxoForHeight(118'225));
    BOOST_CHECK(params->AssumeutxoForHeight(120'900));
    BOOST_CHECK(params->AssumeutxoForHeight(123'225));
    BOOST_CHECK(params->AssumeutxoForHeight(126'800));
    BOOST_CHECK(params->AssumeutxoForHeight(128'605));
    BOOST_CHECK(params->AssumeutxoForHeight(130'089));
    BOOST_CHECK(params->AssumeutxoForHeight(130'501));
    BOOST_CHECK(params->AssumeutxoForHeight(132'142));
    BOOST_CHECK(params->AssumeutxoForHeight(132'173));
    BOOST_CHECK(params->AssumeutxoForHeight(132'209));
    BOOST_CHECK(params->AssumeutxoForHeight(155'700));
    BOOST_CHECK(params->AssumeutxoForHeight(176'600));
    BOOST_CHECK(params->AssumeutxoForHeight(179'000));
    BOOST_CHECK(params->AssumeutxoForHeight(189'307));
    BOOST_CHECK(params->AssumeutxoForHeight(190'467));
    BOOST_CHECK(params->AssumeutxoForHeight(190'507));
    BOOST_CHECK(params->AssumeutxoForHeight(191'266));
    BOOST_CHECK(params->AssumeutxoForHeight(201'500));
    BOOST_CHECK(params->AssumeutxoForHeight(203'000));
    BOOST_CHECK(params->AssumeutxoForHeight(219'000));
    BOOST_CHECK(params->AssumeutxoForHeight(228'000));
    BOOST_CHECK(!params->AssumeutxoForHeight(199'299));
    BOOST_CHECK(!params->AssumeutxoForHeight(199'300));
    BOOST_CHECK(!params->AssumeutxoForHeight(50'000));
    BOOST_CHECK(!params->AssumeutxoForHeight(0));
}

BOOST_AUTO_TEST_CASE(assumeutxo_bases_must_sit_on_checkpoint_lineage)
{
    // Class defect (issue 127): a compiled assumeutxo base that is not an
    // ancestor of the checkpoint lineage can be shipped silently. The
    // 199300 pin ff80e629 sat on the withdrawn 0.34.1 branch; majority
    // 199300 is 029041a1. Last common block is 199298 (be78622c).
    //
    // Gate: no assumeutxo at/after the first divergent height (199299)
    // unless that height is also a checkpoint with the same hash. Also
    // forbid the known withdrawn hashes, and require any assumeutxo at a
    // checkpoint height to match that checkpoint. 201500 is the majority
    // replacement for withdrawn 199300 and is checkpointed to the same hash.
    ArgsManager args;
    const auto params = CreateChainParams(args, ChainType::MAIN);
    BOOST_REQUIRE(params);
    const auto& checkpoints = params->Checkpoints().mapCheckpoints;
    BOOST_REQUIRE(!checkpoints.empty());
    BOOST_CHECK_EQUAL(checkpoints.rbegin()->first, 228000);
    BOOST_CHECK_EQUAL(
        checkpoints.at(186000).GetHex(),
        "0a51fccfd75d2051e94be1a8cc5abff8b86ac53d0cc134680f286fe769aa2129");
    BOOST_CHECK_EQUAL(
        checkpoints.at(201500).GetHex(),
        "3dd0fa677029f0b6869b64f09d8673edf3902460767bd6a1ecf6c633b0c6398c");
    BOOST_CHECK_EQUAL(
        checkpoints.at(203000).GetHex(),
        "89cfe9904a27be73467c25044e3c13d97bae512e02e4172def1a6c29f87999ef");
    BOOST_CHECK_EQUAL(
        checkpoints.at(219000).GetHex(),
        "dc51220bc7e5db96e29df9d817ae6179245d33eb8adcaaff765cfec83fdb87c3");
    BOOST_CHECK_EQUAL(
        checkpoints.at(228000).GetHex(),
        "0104909051a017c9045faf7382627e89c5b83c4bbd3c1270706d5d2ef2ab0c87");
    BOOST_CHECK_EQUAL(
        params->GetConsensus().defaultAssumeValid.GetHex(),
        "0a51fccfd75d2051e94be1a8cc5abff8b86ac53d0cc134680f286fe769aa2129");
    BOOST_CHECK_EQUAL(
        params->GetConsensus().nMinimumChainWork.GetHex(),
        "00000000000000000000000000000000000000000000000000030b4f85e66df7");

    const auto withdrawn_199300 = uint256::FromHex(
        "ff80e6299692a63345674a23b0638658c737529d12e78fc7f42afb3812afc9eb");
    const auto withdrawn_199299 = uint256::FromHex(
        "f12a27d01a4b5a1710efa4497adf6f4c7da311d1c7b4f6a79cbf80f0b3110ec5");
    BOOST_REQUIRE(withdrawn_199300);
    BOOST_REQUIRE(withdrawn_199299);
    BOOST_CHECK(!params->AssumeutxoForBlockhash(*withdrawn_199300));
    BOOST_CHECK(!params->AssumeutxoForBlockhash(*withdrawn_199299));
    BOOST_CHECK_EQUAL(params->HighestAssumeutxoHeight(), 228000);
    const auto au_201500 = params->AssumeutxoForHeight(201500);
    BOOST_REQUIRE(au_201500);
    BOOST_CHECK_EQUAL(
        au_201500->blockhash.GetHex(),
        checkpoints.at(201500).GetHex());
    const auto au_219000 = params->AssumeutxoForHeight(219000);
    BOOST_REQUIRE(au_219000);
    BOOST_CHECK_EQUAL(
        au_219000->blockhash.GetHex(),
        checkpoints.at(219000).GetHex());
    BOOST_CHECK_EQUAL(
        au_219000->hash_serialized.ToString(),
        "3c065aabb529eaab5646825927d9f20a91426dc7e83b4890b575324f5bfccc99");
    BOOST_CHECK_EQUAL(au_219000->m_chain_tx_count, 320540);
    const auto au_228000 = params->AssumeutxoForHeight(228000);
    BOOST_REQUIRE(au_228000);
    BOOST_CHECK_EQUAL(
        au_228000->blockhash.GetHex(),
        checkpoints.at(228000).GetHex());

    constexpr int first_divergent_height{199299};
    for (int height : params->GetAvailableSnapshotHeights()) {
        const auto au = params->AssumeutxoForHeight(height);
        BOOST_REQUIRE(au);
        const auto ckpt = checkpoints.find(height);
        if (ckpt != checkpoints.end()) {
            BOOST_CHECK_EQUAL(au->blockhash.GetHex(), ckpt->second.GetHex());
        }
        if (height >= first_divergent_height) {
            BOOST_REQUIRE_MESSAGE(
                ckpt != checkpoints.end() && au->blockhash == ckpt->second,
                "assumeutxo at/after the 199299 majority/withdrawn-0.34.1 split "
                "must be a matching checkpoint (issue 127)");
        }
    }
}

BOOST_AUTO_TEST_CASE(block_malleation)
{
    // Test utilities that calls `IsBlockMutated` and then clears the validity
    // cache flags on `CBlock`.
    auto is_mutated = [](CBlock& block, bool check_witness_root) {
        bool mutated{IsBlockMutated(block, check_witness_root)};
        block.fChecked = false;
        block.m_checked_witness_commitment = false;
        block.m_checked_merkle_root = false;
        return mutated;
    };
    auto is_not_mutated = [&is_mutated](CBlock& block, bool check_witness_root) {
        return !is_mutated(block, check_witness_root);
    };

    // Test utilities to create coinbase transactions and insert witness
    // commitments.
    //
    // Note: this will not include the witness stack by default to avoid
    // triggering the "no witnesses allowed for blocks that don't commit to
    // witnesses" rule when testing other malleation vectors.
    auto create_coinbase_tx = [](bool include_witness = false) {
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        if (include_witness) {
            coinbase.vin[0].scriptWitness.stack.resize(1);
            coinbase.vin[0].scriptWitness.stack[0] = std::vector<unsigned char>(32, 0x00);
        }

        coinbase.vout.resize(1);
        coinbase.vout[0].scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
        coinbase.vout[0].scriptPubKey[0] = OP_RETURN;
        coinbase.vout[0].scriptPubKey[1] = 0x24;
        coinbase.vout[0].scriptPubKey[2] = 0xaa;
        coinbase.vout[0].scriptPubKey[3] = 0x21;
        coinbase.vout[0].scriptPubKey[4] = 0xa9;
        coinbase.vout[0].scriptPubKey[5] = 0xed;

        auto tx = MakeTransactionRef(coinbase);
        assert(tx->IsCoinBase());
        return tx;
    };
    auto insert_witness_commitment = [](CBlock& block, uint256 commitment) {
        assert(!block.vtx.empty() && block.vtx[0]->IsCoinBase() && !block.vtx[0]->vout.empty());

        CMutableTransaction mtx{*block.vtx[0]};
        CHash256().Write(commitment).Write(std::vector<unsigned char>(32, 0x00)).Finalize(commitment);
        memcpy(&mtx.vout[0].scriptPubKey[6], commitment.begin(), 32);
        block.vtx[0] = MakeTransactionRef(mtx);
    };

    {
        CBlock block;

        // Empty block is expected to have merkle root of 0x0.
        BOOST_CHECK(block.vtx.empty());
        block.hashMerkleRoot = uint256{1};
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = uint256{};
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with a single coinbase tx is mutated if the merkle root is not
        // equal to the coinbase tx's hash.
        block.vtx.push_back(create_coinbase_tx());
        BOOST_CHECK(block.vtx[0]->GetHash() != block.hashMerkleRoot);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = block.vtx[0]->GetHash();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if the merkle root does not
        // match the double sha256 of the concatenation of the two transaction
        // hashes.
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        HashWriter hasher;
        hasher.write(block.vtx[0]->GetHash());
        hasher.write(block.vtx[1]->GetHash());
        block.hashMerkleRoot = hasher.GetHash();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if any node is duplicate.
        {
            block.vtx[1] = block.vtx[0];
            HashWriter hasher;
            hasher.write(block.vtx[0]->GetHash());
            hasher.write(block.vtx[1]->GetHash());
            block.hashMerkleRoot = hasher.GetHash();
            BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        }

        // Blocks with 64-byte coinbase transactions are not considered mutated
        block.vtx.clear();
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vout.resize(1);
            mtx.vout[0].scriptPubKey.resize(4);
            block.vtx.push_back(MakeTransactionRef(mtx));
            block.hashMerkleRoot = block.vtx.back()->GetHash();
            assert(block.vtx.back()->IsCoinBase());
            assert(GetSerializeSize(TX_NO_WITNESS(block.vtx.back())) == 64);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));
    }

    {
        // Test merkle root malleation

        // Pseudo code to mine transactions tx{1,2,3}:
        //
        // ```
        // loop {
        //   tx1 = random_tx()
        //   tx2 = random_tx()
        //   tx3 = deserialize_tx(txid(tx1) || txid(tx2));
        //   if serialized_size_without_witness(tx3) == 64 {
        //     print(hex(tx3))
        //     break
        //   }
        // }
        // ```
        //
        // The `random_tx` function used to mine the txs below simply created
        // empty transactions with a random version field.
        CMutableTransaction tx1;
        BOOST_CHECK(DecodeHexTx(tx1, "ff204bd0000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx2;
        BOOST_CHECK(DecodeHexTx(tx2, "8ae53c92000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx3;
        BOOST_CHECK(DecodeHexTx(tx3, "cdaf22d00002c6a7f848f8ae4d30054e61dcf3303d6fe01d282163341f06feecc10032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef4d485f06", /*try_no_witness=*/true, /*try_witness=*/false));
        {
            // Verify that double_sha256(txid1||txid2) == txid3
            HashWriter hasher;
            hasher.write(tx1.GetHash());
            hasher.write(tx2.GetHash());
            assert(hasher.GetHash() == tx3.GetHash());
            // Verify that tx3 is 64 bytes in size (without witness).
            assert(GetSerializeSize(TX_NO_WITNESS(tx3)) == 64);
        }

        CBlock block;
        block.vtx.push_back(MakeTransactionRef(tx1));
        block.vtx.push_back(MakeTransactionRef(tx2));
        uint256 merkle_root = block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Mutate the block by replacing the two transactions with one 64-byte
        // transaction that serializes into the concatenation of the txids of
        // the transactions in the unmutated block.
        block.vtx.clear();
        block.vtx.push_back(MakeTransactionRef(tx3));
        BOOST_CHECK(!block.vtx.back()->IsCoinBase());
        BOOST_CHECK(BlockMerkleRoot(block) == merkle_root);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
    }

    {
        CBlock block;
        block.vtx.push_back(create_coinbase_tx(/*include_witness=*/true));
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vin[0].scriptWitness.stack.resize(1);
            mtx.vin[0].scriptWitness.stack[0] = {0};
            block.vtx.push_back(MakeTransactionRef(mtx));
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        // Block with witnesses is considered mutated if the witness commitment
        // is not validated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        // Block with invalid witness commitment is considered mutated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));

        // Block with valid commitment is not mutated
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Malleating witnesses should be caught by `IsBlockMutated`.
        {
            CMutableTransaction mtx{*block.vtx[1]};
            assert(!mtx.vin[0].scriptWitness.stack[0].empty());
            ++mtx.vin[0].scriptWitness.stack[0][0];
            block.vtx[1] = MakeTransactionRef(mtx);
        }
        // Without also updating the witness commitment, the merkle root should
        // not change when changing one of the witnesses.
        BOOST_CHECK(block.hashMerkleRoot == BlockMerkleRoot(block));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Test malleating the coinbase witness reserved value
        {
            CMutableTransaction mtx{*block.vtx[0]};
            mtx.vin[0].scriptWitness.stack.resize(0);
            block.vtx[0] = MakeTransactionRef(mtx);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
    }
}

BOOST_AUTO_TEST_SUITE_END()
