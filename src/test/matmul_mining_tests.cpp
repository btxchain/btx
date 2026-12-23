// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chain.h>
#include <consensus/merkle.h>
#include <common/system.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <interfaces/mining.h>
#include <kernel/chainstatemanager_opts.h>
#include <key.h>
#include <logging.h>
#include <matmul/accel_v4.h>
#include <matmul/matmul_pow.h>
#include <matmul/matmul_v4_rc_gkr.h>
#include <matmul/pow_v4.h>
#include <net.h>
#include <node/blockstorage.h>
#include <node/matmul_trusted_attestations.h>
#include <node/miner.h>
#include <pow.h>
#include <primitives/block.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <test/util/mining.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>
#include <test/util/environment.h>

#ifdef __linux__
#include <sys/resource.h>
#include <unistd.h>
#endif

#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

class MatMulMiningTestingSetup : public TestingSetup {
public:
    static TestOpts BuildOpts()
    {
        TestOpts opts;
        opts.extra_args = {"-test=matmulstrict"};
        return opts;
    }

    MatMulMiningTestingSetup()
        : TestingSetup{ChainType::REGTEST, BuildOpts()}
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallRPC(const std::string& method, UniValue params = UniValue{UniValue::VARR})
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& obj_error) {
            throw std::runtime_error{obj_error.find_value("message").get_str()};
        }
    }

    int ActiveHeight() const
    {
        return WITH_LOCK(cs_main, return m_node.chainman->ActiveHeight());
    }

    uint256 ActiveTipHash() const
    {
        return WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash());
    }

    static UniValue GBTParams()
    {
        UniValue rules{UniValue::VARR};
        rules.push_back("segwit");
        UniValue req{UniValue::VOBJ};
        req.pushKV("rules", std::move(rules));
        UniValue params{UniValue::VARR};
        params.push_back(std::move(req));
        return params;
    }

    void SetMiningChainGuard(bool enabled)
    {
        m_node.args->ForceSetArg("-miningchainguard", enabled ? "1" : "0");
    }
};

UniValue GenerateBlockParams(bool submit)
{
    UniValue params{UniValue::VARR};
    params.push_back("raw(51)");
    params.push_back(UniValue{UniValue::VARR});
    params.push_back(submit);
    return params;
}

UniValue GetMatMulServiceChallengeParams(
    const std::string& purpose,
    const std::string& resource,
    const std::string& subject,
    double target_solve_time_s,
    int expires_in_s,
    double validation_overhead_s,
    double propagation_overhead_s,
    const std::string& difficulty_policy = "fixed",
    int difficulty_window_blocks = 24,
    double min_solve_time_s = 0.25,
    double max_solve_time_s = 30.0,
    int solver_parallelism = 1,
    double solver_duty_cycle_pct = 100.0)
{
    UniValue params{UniValue::VARR};
    params.push_back(purpose);
    params.push_back(resource);
    params.push_back(subject);
    params.push_back(target_solve_time_s);
    params.push_back(expires_in_s);
    params.push_back(validation_overhead_s);
    params.push_back(propagation_overhead_s);
    params.push_back(difficulty_policy);
    params.push_back(difficulty_window_blocks);
    params.push_back(min_solve_time_s);
    params.push_back(max_solve_time_s);
    params.push_back(solver_parallelism);
    params.push_back(solver_duty_cycle_pct);
    return params;
}

UniValue GetMatMulServiceChallengeProfileParams(
    const std::string& profile_name,
    double validation_overhead_s,
    double propagation_overhead_s,
    double min_solve_time_s,
    double max_solve_time_s,
    double solve_time_multiplier,
    const std::string& difficulty_policy = "fixed",
    int difficulty_window_blocks = 24,
    int solver_parallelism = 1,
    double solver_duty_cycle_pct = 100.0)
{
    UniValue params{UniValue::VARR};
    params.push_back(profile_name);
    params.push_back(validation_overhead_s);
    params.push_back(propagation_overhead_s);
    params.push_back(min_solve_time_s);
    params.push_back(max_solve_time_s);
    params.push_back(solve_time_multiplier);
    params.push_back(difficulty_policy);
    params.push_back(difficulty_window_blocks);
    params.push_back(solver_parallelism);
    params.push_back(solver_duty_cycle_pct);
    return params;
}

UniValue GetMatMulServiceChallengePlanParams(
    const std::string& objective_mode,
    double objective_value,
    double validation_overhead_s = 0.0,
    double propagation_overhead_s = 0.0,
    const std::string& difficulty_policy = "fixed",
    int difficulty_window_blocks = 24,
    double min_solve_time_s = 0.25,
    double max_solve_time_s = 30.0,
    int solver_parallelism = 1,
    double solver_duty_cycle_pct = 100.0)
{
    UniValue params{UniValue::VARR};
    params.push_back(objective_mode);
    params.push_back(objective_value);
    params.push_back(validation_overhead_s);
    params.push_back(propagation_overhead_s);
    params.push_back(difficulty_policy);
    params.push_back(difficulty_window_blocks);
    params.push_back(min_solve_time_s);
    params.push_back(max_solve_time_s);
    params.push_back(solver_parallelism);
    params.push_back(solver_duty_cycle_pct);
    return params;
}

UniValue ListMatMulServiceChallengeProfilesParams(
    double validation_overhead_s,
    double propagation_overhead_s,
    double min_solve_time_s,
    double max_solve_time_s,
    double solve_time_multiplier,
    const std::string& difficulty_policy = "fixed",
    int difficulty_window_blocks = 24,
    int solver_parallelism = 1,
    double solver_duty_cycle_pct = 100.0)
{
    UniValue params{UniValue::VARR};
    params.push_back(validation_overhead_s);
    params.push_back(propagation_overhead_s);
    params.push_back(min_solve_time_s);
    params.push_back(max_solve_time_s);
    params.push_back(solve_time_multiplier);
    params.push_back(difficulty_policy);
    params.push_back(difficulty_window_blocks);
    params.push_back(solver_parallelism);
    params.push_back(solver_duty_cycle_pct);
    return params;
}

UniValue IssueMatMulServiceChallengeProfileParams(
    const std::string& purpose,
    const std::string& resource,
    const std::string& subject,
    const std::string& profile_name,
    int64_t expires_in_s,
    double validation_overhead_s,
    double propagation_overhead_s,
    double min_solve_time_s,
    double max_solve_time_s,
    double solve_time_multiplier,
    const std::string& difficulty_policy = "fixed",
    int difficulty_window_blocks = 24,
    int solver_parallelism = 1,
    double solver_duty_cycle_pct = 100.0)
{
    UniValue params{UniValue::VARR};
    params.push_back(purpose);
    params.push_back(resource);
    params.push_back(subject);
    params.push_back(profile_name);
    params.push_back(expires_in_s);
    params.push_back(validation_overhead_s);
    params.push_back(propagation_overhead_s);
    params.push_back(min_solve_time_s);
    params.push_back(max_solve_time_s);
    params.push_back(solve_time_multiplier);
    params.push_back(difficulty_policy);
    params.push_back(difficulty_window_blocks);
    params.push_back(solver_parallelism);
    params.push_back(solver_duty_cycle_pct);
    return params;
}

UniValue SolveMatMulServiceChallengeParams(
    const UniValue& challenge,
    uint64_t max_tries,
    std::optional<int64_t> time_budget_ms = std::nullopt,
    std::optional<int> solver_threads = std::nullopt)
{
    UniValue params{UniValue::VARR};
    params.push_back(challenge);
    params.push_back(max_tries);
    if (time_budget_ms.has_value() || solver_threads.has_value()) {
        params.push_back(time_budget_ms.has_value() ? UniValue{*time_budget_ms} : UniValue{UniValue::VNULL});
    }
    if (solver_threads.has_value()) {
        params.push_back(*solver_threads);
    }
    return params;
}

UniValue VerifyMatMulServiceProofParams(
    const UniValue& challenge,
    const std::string& nonce64_hex,
    const std::string& digest_hex,
    std::optional<bool> include_local_registry_status = std::nullopt)
{
    UniValue params{UniValue::VARR};
    params.push_back(challenge);
    params.push_back(nonce64_hex);
    params.push_back(digest_hex);
    if (include_local_registry_status.has_value()) {
        params.push_back(*include_local_registry_status);
    }
    return params;
}

UniValue MatMulServiceProofBatchEntry(
    const UniValue& challenge,
    const std::string& nonce64_hex,
    const std::string& digest_hex)
{
    UniValue entry{UniValue::VOBJ};
    entry.pushKV("challenge", challenge);
    entry.pushKV("nonce64_hex", nonce64_hex);
    entry.pushKV("digest_hex", digest_hex);
    return entry;
}

UniValue MatMulServiceProofBatchParams(
    std::initializer_list<UniValue> entries,
    std::optional<bool> include_local_registry_status = std::nullopt)
{
    UniValue batch{UniValue::VARR};
    for (const auto& entry : entries) {
        batch.push_back(entry);
    }
    UniValue params{UniValue::VARR};
    params.push_back(std::move(batch));
    if (include_local_registry_status.has_value()) {
        params.push_back(*include_local_registry_status);
    }
    return params;
}

std::string FormatNonce64Hex(uint64_t nonce64)
{
    return strprintf("%016x", nonce64);
}

uint32_t ParseBitsHex(const std::string& bits_hex);

uint256 ParseUint256HexChecked(const UniValue& value)
{
    const auto parsed = uint256::FromHex(value.get_str());
    BOOST_REQUIRE(parsed.has_value());
    return *parsed;
}

matmul::PowState PowStateFromServiceChallenge(const UniValue& service_envelope)
{
    const auto challenge = service_envelope.find_value("challenge").get_obj();
    const auto header_context = challenge.find_value("header_context").get_obj();
    const auto matmul = challenge.find_value("matmul").get_obj();

    matmul::PowState state;
    state.version = header_context.find_value("version").getInt<int32_t>();
    state.previous_block_hash = ParseUint256HexChecked(header_context.find_value("previousblockhash"));
    state.merkle_root = ParseUint256HexChecked(header_context.find_value("merkleroot"));
    state.time = static_cast<uint32_t>(header_context.find_value("time").getInt<int64_t>());
    state.bits = ParseBitsHex(header_context.find_value("bits").get_str());
    state.seed_a = ParseUint256HexChecked(matmul.find_value("seed_a"));
    state.seed_b = ParseUint256HexChecked(matmul.find_value("seed_b"));
    state.nonce = header_context.find_value("nonce64_start").getInt<uint64_t>();
    state.matmul_dim = static_cast<uint16_t>(matmul.find_value("n").getInt<int>());
    state.digest.SetNull();
    return state;
}

matmul::PowConfig PowConfigFromServiceChallenge(const UniValue& service_envelope)
{
    const auto challenge = service_envelope.find_value("challenge").get_obj();
    const auto matmul = challenge.find_value("matmul").get_obj();

    return matmul::PowConfig{
        .n = static_cast<uint32_t>(matmul.find_value("n").getInt<int>()),
        .b = static_cast<uint32_t>(matmul.find_value("b").getInt<int>()),
        .r = static_cast<uint32_t>(matmul.find_value("r").getInt<int>()),
        .target = UintToArith256(ParseUint256HexChecked(challenge.find_value("target"))),
    };
}

uint32_t ParseBitsHex(const std::string& bits_hex)
{
    uint32_t out{0};
    const auto result = std::from_chars(bits_hex.data(), bits_hex.data() + bits_hex.size(), out, 16);
    BOOST_REQUIRE(result.ec == std::errc{});
    BOOST_REQUIRE(result.ptr == bits_hex.data() + bits_hex.size());
    return out;
}

void MineBlocksWithSpacing(MatMulMiningTestingSetup& setup, int count, int64_t spacing_s)
{
    BOOST_REQUIRE_GT(count, 0);
    int64_t next_time = WITH_LOCK(cs_main, return setup.m_node.chainman->ActiveChain().Tip()->GetBlockTime());
    for (int i = 0; i < count; ++i) {
        auto block = PrepareBlock(setup.m_node, node::BlockAssembler::Options{});
        next_time += spacing_s;
        block->nTime = static_cast<uint32_t>(next_time);
        const auto mined = MineBlock(setup.m_node, block);
        BOOST_CHECK(!mined.IsNull());
    }
}

struct ResetMockTimeGuard {
    ~ResetMockTimeGuard()
    {
        SetMockTime(0);
    }
};

bool RuntimeErrorContains(const std::exception& e, const std::string& needle)
{
    return std::string{e.what()}.find(needle) != std::string::npos;
}

/** On Linux, lowers RLIMIT_AS to what the process has mapped plus headroom,
 *  until destroyed, so that a large allocation fails instead of succeeding on
 *  a host with plenty of memory. Does nothing on other platforms. */
class AddressSpaceLimit
{
public:
    explicit AddressSpaceLimit([[maybe_unused]] uint64_t headroom_bytes)
    {
#ifdef __linux__
        if (getrlimit(RLIMIT_AS, &m_before) != 0) return;
        // The first field of /proc/self/statm is the mapped size in pages.
        std::ifstream statm{"/proc/self/statm"};
        uint64_t pages{0};
        if (!(statm >> pages)) return;
        rlimit tight{m_before};
        const uint64_t limit{pages * static_cast<uint64_t>(sysconf(_SC_PAGESIZE)) + headroom_bytes};
        if (limit < tight.rlim_cur) tight.rlim_cur = limit;
        m_active = setrlimit(RLIMIT_AS, &tight) == 0;
#endif
    }
    ~AddressSpaceLimit()
    {
#ifdef __linux__
        if (m_active) setrlimit(RLIMIT_AS, &m_before);
#endif
    }
    AddressSpaceLimit(const AddressSpaceLimit&) = delete;
    AddressSpaceLimit& operator=(const AddressSpaceLimit&) = delete;

    bool Active() const { return m_active; }

private:
#ifdef __linux__
    rlimit m_before{};
#endif
    bool m_active{false};
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(matmul_mining_tests, MatMulMiningTestingSetup)

// TEST: mining_template_matmul_params
// TEST: rpc_getblocktemplate_matmul
// TEST: rpc_getblocktemplate_block_capacity
BOOST_AUTO_TEST_CASE(getblocktemplate_includes_matmul_params)
{
    SetMiningChainGuard(false);
    const auto tmpl = CallRPC("getblocktemplate", GBTParams()).get_obj();
    const auto& consensus = m_node.chainman->GetConsensus();

    const auto capacity = tmpl.find_value("block_capacity").get_obj();
    BOOST_CHECK_EQUAL(capacity.find_value("max_block_weight").getInt<int64_t>(), static_cast<int64_t>(MAX_BLOCK_WEIGHT));
    BOOST_CHECK_EQUAL(capacity.find_value("max_block_serialized_size").getInt<int64_t>(), static_cast<int64_t>(MAX_BLOCK_SERIALIZED_SIZE));
    BOOST_CHECK_EQUAL(capacity.find_value("rpc_max_block_serialized_size").getInt<int64_t>(), static_cast<int64_t>(MAX_BLOCK_SERIALIZED_SIZE));
    BOOST_CHECK_EQUAL(capacity.find_value("max_block_sigops_cost").getInt<int64_t>(), static_cast<int64_t>(MAX_BLOCK_SIGOPS_COST));
    BOOST_CHECK_EQUAL(capacity.find_value("witness_scale_factor").getInt<int>(), WITNESS_SCALE_FACTOR);
    BOOST_CHECK_EQUAL(capacity.find_value("policy_block_max_weight").getInt<int64_t>(), static_cast<int64_t>(node::BlockAssembler::Options{}.nBlockMaxWeight));
    BOOST_CHECK_EQUAL(capacity.find_value("default_block_max_weight").getInt<int64_t>(), static_cast<int64_t>(node::BlockAssembler::Options{}.nBlockMaxWeight));
    BOOST_CHECK_EQUAL(capacity.find_value("max_block_shielded_verify_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedVerifyCost));
    BOOST_CHECK_EQUAL(capacity.find_value("max_block_shielded_scan_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedScanUnits));
    BOOST_CHECK_EQUAL(capacity.find_value("max_block_shielded_tree_update_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedTreeUpdateUnits));
    BOOST_CHECK_EQUAL(capacity.find_value("template_shielded_verify_units").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(capacity.find_value("template_shielded_scan_units").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(capacity.find_value("template_shielded_tree_update_units").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(capacity.find_value("remaining_shielded_verify_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedVerifyCost));
    BOOST_CHECK_EQUAL(capacity.find_value("remaining_shielded_scan_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedScanUnits));
    BOOST_CHECK_EQUAL(capacity.find_value("remaining_shielded_tree_update_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedTreeUpdateUnits));

    const auto time_policy = tmpl.find_value("time_policy").get_obj();
    BOOST_CHECK_EQUAL(time_policy.find_value("height").getInt<int>(), ActiveHeight() + 1);
    BOOST_CHECK_EQUAL(time_policy.find_value("mintime").getInt<int64_t>(), tmpl.find_value("mintime").getInt<int64_t>());
    BOOST_CHECK_EQUAL(time_policy.find_value("curtime").getInt<int64_t>(), tmpl.find_value("curtime").getInt<int64_t>());
    BOOST_CHECK(time_policy.find_value("recommended_action").isStr());

    const auto template_context = tmpl.find_value("template_context").get_obj();
    BOOST_CHECK_EQUAL(template_context.find_value("parent_hash").get_str(), tmpl.find_value("previousblockhash").get_str());
    BOOST_CHECK_EQUAL(template_context.find_value("parent_hash").get_str(), ActiveTipHash().GetHex());
    BOOST_CHECK_EQUAL(template_context.find_value("parent_height").getInt<int>(), ActiveHeight());
    BOOST_CHECK_EQUAL(template_context.find_value("next_height").getInt<int>(), ActiveHeight() + 1);
    BOOST_CHECK(template_context.find_value("matches_template_prev").get_bool());

    const auto matmul = tmpl.find_value("matmul").get_obj();
    BOOST_CHECK_EQUAL(matmul.find_value("n").getInt<int>(), static_cast<int>(consensus.nMatMulDimension));
    BOOST_CHECK_EQUAL(matmul.find_value("b").getInt<int>(), static_cast<int>(consensus.nMatMulTranscriptBlockSize));
    BOOST_CHECK_EQUAL(matmul.find_value("r").getInt<int>(), static_cast<int>(consensus.nMatMulNoiseRank));
    BOOST_CHECK_EQUAL(matmul.find_value("q").getInt<uint64_t>(), static_cast<uint64_t>(consensus.nMatMulFieldModulus));

    BOOST_CHECK_EQUAL(tmpl.find_value("matmul_n").getInt<int>(), static_cast<int>(consensus.nMatMulDimension));
    BOOST_CHECK_EQUAL(tmpl.find_value("matmul_b").getInt<int>(), static_cast<int>(consensus.nMatMulTranscriptBlockSize));
    BOOST_CHECK_EQUAL(tmpl.find_value("matmul_r").getInt<int>(), static_cast<int>(consensus.nMatMulNoiseRank));

    const std::string seed_a = tmpl.find_value("seed_a").get_str();
    const std::string seed_b = tmpl.find_value("seed_b").get_str();
    BOOST_CHECK_EQUAL(seed_a.size(), 64U);
    BOOST_CHECK_EQUAL(seed_b.size(), 64U);
    BOOST_CHECK(seed_a != std::string(64, '0'));
    BOOST_CHECK(seed_b != std::string(64, '0'));

    const auto seed_derivation = tmpl.find_value("matmul_seed_derivation").get_obj();
    BOOST_CHECK_EQUAL(seed_derivation.find_value("parent_hash").get_str(), tmpl.find_value("previousblockhash").get_str());
    BOOST_CHECK_EQUAL(seed_derivation.find_value("parent_height").getInt<int>(), ActiveHeight());
    BOOST_CHECK_EQUAL(seed_derivation.find_value("height").getInt<int>(), ActiveHeight() + 1);
    BOOST_CHECK_EQUAL(seed_derivation.find_value("version").getInt<int32_t>(), tmpl.find_value("version").getInt<int32_t>());
    BOOST_CHECK_EQUAL(seed_derivation.find_value("time").getInt<int64_t>(), tmpl.find_value("curtime").getInt<int64_t>());
    BOOST_CHECK_EQUAL(seed_derivation.find_value("bits").get_str(), tmpl.find_value("bits").get_str());
    BOOST_CHECK_EQUAL(seed_derivation.find_value("nonce64").getInt<uint64_t>(), 0U);
    BOOST_CHECK_EQUAL(seed_derivation.find_value("matmul_dim").getInt<int>(), static_cast<int>(consensus.nMatMulDimension));
    BOOST_CHECK_EQUAL(seed_derivation.find_value("seed_a").get_str(), seed_a);
    BOOST_CHECK_EQUAL(seed_derivation.find_value("seed_b").get_str(), seed_b);
    BOOST_CHECK(!seed_derivation.find_value("scope").get_str().empty());
    BOOST_CHECK(!seed_derivation.find_value("rule").get_str().empty());

    CBlockHeader header;
    header.nVersion = tmpl.find_value("version").getInt<int32_t>();
    header.hashPrevBlock = ParseUint256HexChecked(tmpl.find_value("previousblockhash"));
    header.hashMerkleRoot = ParseUint256HexChecked(seed_derivation.find_value("merkleroot"));
    header.nTime = static_cast<uint32_t>(tmpl.find_value("curtime").getInt<int64_t>());
    header.nBits = ParseBitsHex(tmpl.find_value("bits").get_str());
    header.nNonce64 = seed_derivation.find_value("nonce64").getInt<uint64_t>();
    header.matmul_dim = static_cast<uint16_t>(seed_derivation.find_value("matmul_dim").getInt<int>());
    BOOST_REQUIRE(SetDeterministicMatMulSeeds(
        header,
        consensus,
        seed_derivation.find_value("height").getInt<int>(),
        seed_derivation.find_value("parent_median_time_past").getInt<int64_t>()));
    BOOST_CHECK_EQUAL(header.seed_a.GetHex(), seed_a);
    BOOST_CHECK_EQUAL(header.seed_b.GetHex(), seed_b);

    const auto mutable_fields = tmpl.find_value("mutable").get_array();
    bool saw_nonce64{false};
    bool saw_prevblock{false};
    for (unsigned int i = 0; i < mutable_fields.size(); ++i) {
        saw_nonce64 |= mutable_fields[i].get_str() == "nonce64";
        saw_prevblock |= mutable_fields[i].get_str() == "prevblock";
    }
    BOOST_CHECK(saw_nonce64);
    BOOST_CHECK(!saw_prevblock);
}

BOOST_AUTO_TEST_CASE(getblocktemplate_keeps_serving_when_chain_guard_reports_local_catch_up)
{
    SetMiningChainGuard(true);

    const auto tmpl = CallRPC("getblocktemplate", GBTParams()).get_obj();
    const auto chain_guard = tmpl.find_value("chain_guard").get_obj();
    BOOST_CHECK(!chain_guard.find_value("healthy").get_bool());
    BOOST_CHECK(!chain_guard.find_value("should_pause_mining").get_bool());
    BOOST_CHECK_EQUAL(chain_guard.find_value("reason").get_str(), "initial_block_download");
    BOOST_CHECK_EQUAL(chain_guard.find_value("recommended_action").get_str(), "mine_current_tip_and_catch_up");
}

// TEST: rpc_getmininginfo_algorithm
// TEST: rpc_getmininginfo_reports_capacity
BOOST_AUTO_TEST_CASE(getmininginfo_reports_matmul_algorithm)
{
    SetMiningChainGuard(false);
    (void)CallRPC("getblocktemplate", GBTParams());
    const auto info = CallRPC("getmininginfo").get_obj();
    const auto& consensus = m_node.chainman->GetConsensus();
    BOOST_CHECK_EQUAL(info.find_value("algorithm").get_str(), "matmul");
    BOOST_CHECK_EQUAL(info.find_value("powalgorithm").get_str(), "matmul");
    BOOST_CHECK_EQUAL(info.find_value("max_block_weight").getInt<int64_t>(), static_cast<int64_t>(MAX_BLOCK_WEIGHT));
    BOOST_CHECK_EQUAL(info.find_value("policy_block_max_weight").getInt<int64_t>(), static_cast<int64_t>(node::BlockAssembler::Options{}.nBlockMaxWeight));
    BOOST_CHECK_EQUAL(info.find_value("max_block_shielded_verify_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedVerifyCost));
    BOOST_CHECK_EQUAL(info.find_value("max_block_shielded_scan_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedScanUnits));
    BOOST_CHECK_EQUAL(info.find_value("max_block_shielded_tree_update_units").getInt<int64_t>(), static_cast<int64_t>(consensus.nMaxBlockShieldedTreeUpdateUnits));
    BOOST_CHECK_EQUAL(info.find_value("currentblockshieldedverifyunits").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(info.find_value("currentblockshieldedscanunits").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(info.find_value("currentblockshieldedtreeupdateunits").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(info.find_value("matmul_n").getInt<int>(), static_cast<int>(consensus.nMatMulDimension));
    BOOST_CHECK_EQUAL(info.find_value("matmul_b").getInt<int>(), static_cast<int>(consensus.nMatMulTranscriptBlockSize));
    BOOST_CHECK_EQUAL(info.find_value("matmul_r").getInt<int>(), static_cast<int>(consensus.nMatMulNoiseRank));

    const auto fork_health = info.find_value("fork_health").get_obj();
    BOOST_CHECK_EQUAL(fork_health.find_value("active_height").getInt<int>(), ActiveHeight());
    BOOST_CHECK(fork_health.find_value("active_hash").isStr());
    BOOST_CHECK_EQUAL(fork_health.find_value("total_tips").getInt<int64_t>(), 1);
    const auto fork_status_counts = fork_health.find_value("by_status").get_obj();
    BOOST_CHECK_EQUAL(fork_status_counts.find_value("active").getInt<int64_t>(), 1);
    BOOST_CHECK_EQUAL(fork_health.find_value("max_headers_only_branch_length").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(fork_health.find_value("max_invalid_branch_length").getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(fork_health.find_value("max_validated_fork_branch_length").getInt<int64_t>(), 0);

    const auto backend_runtime = info.find_value("backend_runtime").get_obj();
    BOOST_CHECK(backend_runtime.find_value("requested_backend").isStr());
    BOOST_CHECK(backend_runtime.find_value("active_backend").isStr());
    BOOST_CHECK(backend_runtime.find_value("backend_selection_reason").isStr());
    BOOST_CHECK(backend_runtime.find_value("required_backend_enabled").isBool());
    BOOST_CHECK(backend_runtime.find_value("required_backend_satisfied").isBool());
    BOOST_CHECK(backend_runtime.find_value("metal_fallbacks_to_cpu").isNum());
    BOOST_CHECK(backend_runtime.find_value("v4_dispatch").isObject());
    BOOST_CHECK(backend_runtime.find_value("v4_dispatch").get_obj().find_value("requests").isNum());
    BOOST_CHECK(backend_runtime.find_value("v4_dispatch").get_obj().find_value("metal_ok").isNum());
    BOOST_CHECK(backend_runtime.find_value("v4_dispatch").get_obj().find_value("cuda_ok").isNum());

    const auto time_policy = info.find_value("time_policy").get_obj();
    BOOST_CHECK_EQUAL(time_policy.find_value("height").getInt<int>(), ActiveHeight() + 1);
    BOOST_CHECK(time_policy.find_value("future_mtp_limit_active").isBool());
    BOOST_CHECK(time_policy.find_value("recommended_action").isStr());

    const auto first_run = info.find_value("first_run").get_obj();
    BOOST_CHECK(first_run.find_value("version").isStr());
    BOOST_CHECK(!first_run.find_value("version").get_str().empty());
    BOOST_CHECK_GE(first_run.find_value("uptime_s").getInt<int64_t>(), 0);
    BOOST_CHECK(first_run.find_value("network_active").isBool());
    BOOST_CHECK(first_run.find_value("mining_guard_enabled").isBool());
    BOOST_CHECK(first_run.find_value("min_peers").isNum());
    BOOST_CHECK(first_run.find_value("has_warnings").isBool());
    BOOST_CHECK(first_run.find_value("warnings_count").isNum());
    BOOST_CHECK_EQUAL(first_run.find_value("automatic_spend_atoms").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(first_run.find_value("difficulty").get_real(), info.find_value("difficulty").get_real());
    BOOST_CHECK_GE(first_run.find_value("tip_age_s").getInt<int64_t>(), 0);
    BOOST_CHECK(first_run.find_value("connections_total").isNum() || first_run.find_value("connections_total").isNull());
    BOOST_CHECK(first_run.find_value("connections_out").isNum() || first_run.find_value("connections_out").isNull());
    BOOST_CHECK(first_run.find_value("ibd_kind").isStr());
    BOOST_CHECK(first_run.find_value("template_issuable").isBool());
    BOOST_CHECK(first_run.find_value("challenge_issuable").isBool());
    BOOST_CHECK_EQUAL(first_run.find_value("challenge_rpc").get_str(), "getmatmulchallenge");
    BOOST_CHECK_EQUAL(first_run.find_value("peer_count_kind").get_str(), "chain_guard_outbound_sample");
    BOOST_CHECK(first_run.find_value("is_stale").isBool());
    if (first_run.exists("connections")) {
        BOOST_CHECK(first_run.find_value("connections").get_obj().find_value("total").isNum());
    }
    if (info.exists("matmul_digests_per_second")) {
        BOOST_CHECK_EQUAL(first_run.find_value("matmul_digests_per_second").get_real(),
                          info.find_value("matmul_digests_per_second").get_real());
    }
}

BOOST_AUTO_TEST_CASE(getmininginfo_reports_nonzero_matmul_rate_after_generate)
{
    (void)CallRPC("generateblock", GenerateBlockParams(/*submit=*/true));
    const auto info = CallRPC("getmininginfo").get_obj();
    BOOST_CHECK_GT(info.find_value("matmul_digests_per_second").get_real(), 0.0);
    BOOST_CHECK_GT(info.find_value("networkhashps").get_real(), 0.0);
}

BOOST_AUTO_TEST_CASE(getmininginfo_backend_runtime_includes_v4_dispatch_stats)
{
    matmul_v4::accel::ResetStats();

    CBlockHeader header{};
    header.nVersion = 0x20000000;
    header.nTime = 1'770'000'000;
    header.nBits = 0x207fffff;
    header.matmul_dim = 8;
    uint256 digest;
    std::vector<unsigned char> payload;
    BOOST_REQUIRE(matmul_v4::accel::ComputeDigestDispatched(header, /*n=*/8, /*rounds=*/2, digest, payload));

    const auto info = CallRPC("getmininginfo").get_obj();
    const auto backend = info.find_value("backend_runtime").get_obj();
    const auto v4 = backend.find_value("v4_dispatch").get_obj();
    BOOST_CHECK_GE(v4.find_value("requests").getInt<uint64_t>(), 1U);
    BOOST_CHECK_GE(backend.find_value("digest_requests").getInt<uint64_t>(), 1U);
    const uint64_t requested_total =
        backend.find_value("requested_cpu").getInt<uint64_t>()
        + backend.find_value("requested_metal").getInt<uint64_t>()
        + backend.find_value("requested_cuda").getInt<uint64_t>();
    BOOST_CHECK_GE(requested_total, 1U);
    // Issue 43: production v4 Metal kernels must move requested_metal / metal_successes,
    // not only the nested v4_dispatch object.
    const uint64_t v4_metal_ok =
        v4.find_value("metal_ok").getInt<uint64_t>() + v4.find_value("metal_batch_ok").getInt<uint64_t>();
    BOOST_CHECK_GE(backend.find_value("requested_metal").getInt<uint64_t>(), v4_metal_ok);
    BOOST_CHECK_GE(backend.find_value("metal_successes").getInt<uint64_t>(), v4_metal_ok);
}

BOOST_AUTO_TEST_CASE(getmatmulchallenge_solve_runtime_reports_v4_cuda_kernel_successes)
{
    matmul_v4::accel::ResetStats();

    CBlockHeader header{};
    header.nVersion = 0x20000000;
    header.nTime = 1'770'000'000;
    header.nBits = 0x207fffff;
    header.matmul_dim = 8;
    uint256 digest;
    std::vector<unsigned char> payload;
    BOOST_REQUIRE(matmul_v4::accel::ComputeDigestDispatched(header, /*n=*/8, /*rounds=*/2, digest, payload));

    const auto challenge = CallRPC("getmatmulchallenge").get_obj();
    const auto runtime = challenge.find_value("service_profile").get_obj().find_value("runtime_observability").get_obj();
    const auto solve = runtime.find_value("solve_runtime").get_obj();
    const auto backend = runtime.find_value("backend_runtime").get_obj();
    const auto v4 = backend.find_value("v4_dispatch").get_obj();
    const uint64_t v4_cuda_ok =
        v4.find_value("cuda_ok").getInt<uint64_t>() + v4.find_value("cuda_batch_ok").getInt<uint64_t>();
    BOOST_CHECK(solve.find_value("cuda_kernel_successes").isNum());
    BOOST_CHECK(solve.find_value("metal_kernel_successes").isNum());
    BOOST_CHECK_EQUAL(
        solve.find_value("cuda_kernel_successes").getInt<uint64_t>(),
        backend.find_value("cuda_successes").getInt<uint64_t>());
    BOOST_CHECK_GE(backend.find_value("requested_cuda").getInt<uint64_t>(), v4_cuda_ok);
    BOOST_CHECK_GE(backend.find_value("cuda_successes").getInt<uint64_t>(), v4_cuda_ok);
    BOOST_CHECK_GE(solve.find_value("cuda_kernel_successes").getInt<uint64_t>(), v4_cuda_ok);
}

BOOST_AUTO_TEST_CASE(getmininginfo_required_backend_satisfied_false_when_rc_quarantined)
{
    class ScopedEnv {
        std::string m_name;
        std::optional<std::string> m_previous;
    public:
        ScopedEnv(const char* name, const char* value) : m_name(name)
        {
            if (const char* prev = std::getenv(name)) {
                m_previous = std::string{prev};
            }
            test::SetEnv(name, value);
        }
        ~ScopedEnv()
        {
            if (m_previous) {
                test::SetEnv(m_name.c_str(), m_previous->c_str());
            } else {
                test::UnsetEnv(m_name.c_str());
            }
        }
    };

    matmul::v4::rc::ResetRCExactReplayProviderHealthForTest();
    // Pin both request and requirement to CPU so a GPU host still starts satisfied.
    ScopedEnv require_backend("BTX_MATMUL_REQUIRE_BACKEND", "cpu");
    ScopedEnv mining_backend("BTX_MATMUL_BACKEND", "cpu");

    const auto ok = CallRPC("getmininginfo").get_obj().find_value("backend_runtime").get_obj();
    BOOST_REQUIRE(ok.find_value("required_backend_enabled").get_bool());
    BOOST_CHECK(ok.find_value("required_backend_satisfied").get_bool());

    matmul::v4::rc::RCExactReplayProviderHealth quarantined;
    quarantined.quarantined = true;
    quarantined.reason = "test_quarantine";
    matmul::v4::rc::SetRCExactReplayProviderHealthForTest(quarantined);

    const auto bad = CallRPC("getmininginfo").get_obj().find_value("backend_runtime").get_obj();
    BOOST_CHECK(!bad.find_value("required_backend_satisfied").get_bool());
    BOOST_CHECK(
        bad.find_value("backend_requirement_reason").get_str().find("quarantined") !=
        std::string::npos);

    matmul::v4::rc::ResetRCExactReplayProviderHealthForTest();
    const auto restored = CallRPC("getmininginfo").get_obj().find_value("backend_runtime").get_obj();
    BOOST_CHECK(restored.find_value("required_backend_satisfied").get_bool());
}

BOOST_AUTO_TEST_CASE(getmatmulchallenge_reports_chain_guard_and_time_policy)
{
    SetMiningChainGuard(false);
    const auto challenge = CallRPC("getmatmulchallenge").get_obj();

    BOOST_CHECK_EQUAL(challenge.find_value("algorithm").get_str(), "matmul");
    BOOST_CHECK_EQUAL(challenge.find_value("height").getInt<int>(), ActiveHeight() + 1);

    const auto chain_guard = challenge.find_value("chain_guard").get_obj();
    BOOST_CHECK(!chain_guard.find_value("should_pause_mining").get_bool());

    const auto time_policy = challenge.find_value("time_policy").get_obj();
    const auto header_context = challenge.find_value("header_context").get_obj();
    BOOST_CHECK_EQUAL(time_policy.find_value("height").getInt<int>(), challenge.find_value("height").getInt<int>());
    BOOST_CHECK_EQUAL(time_policy.find_value("mintime").getInt<int64_t>(), challenge.find_value("mintime").getInt<int64_t>());
    BOOST_CHECK_EQUAL(time_policy.find_value("curtime").getInt<int64_t>(), header_context.find_value("time").getInt<int64_t>());
    if (challenge.exists("maxtime")) {
        BOOST_CHECK_EQUAL(time_policy.find_value("maxtime").getInt<int64_t>(), challenge.find_value("maxtime").getInt<int64_t>());
    }
}

BOOST_AUTO_TEST_CASE(getmatmulchallenge_work_profile_reports_parent_mtp_seed_v3)
{
    SetMiningChainGuard(false);

    auto& mutable_consensus = const_cast<Consensus::Params&>(m_node.chainman->GetConsensus());
    struct RestoreMatMulSeedHeights
    {
        Consensus::Params& consensus;
        int32_t saved_nonce_seed_height;
        int32_t saved_parent_mtp_seed_height;
        ~RestoreMatMulSeedHeights()
        {
            consensus.nMatMulNonceSeedHeight = saved_nonce_seed_height;
            consensus.nMatMulParentMtpSeedHeight = saved_parent_mtp_seed_height;
        }
    } restore_seed_heights{
        mutable_consensus,
        mutable_consensus.nMatMulNonceSeedHeight,
        mutable_consensus.nMatMulParentMtpSeedHeight};

    const int32_t next_height = ActiveHeight() + 1;
    mutable_consensus.nMatMulNonceSeedHeight = next_height;
    mutable_consensus.nMatMulParentMtpSeedHeight = next_height;

    const auto challenge = CallRPC("getmatmulchallenge").get_obj();
    const auto work_profile = challenge.find_value("work_profile").get_obj();
    const auto seed_access = work_profile.find_value("next_block_seed_access").get_obj();
    const std::string seed_rule = seed_access.find_value("seed_derivation_rule").get_str();

    BOOST_CHECK_EQUAL(seed_access.find_value("seed_derivation_scope").get_str(), "per_nonce_header_parent_mtp");
    BOOST_CHECK(seed_rule.find("BTX_MATMUL_SEED_V3") != std::string::npos);
    BOOST_CHECK(seed_rule.find("parent_median_time_past") != std::string::npos);
    BOOST_CHECK(!seed_access.find_value("winner_knows_next_seeds_first").get_bool());
    BOOST_CHECK(seed_access.find_value("private_parent_withholding_head_start_possible").get_bool());
    BOOST_CHECK_EQUAL(
        seed_access.find_value("private_parent_withholding_head_start_scope").get_str(),
        "standard_pow_parent_withholding_only");
    BOOST_CHECK_EQUAL(seed_access.find_value("template_mutations_preserve_seed").get_array().size(), 0U);

    const auto cross_nonce_reuse = work_profile.find_value("cross_nonce_reuse").get_obj();
    BOOST_CHECK(!cross_nonce_reuse.find_value("fixed_instance_reuse_possible").get_bool());
}

BOOST_AUTO_TEST_CASE(getmatmulchallenge_keeps_serving_when_chain_guard_reports_local_catch_up)
{
    SetMiningChainGuard(true);

    const auto challenge = CallRPC("getmatmulchallenge").get_obj();
    const auto chain_guard = challenge.find_value("chain_guard").get_obj();
    BOOST_CHECK(!chain_guard.find_value("healthy").get_bool());
    BOOST_CHECK(!chain_guard.find_value("should_pause_mining").get_bool());
    BOOST_CHECK_EQUAL(chain_guard.find_value("reason").get_str(), "initial_block_download");
    BOOST_CHECK_EQUAL(chain_guard.find_value("recommended_action").get_str(), "mine_current_tip_and_catch_up");
}

// TEST: mining_generate_block
// TEST: rpc_getblock_matmul_verbose
// TEST: mining_seeds_in_header
BOOST_AUTO_TEST_CASE(generateblock_mines_valid_matmul_block)
{
    SetMiningChainGuard(false);
    const int old_height = ActiveHeight();
    const auto& consensus = m_node.chainman->GetConsensus();
    const auto generated = CallRPC("generateblock", GenerateBlockParams(/*submit=*/true)).get_obj();
    const std::string hash = generated.find_value("hash").get_str();

    BOOST_CHECK_EQUAL(ActiveHeight(), old_height + 1);
    BOOST_CHECK_EQUAL(hash, ActiveTipHash().GetHex());

    UniValue getblock_params{UniValue::VARR};
    getblock_params.push_back(hash);
    getblock_params.push_back(1);
    const auto block = CallRPC("getblock", std::move(getblock_params)).get_obj();
    BOOST_CHECK_EQUAL(block.find_value("matmul_dim").getInt<int>(), static_cast<int>(consensus.nMatMulDimension));
    BOOST_CHECK_EQUAL(block.find_value("seed_a").get_str().size(), 64U);
    BOOST_CHECK_EQUAL(block.find_value("seed_b").get_str().size(), 64U);
    BOOST_CHECK_EQUAL(block.find_value("matmul_digest").get_str().size(), 64U);

    UniValue header_params{UniValue::VARR};
    header_params.push_back(hash);
    header_params.push_back(true);
    const auto header = CallRPC("getblockheader", std::move(header_params)).get_obj();
    BOOST_CHECK_EQUAL(header.find_value("matmul_dim").getInt<int>(), static_cast<int>(consensus.nMatMulDimension));
    BOOST_CHECK_EQUAL(header.find_value("seed_a").get_str().size(), 64U);
    BOOST_CHECK_EQUAL(header.find_value("seed_b").get_str().size(), 64U);
    BOOST_CHECK_EQUAL(header.find_value("matmul_digest").get_str().size(), 64U);
}

// Verbose getblockheader must work for headers-only index entries: operators
// walk competing branches via this RPC, and requiring the body made the node
// look like it lacked the header entirely ("Block not available").
BOOST_AUTO_TEST_CASE(getblockheader_verbose_works_for_headers_only_entry)
{
    SetMiningChainGuard(false);
    const auto& consensus = m_node.chainman->GetConsensus();
    BOOST_REQUIRE(consensus.fMatMulPOW);

    const auto generated = CallRPC("generateblock", GenerateBlockParams(/*submit=*/true)).get_obj();
    const std::string hash = generated.find_value("hash").get_str();
    const auto parsed = uint256::FromHex(hash);
    BOOST_REQUIRE(parsed.has_value());
    const uint256 block_hash = *parsed;

    // Snapshot MatMul header fields while the body is still present.
    UniValue header_params{UniValue::VARR};
    header_params.push_back(hash);
    header_params.push_back(true);
    const auto full = CallRPC("getblockheader", UniValue{header_params}).get_obj();
    const std::string digest = full.find_value("matmul_digest").get_str();
    const std::string seed_a = full.find_value("seed_a").get_str();
    const std::string seed_b = full.find_value("seed_b").get_str();
    const int64_t matmul_dim = full.find_value("matmul_dim").getInt<int64_t>();
    const std::string prev = full.find_value("previousblockhash").get_str();
    BOOST_CHECK(full.exists("nTx"));

    {
        LOCK(cs_main);
        CBlockIndex* index = m_node.chainman->m_blockman.LookupBlockIndex(block_hash);
        BOOST_REQUIRE(index != nullptr);
        BOOST_REQUIRE(index->nStatus & BLOCK_HAVE_DATA);
        index->nStatus &= ~BLOCK_HAVE_DATA;
        BOOST_REQUIRE(!(index->nStatus & BLOCK_HAVE_DATA));
    }

    // Verbose must not throw "Block not available"; PoW fields stay readable.
    const auto headers_only = CallRPC("getblockheader", std::move(header_params)).get_obj();
    BOOST_CHECK_EQUAL(headers_only.find_value("hash").get_str(), hash);
    BOOST_CHECK_EQUAL(headers_only.find_value("matmul_digest").get_str(), digest);
    BOOST_CHECK_EQUAL(headers_only.find_value("seed_a").get_str(), seed_a);
    BOOST_CHECK_EQUAL(headers_only.find_value("seed_b").get_str(), seed_b);
    BOOST_CHECK_EQUAL(headers_only.find_value("matmul_dim").getInt<int64_t>(), matmul_dim);
    BOOST_CHECK_EQUAL(headers_only.find_value("previousblockhash").get_str(), prev);
    // nTx is body-derived; omit rather than emit a misleading 0.
    BOOST_CHECK(!headers_only.exists("nTx"));

    // Non-verbose hex form continues to work.
    UniValue hex_params{UniValue::VARR};
    hex_params.push_back(hash);
    hex_params.push_back(false);
    const auto header_hex = CallRPC("getblockheader", std::move(hex_params)).get_str();
    BOOST_CHECK_GE(header_hex.size(), 160U);
}

// TEST: submitblock_accepts_valid_matmul_block
BOOST_AUTO_TEST_CASE(submitblock_accepts_valid_matmul_block)
{
    SetMiningChainGuard(false);
    const int old_height = ActiveHeight();
    const auto generated = CallRPC("generateblock", GenerateBlockParams(/*submit=*/false)).get_obj();
    const std::string block_hex = generated.find_value("hex").get_str();

    UniValue submit_params{UniValue::VARR};
    submit_params.push_back(block_hex);
    const UniValue submit_result = CallRPC("submitblock", std::move(submit_params));

    BOOST_CHECK(submit_result.isNull());
    BOOST_CHECK_EQUAL(ActiveHeight(), old_height + 1);
    BOOST_CHECK_EQUAL(generated.find_value("hash").get_str(), ActiveTipHash().GetHex());
}

BOOST_AUTO_TEST_CASE(submitblock_decodes_even_when_chain_guard_is_unhealthy)
{
    SetMiningChainGuard(false);
    const int old_height = ActiveHeight();

    SetMiningChainGuard(true);

    UniValue submit_params{UniValue::VARR};
    submit_params.push_back("00");

    BOOST_CHECK_EXCEPTION(
        CallRPC("submitblock", std::move(submit_params)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return RuntimeErrorContains(e, "Block decode failed");
        });
    BOOST_CHECK_EQUAL(ActiveHeight(), old_height);
}

BOOST_AUTO_TEST_CASE(submitblock_rejects_oversized_hex_before_decode)
{
    SetMiningChainGuard(false);
    const std::string oversized_hex(static_cast<size_t>(MAX_BLOCK_SERIALIZED_SIZE) * 2 + 2, '0');

    UniValue submit_params{UniValue::VARR};
    submit_params.push_back(oversized_hex);
    BOOST_CHECK_EXCEPTION(
        CallRPC("submitblock", std::move(submit_params)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return RuntimeErrorContains(e, "exceeds maximum serialized block size");
        });

    UniValue proposal{UniValue::VOBJ};
    proposal.pushKV("mode", "proposal");
    proposal.pushKV("data", oversized_hex);
    UniValue proposal_params{UniValue::VARR};
    proposal_params.push_back(std::move(proposal));
    BOOST_CHECK_EXCEPTION(
        CallRPC("getblocktemplate", std::move(proposal_params)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return RuntimeErrorContains(e, "exceeds maximum serialized block size");
        });

    CBlock decoded;
    BOOST_CHECK(!DecodeHexBlk(decoded, oversized_hex));
}

// TEST: mining_reject_tampered
// TEST: rpc_submitblock_rejects_invalid
BOOST_AUTO_TEST_CASE(submitblock_rejects_tampered_matmul_digest)
{
    SetMiningChainGuard(false);
    const int old_height = ActiveHeight();
    const auto generated = CallRPC("generateblock", GenerateBlockParams(/*submit=*/false)).get_obj();
    std::string bad_hex = generated.find_value("hex").get_str();

    constexpr size_t HEADER_BYTES_BEFORE_MATMUL_DIGEST = 4 + 32 + 32 + 4 + 4 + 8;
    const size_t digest_offset = HEADER_BYTES_BEFORE_MATMUL_DIGEST * 2;
    const size_t digest_len = 64;
    BOOST_REQUIRE(bad_hex.size() >= digest_offset + digest_len);
    bad_hex.replace(digest_offset, digest_len, digest_len, 'f');

    UniValue submit_params{UniValue::VARR};
    submit_params.push_back(bad_hex);
    const UniValue submit_result = CallRPC("submitblock", std::move(submit_params));

    BOOST_CHECK(submit_result.isStr());
    BOOST_CHECK_NE(submit_result.get_str().find("high-hash"), std::string::npos);
    BOOST_CHECK_EQUAL(ActiveHeight(), old_height);
}

// TEST: strict regtest mining emits the Freivalds payload and rejects blocks
// that strip it back out before submission.
BOOST_AUTO_TEST_CASE(submitblock_requires_freivalds_payload_when_consensus_demands_it)
{
    SetMiningChainGuard(false);
    const auto& consensus = m_node.chainman->GetConsensus();
    BOOST_REQUIRE(consensus.fMatMulPOW);
    BOOST_REQUIRE(consensus.fMatMulFreivaldsEnabled);
    BOOST_REQUIRE(consensus.fMatMulRequireProductPayload);

    const int old_height = ActiveHeight();
    const auto generated = CallRPC("generateblock", GenerateBlockParams(/*submit=*/false)).get_obj();
    CBlock block;
    BOOST_REQUIRE(DecodeHexBlkCompat(block, generated.find_value("hex").get_str()));
    BOOST_CHECK(HasMatMulFreivaldsPayload(block));

    block.matrix_c_data.clear();
    DataStream ss{};
    ss << TX_WITH_WITNESS(block);

    UniValue submit_params{UniValue::VARR};
    submit_params.push_back(HexStr(ss));
    const UniValue submit_result = CallRPC("submitblock", std::move(submit_params));

    BOOST_CHECK(submit_result.isStr());
    BOOST_CHECK_EQUAL(submit_result.get_str(), "missing-product-payload");
    BOOST_CHECK_EQUAL(ActiveHeight(), old_height);

    UniValue retry_params{UniValue::VARR};
    retry_params.push_back(generated.find_value("hex").get_str());
    const UniValue retry_result = CallRPC("submitblock", std::move(retry_params));

    BOOST_CHECK(retry_result.isNull());
    BOOST_CHECK_EQUAL(ActiveHeight(), old_height + 1);
    BOOST_CHECK_EQUAL(generated.find_value("hash").get_str(), ActiveTipHash().GetHex());
}

BOOST_AUTO_TEST_CASE(submitheader_rejects_matmul_header_only_work)
{
    SetMiningChainGuard(false);
    const auto generated = CallRPC("generateblock", GenerateBlockParams(/*submit=*/false)).get_obj();
    CBlock block;
    BOOST_REQUIRE(DecodeHexBlkCompat(block, generated.find_value("hex").get_str()));

    DataStream header_stream{};
    header_stream << block.GetBlockHeader();

    UniValue params{UniValue::VARR};
    params.push_back(HexStr(header_stream));
    BOOST_CHECK_EXCEPTION(
        CallRPC("submitheader", std::move(params)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return RuntimeErrorContains(e, "submitheader is not supported on MatMul");
        });
}

BOOST_AUTO_TEST_CASE(difficulty_health_reports_nonzero_best_header_lag)
{
    SetMiningChainGuard(false);
    const auto generated =
        CallRPC("generateblock", GenerateBlockParams(/*submit=*/true)).get_obj();
    BOOST_REQUIRE(!generated.find_value("hash").get_str().empty());

    UniValue health;
    {
        LOCK(cs_main);
        CBlockIndex* const original_best_header{
            m_node.chainman->m_best_header};
        BOOST_REQUIRE(original_best_header != nullptr);
        CBlockIndex synthetic_best_header;
        synthetic_best_header.nHeight =
            m_node.chainman->ActiveHeight() + 4;
        synthetic_best_header.pprev = original_best_header;
        m_node.chainman->SetBestHeader(&synthetic_best_header);
        struct BestHeaderRestore {
            ChainstateManager& chainman;
            CBlockIndex* original;
            ~BestHeaderRestore() { chainman.SetBestHeader(original); }
        } restore{*m_node.chainman, original_best_header};

        // Keep cs_main held until the RPC has consumed the synthetic height.
        // Its recursive acquisition is on this thread, while every background
        // reader remains excluded from the stack-backed test index.
        health = CallRPC("getdifficultyhealth").get_obj();
        // Regtest's configured maximum is zero. A hard header-lag gate would
        // reject this request; the current policy must remain diagnostic-only.
        BOOST_CHECK_NO_THROW(CallRPC("getblocktemplate", GBTParams()));
    }
    const auto network = health.find_value("network").get_obj();
    BOOST_CHECK_EQUAL(
        network.find_value("validated_tip_height").getInt<int>(),
        ActiveHeight());
    BOOST_CHECK_EQUAL(
        network.find_value("best_header_height").getInt<int>(),
        ActiveHeight() + 4);
    BOOST_CHECK_EQUAL(network.find_value("header_lag").getInt<int>(), 4);
}

BOOST_AUTO_TEST_CASE(difficulty_health_reads_blocks_without_holding_cs_main)
{
    MineBlocksWithSpacing(*this, 3, 90);
    node::BlockManager& blockman{m_node.chainman->m_blockman};
    const FlatFilePos block_pos{WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->pprev->GetBlockPos())};
    const FlatFilePos magic_pos{block_pos.nFile, block_pos.nPos - node::BLOCK_SERIALIZATION_HEADER_SIZE};
    const auto write_magic{[&](const MessageStartChars& magic) {
        AutoFile file{blockman.OpenBlockFile(magic_pos, /*fReadOnly=*/false)};
        BOOST_REQUIRE(!file.IsNull());
        file << magic;
        BOOST_REQUIRE_EQUAL(file.fclose(), 0);
    }};
    // Break the file magic of the block below the tip. The RPC's read of that
    // block then logs an error from inside the read loop, on the RPC thread.
    write_magic(MessageStartChars{});

    std::atomic<int> failed_reads{0};
    std::atomic<bool> cs_main_taken{false};
    const auto callback{LogInstance().PushBackCallback([&](const std::string& line) {
        if (line.find("Block magic mismatch") == std::string::npos) return;
        if (failed_reads++ > 0) return;
        // Another thread must be able to take cs_main while the RPC reads the
        // block. Give up after ten seconds instead of waiting for the RPC.
        std::thread other{[&] {
            const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{10}};
            do {
                TRY_LOCK(cs_main, locked);
                if (locked) {
                    cs_main_taken = true;
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds{1});
            } while (std::chrono::steady_clock::now() < deadline);
        }};
        other.join();
    })};
    std::optional<UniValue> health;
    std::string error;
    try {
        health = CallRPC("getdifficultyhealth");
    } catch (const std::exception& e) {
        error = e.what();
    }
    LogInstance().DeleteCallback(callback);
    write_magic(m_node.chainman->GetParams().MessageStart());

    BOOST_REQUIRE_MESSAGE(error.empty(), error);
    BOOST_CHECK_EQUAL(failed_reads.load(), 1);
    BOOST_CHECK_MESSAGE(cs_main_taken.load(), "cs_main was held while getdifficultyhealth read a block");
    // Genesis and three mined blocks, less the unreadable one.
    BOOST_CHECK_EQUAL(health->find_value("reward_distribution").find_value("count").getInt<int>(), 3);
}

BOOST_AUTO_TEST_CASE(difficulty_window_is_clamped_to_the_chain)
{
    MineBlocksWithSpacing(*this, 6, 180);
    const int height{ActiveHeight()};
    constexpr int window_blocks{std::numeric_limits<int>::max()};

    UniValue health_params{UniValue::VARR};
    health_params.push_back(window_blocks);
    std::optional<UniValue> health;
    std::optional<UniValue> service;
    std::string health_error;
    std::string service_error;
    {
        // A reservation sized by window_blocks needs about 16 GiB, so it
        // fails under this limit on Linux.
        AddressSpaceLimit limit{uint64_t{4} << 30};
#ifdef __linux__
        BOOST_REQUIRE(limit.Active());
#endif
        try {
            health = CallRPC("getdifficultyhealth", health_params);
        } catch (const std::exception& e) {
            health_error = e.what();
        }
        try {
            service = CallRPC(
                "getmatmulservicechallenge",
                GetMatMulServiceChallengeParams(
                    "rate_limit",
                    "adaptive:/v1/window",
                    "user:window@example.com",
                    2.0,
                    300,
                    0.10,
                    0.20,
                    "adaptive_window",
                    window_blocks));
        } catch (const std::exception& e) {
            service_error = e.what();
        }
    }

    BOOST_CHECK_MESSAGE(health_error.empty(), "getdifficultyhealth: " + health_error);
    BOOST_CHECK_MESSAGE(service_error.empty(), "getmatmulservicechallenge: " + service_error);
    BOOST_REQUIRE(health.has_value() && service.has_value());

    BOOST_CHECK_EQUAL(health->find_value("window_blocks").getInt<int>(), window_blocks);
    BOOST_CHECK_EQUAL(health->find_value("recent").find_value("count").getInt<int>(), height);
    BOOST_CHECK_EQUAL(health->find_value("reward_distribution").find_value("count").getInt<int>(), height + 1);

    const int anchor_height{service->find_value("binding").find_value("anchor_height").getInt<int>()};
    BOOST_CHECK_EQUAL(anchor_height, height);
    const auto difficulty_resolution = service->find_value("challenge")
                                           .find_value("service_profile")
                                           .find_value("difficulty_resolution")
                                           .get_obj();
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("window_blocks").getInt<int>(), window_blocks);
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("observed_interval_count").getInt<int>(), anchor_height);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("observed_mean_interval_s").get_real(), 180.0, 0.0001);
}

// TEST: rpc_matmul_service_profile_runtime_observability
BOOST_AUTO_TEST_CASE(matmul_service_profile_reports_measured_runtime_and_network_proxy)
{
    auto& mutable_consensus = const_cast<Consensus::Params&>(m_node.chainman->GetConsensus());
    auto& reorg_profile = const_cast<kernel::ReorgProtectionProfile&>(m_node.chainman->m_options.reorg_protection_profile);
    auto& deep_reorg_action = const_cast<kernel::DeepReorgAction&>(m_node.chainman->m_options.deep_reorg_action);
    auto& max_reorg_depth_warn = const_cast<std::optional<uint32_t>&>(m_node.chainman->m_options.max_reorg_depth_warn);
    auto& max_reorg_depth_park = const_cast<std::optional<uint32_t>&>(m_node.chainman->m_options.max_reorg_depth_park);
    auto& local_finality_depth = const_cast<std::optional<uint32_t>&>(m_node.chainman->m_options.local_finality_depth);
    struct RestoreReorgProtectionOptions
    {
        Consensus::Params& consensus;
        int32_t saved_reorg_start_height;
        kernel::ReorgProtectionProfile& profile;
        kernel::ReorgProtectionProfile saved_profile;
        kernel::DeepReorgAction& action;
        kernel::DeepReorgAction saved_action;
        std::optional<uint32_t>& warn_depth;
        std::optional<uint32_t> saved_warn_depth;
        std::optional<uint32_t>& park_depth;
        std::optional<uint32_t> saved_park_depth;
        std::optional<uint32_t>& finality_depth;
        std::optional<uint32_t> saved_finality_depth;
        ~RestoreReorgProtectionOptions()
        {
            consensus.nReorgProtectionStartHeight = saved_reorg_start_height;
            profile = saved_profile;
            action = saved_action;
            warn_depth = saved_warn_depth;
            park_depth = saved_park_depth;
            finality_depth = saved_finality_depth;
        }
    } restore_reorg_options{
        mutable_consensus,
        mutable_consensus.nReorgProtectionStartHeight,
        reorg_profile,
        reorg_profile,
        deep_reorg_action,
        deep_reorg_action,
        max_reorg_depth_warn,
        max_reorg_depth_warn,
        max_reorg_depth_park,
        max_reorg_depth_park,
        local_finality_depth,
        local_finality_depth};

    mutable_consensus.nReorgProtectionStartHeight = 0;
    reorg_profile = kernel::ReorgProtectionProfile::EMERGENCY;
    deep_reorg_action = kernel::DeepReorgAction::PARK;
    max_reorg_depth_warn.reset();
    max_reorg_depth_park.reset();
    local_finality_depth.reset();
    const auto emergency_profile = kernel::GetReorgProtectionProfileSettings(kernel::ReorgProtectionProfile::EMERGENCY);

    ResetMatMulSolvePipelineStats();
    ResetMatMulDigestCompareStats();
    ResetMatMulSolveRuntimeStats();
    ResetMatMulValidationRuntimeStats();
    ResetReorgProtectionRuntimeStats();
    RecordRejectedReorgDepth(
        /*reorg_depth=*/248,
        /*max_reorg_depth=*/emergency_profile.park_depth,
        /*old_tip_height=*/53'086,
        /*fork_height=*/52'838,
        /*candidate_height=*/53'347);

    const auto generated = CallRPC("generateblock", GenerateBlockParams(/*submit=*/true)).get_obj();
    BOOST_CHECK(!generated.find_value("hash").get_str().empty());

    UniValue params{UniValue::VARR};
    params.push_back(1.0);
    params.push_back(0.25);
    params.push_back(0.75);
    const auto profile = CallRPC("getmatmulchallengeprofile", std::move(params)).get_obj();
    const auto service_profile = profile.find_value("service_profile").get_obj();
    const auto runtime = service_profile.find_value("runtime_observability").get_obj();

    const auto solve_runtime = runtime.find_value("solve_runtime").get_obj();
    BOOST_CHECK_GE(solve_runtime.find_value("attempts").getInt<uint64_t>(), 1U);
    BOOST_CHECK_GE(solve_runtime.find_value("solved_attempts").getInt<uint64_t>(), 1U);
    BOOST_CHECK_GE(solve_runtime.find_value("total_elapsed_ms").get_real(), 0.0);
    BOOST_CHECK_GT(solve_runtime.find_value("last_elapsed_ms").get_real(), 0.0);
    BOOST_CHECK_GE(solve_runtime.find_value("max_elapsed_ms").get_real(), solve_runtime.find_value("last_elapsed_ms").get_real());

    const auto& consensus = m_node.chainman->GetConsensus();
    const bool product_digest_active = consensus.IsMatMulProductDigestActive(ActiveHeight());
    const auto validation_runtime = runtime.find_value("validation_runtime").get_obj();
    BOOST_CHECK_GE(validation_runtime.find_value("phase2_checks").getInt<uint64_t>(), 1U);
    BOOST_CHECK_GE(validation_runtime.find_value("freivalds_checks").getInt<uint64_t>(), 1U);
    BOOST_CHECK_GE(validation_runtime.find_value("successful_checks").getInt<uint64_t>(), 1U);
    BOOST_CHECK_GE(validation_runtime.find_value("failed_checks").getInt<uint64_t>(), 0U);
    BOOST_CHECK_GT(validation_runtime.find_value("last_phase2_elapsed_ms").get_real(), 0.0);
    BOOST_CHECK_GT(validation_runtime.find_value("last_freivalds_elapsed_ms").get_real(), 0.0);
    if (product_digest_active) {
        BOOST_CHECK_EQUAL(validation_runtime.find_value("transcript_checks").getInt<uint64_t>(), 0U);
        BOOST_CHECK_EQUAL(validation_runtime.find_value("last_transcript_elapsed_ms").get_real(), 0.0);
    } else {
        BOOST_CHECK_GE(validation_runtime.find_value("transcript_checks").getInt<uint64_t>(), 1U);
        BOOST_CHECK_GT(validation_runtime.find_value("last_transcript_elapsed_ms").get_real(), 0.0);
    }

    const auto propagation_proxy = runtime.find_value("propagation_proxy").get_obj();
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("connected_peers").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("outbound_peers").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("synced_outbound_peers").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("manual_outbound_peers").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("outbound_peers_missing_sync_height").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("outbound_peers_beyond_sync_lag").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("recent_block_announcing_outbound_peers").getInt<int>(), 0);
    BOOST_CHECK(propagation_proxy.find_value("outbound_peer_diagnostics").get_array().empty());
    BOOST_CHECK_EQUAL(
        propagation_proxy.find_value("validated_tip_height").getInt<int>(),
        ActiveHeight());
    BOOST_CHECK_EQUAL(
        propagation_proxy.find_value("best_header_height").getInt<int>(),
        ActiveHeight());
    BOOST_CHECK_EQUAL(propagation_proxy.find_value("header_lag").getInt<int>(), 0);

    const auto reorg_protection = runtime.find_value("reorg_protection").get_obj();
    BOOST_CHECK(reorg_protection.find_value("enabled").get_bool());
    BOOST_CHECK(reorg_protection.find_value("active").get_bool());
    BOOST_CHECK_EQUAL(reorg_protection.find_value("profile").get_str(), "emergency");
    BOOST_CHECK_EQUAL(reorg_protection.find_value("action").get_str(), "park");
    BOOST_CHECK_EQUAL(reorg_protection.find_value("current_tip_height").getInt<int>(), ActiveHeight());
    BOOST_CHECK_EQUAL(reorg_protection.find_value("start_height").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("warn_depth").getInt<int>(), static_cast<int>(emergency_profile.warn_depth));
    BOOST_CHECK(reorg_protection.find_value("parking_enabled").get_bool());
    BOOST_CHECK(!reorg_protection.find_value("follows_most_work").get_bool());
    BOOST_CHECK_EQUAL(reorg_protection.find_value("park_depth").getInt<int>(), 6);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("local_finality_depth").getInt<int>(), static_cast<int>(emergency_profile.finality_depth));
    BOOST_CHECK_EQUAL(reorg_protection.find_value("hysteresis_depth").getInt<int>(), static_cast<int>(emergency_profile.hysteresis_depth));
    BOOST_CHECK_EQUAL(reorg_protection.find_value("hysteresis_work_margin").getInt<int>(), static_cast<int>(emergency_profile.hysteresis_work_margin));
    BOOST_CHECK_EQUAL(reorg_protection.find_value("locally_finalized_height").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("max_reorg_depth").getInt<int>(), 6);
    const int64_t expected_consensus_max_reorg_depth{
        consensus.nMaxReorgDepth != std::numeric_limits<uint32_t>::max()
            ? static_cast<int64_t>(consensus.nMaxReorgDepth)
            : 0};
    BOOST_CHECK_EQUAL(reorg_protection.find_value("consensus_max_reorg_depth").getInt<int64_t>(), expected_consensus_max_reorg_depth);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("rejected_reorgs").getInt<uint64_t>(), 1U);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("deepest_rejected_reorg_depth").getInt<int>(), 248);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("last_rejected_reorg_depth").getInt<int>(), 248);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("last_rejected_max_reorg_depth").getInt<int>(), 6);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("deferred_reorgs").getInt<uint64_t>(), 0U);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("deepest_deferred_reorg_depth").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("last_deferred_required_work_margin").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("last_rejected_tip_height").getInt<int>(), 53'086);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("last_rejected_fork_height").getInt<int>(), 52'838);
    BOOST_CHECK_EQUAL(reorg_protection.find_value("last_rejected_candidate_height").getInt<int>(), 53'347);
    BOOST_CHECK_GT(reorg_protection.find_value("last_rejected_unix").getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeprofile_returns_network_relative_issue_defaults)
{
    const auto profile = CallRPC(
        "getmatmulservicechallengeprofile",
        GetMatMulServiceChallengeProfileParams(
            "balanced",
            0.25,
            0.75,
            0.25,
            30.0,
            1.0,
            "fixed",
            24,
            4,
            25.0)).get_obj();

    BOOST_REQUIRE(profile.find_value("profile").isObject());
    const auto resolved = profile.find_value("profile").get_obj();
    BOOST_CHECK_EQUAL(resolved.find_value("name").get_str(), "balanced");
    BOOST_CHECK_EQUAL(resolved.find_value("difficulty_label").get_str(), "normal");
    BOOST_CHECK_EQUAL(resolved.find_value("effort_tier").getInt<int>(), 2);
    BOOST_CHECK(!resolved.find_value("description").get_str().empty());
    BOOST_CHECK_EQUAL(resolved.find_value("solve_time_multiplier").get_real(), 1.0);
    BOOST_CHECK_EQUAL(resolved.find_value("min_solve_time_s").get_real(), 0.25);
    BOOST_CHECK_EQUAL(resolved.find_value("max_solve_time_s").get_real(), 30.0);
    BOOST_CHECK(!resolved.find_value("clamped").get_bool());

    const double expected_target =
        std::clamp(
            static_cast<double>(m_node.chainman->GetConsensus().nPowTargetSpacing) / 45.0,
            0.25,
            30.0);
    BOOST_CHECK_CLOSE(
        resolved.find_value("recommended_target_solve_time_s").get_real(),
        expected_target,
        0.0001);
    BOOST_CHECK_CLOSE(
        resolved.find_value("resolved_target_solve_time_s").get_real(),
        expected_target,
        0.0001);
    BOOST_CHECK_CLOSE(
        resolved.find_value("estimated_average_node_solve_time_s").get_real(),
        expected_target,
        0.0001);
    BOOST_CHECK_CLOSE(
        resolved.find_value("estimated_average_node_total_time_s").get_real(),
        expected_target + 0.25 + 0.75,
        0.0001);
    BOOST_CHECK_CLOSE(
        resolved.find_value("estimated_average_node_challenges_per_hour").get_real(),
        3600.0 / (expected_target + 1.0),
        0.0001);
    BOOST_REQUIRE(resolved.find_value("operator_capacity").isObject());
    const auto operator_capacity = resolved.find_value("operator_capacity").get_obj();
    BOOST_CHECK_EQUAL(operator_capacity.find_value("estimation_basis").get_str(), "average_node");
    BOOST_CHECK_EQUAL(operator_capacity.find_value("solver_parallelism").getInt<int>(), 4);
    BOOST_CHECK_EQUAL(operator_capacity.find_value("solver_duty_cycle_pct").get_real(), 25.0);
    BOOST_CHECK_CLOSE(operator_capacity.find_value("effective_parallelism").get_real(), 1.0, 0.0001);
    BOOST_CHECK_CLOSE(operator_capacity.find_value("budgeted_solver_seconds_per_hour").get_real(), 3600.0, 0.0001);
    BOOST_CHECK_CLOSE(
        operator_capacity.find_value("estimated_sustained_solves_per_hour").get_real(),
        3600.0 / (expected_target + 1.0),
        0.0001);
    BOOST_CHECK_CLOSE(
        operator_capacity.find_value("estimated_mean_seconds_between_solves").get_real(),
        expected_target + 1.0,
        0.0001);
    BOOST_REQUIRE(resolved.find_value("difficulty_resolution").isObject());
    const auto difficulty_resolution = resolved.find_value("difficulty_resolution").get_obj();
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("mode").get_str(), "fixed");
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("window_blocks").getInt<int>(), 24);
    BOOST_CHECK_CLOSE(
        difficulty_resolution.find_value("resolved_solve_time_s").get_real(),
        expected_target,
        0.0001);

    BOOST_REQUIRE(resolved.find_value("issue_defaults").isObject());
    const auto defaults = resolved.find_value("issue_defaults").get_obj();
    BOOST_CHECK_EQUAL(defaults.find_value("rpc").get_str(), "getmatmulservicechallenge");
    BOOST_CHECK_EQUAL(defaults.find_value("profile_name").get_str(), "balanced");
    BOOST_CHECK_EQUAL(defaults.find_value("difficulty_label").get_str(), "normal");
    BOOST_CHECK_CLOSE(
        defaults.find_value("target_solve_time_s").get_real(),
        expected_target,
        0.0001);
    BOOST_CHECK_EQUAL(defaults.find_value("validation_overhead_s").get_real(), 0.25);
    BOOST_CHECK_EQUAL(defaults.find_value("propagation_overhead_s").get_real(), 0.75);
    BOOST_CHECK_EQUAL(defaults.find_value("difficulty_policy").get_str(), "fixed");
    BOOST_CHECK_EQUAL(defaults.find_value("difficulty_window_blocks").getInt<int>(), 24);
    BOOST_CHECK_EQUAL(defaults.find_value("min_solve_time_s").get_real(), 0.25);
    BOOST_CHECK_EQUAL(defaults.find_value("max_solve_time_s").get_real(), 30.0);
    BOOST_CHECK_EQUAL(defaults.find_value("solver_parallelism").getInt<int>(), 4);
    BOOST_CHECK_EQUAL(defaults.find_value("solver_duty_cycle_pct").get_real(), 25.0);

    BOOST_REQUIRE(resolved.find_value("profile_issue_defaults").isObject());
    const auto profile_defaults = resolved.find_value("profile_issue_defaults").get_obj();
    BOOST_CHECK_EQUAL(profile_defaults.find_value("rpc").get_str(), "issuematmulservicechallengeprofile");
    BOOST_CHECK_EQUAL(profile_defaults.find_value("profile_name").get_str(), "balanced");
    BOOST_CHECK_EQUAL(profile_defaults.find_value("difficulty_label").get_str(), "normal");
    BOOST_CHECK_EQUAL(profile_defaults.find_value("solve_time_multiplier").get_real(), 1.0);
    BOOST_CHECK_EQUAL(profile_defaults.find_value("solver_parallelism").getInt<int>(), 4);
    BOOST_CHECK_EQUAL(profile_defaults.find_value("solver_duty_cycle_pct").get_real(), 25.0);

    BOOST_REQUIRE(profile.find_value("challenge_profile").isObject());
    const auto challenge_profile = profile.find_value("challenge_profile").get_obj();
    BOOST_REQUIRE(challenge_profile.find_value("service_profile").isObject());
    const auto service_profile = challenge_profile.find_value("service_profile").get_obj();
    BOOST_CHECK_CLOSE(
        service_profile.find_value("solve_time_target_s").get_real(),
        expected_target,
        0.0001);
    BOOST_CHECK_EQUAL(service_profile.find_value("validation_overhead_s").get_real(), 0.25);
    BOOST_CHECK_EQUAL(service_profile.find_value("propagation_overhead_s").get_real(), 0.75);
    BOOST_REQUIRE(service_profile.find_value("operator_capacity").isObject());
    BOOST_CHECK_EQUAL(
        service_profile.find_value("operator_capacity").get_obj().find_value("solver_parallelism").getInt<int>(),
        4);
    BOOST_CHECK_EQUAL(
        service_profile.find_value("operator_capacity").get_obj().find_value("solver_duty_cycle_pct").get_real(),
        25.0);
    BOOST_REQUIRE(service_profile.find_value("difficulty_resolution").isObject());
    BOOST_CHECK_EQUAL(
        service_profile.find_value("difficulty_resolution").get_obj().find_value("mode").get_str(),
        "fixed");
}

BOOST_AUTO_TEST_CASE(listmatmulservicechallengeprofiles_returns_profile_catalog)
{
    const auto catalog = CallRPC(
        "listmatmulservicechallengeprofiles",
        ListMatMulServiceChallengeProfilesParams(
            0.25,
            0.75,
            0.25,
            30.0,
            1.0,
            "fixed",
            24,
            4,
            25.0)).get_obj();

    BOOST_CHECK_EQUAL(catalog.find_value("default_profile").get_str(), "balanced");
    BOOST_CHECK_EQUAL(catalog.find_value("default_difficulty_label").get_str(), "normal");
    BOOST_REQUIRE(catalog.find_value("profiles").isArray());
    const auto profiles = catalog.find_value("profiles").get_array();
    BOOST_CHECK_EQUAL(profiles.size(), 4U);
    BOOST_CHECK_EQUAL(profiles[0].get_obj().find_value("name").get_str(), "interactive");
    BOOST_CHECK_EQUAL(profiles[0].get_obj().find_value("difficulty_label").get_str(), "easy");
    BOOST_CHECK_EQUAL(profiles[1].get_obj().find_value("name").get_str(), "balanced");
    BOOST_CHECK_EQUAL(profiles[1].get_obj().find_value("difficulty_label").get_str(), "normal");
    BOOST_CHECK_EQUAL(profiles[2].get_obj().find_value("name").get_str(), "strict");
    BOOST_CHECK_EQUAL(profiles[2].get_obj().find_value("difficulty_label").get_str(), "hard");
    BOOST_CHECK_EQUAL(profiles[3].get_obj().find_value("name").get_str(), "background");
    BOOST_CHECK_EQUAL(profiles[3].get_obj().find_value("difficulty_label").get_str(), "idle");
    BOOST_CHECK_EQUAL(
        profiles[1].get_obj().find_value("operator_capacity").get_obj().find_value("solver_parallelism").getInt<int>(),
        4);
    BOOST_CHECK_EQUAL(
        profiles[1].get_obj().find_value("operator_capacity").get_obj().find_value("solver_duty_cycle_pct").get_real(),
        25.0);
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeplan_returns_direct_and_profile_defaults)
{
    const auto plan = CallRPC(
        "getmatmulservicechallengeplan",
        GetMatMulServiceChallengePlanParams(
            "solves_per_hour",
            1200.0,
            0.25,
            0.75,
            "fixed",
            24,
            0.25,
            30.0,
            4,
            25.0)).get_obj();

    BOOST_REQUIRE(plan.find_value("objective").isObject());
    const auto objective = plan.find_value("objective").get_obj();
    BOOST_CHECK_EQUAL(objective.find_value("mode").get_str(), "solves_per_hour");
    BOOST_CHECK_CLOSE(objective.find_value("requested_value").get_real(), 1200.0, 0.0001);
    BOOST_CHECK_CLOSE(objective.find_value("requested_total_target_s").get_real(), 3.0, 0.0001);
    BOOST_CHECK_CLOSE(objective.find_value("requested_resolved_solve_time_s").get_real(), 2.0, 0.0001);

    BOOST_REQUIRE(plan.find_value("plan").isObject());
    const auto resolved_plan = plan.find_value("plan").get_obj();
    BOOST_CHECK(resolved_plan.find_value("objective_satisfied").get_bool());
    BOOST_CHECK_CLOSE(resolved_plan.find_value("requested_base_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_CLOSE(resolved_plan.find_value("resolved_target_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_CLOSE(resolved_plan.find_value("resolved_total_target_s").get_real(), 3.0, 0.0001);
    BOOST_REQUIRE(resolved_plan.find_value("difficulty_resolution").isObject());
    BOOST_CHECK_EQUAL(
        resolved_plan.find_value("difficulty_resolution").get_obj().find_value("mode").get_str(),
        "fixed");
    BOOST_REQUIRE(resolved_plan.find_value("operator_capacity").isObject());
    BOOST_CHECK_CLOSE(
        resolved_plan.find_value("operator_capacity").get_obj().find_value("estimated_sustained_solves_per_hour").get_real(),
        1200.0,
        0.0001);
    BOOST_REQUIRE(resolved_plan.find_value("objective_gap").isObject());
    BOOST_CHECK_CLOSE(
        resolved_plan.find_value("objective_gap").get_obj().find_value("headroom_pct").get_real(),
        0.0,
        0.0001);
    BOOST_REQUIRE(resolved_plan.find_value("issue_defaults").isObject());
    const auto issue_defaults = resolved_plan.find_value("issue_defaults").get_obj();
    BOOST_CHECK_EQUAL(issue_defaults.find_value("rpc").get_str(), "getmatmulservicechallenge");
    BOOST_CHECK_CLOSE(issue_defaults.find_value("target_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_CLOSE(issue_defaults.find_value("resolved_target_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_EQUAL(issue_defaults.find_value("solver_parallelism").getInt<int>(), 4);
    BOOST_CHECK_EQUAL(issue_defaults.find_value("solver_duty_cycle_pct").get_real(), 25.0);

    BOOST_REQUIRE(plan.find_value("recommended_profile").isObject());
    const auto recommended_profile = plan.find_value("recommended_profile").get_obj();
    BOOST_CHECK_EQUAL(recommended_profile.find_value("name").get_str(), "balanced");
    BOOST_CHECK_CLOSE(recommended_profile.find_value("solve_time_multiplier").get_real(), 1.0, 0.0001);
    BOOST_CHECK(recommended_profile.find_value("objective_satisfied").get_bool());
    BOOST_CHECK_CLOSE(recommended_profile.find_value("resolved_total_target_s").get_real(), 3.0, 0.0001);
    BOOST_REQUIRE(recommended_profile.find_value("issue_defaults").isObject());
    BOOST_CHECK_CLOSE(
        recommended_profile.find_value("issue_defaults").get_obj().find_value("resolved_target_solve_time_s").get_real(),
        2.0,
        0.0001);
    BOOST_REQUIRE(recommended_profile.find_value("profile_issue_defaults").isObject());
    BOOST_CHECK_CLOSE(
        recommended_profile.find_value("profile_issue_defaults").get_obj().find_value("resolved_target_solve_time_s").get_real(),
        2.0,
        0.0001);

    BOOST_REQUIRE(plan.find_value("candidate_profiles").isArray());
    const auto candidate_profiles = plan.find_value("candidate_profiles").get_array();
    BOOST_CHECK_EQUAL(candidate_profiles.size(), 4U);
    BOOST_CHECK_EQUAL(candidate_profiles[0].get_obj().find_value("name").get_str(), "balanced");

    BOOST_REQUIRE(plan.find_value("challenge_profile").isObject());
    const auto challenge_profile = plan.find_value("challenge_profile").get_obj();
    BOOST_REQUIRE(challenge_profile.find_value("service_profile").isObject());
    BOOST_CHECK_CLOSE(
        challenge_profile.find_value("service_profile").get_obj().find_value("solve_time_target_s").get_real(),
        2.0,
        0.0001);
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeplan_inverts_adaptive_window_targets)
{
    MineBlocksWithSpacing(*this, 6, 180);

    const auto plan = CallRPC(
        "getmatmulservicechallengeplan",
        GetMatMulServiceChallengePlanParams(
            "solves_per_hour",
            450.0,
            0.25,
            0.75,
            "adaptive_window",
            4,
            0.25,
            30.0,
            1,
            100.0)).get_obj();

    const auto objective = plan.find_value("objective").get_obj();
    BOOST_CHECK_CLOSE(objective.find_value("requested_total_target_s").get_real(), 8.0, 0.0001);
    BOOST_CHECK_CLOSE(objective.find_value("requested_resolved_solve_time_s").get_real(), 7.0, 0.0001);

    const auto resolved_plan = plan.find_value("plan").get_obj();
    BOOST_CHECK_CLOSE(resolved_plan.find_value("requested_base_solve_time_s").get_real(), 3.5, 0.0001);
    BOOST_CHECK_CLOSE(resolved_plan.find_value("resolved_target_solve_time_s").get_real(), 7.0, 0.0001);
    BOOST_REQUIRE(resolved_plan.find_value("difficulty_resolution").isObject());
    const auto difficulty_resolution = resolved_plan.find_value("difficulty_resolution").get_obj();
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("mode").get_str(), "adaptive_window");
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("base_solve_time_s").get_real(), 3.5, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("adjusted_solve_time_s").get_real(), 7.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("resolved_solve_time_s").get_real(), 7.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("interval_scale").get_real(), 2.0, 0.0001);
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("observed_interval_count").getInt<int>(), 4);
    BOOST_REQUIRE(resolved_plan.find_value("issue_defaults").isObject());
    BOOST_CHECK_CLOSE(
        resolved_plan.find_value("issue_defaults").get_obj().find_value("target_solve_time_s").get_real(),
        3.5,
        0.0001);
    BOOST_CHECK_CLOSE(
        resolved_plan.find_value("issue_defaults").get_obj().find_value("resolved_target_solve_time_s").get_real(),
        7.0,
        0.0001);

    BOOST_REQUIRE(plan.find_value("recommended_profile").isObject());
    const auto recommended_profile = plan.find_value("recommended_profile").get_obj();
    BOOST_CHECK_EQUAL(recommended_profile.find_value("name").get_str(), "strict");
    BOOST_CHECK_CLOSE(recommended_profile.find_value("solve_time_multiplier").get_real(), 0.7, 0.0001);
    BOOST_CHECK_CLOSE(recommended_profile.find_value("resolved_total_target_s").get_real(), 8.0, 0.0001);
    BOOST_CHECK_CLOSE(
        recommended_profile.find_value("objective_gap").get_obj().find_value("headroom_pct").get_real(),
        0.0,
        0.0001);
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeplan_clamps_fixed_mode_to_bounds)
{
    const auto plan = CallRPC(
        "getmatmulservicechallengeplan",
        GetMatMulServiceChallengePlanParams(
            "solves_per_hour",
            1200.0,
            0.25,
            0.75,
            "fixed",
            24,
            0.25,
            1.0,
            4,
            25.0)).get_obj();

    const auto objective = plan.find_value("objective").get_obj();
    BOOST_CHECK_CLOSE(objective.find_value("requested_resolved_solve_time_s").get_real(), 2.0, 0.0001);

    BOOST_REQUIRE(plan.find_value("plan").isObject());
    const auto resolved_plan = plan.find_value("plan").get_obj();
    BOOST_CHECK(resolved_plan.find_value("objective_satisfied").get_bool());
    BOOST_CHECK_CLOSE(resolved_plan.find_value("requested_base_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_CLOSE(resolved_plan.find_value("resolved_target_solve_time_s").get_real(), 1.0, 0.0001);
    BOOST_CHECK_CLOSE(resolved_plan.find_value("resolved_total_target_s").get_real(), 2.0, 0.0001);
    BOOST_REQUIRE(resolved_plan.find_value("difficulty_resolution").isObject());
    const auto difficulty_resolution = resolved_plan.find_value("difficulty_resolution").get_obj();
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("mode").get_str(), "fixed");
    BOOST_CHECK(difficulty_resolution.find_value("clamped").get_bool());
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("adjusted_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("resolved_solve_time_s").get_real(), 1.0, 0.0001);
    BOOST_REQUIRE(resolved_plan.find_value("issue_defaults").isObject());
    const auto issue_defaults = resolved_plan.find_value("issue_defaults").get_obj();
    BOOST_CHECK_CLOSE(issue_defaults.find_value("target_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_CLOSE(issue_defaults.find_value("resolved_target_solve_time_s").get_real(), 1.0, 0.0001);
    BOOST_CHECK_CLOSE(
        resolved_plan.find_value("objective_gap").get_obj().find_value("actual_sustained_solves_per_hour").get_real(),
        1800.0,
        0.0001);
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeplan_supports_day_and_spacing_aliases)
{
    const auto per_day = CallRPC(
        "getmatmulservicechallengeplan",
        GetMatMulServiceChallengePlanParams(
            "challenges_per_day",
            28'800.0,
            0.25,
            0.75,
            "fixed",
            24,
            0.25,
            30.0,
            4,
            25.0)).get_obj();

    BOOST_REQUIRE(per_day.find_value("objective").isObject());
    const auto day_objective = per_day.find_value("objective").get_obj();
    BOOST_CHECK_EQUAL(day_objective.find_value("mode").get_str(), "solves_per_day");
    BOOST_CHECK_CLOSE(day_objective.find_value("requested_sustained_solves_per_hour").get_real(), 1200.0, 0.0001);
    BOOST_CHECK_CLOSE(day_objective.find_value("requested_total_target_s").get_real(), 3.0, 0.0001);
    BOOST_CHECK_CLOSE(
        per_day.find_value("plan").get_obj().find_value("resolved_target_solve_time_s").get_real(),
        2.0,
        0.0001);

    const auto spacing = CallRPC(
        "getmatmulservicechallengeplan",
        GetMatMulServiceChallengePlanParams(
            "mean_seconds_between_challenges",
            3.0,
            0.25,
            0.75,
            "fixed",
            24,
            0.25,
            30.0,
            4,
            25.0)).get_obj();

    BOOST_REQUIRE(spacing.find_value("objective").isObject());
    const auto spacing_objective = spacing.find_value("objective").get_obj();
    BOOST_CHECK_EQUAL(spacing_objective.find_value("mode").get_str(), "mean_seconds_between_solves");
    BOOST_CHECK_CLOSE(spacing_objective.find_value("requested_sustained_solves_per_hour").get_real(), 1200.0, 0.0001);
    BOOST_CHECK_CLOSE(spacing_objective.find_value("requested_total_target_s").get_real(), 3.0, 0.0001);
    BOOST_CHECK_CLOSE(
        spacing.find_value("plan").get_obj().find_value("requested_base_solve_time_s").get_real(),
        2.0,
        0.0001);
    BOOST_CHECK_CLOSE(
        spacing.find_value("plan").get_obj().find_value("resolved_target_solve_time_s").get_real(),
        2.0,
        0.0001);
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeplan_rejects_bad_inputs)
{
    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "getmatmulservicechallengeplan",
            GetMatMulServiceChallengePlanParams("nope", 1.0)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()}.find("unknown objective_mode") != std::string::npos;
        });

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "getmatmulservicechallengeplan",
            GetMatMulServiceChallengePlanParams(
                "mean_seconds_between_solves",
                1.0,
                0.75,
                0.50)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} ==
                "objective_value leaves no positive solve budget after validation_overhead_s and propagation_overhead_s";
        });
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeprofile_clamps_and_rejects_bad_inputs)
{
    const auto clamped = CallRPC(
        "getmatmulservicechallengeprofile",
        GetMatMulServiceChallengeProfileParams(
            "background",
            0.0,
            0.0,
            1.0,
            2.0,
            10.0)).get_obj();
    const auto resolved = clamped.find_value("profile").get_obj();
    BOOST_CHECK(resolved.find_value("clamped").get_bool());
    BOOST_CHECK_EQUAL(resolved.find_value("recommended_target_solve_time_s").get_real(), 2.0);

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "getmatmulservicechallengeprofile",
            GetMatMulServiceChallengeProfileParams(
                "unknown",
                0.0,
                0.0,
                0.25,
                30.0,
                1.0)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()}.find("unknown service challenge profile") != std::string::npos;
        });

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "getmatmulservicechallengeprofile",
            GetMatMulServiceChallengeProfileParams(
                "balanced",
                0.0,
                0.0,
                2.0,
                1.0,
                1.0)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} == "max_solve_time_s must be greater than or equal to min_solve_time_s";
        });

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "getmatmulservicechallengeprofile",
            GetMatMulServiceChallengeProfileParams(
                "balanced",
                0.0,
                0.0,
                0.25,
                30.0,
                1.0,
                "adaptive_window",
                0)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} == "difficulty_window_blocks must be positive";
        });

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "getmatmulservicechallengeprofile",
            GetMatMulServiceChallengeProfileParams(
                "balanced",
                0.0,
                0.0,
                0.25,
                30.0,
                1.0,
                "fixed",
                24,
                0,
                100.0)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} == "solver_parallelism must be positive";
        });

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "getmatmulservicechallengeprofile",
            GetMatMulServiceChallengeProfileParams(
                "balanced",
                0.0,
                0.0,
                0.25,
                30.0,
                1.0,
                "fixed",
                24,
                1,
                0.0)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} ==
                "solver_duty_cycle_pct must be greater than 0 and less than or equal to 100";
        });
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallengeprofile_adaptive_window_falls_back_without_observed_intervals)
{
    const auto profile = CallRPC(
        "getmatmulservicechallengeprofile",
        GetMatMulServiceChallengeProfileParams(
            "balanced",
            0.25,
            0.75,
            0.25,
            6.0,
            1.0,
            "adaptive_window",
            24)).get_obj();

    const auto resolved = profile.find_value("profile").get_obj();
    const auto difficulty_resolution = resolved.find_value("difficulty_resolution").get_obj();
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("mode").get_str(), "adaptive_window");
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("observed_interval_count").getInt<int>(), 0);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("observed_mean_interval_s").get_real(), 90.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("interval_scale").get_real(), 1.0, 0.0001);
    BOOST_CHECK(!difficulty_resolution.find_value("clamped").get_bool());
    BOOST_CHECK_CLOSE(
        resolved.find_value("recommended_target_solve_time_s").get_real(),
        resolved.find_value("resolved_target_solve_time_s").get_real(),
        0.0001);
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallenge_adaptive_window_scales_to_anchored_intervals)
{
    MineBlocksWithSpacing(*this, 6, 180);

    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "adaptive:/v1/messages",
            "user:adaptive@example.com",
            2.0,
            300,
            0.10,
            0.20,
            "adaptive_window",
            4,
            0.25,
            10.0)).get_obj();

    const auto challenge = service.find_value("challenge").get_obj();
    const auto service_profile = challenge.find_value("service_profile").get_obj();
    BOOST_CHECK_CLOSE(service_profile.find_value("solve_time_target_s").get_real(), 4.0, 0.0001);
    BOOST_REQUIRE(service_profile.find_value("difficulty_resolution").isObject());
    const auto difficulty_resolution = service_profile.find_value("difficulty_resolution").get_obj();
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("mode").get_str(), "adaptive_window");
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("base_solve_time_s").get_real(), 2.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("adjusted_solve_time_s").get_real(), 4.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("resolved_solve_time_s").get_real(), 4.0, 0.0001);
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("window_blocks").getInt<int>(), 4);
    BOOST_CHECK_EQUAL(difficulty_resolution.find_value("observed_interval_count").getInt<int>(), 4);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("observed_mean_interval_s").get_real(), 180.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("network_target_s").get_real(), 90.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("interval_scale").get_real(), 2.0, 0.0001);
    BOOST_CHECK(!difficulty_resolution.find_value("clamped").get_bool());
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallenge_adaptive_window_clamps_resolved_target)
{
    MineBlocksWithSpacing(*this, 6, 180);

    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "adaptive:/v1/clamped",
            "user:clamped@example.com",
            2.0,
            300,
            0.10,
            0.20,
            "adaptive_window",
            4,
            0.25,
            3.0)).get_obj();

    const auto service_profile = service.find_value("challenge").get_obj().find_value("service_profile").get_obj();
    const auto difficulty_resolution = service_profile.find_value("difficulty_resolution").get_obj();
    BOOST_CHECK_CLOSE(service_profile.find_value("solve_time_target_s").get_real(), 3.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("adjusted_solve_time_s").get_real(), 4.0, 0.0001);
    BOOST_CHECK_CLOSE(difficulty_resolution.find_value("resolved_solve_time_s").get_real(), 3.0, 0.0001);
    BOOST_CHECK(difficulty_resolution.find_value("clamped").get_bool());
}

BOOST_AUTO_TEST_CASE(issuematmulservicechallengeprofile_accepts_alias_and_returns_redeemable_challenge)
{
    const auto issued = CallRPC(
        "issuematmulservicechallengeprofile",
        IssueMatMulServiceChallengeProfileParams(
            "rate_limit",
            "profile:/v1/messages",
            "user:profile@example.com",
            "normal",
            300,
            0.0,
            0.0,
            0.001,
            0.001,
            0.0001)).get_obj();

    BOOST_REQUIRE(issued.find_value("profile").isObject());
    const auto profile = issued.find_value("profile").get_obj();
    BOOST_CHECK_EQUAL(profile.find_value("name").get_str(), "balanced");
    BOOST_CHECK_EQUAL(profile.find_value("difficulty_label").get_str(), "normal");
    BOOST_CHECK_CLOSE(profile.find_value("resolved_target_solve_time_s").get_real(), 0.001, 0.0001);

    BOOST_REQUIRE(issued.find_value("service_challenge").isObject());
    const auto service = issued.find_value("service_challenge").get_obj();
    BOOST_CHECK_EQUAL(service.find_value("kind").get_str(), "matmul_service_challenge_v1");
    BOOST_CHECK_CLOSE(
        service.find_value("challenge").get_obj().find_value("service_profile").get_obj().find_value("solve_time_target_s").get_real(),
        0.001,
        0.0001);

    const auto solved = CallRPC(
        "solvematmulservicechallenge",
        SolveMatMulServiceChallengeParams(service, 256)).get_obj();
    BOOST_CHECK(solved.find_value("solved").get_bool());

    const auto redeemed = CallRPC(
        "redeemmatmulserviceproof",
        VerifyMatMulServiceProofParams(
            service,
            solved.find_value("nonce64_hex").get_str(),
            solved.find_value("digest_hex").get_str())).get_obj();
    BOOST_CHECK(redeemed.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(redeemed.find_value("reason").get_str(), "ok");
}

BOOST_AUTO_TEST_CASE(getmatmulservicechallenge_returns_domain_bound_replay_resistant_template)
{
    const auto first = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "signup:/v1/messages",
            "user:alice@example.com",
            2.0,
            300,
            0.25,
            0.75)).get_obj();
    const auto second = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "signup:/v1/messages",
            "user:alice@example.com",
            2.0,
            300,
            0.25,
            0.75)).get_obj();

    BOOST_CHECK_EQUAL(first.find_value("kind").get_str(), "matmul_service_challenge_v1");
    BOOST_CHECK_NE(first.find_value("challenge_id").get_str(), second.find_value("challenge_id").get_str());

    const auto binding = first.find_value("binding").get_obj();
    BOOST_CHECK_EQUAL(binding.find_value("purpose").get_str(), "rate_limit");
    BOOST_CHECK_EQUAL(binding.find_value("resource").get_str(), "signup:/v1/messages");
    BOOST_CHECK_EQUAL(binding.find_value("subject").get_str(), "user:alice@example.com");
    BOOST_CHECK_EQUAL(binding.find_value("anchor_height").getInt<int>(), ActiveHeight());
    BOOST_CHECK_EQUAL(binding.find_value("anchor_hash").get_str(), ActiveTipHash().GetHex());
    BOOST_CHECK_EQUAL(binding.find_value("challenge_id_rule").get_str(), "sha256(domain || binding_hash || salt || anchor_hash || anchor_height || issued_at || expires_at || target_solve_ms || validation_overhead_ms || propagation_overhead_ms)");
    BOOST_CHECK_EQUAL(binding.find_value("seed_derivation_rule").get_str(), "sha256(challenge_id || anchor_hash || label)");

    const auto first_header = first.find_value("challenge").get_obj().find_value("header_context").get_obj();
    const auto second_header = second.find_value("challenge").get_obj().find_value("header_context").get_obj();
    BOOST_CHECK_EQUAL(first_header.find_value("previousblockhash").get_str(), ActiveTipHash().GetHex());
    BOOST_CHECK_NE(first_header.find_value("merkleroot").get_str(), second_header.find_value("merkleroot").get_str());
    BOOST_CHECK_NE(first_header.find_value("seed_a").get_str(), second_header.find_value("seed_a").get_str());
    BOOST_CHECK_NE(first_header.find_value("seed_b").get_str(), second_header.find_value("seed_b").get_str());

    const auto proof_policy = first.find_value("proof_policy").get_obj();
    BOOST_CHECK(!proof_policy.find_value("sigma_gate_applied").get_bool());
    BOOST_CHECK(proof_policy.find_value("expiration_enforced").get_bool());
    BOOST_CHECK(proof_policy.find_value("challenge_id_required").get_bool());
    BOOST_CHECK_EQUAL(proof_policy.find_value("replay_protection").get_str(), "redeemmatmulserviceproof");
    BOOST_CHECK_EQUAL(proof_policy.find_value("redeem_rpc").get_str(), "redeemmatmulserviceproof");
    BOOST_CHECK_EQUAL(proof_policy.find_value("solve_rpc").get_str(), "solvematmulservicechallenge");
    BOOST_CHECK(proof_policy.find_value("locally_issued_required").get_bool());
    BOOST_CHECK_EQUAL(proof_policy.find_value("issued_challenge_store").get_str(), "local_persistent_file");
    BOOST_CHECK_EQUAL(proof_policy.find_value("issued_challenge_scope").get_str(), "node_local");
    const auto service_profile = first.find_value("challenge").get_obj().find_value("service_profile").get_obj();
    BOOST_REQUIRE(service_profile.find_value("difficulty_resolution").isObject());
    BOOST_CHECK_EQUAL(
        service_profile.find_value("difficulty_resolution").get_obj().find_value("mode").get_str(),
        "fixed");
}

BOOST_AUTO_TEST_CASE(verifymatmulserviceproof_rejects_invalid_digest_and_tampered_target)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/comment",
            "user:bob@example.com",
            2.0,
            300,
            0.10,
            0.20)).get_obj();

    const auto invalid_digest = CallRPC(
        "verifymatmulserviceproof",
        VerifyMatMulServiceProofParams(service, "0000000000000000", std::string(64, '0'))).get_obj();
    BOOST_CHECK(!invalid_digest.find_value("valid").get_bool());
    BOOST_CHECK(!invalid_digest.find_value("expired").get_bool());
    BOOST_CHECK_MESSAGE(
        invalid_digest.find_value("reason").get_str() == "invalid_proof",
        invalid_digest.write());
    BOOST_CHECK(invalid_digest.find_value("mismatch_field").isNull());
    BOOST_CHECK(invalid_digest.find_value("issued_by_local_node").get_bool());
    BOOST_CHECK(!invalid_digest.find_value("redeemed").get_bool());
    BOOST_CHECK(invalid_digest.find_value("redeemable").get_bool());
    BOOST_REQUIRE(invalid_digest.find_value("proof").isObject());
    const auto proof = invalid_digest.find_value("proof").get_obj();
    BOOST_CHECK_EQUAL(proof.find_value("nonce64_hex").get_str(), "0000000000000000");
    BOOST_CHECK_EQUAL(proof.find_value("digest").get_str(), std::string(64, '0'));
    BOOST_CHECK(proof.find_value("commitment_valid").get_bool());
    BOOST_CHECK(!proof.find_value("transcript_valid").get_bool());
    BOOST_CHECK(proof.find_value("meets_target").get_bool());

    std::string tampered_service_json = service.write();
    const std::string original_bits =
        service.find_value("challenge").get_obj().find_value("bits").get_str();
    const std::string original_target =
        service.find_value("challenge").get_obj().find_value("target").get_str();
    const std::string tampered_bits{"207fffff"};
    const std::string tampered_target =
        DeriveTarget(ParseBitsHex(tampered_bits), m_node.chainman->GetConsensus().powLimit)->GetHex();
    const auto replace_once = [&](const std::string& needle, const std::string& replacement) {
        const size_t pos = tampered_service_json.find(needle);
        BOOST_REQUIRE(pos != std::string::npos);
        tampered_service_json.replace(pos, needle.size(), replacement);
    };
    replace_once(
        strprintf("\"bits\":\"%s\"", original_bits),
        strprintf("\"bits\":\"%s\"", tampered_bits));
    replace_once(
        strprintf("\"bits\":\"%s\"", original_bits),
        strprintf("\"bits\":\"%s\"", tampered_bits));
    replace_once(
        strprintf("\"target\":\"%s\"", original_target),
        strprintf("\"target\":\"%s\"", tampered_target));
    UniValue tampered_service;
    BOOST_REQUIRE(tampered_service.read(tampered_service_json));

    const auto tampered_verified = CallRPC(
        "verifymatmulserviceproof",
        VerifyMatMulServiceProofParams(
            tampered_service,
            "0000000000000000",
            std::string(64, '0'))).get_obj();
    BOOST_CHECK(!tampered_verified.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(tampered_verified.find_value("reason").get_str(), "challenge_mismatch");
    BOOST_CHECK_EQUAL(tampered_verified.find_value("mismatch_field").get_str(), "challenge.bits");
}

BOOST_AUTO_TEST_CASE(verifymatmulserviceproof_rejects_tampered_difficulty_resolution)
{
    MineBlocksWithSpacing(*this, 6, 180);
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/adaptive",
            "user:adaptive@example.com",
            2.0,
            300,
            0.10,
            0.20,
            "adaptive_window",
            4,
            0.25,
            10.0)).get_obj();

    std::string tampered_service_json = service.write();
    const auto difficulty_resolution = service.find_value("challenge").get_obj()
        .find_value("service_profile").get_obj()
        .find_value("difficulty_resolution").get_obj();
    const std::string original_base =
        util::ToString(difficulty_resolution.find_value("base_solve_time_s").get_real());
    const std::string original_adjusted =
        util::ToString(difficulty_resolution.find_value("adjusted_solve_time_s").get_real());
    const auto replace_once = [&](const std::string& needle, const std::string& replacement) {
        const size_t pos = tampered_service_json.find(needle);
        BOOST_REQUIRE(pos != std::string::npos);
        tampered_service_json.replace(pos, needle.size(), replacement);
    };
    replace_once(
        strprintf("\"base_solve_time_s\":%s", original_base),
        "\"base_solve_time_s\":1.5");
    replace_once(
        strprintf("\"adjusted_solve_time_s\":%s", original_adjusted),
        "\"adjusted_solve_time_s\":3");

    UniValue tampered_service;
    BOOST_REQUIRE(tampered_service.read(tampered_service_json));

    try {
        (void)CallRPC(
            "verifymatmulserviceproof",
            VerifyMatMulServiceProofParams(
                tampered_service,
                "0000000000000000",
                std::string(64, '0')));
        BOOST_FAIL("expected verifymatmulserviceproof to reject the tampered difficulty resolution");
    } catch (const std::runtime_error& e) {
        BOOST_CHECK_EQUAL(
            std::string{e.what()},
            "invalid service challenge: difficulty_resolution does not match the anchored network conditions");
    }
}

BOOST_AUTO_TEST_CASE(verifymatmulserviceproof_rejects_oversized_or_inverted_service_envelopes)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/comment",
            "user:oversized@example.com",
            2.0,
            300,
            0.0,
            0.0)).get_obj();

    const auto replace_once = [](std::string& json, const std::string& needle, const std::string& replacement) {
        const size_t pos = json.find(needle);
        BOOST_REQUIRE(pos != std::string::npos);
        json.replace(pos, needle.size(), replacement);
    };

    std::string oversized_json = service.write();
    replace_once(
        oversized_json,
        "\"resource\":\"post:/v1/comment\"",
        strprintf("\"resource\":\"%s\"", std::string(257, 'r')));
    UniValue oversized_service;
    BOOST_REQUIRE(oversized_service.read(oversized_json));

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "verifymatmulserviceproof",
            VerifyMatMulServiceProofParams(
                oversized_service,
                "0000000000000000",
                std::string(64, '0'))),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} ==
                "invalid service challenge: resource must be at most 256 bytes";
        });

    const int64_t issued_at = service.find_value("issued_at").getInt<int64_t>();
    const int64_t expires_at = service.find_value("expires_at").getInt<int64_t>();
    std::string inverted_expiry_json = service.write();
    replace_once(
        inverted_expiry_json,
        strprintf("\"expires_at\":%d", expires_at),
        strprintf("\"expires_at\":%d", issued_at - 1));
    UniValue inverted_expiry_service;
    BOOST_REQUIRE(inverted_expiry_service.read(inverted_expiry_json));

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "verifymatmulserviceproof",
            VerifyMatMulServiceProofParams(
                inverted_expiry_service,
                "0000000000000000",
                std::string(64, '0'))),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} ==
                "invalid service challenge: expires_at must be greater than or equal to issued_at";
        });
}

BOOST_AUTO_TEST_CASE(solvematmulservicechallenge_returns_redeemable_proof)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/solve",
            "user:solver@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();

    const auto solved = CallRPC(
        "solvematmulservicechallenge",
        SolveMatMulServiceChallengeParams(service, 8)).get_obj();
    BOOST_CHECK(solved.find_value("solved").get_bool());
    BOOST_CHECK_EQUAL(solved.find_value("reason").get_str(), "ok");
    BOOST_CHECK_GT(solved.find_value("attempts").getInt<uint64_t>(), 0U);
    BOOST_CHECK_LE(solved.find_value("attempts").getInt<uint64_t>(), 256U);
    BOOST_REQUIRE(solved.find_value("proof").isObject());
    const auto proof = solved.find_value("proof").get_obj();
    BOOST_CHECK_EQUAL(
        proof.find_value("nonce64_hex").get_str(),
        solved.find_value("nonce64_hex").get_str());
    BOOST_CHECK_EQUAL(
        proof.find_value("digest_hex").get_str(),
        solved.find_value("digest_hex").get_str());

    const auto verified = CallRPC(
        "verifymatmulserviceproof",
        VerifyMatMulServiceProofParams(
            service,
            solved.find_value("nonce64_hex").get_str(),
            solved.find_value("digest_hex").get_str())).get_obj();
    BOOST_CHECK(verified.find_value("valid").get_bool());

    const auto redeemed = CallRPC(
        "redeemmatmulserviceproof",
        VerifyMatMulServiceProofParams(
            service,
            solved.find_value("nonce64_hex").get_str(),
            solved.find_value("digest_hex").get_str())).get_obj();
    BOOST_CHECK(redeemed.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(redeemed.find_value("reason").get_str(), "ok");
}

BOOST_AUTO_TEST_CASE(solvematmulservicechallenge_reports_runtime_controls)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/runtime-controls",
            "user:runtime@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();

    const auto solved = CallRPC(
        "solvematmulservicechallenge",
        SolveMatMulServiceChallengeParams(service, 256, 1000, 1)).get_obj();
    BOOST_CHECK(solved.find_value("solved").get_bool());
    BOOST_CHECK_EQUAL(solved.find_value("reason").get_str(), "ok");
    BOOST_CHECK_EQUAL(solved.find_value("time_budget_ms").getInt<int64_t>(), 1000);
    BOOST_CHECK_EQUAL(solved.find_value("solver_threads").getInt<int>(), 1);
}

BOOST_AUTO_TEST_CASE(solvematmulservicechallenge_reports_max_tries_exhausted)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/exhausted",
            "user:exhausted@example.com",
            600.0,
            300,
            0.0,
            0.0)).get_obj();

    const auto exhausted = CallRPC(
        "solvematmulservicechallenge",
        SolveMatMulServiceChallengeParams(service, 1)).get_obj();
    BOOST_CHECK(!exhausted.find_value("solved").get_bool());
    BOOST_CHECK_EQUAL(exhausted.find_value("reason").get_str(), "max_tries_exhausted");
    BOOST_CHECK_EQUAL(exhausted.find_value("attempts").getInt<uint64_t>(), 1U);
    BOOST_CHECK_EQUAL(exhausted.find_value("remaining_tries").getInt<uint64_t>(), 0U);
    BOOST_CHECK(exhausted.find_value("proof").isNull());
}

BOOST_AUTO_TEST_CASE(solvematmulservicechallenge_rejects_invalid_runtime_controls)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/runtime-invalid",
            "user:runtime-invalid@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "solvematmulservicechallenge",
            SolveMatMulServiceChallengeParams(service, 8, -1, 1)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} == "time_budget_ms must be non-negative";
        });

    BOOST_CHECK_EXCEPTION(
        CallRPC(
            "solvematmulservicechallenge",
            SolveMatMulServiceChallengeParams(service, 8, 0, -1)),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return std::string{e.what()} == "solver_threads must be non-negative";
        });
}

BOOST_AUTO_TEST_CASE(matmulserviceproof_reports_expired_challenges)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/expired",
            "user:expired@example.com",
            0.001,
            1,
            0.0,
            0.0)).get_obj();

    const ResetMockTimeGuard guard;
    SetMockTime(service.find_value("expires_at").getInt<int64_t>() + 1);

    const auto verified = CallRPC(
        "verifymatmulserviceproof",
        VerifyMatMulServiceProofParams(service, "0000000000000000", std::string(64, '0'))).get_obj();
    BOOST_CHECK(!verified.find_value("valid").get_bool());
    BOOST_CHECK(verified.find_value("expired").get_bool());
    BOOST_CHECK_EQUAL(verified.find_value("reason").get_str(), "expired");

    const auto redeemed = CallRPC(
        "redeemmatmulserviceproof",
        VerifyMatMulServiceProofParams(service, "0000000000000000", std::string(64, '0'))).get_obj();
    BOOST_CHECK(!redeemed.find_value("valid").get_bool());
    BOOST_CHECK(redeemed.find_value("expired").get_bool());
    BOOST_CHECK_EQUAL(redeemed.find_value("reason").get_str(), "expired");
}

BOOST_AUTO_TEST_CASE(redeemmatmulserviceproof_accepts_valid_local_proof_once)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/comment",
            "user:carol@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();

    matmul::PowState state = PowStateFromServiceChallenge(service);
    const matmul::PowConfig config = PowConfigFromServiceChallenge(service);
    uint64_t max_tries{256};
    BOOST_REQUIRE(matmul::Solve(state, config, max_tries));

    const auto verified = CallRPC(
        "verifymatmulserviceproof",
        VerifyMatMulServiceProofParams(service, FormatNonce64Hex(state.nonce), state.digest.GetHex())).get_obj();
    BOOST_CHECK(verified.find_value("valid").get_bool());
    BOOST_CHECK(verified.find_value("issued_by_local_node").get_bool());
    BOOST_CHECK(!verified.find_value("redeemed").get_bool());
    BOOST_CHECK(verified.find_value("redeemable").get_bool());

    const auto redeemed = CallRPC(
        "redeemmatmulserviceproof",
        VerifyMatMulServiceProofParams(service, FormatNonce64Hex(state.nonce), state.digest.GetHex())).get_obj();
    BOOST_CHECK(redeemed.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(redeemed.find_value("reason").get_str(), "ok");
    BOOST_CHECK(redeemed.find_value("issued_by_local_node").get_bool());
    BOOST_CHECK(redeemed.find_value("redeemed").get_bool());
    BOOST_CHECK(!redeemed.find_value("redeemable").get_bool());
    BOOST_CHECK_GT(redeemed.find_value("redeemed_at").getInt<int64_t>(), 0);

    const auto redeemed_again = CallRPC(
        "redeemmatmulserviceproof",
        VerifyMatMulServiceProofParams(service, FormatNonce64Hex(state.nonce), state.digest.GetHex())).get_obj();
    BOOST_CHECK(!redeemed_again.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(redeemed_again.find_value("reason").get_str(), "already_redeemed");
    BOOST_CHECK(redeemed_again.find_value("issued_by_local_node").get_bool());
    BOOST_CHECK(redeemed_again.find_value("redeemed").get_bool());
    BOOST_CHECK(!redeemed_again.find_value("redeemable").get_bool());
    BOOST_CHECK_GT(redeemed_again.find_value("redeemed_at").getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(verifymatmulserviceproof_can_skip_local_registry_lookup)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/stateless",
            "user:stateless@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();

    matmul::PowState state = PowStateFromServiceChallenge(service);
    const matmul::PowConfig config = PowConfigFromServiceChallenge(service);
    uint64_t max_tries{256};
    BOOST_REQUIRE(matmul::Solve(state, config, max_tries));

    const auto verified = CallRPC(
        "verifymatmulserviceproof",
        VerifyMatMulServiceProofParams(
            service,
            FormatNonce64Hex(state.nonce),
            state.digest.GetHex(),
            false)).get_obj();
    BOOST_CHECK(verified.find_value("valid").get_bool());
    BOOST_CHECK(!verified.find_value("expired").get_bool());
    BOOST_CHECK_EQUAL(verified.find_value("reason").get_str(), "ok");
    BOOST_CHECK(!verified.find_value("local_registry_status_checked").get_bool());
    BOOST_CHECK(verified.find_value("issued_by_local_node").isNull());
    BOOST_CHECK(verified.find_value("redeemed").isNull());
    BOOST_CHECK(verified.find_value("redeemable").isNull());
    BOOST_CHECK(verified.find_value("redeemed_at").isNull());
}

BOOST_AUTO_TEST_CASE(batch_matmulserviceproof_rpcs_summarize_and_preserve_order)
{
    const auto valid_service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/comment",
            "user:dave@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();
    matmul::PowState state = PowStateFromServiceChallenge(valid_service);
    const matmul::PowConfig config = PowConfigFromServiceChallenge(valid_service);
    uint64_t max_tries{256};
    BOOST_REQUIRE(matmul::Solve(state, config, max_tries));

    const auto invalid_service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/comment",
            "user:erin@example.com",
            2.0,
            300,
            0.0,
            0.0)).get_obj();

    const auto verify_batch = CallRPC(
        "verifymatmulserviceproofs",
        MatMulServiceProofBatchParams({
            MatMulServiceProofBatchEntry(valid_service, FormatNonce64Hex(state.nonce), state.digest.GetHex()),
            MatMulServiceProofBatchEntry(invalid_service, "0000000000000000", std::string(64, '0')),
        })).get_obj();
    BOOST_CHECK_EQUAL(verify_batch.find_value("count").getInt<int>(), 2);
    BOOST_CHECK_EQUAL(verify_batch.find_value("valid").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(verify_batch.find_value("invalid").getInt<int>(), 1);
    BOOST_REQUIRE(verify_batch.find_value("by_reason").isObject());
    const auto verify_reasons = verify_batch.find_value("by_reason").get_obj();
    BOOST_CHECK_EQUAL(verify_reasons.find_value("ok").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(verify_reasons.find_value("invalid_proof").getInt<int>(), 1);
    BOOST_REQUIRE(verify_batch.find_value("results").isArray());
    const auto& verify_results = verify_batch.find_value("results").get_array();
    BOOST_REQUIRE_EQUAL(verify_results.size(), 2U);
    BOOST_CHECK_EQUAL(verify_results[0].get_obj().find_value("index").getInt<int>(), 0);
    BOOST_CHECK(verify_results[0].get_obj().find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(verify_results[1].get_obj().find_value("index").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(verify_results[1].get_obj().find_value("reason").get_str(), "invalid_proof");

    const auto redeem_batch = CallRPC(
        "redeemmatmulserviceproofs",
        MatMulServiceProofBatchParams({
            MatMulServiceProofBatchEntry(valid_service, FormatNonce64Hex(state.nonce), state.digest.GetHex()),
            MatMulServiceProofBatchEntry(invalid_service, "0000000000000000", std::string(64, '0')),
        })).get_obj();
    BOOST_CHECK_EQUAL(redeem_batch.find_value("count").getInt<int>(), 2);
    BOOST_CHECK_EQUAL(redeem_batch.find_value("valid").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(redeem_batch.find_value("invalid").getInt<int>(), 1);
    BOOST_REQUIRE(redeem_batch.find_value("by_reason").isObject());
    const auto redeem_reasons = redeem_batch.find_value("by_reason").get_obj();
    BOOST_CHECK_EQUAL(redeem_reasons.find_value("ok").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(redeem_reasons.find_value("invalid_proof").getInt<int>(), 1);
    BOOST_REQUIRE(redeem_batch.find_value("results").isArray());
    const auto& redeem_results = redeem_batch.find_value("results").get_array();
    BOOST_REQUIRE_EQUAL(redeem_results.size(), 2U);
    BOOST_CHECK(redeem_results[0].get_obj().find_value("valid").get_bool());
    BOOST_CHECK(redeem_results[0].get_obj().find_value("redeemed").get_bool());
    BOOST_CHECK_EQUAL(redeem_results[1].get_obj().find_value("reason").get_str(), "invalid_proof");

    const auto redeem_again_batch = CallRPC(
        "redeemmatmulserviceproofs",
        MatMulServiceProofBatchParams({
            MatMulServiceProofBatchEntry(valid_service, FormatNonce64Hex(state.nonce), state.digest.GetHex()),
        })).get_obj();
    BOOST_CHECK_EQUAL(redeem_again_batch.find_value("count").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(redeem_again_batch.find_value("valid").getInt<int>(), 0);
    BOOST_CHECK_EQUAL(redeem_again_batch.find_value("invalid").getInt<int>(), 1);
    BOOST_REQUIRE(redeem_again_batch.find_value("by_reason").isObject());
    const auto redeem_again_reasons = redeem_again_batch.find_value("by_reason").get_obj();
    BOOST_CHECK_EQUAL(redeem_again_reasons.find_value("already_redeemed").getInt<int>(), 1);
    BOOST_REQUIRE(redeem_again_batch.find_value("results").isArray());
    const auto& redeem_again_results = redeem_again_batch.find_value("results").get_array();
    BOOST_REQUIRE_EQUAL(redeem_again_results.size(), 1U);
    BOOST_CHECK_EQUAL(redeem_again_results[0].get_obj().find_value("reason").get_str(), "already_redeemed");
}

BOOST_AUTO_TEST_CASE(verifymatmulserviceproofs_can_skip_local_registry_lookup)
{
    const auto valid_service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/stateless-batch-valid",
            "user:stateless-batch-valid@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();
    matmul::PowState state = PowStateFromServiceChallenge(valid_service);
    const matmul::PowConfig config = PowConfigFromServiceChallenge(valid_service);
    uint64_t max_tries{256};
    BOOST_REQUIRE(matmul::Solve(state, config, max_tries));

    const auto invalid_service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/stateless-batch-invalid",
            "user:stateless-batch-invalid@example.com",
            2.0,
            300,
            0.0,
            0.0)).get_obj();

    const auto verify_batch = CallRPC(
        "verifymatmulserviceproofs",
        MatMulServiceProofBatchParams({
            MatMulServiceProofBatchEntry(valid_service, FormatNonce64Hex(state.nonce), state.digest.GetHex()),
            MatMulServiceProofBatchEntry(invalid_service, "0000000000000000", std::string(64, '0')),
        }, false)).get_obj();

    BOOST_CHECK_EQUAL(verify_batch.find_value("count").getInt<int>(), 2);
    BOOST_REQUIRE(verify_batch.find_value("results").isArray());
    const auto& results = verify_batch.find_value("results").get_array();
    BOOST_REQUIRE_EQUAL(results.size(), 2U);
    BOOST_CHECK(results[0].get_obj().find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(results[0].get_obj().find_value("reason").get_str(), "ok");
    BOOST_CHECK(!results[0].get_obj().find_value("local_registry_status_checked").get_bool());
    BOOST_CHECK(results[0].get_obj().find_value("issued_by_local_node").isNull());
    BOOST_CHECK(results[0].get_obj().find_value("redeemed").isNull());
    BOOST_CHECK(results[0].get_obj().find_value("redeemable").isNull());
    BOOST_CHECK_EQUAL(results[1].get_obj().find_value("reason").get_str(), "invalid_proof");
    BOOST_CHECK(!results[1].get_obj().find_value("local_registry_status_checked").get_bool());
    BOOST_CHECK(results[1].get_obj().find_value("issued_by_local_node").isNull());
    BOOST_CHECK(results[1].get_obj().find_value("redeemed").isNull());
    BOOST_CHECK(results[1].get_obj().find_value("redeemable").isNull());
}

BOOST_AUTO_TEST_CASE(redeemmatmulserviceproofs_marks_duplicate_entry_already_redeemed_inside_single_batch)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit",
            "post:/v1/comment",
            "user:duplicate@example.com",
            0.001,
            300,
            0.0,
            0.0,
            "fixed",
            24,
            0.001,
            0.001)).get_obj();

    matmul::PowState state = PowStateFromServiceChallenge(service);
    const matmul::PowConfig config = PowConfigFromServiceChallenge(service);
    uint64_t max_tries{256};
    BOOST_REQUIRE(matmul::Solve(state, config, max_tries));

    const auto duplicate_batch = CallRPC(
        "redeemmatmulserviceproofs",
        MatMulServiceProofBatchParams({
            MatMulServiceProofBatchEntry(service, FormatNonce64Hex(state.nonce), state.digest.GetHex()),
            MatMulServiceProofBatchEntry(service, FormatNonce64Hex(state.nonce), state.digest.GetHex()),
        })).get_obj();
    BOOST_CHECK_EQUAL(duplicate_batch.find_value("count").getInt<int>(), 2);
    BOOST_CHECK_EQUAL(duplicate_batch.find_value("valid").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(duplicate_batch.find_value("invalid").getInt<int>(), 1);
    BOOST_REQUIRE(duplicate_batch.find_value("by_reason").isObject());
    const auto reasons = duplicate_batch.find_value("by_reason").get_obj();
    BOOST_CHECK_EQUAL(reasons.find_value("ok").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(reasons.find_value("already_redeemed").getInt<int>(), 1);
    BOOST_REQUIRE(duplicate_batch.find_value("results").isArray());
    const auto& results = duplicate_batch.find_value("results").get_array();
    BOOST_REQUIRE_EQUAL(results.size(), 2U);
    BOOST_CHECK(results[0].get_obj().find_value("valid").get_bool());
    BOOST_CHECK(results[0].get_obj().find_value("redeemed").get_bool());
    BOOST_CHECK_EQUAL(results[1].get_obj().find_value("reason").get_str(), "already_redeemed");
    BOOST_CHECK(results[1].get_obj().find_value("redeemed").get_bool());
    BOOST_CHECK(!results[1].get_obj().find_value("redeemable").get_bool());
}

BOOST_AUTO_TEST_CASE(pre_v4_service_challenge_omits_and_rejects_added_encoding_profile)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit", "legacy:/v1/solve", "user:legacy@example.com",
            0.001, 300, 0.0, 0.0, "fixed", 24, 0.001, 0.001)).get_obj();
    const auto matmul =
        service.find_value("challenge").get_obj().find_value("matmul").get_obj();
    BOOST_CHECK(matmul.find_value("encoding_profile").isNull());

    UniValue verify_params{UniValue::VARR};
    verify_params.push_back(service);
    verify_params.push_back("0000000000000000");
    verify_params.push_back(std::string(64, '0'));
    const auto ordinary_invalid =
        CallRPC("verifymatmulserviceproof", std::move(verify_params)).get_obj();
    BOOST_CHECK_EQUAL(ordinary_invalid.find_value("reason").get_str(), "invalid_proof");

    std::string added_json = service.write();
    const std::string matmul_marker{"\"matmul\":{"};
    const size_t matmul_pos = added_json.find(matmul_marker);
    BOOST_REQUIRE(matmul_pos != std::string::npos);
    added_json.insert(
        matmul_pos + matmul_marker.size(),
        "\"encoding_profile\":\"ENC-S8\",");
    UniValue added;
    BOOST_REQUIRE(added.read(added_json));

    UniValue added_params{UniValue::VARR};
    added_params.push_back(added);
    added_params.push_back("0000000000000000");
    added_params.push_back(std::string(64, '0'));
    const auto rejected =
        CallRPC("verifymatmulserviceproof", std::move(added_params)).get_obj();
    BOOST_CHECK(!rejected.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(rejected.find_value("reason").get_str(), "challenge_mismatch");
    BOOST_CHECK_EQUAL(
        rejected.find_value("mismatch_field").get_str(),
        "challenge.matmul.encoding_profile");
}

BOOST_AUTO_TEST_CASE(getfinalityinfo_is_read_only_and_exposes_active_tip)
{
    const auto info = CallRPC("getfinalityinfo").get_obj();
    BOOST_CHECK(info.exists("active_tip"));
    BOOST_CHECK(info.exists("recovery"));
    BOOST_CHECK_EQUAL(info.find_value("recovery").get_obj().find_value("state").get_str(), "none");
    BOOST_CHECK(info.exists("parked_branches"));
    BOOST_CHECK(info.exists("finality_profile"));
    BOOST_CHECK_EQUAL(
        info.find_value("active_tip").get_obj().find_value("hash").get_str(),
        ActiveTipHash().GetHex());
}

BOOST_AUTO_TEST_SUITE_END()

class MatMulGbtAttestationBindSetup : public TestChain100Setup {
public:
    MatMulGbtAttestationBindSetup()
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallRPC(const std::string& method, UniValue params = UniValue{UniValue::VARR})
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& obj_error) {
            throw std::runtime_error{obj_error.find_value("message").get_str()};
        }
    }

    std::optional<UniValue> CallRPCError(
        const std::string& method, UniValue params = UniValue{UniValue::VARR})
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            (void)tableRPC.execute(request);
            return std::nullopt;
        } catch (const UniValue& obj_error) {
            return obj_error;
        }
    }

    static UniValue GBTParams()
    {
        UniValue rules{UniValue::VARR};
        rules.push_back("segwit");
        UniValue req{UniValue::VOBJ};
        req.pushKV("rules", std::move(rules));
        UniValue params{UniValue::VARR};
        params.push_back(std::move(req));
        return params;
    }
};

BOOST_FIXTURE_TEST_SUITE(matmul_gbt_attestation_bind_tests, MatMulGbtAttestationBindSetup)

BOOST_AUTO_TEST_CASE(getblocktemplate_refuses_unattested_tip_with_attested_sibling)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate& chainstate = chainman.ActiveChainstate();
    auto& consensus = const_cast<Consensus::Params&>(chainman.GetConsensus());
    const int32_t saved_v4{consensus.nMatMulV4Height};
    const int32_t saved_rc{consensus.nMatMulRCHeight};
    struct Restore {
        Consensus::Params& consensus;
        int32_t v4;
        int32_t rc;
        ~Restore()
        {
            node::matmul_trusted::ResetForTest();
            consensus.nMatMulV4Height = v4;
            consensus.nMatMulRCHeight = rc;
        }
    } restore{consensus, saved_v4, saved_rc};

    const CScript script = GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
    CBlockIndex* original_tip{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE(original_tip != nullptr);
    const uint256 unattested_hash{original_tip->GetBlockHash()};
    const int unattested_height{original_tip->nHeight};

    BlockValidationState state;
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, original_tip));
    const CBlock sibling_block{CreateAndProcessBlock({}, script)};
    CBlockIndex* sibling{
        WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(sibling_block.GetHash()))};
    BOOST_REQUIRE(sibling != nullptr);
    state = BlockValidationState{};
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, sibling));
    {
        LOCK(::cs_main);
        chainstate.ResetBlockFailureFlags(original_tip);
    }
    state = BlockValidationState{};
    BOOST_REQUIRE(chainstate.ActivateBestChain(state));
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()->GetBlockHash()) ==
                  unattested_hash);

    consensus.nMatMulV4Height = unattested_height;
    consensus.nMatMulRCHeight = unattested_height;
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(unattested_height));

    // Unconfigured nodes keep GBT-on-active-tip, even on an unattested twin.
    BOOST_REQUIRE(!node::matmul_trusted::IsConfigured());
    {
        const auto tmpl = CallRPC("getblocktemplate", GBTParams()).get_obj();
        BOOST_CHECK_EQUAL(tmpl.find_value("previousblockhash").get_str(), unattested_hash.GetHex());
    }

    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::ONE;
    config.replay_authority_context = uint256::FromHex(std::string(64, 'd')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsConfigured());
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                      sibling->GetBlockHash(), sibling->nHeight) ==
                  matmul::trusted::AddResult::Accepted);

    {
        LOCK(::cs_main);
        chainstate.ResetBlockFailureFlags(sibling);
        BOOST_REQUIRE(sibling->nStatus & BLOCK_HAVE_DATA);
        BOOST_REQUIRE(sibling->IsValid(BLOCK_VALID_TRANSACTIONS));
        BOOST_CHECK(!node::matmul_trusted::HasQuorum(unattested_hash, unattested_height));
        BOOST_CHECK_EQUAL(chainman.FindUniqueCompetingAttestedIndex(), sibling);
        BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), unattested_hash);
    }

    const auto err = CallRPCError("getblocktemplate", GBTParams());
    BOOST_REQUIRE(err.has_value());
    BOOST_CHECK_EQUAL(
        err->find_value("code").getInt<int>(), RPC_CLIENT_IN_INITIAL_DOWNLOAD);
    const std::string message{err->find_value("message").get_str()};
    BOOST_CHECK(message.find("will not extend the unattested race") != std::string::npos);
    BOOST_CHECK(message.find("getmatmulattestedtip") != std::string::npos);
    BOOST_CHECK(message.find(unattested_hash.GetHex()) != std::string::npos);
    BOOST_CHECK(message.find(sibling->GetBlockHash().GetHex()) != std::string::npos);
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()->GetBlockHash()) ==
                  unattested_hash);
}

BOOST_AUTO_TEST_CASE(getblocktemplate_refuses_attested_tip_with_attested_have_data_child)
{
    // Live 2026-08-15: GBT kept mining a competing 189676 while the unique
    // attested HAVE_DATA child of the attested tip sat unconnected.
    ChainstateManager& chainman = *Assert(m_node.chainman);
    Chainstate& chainstate = chainman.ActiveChainstate();
    auto& consensus = const_cast<Consensus::Params&>(chainman.GetConsensus());
    const int32_t saved_v4{consensus.nMatMulV4Height};
    const int32_t saved_rc{consensus.nMatMulRCHeight};
    struct Restore {
        Consensus::Params& consensus;
        int32_t v4;
        int32_t rc;
        ~Restore()
        {
            node::matmul_trusted::ResetForTest();
            consensus.nMatMulV4Height = v4;
            consensus.nMatMulRCHeight = rc;
        }
    } restore{consensus, saved_v4, saved_rc};

    const CScript script = GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
    CBlockIndex* parent{WITH_LOCK(::cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE(parent != nullptr);
    const uint256 parent_hash{parent->GetBlockHash()};
    const int parent_height{parent->nHeight};

    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    // Second pin member: the stranded child's attestation below must come
    // from a signer that is NOT this node's local signer (see the note at
    // the child attestation). Live 2026-08-15 the mirror held the remote
    // signer's vote for the unconnected child.
    CKey peer;
    peer.MakeNewKey(/*fCompressed=*/true);
    const uint256 chain_id{uint256::ONE};
    const uint256 replay_authority_context{
        uint256::FromHex(std::string(64, 'e')).value()};
    matmul::trusted::StoreConfig config;
    config.chain_id = chain_id;
    config.replay_authority_context = replay_authority_context;
    config.trusted_signers = {signer.GetPubKey(), peer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                      parent_hash, parent_height) ==
                  matmul::trusted::AddResult::Accepted);

    const CBlock child_block{CreateAndProcessBlock({}, script)};
    CBlockIndex* child{
        WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(
                                       child_block.GetHash()))};
    BOOST_REQUIRE(child != nullptr);
    BlockValidationState state;
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, child));
    {
        LOCK(::cs_main);
        chainstate.ResetBlockFailureFlags(child);
    }
    // Issue #162: the local signer CANNOT attest this child. Configure()
    // ran before InvalidateBlock() above, so DisconnectTip recorded the
    // V5/RB-12 withdrawal tombstone {(height, hash)} in
    // AttestationStore::m_off_active_chain. SignAuthoritative of a hash
    // this node itself disconnected then early-returns
    // AddResult::Duplicate from AttestationStore::Add() and deliberately
    // does NOT store the vote; that Duplicate is the withdrawn-vote
    // refusal, not the "already stored" Duplicate at
    // trusted_exact_replay_attestation.cpp:937. Relaxing the assert to
    // `Accepted || Duplicate` would therefore leave the child with no
    // authority at all, FindUniqueCompetingAttestedIndex null and GBT
    // correctly extending the active tip. Assert the refusal, then attest
    // the child from the other pin member, which is the shape the guard
    // exists for (unique attested HAVE_DATA child of the attested tip).
    BOOST_CHECK(node::matmul_trusted::SignAuthoritative(
                    child->GetBlockHash(), child->nHeight) ==
                matmul::trusted::AddResult::Duplicate);
    matmul::trusted::ExactReplayStatement child_statement;
    child_statement.chain_id = chain_id;
    child_statement.block_hash = child->GetBlockHash();
    child_statement.block_height = child->nHeight;
    child_statement.replay_authority_context = replay_authority_context;
    const auto child_attestation{
        matmul::trusted::SignStatement(child_statement, peer)};
    BOOST_REQUIRE(child_attestation.has_value());
    BOOST_REQUIRE(node::matmul_trusted::Add(
                      *child_attestation, child->GetBlockHash(),
                      child->nHeight) ==
                  matmul::trusted::AddResult::Accepted);
    BOOST_REQUIRE(node::matmul_trusted::HasQuorum(child->GetBlockHash(),
                                                  child->nHeight));

    consensus.nMatMulV4Height = parent_height;
    consensus.nMatMulRCHeight = parent_height;
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(parent_height));
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(child->nHeight));

    {
        LOCK(::cs_main);
        BOOST_REQUIRE(child->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK_EQUAL(chainman.FindUniqueCompetingAttestedIndex(), child);
        BOOST_CHECK_EQUAL(chainstate.m_chain.Tip()->GetBlockHash(), parent_hash);
    }

    const auto err = CallRPCError("getblocktemplate", GBTParams());
    BOOST_REQUIRE(err.has_value());
    BOOST_CHECK_EQUAL(
        err->find_value("code").getInt<int>(), RPC_CLIENT_IN_INITIAL_DOWNLOAD);
    const std::string message{err->find_value("message").get_str()};
    BOOST_CHECK(message.find("will not extend the unattested race") != std::string::npos);
    BOOST_CHECK(message.find(parent_hash.GetHex()) != std::string::npos);
    BOOST_CHECK(message.find(child->GetBlockHash().GetHex()) != std::string::npos);
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()->GetBlockHash()) ==
                  parent_hash);
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

class MatMulLTServiceTestingSetup : public TestingSetup {
public:
    static TestOpts BuildOpts()
    {
        TestOpts opts;
        opts.extra_args = {
            "-test=matmulstrict",
            "-regtestmatmulv4height=0",
            "-regtestmatmulv4dimension=128",
            "-regtestbmx4cheight=0",
            "-regtestdrltheight=0",
            "-regtestmatmulltsealaspow=0",
        };
        return opts;
    }

    MatMulLTServiceTestingSetup()
        : TestingSetup{ChainType::REGTEST, BuildOpts()}
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallRPC(const std::string& method, UniValue params)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& obj_error) {
            throw std::runtime_error{obj_error.find_value("message").get_str()};
        }
    }
};

class MatMulRCServiceTestingSetup : public TestingSetup {
public:
    static TestOpts BuildOpts()
    {
        TestOpts opts;
        opts.extra_args = {
            "-test=matmulstrict",
            "-regtestmatmulv4height=0",
            "-regtestmatmulv4dimension=128",
            "-regtestbmx4cheight=0",
            "-regtestdrltheight=2147483647",
            "-regtestmatmulltsealaspow=0",
            "-regtestrcheight=0",
            "-regtestrccoupledheight=2147483647",
            "-regtestrctoydims=1",
        };
        return opts;
    }

    MatMulRCServiceTestingSetup()
        : TestingSetup{ChainType::REGTEST, BuildOpts()}
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallRPC(const std::string& method, UniValue params)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& obj_error) {
            throw std::runtime_error{obj_error.find_value("message").get_str()};
        }
    }
};

class MatMulRCCoupledServiceTestingSetup : public TestingSetup {
public:
    static TestOpts BuildOpts()
    {
        TestOpts opts;
        opts.extra_args = {
            "-test=matmulstrict",
            "-regtestmatmulv4height=0",
            "-regtestmatmulv4dimension=128",
            "-regtestbmx4cheight=0",
            "-regtestdrltheight=2147483647",
            "-regtestmatmulltsealaspow=0",
            "-regtestrcheight=0",
            "-regtestrccoupledheight=0",
            "-regtestrctoydims=1",
            "-regtestrccoupledtoydims=1",
        };
        return opts;
    }

    MatMulRCCoupledServiceTestingSetup()
        : TestingSetup{ChainType::REGTEST, BuildOpts()}
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallRPC(const std::string& method, UniValue params)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& obj_error) {
            throw std::runtime_error{obj_error.find_value("message").get_str()};
        }
    }
};

class MatMulLTSealServiceTestingSetup : public TestingSetup {
public:
    static TestOpts BuildOpts()
    {
        TestOpts opts;
        opts.extra_args = {
            "-test=matmulstrict",
            "-regtestmatmulv4height=0",
            "-regtestmatmulv4dimension=128",
            "-regtestbmx4cheight=0",
            "-regtestdrltheight=0",
            "-regtestmatmulltsealaspow=1",
        };
        return opts;
    }

    MatMulLTSealServiceTestingSetup()
        : TestingSetup{ChainType::REGTEST, BuildOpts()}
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallRPC(const std::string& method, UniValue params)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& obj_error) {
            throw std::runtime_error{obj_error.find_value("message").get_str()};
        }
    }
};

UniValue MakeUnsupportedMatMulServiceChallengeSkeleton()
{
    UniValue binding{UniValue::VOBJ};
    binding.pushKV("purpose", "rate_limit");
    binding.pushKV("resource", "unsupported:/v1/solve");
    binding.pushKV("subject", "user:unsupported@example.com");
    binding.pushKV("salt", std::string(64, '1'));
    binding.pushKV("anchor_height", 0);
    binding.pushKV("anchor_hash", std::string(64, '0'));

    UniValue service_profile{UniValue::VOBJ};
    service_profile.pushKV("solve_time_target_s", 1.0);
    service_profile.pushKV("validation_overhead_s", 0.0);
    service_profile.pushKV("propagation_overhead_s", 0.0);

    UniValue challenge_body{UniValue::VOBJ};
    challenge_body.pushKV("header_context", UniValue{UniValue::VOBJ});
    challenge_body.pushKV("matmul", UniValue{UniValue::VOBJ});
    challenge_body.pushKV("service_profile", std::move(service_profile));

    UniValue envelope{UniValue::VOBJ};
    envelope.pushKV("kind", "matmul_service_challenge_v1");
    envelope.pushKV("binding", std::move(binding));
    envelope.pushKV("issued_at", 1);
    envelope.pushKV("expires_at", 2);
    envelope.pushKV("challenge", std::move(challenge_body));
    return envelope;
}

template <typename Setup>
void CheckUnsupportedProfileFailsClosed(Setup& setup, const std::string& profile_name)
{
    const auto matches_profile = [&](const std::exception& e) {
        return RuntimeErrorContains(e, "do not support") &&
            RuntimeErrorContains(e, profile_name);
    };

    BOOST_CHECK_EXCEPTION(
        setup.CallRPC(
            "getmatmulservicechallenge",
            GetMatMulServiceChallengeParams(
                "rate_limit", "unsupported:/v1/issue",
                "user:unsupported@example.com", 1.0, 300, 0.0, 0.0)),
        std::runtime_error,
        matches_profile);

    const UniValue skeleton = MakeUnsupportedMatMulServiceChallengeSkeleton();
    BOOST_CHECK_EXCEPTION(
        setup.CallRPC(
            "solvematmulservicechallenge",
            SolveMatMulServiceChallengeParams(skeleton, 1)),
        std::runtime_error,
        matches_profile);
    BOOST_CHECK_EXCEPTION(
        setup.CallRPC(
            "verifymatmulserviceproof",
            VerifyMatMulServiceProofParams(
                skeleton, "0000000000000000", std::string(64, '0'))),
        std::runtime_error,
        matches_profile);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(matmul_lt_service_tests, MatMulLTServiceTestingSetup)

BOOST_AUTO_TEST_CASE(issue_solve_and_verify_use_lt_profile)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit", "lt:/v1/solve", "user:lt@example.com",
            0.001, 300, 0.0, 0.0, "fixed", 24, 0.001, 0.001)).get_obj();
    const auto matmul =
        service.find_value("challenge").get_obj().find_value("matmul").get_obj();
    BOOST_CHECK_EQUAL(
        matmul.find_value("encoding_profile").get_str(), "ENC-BMX4C-LT");
    BOOST_CHECK_EQUAL(
        matmul.find_value("b").getInt<uint64_t>(),
        m_node.chainman->GetConsensus().nMatMulLTTranscriptBlockSize);

    const auto solved = CallRPC(
        "solvematmulservicechallenge",
        SolveMatMulServiceChallengeParams(service, 256)).get_obj();
    BOOST_REQUIRE(solved.find_value("solved").get_bool());
    BOOST_REQUIRE(solved.find_value("matrix_c_data").isStr());

    UniValue verify_params{UniValue::VARR};
    verify_params.push_back(service);
    verify_params.push_back(solved.find_value("nonce64_hex").get_str());
    verify_params.push_back(solved.find_value("digest_hex").get_str());
    verify_params.push_back(true);
    verify_params.push_back(solved.find_value("matrix_c_data").get_str());
    const auto verified =
        CallRPC("verifymatmulserviceproof", std::move(verify_params)).get_obj();
    BOOST_CHECK(verified.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(
        verified.find_value("proof").get_obj().find_value("encoding_profile").get_str(),
        "ENC-BMX4C-LT");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(matmul_rc_service_tests, MatMulRCServiceTestingSetup)

BOOST_AUTO_TEST_CASE(issue_solve_and_verify_fail_closed)
{
    CheckUnsupportedProfileFailsClosed(*this, "ENC-RC");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(
    matmul_rc_coupled_service_tests,
    MatMulRCCoupledServiceTestingSetup)

BOOST_AUTO_TEST_CASE(issue_solve_and_verify_fail_closed)
{
    CheckUnsupportedProfileFailsClosed(*this, "ENC-RC-COUPLED");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(matmul_lt_seal_service_tests, MatMulLTSealServiceTestingSetup)

BOOST_AUTO_TEST_CASE(issue_solve_and_verify_fail_closed)
{
    CheckUnsupportedProfileFailsClosed(*this, "ENC-BMX4C-LT");
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

class MatMulBMX4ServiceTestingSetup : public TestingSetup {
public:
    static TestOpts BuildOpts()
    {
        TestOpts opts;
        opts.extra_args = {
            "-test=matmulstrict",
            "-regtestmatmulv4height=0",
            "-regtestmatmulv4dimension=128",
            "-regtestbmx4cheight=0",
        };
        return opts;
    }

    MatMulBMX4ServiceTestingSetup()
        : TestingSetup{ChainType::REGTEST, BuildOpts()}
    {
        m_node.mining = interfaces::MakeMining(m_node);
    }

    UniValue CallRPC(const std::string& method, UniValue params)
    {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = std::move(params);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            return tableRPC.execute(request);
        } catch (const UniValue& obj_error) {
            throw std::runtime_error{obj_error.find_value("message").get_str()};
        }
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(matmul_bmx4_service_tests, MatMulBMX4ServiceTestingSetup)

BOOST_AUTO_TEST_CASE(v4_template_advertises_digest_only_relay_safe_limits)
{
    UniValue rules{UniValue::VARR};
    rules.push_back("segwit");
    UniValue request{UniValue::VOBJ};
    request.pushKV("rules", std::move(rules));
    UniValue params{UniValue::VARR};
    params.push_back(std::move(request));

    const auto tmpl = CallRPC("getblocktemplate", std::move(params)).get_obj();
    const auto& consensus = m_node.chainman->GetConsensus();
    BOOST_REQUIRE(consensus.GetMatMulProfileParams(/*height=*/1).commitment ==
                  Consensus::MatMulCommitmentScheme::DIGEST_RECOMPUTE);

    const auto capacity = tmpl.find_value("block_capacity").get_obj();
    BOOST_CHECK_EQUAL(capacity.find_value("matmul_proof_reserved_bytes").getInt<uint64_t>(), 0U);
    BOOST_CHECK_EQUAL(capacity.find_value("max_protocol_message_length").getInt<uint64_t>(), MAX_PROTOCOL_MESSAGE_LENGTH);
    BOOST_CHECK_EQUAL(capacity.find_value("relay_serialized_limit").getInt<uint64_t>(), MAX_BLOCK_MESSAGE_LENGTH);
    BOOST_CHECK_EQUAL(tmpl.find_value("sizelimit").getInt<uint64_t>(), MAX_BLOCK_MESSAGE_LENGTH);
    BOOST_REQUIRE(node::BlockAssembler::m_last_block_size.has_value());
    BOOST_CHECK_GE(*node::BlockAssembler::m_last_block_size,
                   static_cast<int64_t>(node::BlockAssembler::Options{}.block_reserved_size));

    const auto matmul = tmpl.find_value("matmul").get_obj();
    BOOST_CHECK_EQUAL(matmul.find_value("b").getInt<uint64_t>(), consensus.nMatMulV4TranscriptBlockSize);
    BOOST_CHECK_EQUAL(matmul.find_value("r").getInt<uint64_t>(), consensus.nMatMulV4FreivaldsRounds);
    BOOST_CHECK_LE(matmul.find_value("min_dimension").getInt<uint64_t>(), matmul.find_value("n").getInt<uint64_t>());
    BOOST_CHECK_GE(matmul.find_value("max_dimension").getInt<uint64_t>(), matmul.find_value("n").getInt<uint64_t>());
}

BOOST_AUTO_TEST_CASE(issue_solve_verify_and_profile_tamper)
{
    const auto service = CallRPC(
        "getmatmulservicechallenge",
        GetMatMulServiceChallengeParams(
            "rate_limit", "bmx4:/v1/solve", "user:bmx4@example.com",
            0.001, 300, 0.0, 0.0, "fixed", 24, 0.001, 0.001)).get_obj();
    const auto matmul = service.find_value("challenge").get_obj().find_value("matmul").get_obj();
    BOOST_CHECK_EQUAL(matmul.find_value("encoding_profile").get_str(), "ENC-BMX4C");
    BOOST_CHECK_EQUAL(matmul.find_value("n").getInt<int>(), 128);

    const auto solved = CallRPC(
        "solvematmulservicechallenge",
        SolveMatMulServiceChallengeParams(service, 256)).get_obj();
    BOOST_REQUIRE(solved.find_value("solved").get_bool());
    BOOST_REQUIRE(solved.find_value("matrix_c_data").isStr());

    UniValue verify_params{UniValue::VARR};
    verify_params.push_back(service);
    verify_params.push_back(solved.find_value("nonce64_hex").get_str());
    verify_params.push_back(solved.find_value("digest_hex").get_str());
    verify_params.push_back(true);
    verify_params.push_back(solved.find_value("matrix_c_data").get_str());
    const auto verified = CallRPC("verifymatmulserviceproof", std::move(verify_params)).get_obj();
    BOOST_CHECK(verified.find_value("valid").get_bool());
    BOOST_CHECK_EQUAL(
        verified.find_value("proof").get_obj().find_value("encoding_profile").get_str(),
        "ENC-BMX4C");

    const auto verify_profile_variant = [&](const std::string& replacement) {
        std::string tampered_json = service.write();
        const std::string profile_field{
            "\"encoding_profile\":\"ENC-BMX4C\""};
        const size_t profile_pos = tampered_json.find(profile_field);
        BOOST_REQUIRE(profile_pos != std::string::npos);
        tampered_json.replace(profile_pos, profile_field.size(), replacement);
        UniValue tampered;
        BOOST_REQUIRE(tampered.read(tampered_json));

        UniValue tampered_params{UniValue::VARR};
        tampered_params.push_back(tampered);
        tampered_params.push_back(solved.find_value("nonce64_hex").get_str());
        tampered_params.push_back(solved.find_value("digest_hex").get_str());
        tampered_params.push_back(true);
        tampered_params.push_back(solved.find_value("matrix_c_data").get_str());
        const auto rejected =
            CallRPC("verifymatmulserviceproof", std::move(tampered_params)).get_obj();
        BOOST_CHECK(!rejected.find_value("valid").get_bool());
        BOOST_CHECK_EQUAL(rejected.find_value("reason").get_str(), "challenge_mismatch");
        BOOST_CHECK_EQUAL(
            rejected.find_value("mismatch_field").get_str(),
            "challenge.matmul.encoding_profile");
    };

    verify_profile_variant("\"encoding_profile\":\"ENC-S8\"");
    verify_profile_variant("\"encoding_profile\":17");
    verify_profile_variant("\"encoding_profile\":null");

    std::string missing_json = service.write();
    const std::string profile_with_comma{
        ",\"encoding_profile\":\"ENC-BMX4C\""};
    const size_t missing_pos = missing_json.find(profile_with_comma);
    BOOST_REQUIRE(missing_pos != std::string::npos);
    missing_json.erase(missing_pos, profile_with_comma.size());
    UniValue missing;
    BOOST_REQUIRE(missing.read(missing_json));
    UniValue missing_params{UniValue::VARR};
    missing_params.push_back(missing);
    missing_params.push_back(solved.find_value("nonce64_hex").get_str());
    missing_params.push_back(solved.find_value("digest_hex").get_str());
    missing_params.push_back(true);
    missing_params.push_back(solved.find_value("matrix_c_data").get_str());
    const auto missing_rejected =
        CallRPC("verifymatmulserviceproof", std::move(missing_params)).get_obj();
    BOOST_CHECK_EQUAL(missing_rejected.find_value("reason").get_str(), "challenge_mismatch");
    BOOST_CHECK_EQUAL(
        missing_rejected.find_value("mismatch_field").get_str(),
        "challenge.matmul.encoding_profile");
}

BOOST_AUTO_TEST_SUITE_END()
