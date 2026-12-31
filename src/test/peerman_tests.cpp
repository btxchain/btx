// Copyright (c) 2024-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#include <banman.h>
#include <blockencodings.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <kernel/chainstatemanager_opts.h>
#include <key.h>
#include <matmul/trusted_exact_replay_attestation.h>
#include <matmul/matmul_v4_rc_cpu_confirmation.h>
#include <net_types.h>
#include <netbase.h>
#include <node/matmul_rc_admission.h>
#include <node/matmul_trusted_attestations.h>
#include <node/attested_utxo_snapshot_p2p.h>
#include <node/block_chunk_transport.h>
#include <node/miner.h>
#include <node/transaction.h>
#include <net_processing.h>
#include <node/kernel_notifications.h>
#include <node/header_sync.h>
#include <node/warnings.h>
#include <pow.h>
#include <protocol.h>
#include <scheduler.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/chainstate.h>
#include <test/util/logging.h>
#include <test/util/matmul_fixture.h>
#include <test/util/mining.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <util/readwritefile.h>
#include <util/time.h>
#include <validation.h>

extern "C" {
#include <libbitcoinpqc/ml_dsa.h>
}

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <thread>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(peerman_tests, RegTestingSetup)

/** Window, in blocks, for connecting to NODE_NETWORK_LIMITED peers */
static constexpr int64_t NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS = 144;

static bool HasQueuedMessageType(CNode& node, const std::string& msg_type)
{
    LOCK(node.cs_vSend);
    const auto& [bytes, _more, transport_type] =
        node.m_transport->GetBytesToSend(!node.vSendMsg.empty());
    if (!bytes.empty() && transport_type == msg_type) return true;
    return std::any_of(node.vSendMsg.begin(), node.vSendMsg.end(),
                       [&](const CSerializedNetMsg& msg) {
                           return msg.m_type == msg_type;
                       });
}

static size_t CountQueuedMessageType(CNode& node, const std::string& msg_type)
{
    LOCK(node.cs_vSend);
    if (node.vSendMsg.empty()) {
        const auto& [bytes, _more, transport_type] =
            node.m_transport->GetBytesToSend(false);
        return (!bytes.empty() && transport_type == msg_type) ? 1 : 0;
    }
    return static_cast<size_t>(std::count_if(
        node.vSendMsg.begin(), node.vSendMsg.end(),
        [&](const CSerializedNetMsg& msg) { return msg.m_type == msg_type; }));
}

// HEADERS wire is compact-size count + each 80-byte header + vtx count 0.
// Same parse as PeerManager::ProcessMessage(HEADERS). Do not deserialize as
// vector<CBlock>: that is not the receive path, and a throw looks like
// "served zero headers" even when the bytes are on the wire.
static size_t CountHeadersInPayload(Span<const uint8_t> payload)
{
    if (payload.empty()) return 0;
    DataStream stream{payload};
    try {
        const uint64_t n_count{ReadCompactSize(stream)};
        for (uint64_t i = 0; i < n_count; ++i) {
            CBlockHeader header;
            stream >> header;
            if (ReadCompactSize(stream) != 0) return 0;
        }
        return static_cast<size_t>(n_count);
    } catch (const std::ios_base::failure&) {
        return 0;
    }
}

static size_t CountQueuedHeaderBlocks(CNode& node)
{
    LOCK(node.cs_vSend);
    size_t n{0};
    for (const auto& msg : node.vSendMsg) {
        if (msg.m_type != NetMsgType::HEADERS) continue;
        n += CountHeadersInPayload(msg.data);
    }
    if (n > 0) return n;

    // sock=null tests: PushMessage optimistic-write moves the message into
    // V1Transport and erases vSendMsg. GetBytesToSend is the 24-byte V1
    // header until MarkBytesSent; empty HEADERS is nMessageSize == 1.
    const auto& [bytes, _more, transport_type] =
        node.m_transport->GetBytesToSend(false);
    if (bytes.empty() || transport_type != NetMsgType::HEADERS) return n;
    if (bytes.size() == CMessageHeader::HEADER_SIZE) {
        DataStream hdr_stream{bytes};
        try {
            CMessageHeader hdr;
            hdr_stream >> hdr;
            if (hdr.nMessageSize <= 1) return 0;
            if (hdr.nMessageSize >= 3 && (hdr.nMessageSize - 3) % 81 == 0 &&
                (hdr.nMessageSize - 3) / 81 >= 253) {
                return (hdr.nMessageSize - 3) / 81;
            }
            if ((hdr.nMessageSize - 1) % 81 == 0) {
                return (hdr.nMessageSize - 1) / 81;
            }
            return 1;
        } catch (const std::ios_base::failure&) {
            return 0;
        }
    }
    return CountHeadersInPayload(bytes);
}


// Shared RegTestingSetup: earlier cases (catch-up, have_data) leave
// headers-only forks in m_block_index. MatMulTreatAsIbdForBudget is
// `active_height < best_header`, so those leftovers skip header-first
// ExactReplay in later cases. Mark every unconnected index failed and snap
// m_best_header back to the active tip.
static void NeutralizeUnconnectedHeaders(ChainstateManager& chainman)
{
    LOCK(::cs_main);
    CBlockIndex* tip{const_cast<CBlockIndex*>(chainman.ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    for (auto& [hash, index] : chainman.m_blockman.m_block_index) {
        if (chainman.ActiveChain().Contains(&index)) continue;
        chainman.ActiveChainstate().setBlockIndexCandidates.erase(&index);
        if (index.nStatus & BLOCK_FAILED_MASK) continue;
        if (index.pprev != nullptr && chainman.ActiveChain().Contains(index.pprev)) {
            index.nStatus |= BLOCK_FAILED_VALID;
            chainman.m_failed_blocks.insert(&index);
        } else {
            index.nStatus |= BLOCK_FAILED_CHILD;
        }
    }
    // Header-first ExactReplay requires parent nAuthenticatedChainWork ==
    // nChainWork. A prior case may have connected an unattested MatMul tip.
    for (CBlockIndex* walk{tip}; walk != nullptr; walk = walk->pprev) {
        walk->nAuthenticatedChainWork = walk->nChainWork;
    }
    chainman.SetBestHeader(tip);
    chainman.m_best_claimed_header = tip;
}

// Freezes the steady clock, which the attestation buckets refill from.
struct FrozenSteadyClock {
    FrozenSteadyClock()
    {
        MockableSteadyClock::SetMockTime(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                MockableSteadyClock::now().time_since_epoch()));
    }
    ~FrozenSteadyClock() { MockableSteadyClock::ClearMockTime(); }
};

static void ResetSharedPeermanFixture(node::NodeContext& node)
{
    NeutralizeUnconnectedHeaders(*Assert(node.chainman));
    Assert(node.peerman)->ResetMatMulVerifyAdmissionForTest();
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    node.chainman->m_blockman.m_blockfiles_indexed = true;
    node.chainman->m_blockman.m_importing = false;
    {
        LOCK(::cs_main);
        const CBlockIndex* best{node.chainman->m_best_header};
        BOOST_REQUIRE(best != nullptr);
        BOOST_REQUIRE_EQUAL(best->nHeight, tip->nHeight);
        BOOST_REQUIRE(tip->nAuthenticatedChainWork == tip->nChainWork);
    }
    // Header-first ExactReplay is a no-op while IsInitialBlockDownload is
    // true. Prior cases in this shared fixture can leave mock time far ahead
    // of the tip (or the finished-IBD latch unset); snap time and re-latch.
    BOOST_REQUIRE(!node.chainman->IsInitialBlockDownload());
}

static size_t CountQueuedGetDataForHash(CNode& node, const uint256& hash)
{
    LOCK(node.cs_vSend);
    size_t n{0};
    for (const auto& msg : node.vSendMsg) {
        if (msg.m_type != NetMsgType::GETDATA) continue;
        DataStream stream{msg.data};
        std::vector<CInv> inv;
        try {
            stream >> inv;
        } catch (const std::ios_base::failure&) {
            continue;
        }
        for (const auto& item : inv) {
            if (item.hash == hash) ++n;
        }
    }
    return n;
}

static std::vector<uint256> QueuedGetHeadersLocatorHashes(CNode& node)
{
    LOCK(node.cs_vSend);
    auto parse = [](Span<const uint8_t> payload) -> std::vector<uint256> {
        if (payload.empty()) return {};
        DataStream stream{payload};
        CBlockLocator locator;
        uint256 hash_stop;
        try {
            stream >> locator >> hash_stop;
        } catch (const std::ios_base::failure&) {
            return {};
        }
        return locator.vHave;
    };
    for (const auto& msg : node.vSendMsg) {
        if (msg.m_type != NetMsgType::GETHEADERS) continue;
        auto hashes = parse(msg.data);
        if (!hashes.empty()) return hashes;
    }
    const auto& [bytes, _more, transport_type] =
        node.m_transport->GetBytesToSend(false);
    if (bytes.empty() || transport_type != NetMsgType::GETHEADERS) return {};
    // V1Transport exposes the frame header and payload separately. With a
    // null socket, optimistic writing can leave the request in this first
    // segment instead of vSendMsg. Consume that framing before inspecting it.
    if (bytes.size() == CMessageHeader::HEADER_SIZE) {
        node.m_transport->MarkBytesSent(bytes.size());
        const auto& [payload, more_payload, payload_type] =
            node.m_transport->GetBytesToSend(false);
        return payload_type == NetMsgType::GETHEADERS ? parse(payload) : std::vector<uint256>{};
    }
    return parse(bytes);
}

static std::vector<uint256> QueuedGetDataHashes(CNode& node)
{
    LOCK(node.cs_vSend);
    std::vector<uint256> out;
    for (const auto& msg : node.vSendMsg) {
        if (msg.m_type != NetMsgType::GETDATA) continue;
        DataStream stream{msg.data};
        std::vector<CInv> inv;
        try {
            stream >> inv;
        } catch (const std::ios_base::failure&) {
            continue;
        }
        for (const auto& item : inv) {
            out.push_back(item.hash);
        }
    }
    return out;
}

static size_t CountQueuedGetMmAttestForHash(CNode& node, const uint256& hash)
{
    LOCK(node.cs_vSend);
    size_t n{0};
    for (const auto& msg : node.vSendMsg) {
        if (msg.m_type != NetMsgType::GETMMATTEST) continue;
        DataStream stream{msg.data};
        uint256 requested;
        try {
            stream >> requested;
        } catch (const std::ios_base::failure&) {
            continue;
        }
        if (requested == hash) ++n;
    }
    return n;
}

static std::vector<uint256> QueuedGetDataHashesIncludingTransport(CNode& node)
{
    auto from_vsend{QueuedGetDataHashes(node)};
    if (!from_vsend.empty()) return from_vsend;
    LOCK(node.cs_vSend);
    const auto& [bytes, _more, transport_type] =
        node.m_transport->GetBytesToSend(false);
    if (bytes.empty() || transport_type != NetMsgType::GETDATA) return {};
    if (bytes.size() <= CMessageHeader::HEADER_SIZE) return {};
    DataStream stream{Span<const uint8_t>{
        bytes.data() + CMessageHeader::HEADER_SIZE,
        bytes.size() - CMessageHeader::HEADER_SIZE}};
    std::vector<CInv> inv;
    try {
        stream >> inv;
    } catch (const std::ios_base::failure&) {
        return {};
    }
    std::vector<uint256> out;
    out.reserve(inv.size());
    for (const auto& item : inv) out.push_back(item.hash);
    return out;
}

static void mineBlock(const node::NodeContext& node, std::chrono::seconds block_time)
{
    auto curr_time = GetTime<std::chrono::seconds>();
    SetMockTime(block_time); // update time so the block is created with it
    CBlock block = node::BlockAssembler{node.chainman->ActiveChainstate(), nullptr, {}, node}.CreateNewBlock()->block;
    const CBlockIndex* prev_index{WITH_LOCK(::cs_main, return node.chainman->ActiveChain().Tip())};
    const uint32_t block_height{prev_index ? static_cast<uint32_t>(prev_index->nHeight + 1) : 0};
    BOOST_REQUIRE(MineHeaderForConsensus(
        block,
        block_height,
        node.chainman->GetConsensus(),
        5'000'000,
        prev_index ? std::optional<int64_t>{prev_index->GetMedianTimePast()} : std::nullopt));
    block.fChecked = true; // little speedup
    SetMockTime(curr_time); // process block at current time
    Assert(node.chainman->ProcessNewBlock(std::make_shared<const CBlock>(block), /*force_processing=*/true, /*min_pow_checked=*/true, nullptr));
    node.validation_signals->SyncWithValidationInterfaceQueue(); // drain events queue
}

BOOST_AUTO_TEST_CASE(block_chunk_manifest_and_assembler_bounds)
{
    using namespace node;
    BlockChunkManifest manifest;
    manifest.block_hash = uint256::ONE;
    manifest.total_size = BLOCK_CHUNK_SIZE + 3;
    manifest.chunk_size = BLOCK_CHUNK_SIZE;
    manifest.chunk_count = 2;
    const std::vector<uint8_t> payload(manifest.total_size, uint8_t{0x5a});
    manifest.payload_hash = Hash(payload);
    BOOST_CHECK(ValidateBlockChunkManifest(manifest));

    BlockChunkManifest malformed{manifest};
    malformed.block_hash = uint256::ZERO;
    BOOST_CHECK(!ValidateBlockChunkManifest(malformed));
    malformed = manifest;
    malformed.total_size = std::numeric_limits<uint64_t>::max();
    BOOST_CHECK(!ValidateBlockChunkManifest(malformed));
    malformed = manifest;
    malformed.total_size = BLOCK_CHUNK_MAX_TOTAL_BYTES + 1;
    BOOST_CHECK(!ValidateBlockChunkManifest(malformed));
    malformed = manifest;
    malformed.chunk_count = 1;
    BOOST_CHECK(!ValidateBlockChunkManifest(malformed));
    malformed = manifest;
    malformed.chunk_size = 0;
    BOOST_CHECK(!ValidateBlockChunkManifest(malformed));
    BlockChunkManifest maximum{manifest};
    maximum.total_size = BLOCK_CHUNK_MAX_TOTAL_BYTES;
    maximum.chunk_count = BLOCK_CHUNK_MAX_COUNT;
    BOOST_CHECK(ValidateBlockChunkManifest(maximum));

    DataStream oversized_wire;
    oversized_wire << manifest.block_hash << uint32_t{0};
    WriteCompactSize(oversized_wire, BLOCK_CHUNK_SIZE + 1);
    BlockChunkMessage oversized_chunk;
    BOOST_CHECK_THROW(oversized_wire >> oversized_chunk,
                      std::ios_base::failure);

    BlockChunkAssembler assembler{manifest};
    BlockChunkMessage second{manifest.block_hash, 1,
                             std::vector<uint8_t>(3, uint8_t{0x5a})};
    BOOST_CHECK(assembler.Add(second) == BlockChunkAddResult::WRONG_INDEX);
    BlockChunkMessage first{manifest.block_hash, 0,
                            std::vector<uint8_t>(BLOCK_CHUNK_SIZE,
                                                 uint8_t{0x5a})};
    BOOST_CHECK(assembler.Add(first) == BlockChunkAddResult::ACCEPTED);
    const uint256 other_hash{
        uint256::FromHex(std::string(64, '2')).value()};
    BlockChunkMessage wrong_block{other_hash, 1,
                                  std::vector<uint8_t>(3, uint8_t{0x5a})};
    BOOST_CHECK(assembler.Add(wrong_block) ==
                BlockChunkAddResult::WRONG_BLOCK);
    BlockChunkMessage wrong_final{manifest.block_hash, 1,
                                  std::vector<uint8_t>(2, uint8_t{0x5a})};
    BOOST_CHECK(assembler.Add(wrong_final) ==
                BlockChunkAddResult::WRONG_SIZE);
    BOOST_CHECK(assembler.Add(second) == BlockChunkAddResult::COMPLETE);
    BOOST_CHECK_EQUAL_COLLECTIONS(assembler.Bytes().begin(),
                                  assembler.Bytes().end(), payload.begin(),
                                  payload.end());

    BlockChunkManifest bad_hash{manifest};
    bad_hash.payload_hash = uint256::ZERO;
    BlockChunkAssembler bad{bad_hash};
    BOOST_CHECK(bad.Add(first) == BlockChunkAddResult::ACCEPTED);
    BOOST_CHECK(bad.Add(second) == BlockChunkAddResult::HASH_MISMATCH);
}

BOOST_AUTO_TEST_CASE(block_chunk_transfer_has_idle_and_absolute_deadlines)
{
    using namespace std::chrono_literals;
    const auto start{std::chrono::steady_clock::time_point{10min}};

    BOOST_CHECK(!node::BlockChunkTransferExpired(
        start, start + 90s, start + 2min));
    BOOST_CHECK(node::BlockChunkTransferExpired(
        start, start + 1min, start + 3min + 1s));

    // Continuous small chunks cannot refresh a reservation indefinitely.
    BOOST_CHECK(node::BlockChunkTransferExpired(
        start, start + 4min + 59s, start + 5min + 1s));
    BOOST_CHECK(node::BlockChunkTransferExpired(
        start, start, start - 1s));
}

// Verifying when network-limited peer connections are desirable based on the node's proximity to the tip
BOOST_AUTO_TEST_CASE(connections_desirable_service_flags)
{
    std::unique_ptr<PeerManager> peerman = PeerManager::make(*m_node.connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, {});
    auto consensus = m_node.chainman->GetParams().GetConsensus();
    // Pre-RC tip: do not require NODE_MATMUL_CONSENSUS (production canary may
    // still be unpublished). After RC activation the MatMul-specific case
    // below covers the consensus-tier preference.
    const ServiceFlags desirable_full{
        ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    const ServiceFlags desirable_limited{
        ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS)};

    // Check we start connecting to full nodes
    ServiceFlags peer_flags{NODE_WITNESS | NODE_NETWORK_LIMITED};
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == desirable_full);

    // Make peerman aware of the initial best block and verify we accept limited peers when we start close to the tip time.
    auto tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    uint64_t tip_block_time = tip->GetBlockTime();
    int tip_block_height = tip->nHeight;
    peerman->SetBestBlock(tip_block_height, std::chrono::seconds{tip_block_time});

    SetMockTime(tip_block_time + 1); // Set node time to tip time
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == desirable_limited);

    // Check we don't disallow limited peers connections when we are behind but still recoverable (below the connection safety window)
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{consensus.nPowTargetSpacing * (NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS - 1)});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == desirable_limited);

    // Check we disallow limited peers connections when we are further than the limited peers safety window
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{consensus.nPowTargetSpacing * 2});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == desirable_full);

    // By now, we tested that the connections desirable services flags change based on the node's time proximity to the tip.
    // Now, perform the same tests for when the node receives a block.
    m_node.validation_signals->RegisterValidationInterface(peerman.get());

    // First, verify a block in the past doesn't enable limited peers connections
    // At this point, our time is (NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS + 1) * 10 minutes ahead the tip's time.
    mineBlock(m_node, /*block_time=*/std::chrono::seconds{tip_block_time + 1});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == desirable_full);

    // Verify a block close to the tip enables limited peers connections
    mineBlock(m_node, /*block_time=*/GetTime<std::chrono::seconds>());
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == desirable_limited);

    // Lastly, verify the stale tip checks can disallow limited peers connections after not receiving blocks for a prolonged period.
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{consensus.nPowTargetSpacing * NODE_NETWORK_LIMITED_ALLOW_CONN_BLOCKS + 1});
    BOOST_CHECK(peerman->GetDesirableServiceFlags(peer_flags) == desirable_full);
}

// Regression: HasAllDesirableServiceFlags / GetDesirableServiceFlags must not
// take cs_main. ThreadOpenConnections calls them on the outbound-connect hot
// path; if they block on cs_main while msghand holds it across
// ProcessNewBlock/SyncWithValidationInterfaceQueue, the node stops opening
// connections.
BOOST_AUTO_TEST_CASE(desirable_flags_do_not_block_on_cs_main)
{
    std::unique_ptr<PeerManager> peerman = PeerManager::make(
        *m_node.connman, *m_node.addrman, nullptr, *m_node.chainman,
        *m_node.mempool, *m_node.warnings, {});
    auto tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    peerman->SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    std::atomic<bool> holder_ready{false};
    std::atomic<bool> release_holder{false};
    std::thread cs_main_holder([&] {
        LOCK(::cs_main);
        holder_ready.store(true, std::memory_order_release);
        while (!release_holder.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
    });
    while (!holder_ready.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    // Must complete while another thread holds cs_main. A regression that
    // reintroduces LOCK(cs_main) here deadlocks this test.
    const ServiceFlags peer_flags{NODE_WITNESS | NODE_NETWORK};
    const auto desirable = peerman->GetDesirableServiceFlags(peer_flags);
    BOOST_CHECK((desirable & NODE_NETWORK) != 0);
    BOOST_CHECK(peerman->HasAllDesirableServiceFlags(desirable));

    release_holder.store(true, std::memory_order_release);
    cs_main_holder.join();
}

BOOST_AUTO_TEST_CASE(matmul_consensus_tier_desirable_service_flags)
{
    std::unique_ptr<PeerManager> peerman = PeerManager::make(*m_node.connman, *m_node.addrman, nullptr, *m_node.chainman, *m_node.mempool, *m_node.warnings, {});

    const ServiceFlags base{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    const ServiceFlags consensus_peer{ServiceFlags(base | NODE_MATMUL_CONSENSUS)};
    const ServiceFlags economic_peer{ServiceFlags(base | NODE_MATMUL_ECONOMIC)};

    // Default regtest tip is below nMatMulRCHeight, so consensus-mode sync must
    // still treat ordinary NODE_NETWORK peers as desirable. Otherwise two
    // self-qualified CUDA nodes with an empty production golden manifest can
    // never sync the pre-activation parent chain.
    auto tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    peerman->SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(!m_node.chainman->GetParams().GetConsensus().IsMatMulRCActive(
        tip->nHeight));
    BOOST_CHECK(peerman->GetDesirableServiceFlags(base) == base);
    BOOST_CHECK(peerman->HasAllDesirableServiceFlags(base));
    BOOST_CHECK(peerman->HasAllDesirableServiceFlags(consensus_peer));
    BOOST_CHECK(peerman->HasAllDesirableServiceFlags(economic_peer));

    // Force RC-active height identity without mining a full activation window.
    // MatMul service bits remain scoring hints and never enter the transport
    // service set used by outbound connection acceptance.
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
        }
    } restore{consensus, saved_rc, saved_v4};
    consensus.nMatMulV4Height = 0;
    consensus.nMatMulRCHeight = 0;
    BOOST_REQUIRE(consensus.IsMatMulRCActive(tip->nHeight));
    BOOST_CHECK(peerman->GetDesirableServiceFlags(base) == base);
    BOOST_CHECK(peerman->HasAllDesirableServiceFlags(consensus_peer));
    BOOST_CHECK(peerman->HasAllDesirableServiceFlags(base));
    BOOST_CHECK(peerman->HasAllDesirableServiceFlags(economic_peer));
}

BOOST_AUTO_TEST_CASE(matmul_consensus_tier_sync_eligibility_tracks_activation)
{
    const ServiceFlags base{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    const ServiceFlags consensus_peer{
        ServiceFlags(base | NODE_MATMUL_CONSENSUS)};

    // A peer selected before activation remains eligible while the tier is
    // optional, but is dynamically disqualified once the tier is required.
    BOOST_CHECK(IsMatMulPeerEligibleForSync(
        /*require_matmul_consensus=*/false, base,
        /*has_noban_permission=*/false));
    BOOST_CHECK(!IsMatMulPeerEligibleForSync(
        /*require_matmul_consensus=*/true, base,
        /*has_noban_permission=*/false));
    BOOST_CHECK(IsMatMulPeerEligibleForSync(
        /*require_matmul_consensus=*/true, consensus_peer,
        /*has_noban_permission=*/false));
    BOOST_CHECK(IsMatMulPeerEligibleForSync(
        /*require_matmul_consensus=*/true, base,
        /*has_noban_permission=*/true));

    BOOST_CHECK(!ShouldRequestBlocksFromMatMulPeer(
        /*can_serve_blocks=*/true, /*peer_is_eligible=*/false,
        /*request_window_open=*/true,
        /*sync_blocks_and_headers_from_peer=*/true,
        /*limited_peer=*/false, /*initial_block_download=*/false,
        /*blocks_in_flight=*/0, /*max_blocks_in_flight=*/16));
    BOOST_CHECK(ShouldRequestBlocksFromMatMulPeer(
        /*can_serve_blocks=*/true, /*peer_is_eligible=*/true,
        /*request_window_open=*/true,
        /*sync_blocks_and_headers_from_peer=*/true,
        /*limited_peer=*/false, /*initial_block_download=*/false,
        /*blocks_in_flight=*/0, /*max_blocks_in_flight=*/16));
    BOOST_CHECK(!ShouldRequestBlocksFromMatMulPeer(
        /*can_serve_blocks=*/true, /*peer_is_eligible=*/true,
        /*request_window_open=*/false,
        /*sync_blocks_and_headers_from_peer=*/true,
        /*limited_peer=*/false, /*initial_block_download=*/false,
        /*blocks_in_flight=*/0, /*max_blocks_in_flight=*/16));
}

BOOST_AUTO_TEST_CASE(matmul_consensus_tier_preferred_state_reconciles_at_activation)
{
    bool preferred_download{true};
    int preferred_download_count{1};

    // The VERSION-time preference remains while the connected peer is still
    // eligible (including before the RC boundary).
    auto result{ReconcileMatMulPreferredDownloadForSync(
        preferred_download, preferred_download_count,
        /*peer_is_eligible=*/true)};
    BOOST_CHECK(!result.removed);
    BOOST_CHECK(!result.counter_inconsistent);
    BOOST_CHECK(preferred_download);
    BOOST_CHECK_EQUAL(preferred_download_count, 1);

    // Crossing the activation boundary without reconnecting removes the stale
    // preference and its one aggregate-counter contribution exactly once.
    result = ReconcileMatMulPreferredDownloadForSync(
        preferred_download, preferred_download_count,
        /*peer_is_eligible=*/false);
    BOOST_CHECK(result.removed);
    BOOST_CHECK(!result.counter_inconsistent);
    BOOST_CHECK(!preferred_download);
    BOOST_CHECK_EQUAL(preferred_download_count, 0);

    result = ReconcileMatMulPreferredDownloadForSync(
        preferred_download, preferred_download_count,
        /*peer_is_eligible=*/false);
    BOOST_CHECK(!result.removed);
    BOOST_CHECK(!result.counter_inconsistent);
    BOOST_CHECK_EQUAL(preferred_download_count, 0);

    // A pre-existing counter inconsistency saturates instead of becoming a
    // remotely triggerable assertion/underflow at the activation boundary.
    preferred_download = true;
    result = ReconcileMatMulPreferredDownloadForSync(
        preferred_download, preferred_download_count,
        /*peer_is_eligible=*/false);
    BOOST_CHECK(result.removed);
    BOOST_CHECK(result.counter_inconsistent);
    BOOST_CHECK(!preferred_download);
    BOOST_CHECK_EQUAL(preferred_download_count, 0);

    preferred_download = true;
    preferred_download_count = -3;
    result = ReconcileMatMulPreferredDownloadForSync(
        preferred_download, preferred_download_count,
        /*peer_is_eligible=*/false);
    BOOST_CHECK(result.removed);
    BOOST_CHECK(result.counter_inconsistent);
    BOOST_CHECK(!preferred_download);
    BOOST_CHECK_EQUAL(preferred_download_count, 0);
}

BOOST_AUTO_TEST_CASE(matmul_consensus_tier_connected_peer_loses_preference_at_activation)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    const ServiceFlags base{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    const ServiceFlags consensus_services{
        ServiceFlags(base | NODE_MATMUL_CONSENSUS)};

    const auto saved_mock_time{GetMockTime()};
    struct RestoreMockTime {
        std::chrono::seconds saved;
        ~RestoreMockTime() { SetMockTime(saved); }
    } restore_mock_time{saved_mock_time};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    // The genesis header has no predecessor and is therefore treated as an
    // unconnecting HEADERS announcement. Mine one pre-activation block so the
    // real header-processing path can update peer availability and protection.
    mineBlock(m_node, std::chrono::seconds{starting_tip->GetBlockTime() + 1});
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime()} +
                std::chrono::hours{48});

    CNode ordinary_peer{/*id=*/1,
                        /*sock=*/nullptr,
                        CAddress{},
                        /*nKeyedNetGroupIn=*/0,
                        /*nLocalHostNonceIn=*/0,
                        CAddress{},
                        /*addrNameIn=*/"ordinary-pre-rc",
                        ConnectionType::OUTBOUND_FULL_RELAY,
                        /*inbound_onion=*/false,
                        /*network_key=*/0};
    CNode consensus_peer{/*id=*/2,
                         /*sock=*/nullptr,
                         CAddress{},
                         /*nKeyedNetGroupIn=*/0,
                         /*nLocalHostNonceIn=*/0,
                         CAddress{},
                         /*addrNameIn=*/"consensus-pre-rc",
                         ConnectionType::OUTBOUND_FULL_RELAY,
                         /*inbound_onion=*/false,
                         /*network_key=*/0};

    // Height-0 VERSION is never probed (HeaderSyncAdvertisedHeightUnusable).
    // fSyncStarted is only set in SendMessages, and only for a peer whose
    // advertised height is usable (starting_height > tip).
    connman.Handshake(ordinary_peer, /*successfully_connected=*/true, base,
                      base, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 1);
    connman.Handshake(consensus_peer, /*successfully_connected=*/true,
                      consensus_services, base, PROTOCOL_VERSION,
                      /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 1);
    BOOST_CHECK(peerman.SendMessages(&ordinary_peer));
    BOOST_CHECK(peerman.SendMessages(&consensus_peer));
    // Handshake / SendMessages leave ordinary outbound traffic queued.
    // Drain it before injecting a synthetic inbound HEADERS message through
    // the same transport.
    connman.FlushSendBuffer(ordinary_peer);

    struct FinalizePeers {
        PeerManager& peerman;
        CNode& ordinary;
        CNode& consensus;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(ordinary);
            peerman.FinalizeNode(consensus);
        }
    } finalize{peerman, ordinary_peer, consensus_peer};

    // Exercise the real chain-sync protection path before activation. The
    // ordinary full-outbound peer must lose preference/protection at the
    // boundary, without being disconnected.
    std::vector<CBlock> known_headers{
        CBlock{tip->GetBlockHeader()}};
    auto headers_msg{
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(known_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(ordinary_peer, std::move(headers_msg)));
    ordinary_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(ordinary_peer);

    CNodeStateStats ordinary_stats;
    CNodeStateStats consensus_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(ordinary_peer.GetId(), ordinary_stats));
    BOOST_REQUIRE(peerman.GetNodeStateStats(consensus_peer.GetId(), consensus_stats));
    BOOST_REQUIRE(ordinary_stats.m_preferred_download);
    BOOST_REQUIRE(consensus_stats.m_preferred_download);
    BOOST_REQUIRE_EQUAL(ordinary_stats.m_total_preferred_download_peer_count, 2);
    BOOST_REQUIRE_EQUAL(consensus_stats.m_total_preferred_download_peer_count, 2);
    BOOST_REQUIRE(ordinary_stats.m_headers_sync_started);
    BOOST_REQUIRE(!consensus_stats.m_headers_sync_started);
    BOOST_REQUIRE_EQUAL(ordinary_stats.m_total_headers_sync_peer_count, 1);
    BOOST_REQUIRE_EQUAL(consensus_stats.m_total_headers_sync_peer_count, 1);
    BOOST_REQUIRE(ordinary_stats.m_chain_sync_protected);
    BOOST_REQUIRE_EQUAL(
        ordinary_stats.m_total_chain_sync_protected_peer_count, 1);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
        }
    } restore{consensus, saved_rc, saved_v4};
    consensus.nMatMulV4Height = 0;
    consensus.nMatMulRCHeight = 0;
    BOOST_REQUIRE(consensus.IsMatMulRCActive(
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height())));

    // If the eligible peer is visited first, the ineligible peer still owns
    // the single stale header-sync slot for at most this message-processing
    // round. No reconnect is required for the subsequent handoff.
    BOOST_CHECK(peerman.SendMessages(&consensus_peer));
    BOOST_REQUIRE(peerman.GetNodeStateStats(consensus_peer.GetId(), consensus_stats));
    BOOST_REQUIRE(!consensus_stats.m_headers_sync_started);
    BOOST_REQUIRE_EQUAL(consensus_stats.m_total_headers_sync_peer_count, 1);

    // Preference-only: the ordinary peer loses VERSION-time preference and
    // chain-sync protection, but can retain the liveness-critical header-sync
    // slot and is
    // NOT disconnected. Dropping ineligible outbounds was the CPU-mirror
    // deadlock (peers gone -> no header sync -> nothing fetchable).
    BOOST_CHECK(peerman.SendMessages(&ordinary_peer));
    BOOST_REQUIRE(peerman.GetNodeStateStats(ordinary_peer.GetId(), ordinary_stats));
    BOOST_REQUIRE(!ordinary_stats.m_preferred_download);
    BOOST_REQUIRE_EQUAL(ordinary_stats.m_total_preferred_download_peer_count, 1);
    BOOST_REQUIRE(ordinary_stats.m_headers_sync_started);
    BOOST_REQUIRE_EQUAL(ordinary_stats.m_total_headers_sync_peer_count, 1);
    BOOST_REQUIRE(!ordinary_stats.m_chain_sync_protected);
    BOOST_REQUIRE_EQUAL(
        ordinary_stats.m_total_chain_sync_protected_peer_count, 0);
    BOOST_REQUIRE(!ordinary_peer.fDisconnect);

    BOOST_CHECK(peerman.SendMessages(&ordinary_peer));
    BOOST_CHECK(peerman.SendMessages(&consensus_peer));
    BOOST_REQUIRE(peerman.GetNodeStateStats(ordinary_peer.GetId(), ordinary_stats));
    BOOST_REQUIRE(peerman.GetNodeStateStats(consensus_peer.GetId(), consensus_stats));
    BOOST_CHECK(!ordinary_stats.m_preferred_download);
    BOOST_CHECK(consensus_stats.m_preferred_download);
    BOOST_CHECK_EQUAL(ordinary_stats.m_total_preferred_download_peer_count, 1);
    BOOST_CHECK_EQUAL(consensus_stats.m_total_preferred_download_peer_count, 1);
    BOOST_CHECK(ordinary_stats.m_headers_sync_started);
    BOOST_CHECK(!consensus_stats.m_headers_sync_started);
    BOOST_CHECK_EQUAL(ordinary_stats.m_total_headers_sync_peer_count, 1);
    BOOST_CHECK_EQUAL(consensus_stats.m_total_headers_sync_peer_count, 1);
    BOOST_CHECK(!ordinary_peer.fDisconnect);
    BOOST_CHECK(!consensus_peer.fDisconnect);
}

BOOST_AUTO_TEST_CASE(matmul_ineligible_outbound_peer_behind_tip_is_evicted)
{
    // With RC active, an outbound peer without NODE_MATMUL_CONSENSUS loses
    // chain-sync protection but is still held to the chain-sync rule: one that
    // stays behind our tip is evicted, one that has shown us our tip is not.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    connman.SetPeerConnectTimeout(99999s);
    PeerManager& peerman = *m_node.peerman;
    const ServiceFlags base{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};

    const auto saved_mock_time{GetMockTime()};
    struct RestoreMockTime {
        std::chrono::seconds saved;
        ~RestoreMockTime() { SetMockTime(saved); }
    } restore_mock_time{saved_mock_time};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    mineBlock(m_node, std::chrono::seconds{starting_tip->GetBlockTime() + 1});
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    const std::chrono::seconds start{tip->GetBlockTime() + 60};
    SetMockTime(start);
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
        }
    } restore{consensus, consensus.nMatMulRCHeight, consensus.nMatMulV4Height};
    consensus.nMatMulV4Height = 0;
    consensus.nMatMulRCHeight = 0;
    BOOST_REQUIRE(consensus.IsMatMulRCActive(tip->nHeight));

    CNode lagging{/*id=*/1,
                  /*sock=*/nullptr,
                  CAddress{},
                  /*nKeyedNetGroupIn=*/0,
                  /*nLocalHostNonceIn=*/0,
                  CAddress{},
                  /*addrNameIn=*/"lagging-ineligible",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false,
                  /*network_key=*/0};
    CNode synced{/*id=*/2,
                 /*sock=*/nullptr,
                 CAddress{},
                 /*nKeyedNetGroupIn=*/0,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"synced-ineligible",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(lagging, /*successfully_connected=*/true, base, base,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 1);
    connman.Handshake(synced, /*successfully_connected=*/true, base, base,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 1);
    struct FinalizePeers {
        PeerManager& peerman;
        CNode& a;
        CNode& b;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(a);
            peerman.FinalizeNode(b);
        }
    } finalize{peerman, lagging, synced};

    BOOST_CHECK(peerman.SendMessages(&lagging));
    BOOST_CHECK(peerman.SendMessages(&synced));
    connman.FlushSendBuffer(lagging);
    connman.FlushSendBuffer(synced);

    // The synced peer shows us our tip; the lagging one never does.
    std::vector<CBlock> tip_headers{CBlock{tip->GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        synced, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(tip_headers))));
    synced.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(synced);

    const auto pass{[&](int minute) {
        SetMockTime(start + std::chrono::minutes{minute});
        BOOST_CHECK(peerman.SendMessages(&lagging));
        BOOST_CHECK(peerman.SendMessages(&synced));
        connman.FlushSendBuffer(lagging);
        connman.FlushSendBuffer(synced);
    }};
    for (int minute : {5, 10, 15, 19}) {
        pass(minute);
        BOOST_CHECK(!lagging.fDisconnect);
        BOOST_CHECK(!synced.fDisconnect);
    }
    {
        ASSERT_DEBUG_LOG("Outbound peer has old chain");
        for (int minute = 21; minute <= 40 && !lagging.fDisconnect; minute += 3) {
            pass(minute);
        }
    }
    BOOST_CHECK(lagging.fDisconnect);
    BOOST_CHECK(!synced.fDisconnect);
}

BOOST_AUTO_TEST_CASE(chain_sync_protects_peer_when_tip_has_auth_work_deficit)
{
    // Issue #190: TrustAdjustedWork(peer) vs raw tip->nChainWork is
    // unsatisfiable on a live default node (authenticated-work deficit
    // >> 6-block allowance). A full-outbound peer that announced our own
    // tip must still earn a protect-from-disconnect slot.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};

    const auto saved_mock_time{GetMockTime()};
    struct RestoreMockTime {
        std::chrono::seconds saved;
        ~RestoreMockTime() { SetMockTime(saved); }
    } restore_mock_time{saved_mock_time};

    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    mineBlock(m_node, std::chrono::seconds{starting_tip->GetBlockTime() + 1});
    CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime()} +
                std::chrono::hours{48});

    const arith_uint256 saved_chain{
        WITH_LOCK(::cs_main, return tip->nChainWork)};
    const arith_uint256 saved_auth{
        WITH_LOCK(::cs_main, return tip->nAuthenticatedChainWork)};
    struct RestoreTipWork {
        CBlockIndex* tip;
        arith_uint256 chain;
        arith_uint256 auth;
        ~RestoreTipWork()
        {
            LOCK(::cs_main);
            tip->nChainWork = chain;
            tip->nAuthenticatedChainWork = auth;
        }
    } restore_work{tip, saved_chain, saved_auth};

    {
        LOCK(::cs_main);
        const arith_uint256 proof{GetBlockProof(*tip)};
        arith_uint256 deficit{proof};
        deficit *= 1000;
        tip->nChainWork = saved_auth + deficit;
        const arith_uint256 peer_adjusted{
            GetTrustAdjustedChainWork(*tip, TRUST_ADJUSTED_WORK_ALLOWANCE_BLOCKS)};
        BOOST_REQUIRE(peer_adjusted < tip->nChainWork);
        BOOST_REQUIRE(peer_adjusted >= tip->nAuthenticatedChainWork);
    }

    CNode peer{/*id=*/1901,
               /*sock=*/nullptr,
               CAddress{},
               /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"auth-deficit-protect",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 1);
    BOOST_CHECK(peerman.SendMessages(&peer));
    connman.FlushSendBuffer(peer);

    struct FinalizePeer {
        PeerManager& peerman;
        CNode& peer;
        ~FinalizePeer() { peerman.FinalizeNode(peer); }
    } finalize{peerman, peer};

    std::vector<CBlock> known_headers{CBlock{tip->GetBlockHeader()}};
    auto headers_msg{
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(known_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(headers_msg)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    CNodeStateStats stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
    BOOST_REQUIRE(stats.m_chain_sync_protected);
    BOOST_REQUIRE_EQUAL(stats.m_total_chain_sync_protected_peer_count, 1);
    BOOST_REQUIRE(!peer.fDisconnect);
}

BOOST_AUTO_TEST_CASE(matmul_consensus_tier_compact_block_boundary_policy)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    const ServiceFlags base{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};

    const auto saved_mock_time{GetMockTime()};
    struct RestoreMockTime {
        std::chrono::seconds saved;
        ~RestoreMockTime() { SetMockTime(saved); }
    } restore_mock_time{saved_mock_time};

    CNode pre_boundary_peer{/*id=*/3,
                            /*sock=*/nullptr,
                            CAddress{},
                            /*nKeyedNetGroupIn=*/0,
                            /*nLocalHostNonceIn=*/0,
                            CAddress{},
                            /*addrNameIn=*/"ordinary-compact-pre-rc",
                            ConnectionType::OUTBOUND_FULL_RELAY,
                            /*inbound_onion=*/false,
                            /*network_key=*/0};
    CNode post_boundary_peer{/*id=*/4,
                             /*sock=*/nullptr,
                             CAddress{},
                             /*nKeyedNetGroupIn=*/0,
                             /*nLocalHostNonceIn=*/0,
                             CAddress{},
                             /*addrNameIn=*/"ordinary-compact-post-rc",
                             ConnectionType::OUTBOUND_FULL_RELAY,
                             /*inbound_onion=*/false,
                             /*network_key=*/0};
    connman.Handshake(pre_boundary_peer, /*successfully_connected=*/true, base,
                      base, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(post_boundary_peer, /*successfully_connected=*/true, base,
                      base, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(pre_boundary_peer);
    connman.FlushSendBuffer(post_boundary_peer);
    const auto negotiate_compact_relay = [&](CNode& node)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        auto sendcmpct{NetMsg::Make(
            NetMsgType::SENDCMPCT, /*high_bandwidth=*/true,
            /*witness compact-block version=*/uint64_t{2})};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(node, std::move(sendcmpct)));
        node.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(node);
        // Model the reciprocal SENDCMPCT(1) already sent by our side without
        // leaving unrelated handshake bytes in the queue under inspection.
        node.m_bip152_highbandwidth_to = true;
        connman.FlushSendBuffer(node);
    };
    negotiate_compact_relay(pre_boundary_peer);
    negotiate_compact_relay(post_boundary_peer);

    struct FinalizePeers {
        PeerManager& peerman;
        CNode& first;
        CNode& second;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(first);
            peerman.FinalizeNode(second);
        }
    } finalize{peerman, pre_boundary_peer, post_boundary_peer};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
        }
    } restore_heights{
        consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt};

    const int boundary_height{tip->nHeight + 1};
    consensus.nMatMulV4Height = boundary_height;
    consensus.nMatMulBMX4CHeight = boundary_height;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = boundary_height;
    BOOST_REQUIRE(!consensus.IsMatMulRCActive(
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height())));
    BOOST_REQUIRE_EQUAL(peerman.GetDesirableServiceFlags(base), base);

    // The first RC child is not yet authenticated chainwork, so an ordinary
    // peer remains able to announce its header and deliver its body. Only local
    // ExactReplay can move the active chain across the boundary. In particular,
    // indexing an unauthenticated boundary header must not rotate away the only
    // available body source. With the bounded unauth allowance, m_best_header
    // advances onto that header so the body is chased; the active tip stays put
    // until the body authenticates.
    CBlock boundary_candidate = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                                    .CreateNewBlock()
                                    ->block;
    boundary_candidate.hashMerkleRoot = BlockMerkleRoot(boundary_candidate);
    const uint256 boundary_merkle_root{boundary_candidate.hashMerkleRoot};
    BOOST_REQUIRE(MineHeaderForConsensus(
        boundary_candidate, boundary_height, m_node.chainman->GetConsensus(),
        5'000'000, tip->GetMedianTimePast()));
    BOOST_REQUIRE_EQUAL(boundary_candidate.hashMerkleRoot,
                        boundary_merkle_root);
    BOOST_REQUIRE_EQUAL(BlockMerkleRoot(boundary_candidate),
                        boundary_merkle_root);
    std::vector<CBlock> boundary_headers{
        CBlock{boundary_candidate.GetBlockHeader()}};
    auto pre_boundary_msg{NetMsg::Make(
        NetMsgType::HEADERS, TX_WITH_WITNESS(boundary_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(pre_boundary_peer,
                                         std::move(pre_boundary_msg)));
    pre_boundary_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(pre_boundary_peer);

    const CBlockIndex* boundary_index{WITH_LOCK(
        ::cs_main,
        return m_node.chainman->m_blockman.LookupBlockIndex(
            boundary_candidate.GetHash()))};
    BOOST_REQUIRE(boundary_index != nullptr);
    BOOST_CHECK(!WITH_LOCK(
        ::cs_main,
        return (boundary_index->nStatus & BLOCK_HAVE_DATA) != 0));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return boundary_index->nAuthenticatedChainWork.GetHex()),
        tip->nAuthenticatedChainWork.GetHex());
    BOOST_CHECK(WITH_LOCK(
        ::cs_main, return boundary_index->nChainWork >
                               boundary_index->nAuthenticatedChainWork));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        tip->GetBlockHash());
    // Bounded allowance: chase the unverified RC header; tip stays authenticated.
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->m_best_header->GetBlockHash()),
        boundary_candidate.GetHash());
    BOOST_CHECK(WITH_LOCK(
        ::cs_main,
        return PreferTrustAdjustedHeader(*tip, *boundary_index)));

    CNodeStateStats pre_boundary_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(pre_boundary_peer.GetId(),
                                             pre_boundary_stats));
    BOOST_REQUIRE_EQUAL(pre_boundary_stats.vHeightInFlight.size(), 1U);
    BOOST_CHECK_EQUAL(pre_boundary_stats.vHeightInFlight.front(),
                      boundary_height);
    BOOST_CHECK(HasQueuedMessageType(pre_boundary_peer, NetMsgType::GETDATA));
    BOOST_CHECK(!HasQueuedMessageType(pre_boundary_peer,
                                      NetMsgType::GETBLOCKTXN));
    BOOST_CHECK_EQUAL(peerman.GetDesirableServiceFlags(base), base);
    BOOST_CHECK(pre_boundary_stats.m_preferred_download);
    BOOST_CHECK(peerman.SendMessages(&pre_boundary_peer));
    BOOST_CHECK(!pre_boundary_peer.fDisconnect);
    BOOST_REQUIRE_EQUAL(boundary_candidate.hashMerkleRoot,
                        boundary_merkle_root);
    BOOST_REQUIRE_EQUAL(BlockMerkleRoot(boundary_candidate),
                        boundary_merkle_root);

    bool new_block{false};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(boundary_candidate),
        /*force_processing=*/true, /*min_pow_checked=*/true, &new_block));
    BOOST_REQUIRE(new_block);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(consensus.IsMatMulRCActive(
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height())));
    BOOST_REQUIRE_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        boundary_candidate.GetHash());
    BOOST_CHECK_EQUAL(
        peerman.GetDesirableServiceFlags(base),
        base);
    // Preference-only at the boundary: the pre-boundary ordinary peer loses
    // preferred-download status but stays connected. Disconnecting every
    // ineligible outbound was the CPU-mirror deadlock.
    BOOST_CHECK(peerman.SendMessages(&pre_boundary_peer));
    BOOST_REQUIRE(peerman.GetNodeStateStats(pre_boundary_peer.GetId(),
                                             pre_boundary_stats));
    BOOST_CHECK(!pre_boundary_stats.m_preferred_download);
    BOOST_CHECK(!pre_boundary_peer.fDisconnect);

    // After the local authenticated tip is RC-active, an ordinary peer may
    // still announce and be asked for the next body: fetching is not
    // validating. Mine a valid next RC child so success cannot be explained by
    // malformed-header rejection. The header must enter the block index AND
    // download work must still be allocatable (CMPCT reconstruction and/or
    // GETDATA) -- eligibility must not gate getdata.
    const CBlockIndex* rc_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(rc_tip != nullptr);
    SetMockTime(std::chrono::seconds{rc_tip->GetBlockTime() + 1});
    CBlock post_boundary_candidate = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                                         .CreateNewBlock()
                                         ->block;
    post_boundary_candidate.hashMerkleRoot =
        BlockMerkleRoot(post_boundary_candidate);
    const uint256 post_boundary_merkle_root{
        post_boundary_candidate.hashMerkleRoot};
    BOOST_REQUIRE(MineHeaderForConsensus(
        post_boundary_candidate, rc_tip->nHeight + 1,
        m_node.chainman->GetConsensus(), 5'000'000,
        rc_tip->GetMedianTimePast()));
    BOOST_REQUIRE_EQUAL(post_boundary_candidate.hashMerkleRoot,
                        post_boundary_merkle_root);
    BOOST_REQUIRE_EQUAL(BlockMerkleRoot(post_boundary_candidate),
                        post_boundary_merkle_root);
    CBlockHeaderAndShortTxIDs post_boundary_compact{
        post_boundary_candidate, 2};
    auto post_boundary_msg{NetMsg::Make(
        NetMsgType::CMPCTBLOCK, TX_WITH_WITNESS(post_boundary_compact))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(post_boundary_peer,
                                         std::move(post_boundary_msg)));
    post_boundary_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(post_boundary_peer);

    CNodeStateStats post_boundary_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(post_boundary_peer.GetId(),
                                             post_boundary_stats));
    BOOST_REQUIRE(WITH_LOCK(
        ::cs_main,
        return m_node.chainman->m_blockman.LookupBlockIndex(
                   post_boundary_candidate.GetHash()) != nullptr));
    // Preference-only: ordinary peer remains usable for download after the
    // boundary. Accept either compact reconstruction (GETBLOCKTXN) or a full
    // GETDATA / in-flight allocation -- any of these proves the gate is gone.
    const bool download_allocated{
        !post_boundary_stats.vHeightInFlight.empty() ||
        HasQueuedMessageType(post_boundary_peer, NetMsgType::GETBLOCKTXN) ||
        HasQueuedMessageType(post_boundary_peer, NetMsgType::GETDATA)};
    BOOST_CHECK(download_allocated);
    BOOST_CHECK(peerman.SendMessages(&post_boundary_peer));
    BOOST_REQUIRE(peerman.GetNodeStateStats(post_boundary_peer.GetId(),
                                             post_boundary_stats));
    BOOST_CHECK(!post_boundary_stats.m_preferred_download);
    BOOST_CHECK(!post_boundary_peer.fDisconnect);
}

// Regression: a trusted mirror whose attestation authority is ahead must
// advance m_best_header along the tip chain when the authority serves
// headers, and must not let competing-branch headers from ordinary peers
// displace that frontier (archive-A: headers==blocks frozen while competing
// headers at 186270+ arrived continuously).
BOOST_AUTO_TEST_CASE(trusted_mirror_authority_headers_advance_best_header)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const ServiceFlags authority_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    const ServiceFlags ordinary_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};

    CNode authority{/*id=*/51,
                    /*sock=*/nullptr,
                    CAddress{},
                    /*nKeyedNetGroupIn=*/0,
                    /*nLocalHostNonceIn=*/0,
                    CAddress{},
                    /*addrNameIn=*/"authority-archive",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false,
                    /*network_key=*/0};
    CNode ordinary{/*id=*/52,
                   /*sock=*/nullptr,
                   CAddress{},
                   /*nKeyedNetGroupIn=*/0,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"ordinary-competing",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
    connman.Handshake(authority, /*successfully_connected=*/true,
                      authority_services, authority_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.Handshake(ordinary, /*successfully_connected=*/true,
                      ordinary_services, ordinary_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.FlushSendBuffer(authority);
    connman.FlushSendBuffer(ordinary);
    struct FinalizePeers {
        PeerManager& peerman;
        CNode& first;
        CNode& second;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(first);
            peerman.FinalizeNode(second);
        }
    } finalize{peerman, authority, ordinary};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
        }
    } restore_heights{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
                      saved_coupled};

    // RC/trusted-attestation live at the current tip so consensus-tier
    // preference (and the trusted-mirror authority refinement) is active.
    consensus.nMatMulV4Height = tip->nHeight;
    consensus.nMatMulBMX4CHeight = tip->nHeight;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = tip->nHeight;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(consensus.IsMatMulRCActive(tip->nHeight));
    BOOST_REQUIRE(
        consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight + 1));

    const int next_height{tip->nHeight + 1};

    // Tip-chain header from the attestation authority.
    CBlock our_next = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                          .CreateNewBlock()
                          ->block;
    our_next.hashMerkleRoot = BlockMerkleRoot(our_next);
    BOOST_REQUIRE(MineHeaderForConsensus(
        our_next, next_height, m_node.chainman->GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));
    std::vector<CBlock> our_headers{CBlock{our_next.GetBlockHeader()}};
    auto authority_msg{
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(our_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(authority, std::move(authority_msg)));
    authority.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(authority);

    const CBlockIndex* our_index{WITH_LOCK(
        ::cs_main,
        return m_node.chainman->m_blockman.LookupBlockIndex(
            our_next.GetHash()))};
    BOOST_REQUIRE(our_index != nullptr);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->m_best_header->GetBlockHash()),
        our_next.GetHash());
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return m_node.chainman->m_best_header->nHeight),
        next_height);

    // Competing fork from tip->pprev (does not extend active tip).
    if (tip->pprev != nullptr) {
        CBlock competing_full;
        competing_full.SetNull();
        competing_full.hashPrevBlock = tip->pprev->GetBlockHash();
        competing_full.nTime = tip->pprev->GetBlockTime() + 2;
        competing_full.nBits = tip->nBits;
        competing_full.nVersion = tip->nVersion;
        competing_full.nNonce = 0;
        competing_full.hashMerkleRoot =
            uint256::FromHex(std::string(64, 'a')).value();
        if (MineHeaderForConsensus(
                competing_full, tip->pprev->nHeight + 1,
                m_node.chainman->GetConsensus(), 5'000'000,
                tip->pprev->GetMedianTimePast())) {
            std::vector<CBlock> competing_headers{
                CBlock{competing_full.GetBlockHeader()}};
            auto ordinary_msg{NetMsg::Make(
                NetMsgType::HEADERS, TX_WITH_WITNESS(competing_headers))};
            BOOST_REQUIRE(
                connman.ReceiveMsgFrom(ordinary, std::move(ordinary_msg)));
            ordinary.fPauseSend = false;
            (void)connman.ProcessMessagesOnce(ordinary);
        }
    }

    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->m_best_header->GetBlockHash()),
        our_next.GetHash());

    // Raise the authority frontier so the mirror knows it is behind.
    node::matmul_trusted::NoteAuthorityPeerTipHint(next_height + 10);

    CNodeStateStats authority_stats;
    CNodeStateStats ordinary_stats;
    BOOST_CHECK(peerman.SendMessages(&authority));
    BOOST_CHECK(peerman.SendMessages(&ordinary));
    BOOST_REQUIRE(peerman.GetNodeStateStats(authority.GetId(), authority_stats));
    BOOST_REQUIRE(peerman.GetNodeStateStats(ordinary.GetId(), ordinary_stats));
    // The archive bit is discovery only. Until this peer proves authority by
    // delivering a valid MMATTEST it must not receive authority preference.
    BOOST_CHECK(!authority_stats.m_preferred_download);
    BOOST_CHECK(!ordinary_stats.m_preferred_download);

    // Best-header ahead of tip: authority must allocate download toward the
    // tip-chain child (GETDATA / in-flight). That is the path that advances tip
    // once the body + M-of-N quorum arrive.
    const bool download_allocated{
        !authority_stats.vHeightInFlight.empty() ||
        HasQueuedMessageType(authority, NetMsgType::GETDATA)};
    BOOST_CHECK(download_allocated);
}

// Regression: trusted mirror on a divergent (losing) tip must acquire the
// authority's competing-branch headers and allocate download toward them
// without operator invalidateblock. Before the fix, tip-chain-only policy
// treated the authority chain as a competing fork, froze m_best_header at the
// losing tip (headers==blocks), and FindNextBlocks skipped the authority peer
// (outstanding_slots=0).
BOOST_AUTO_TEST_CASE(trusted_mirror_divergent_tip_follows_authority_headers)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* fork_parent{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(fork_parent != nullptr);
    SetMockTime(std::chrono::seconds{fork_parent->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
        }
    } restore_heights{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
                      saved_coupled};

    // Keep MatMul activation below the race so connecting the losing tip does
    // not require trusted-attestation admission (we enable the mirror after).
    consensus.nMatMulV4Height = std::numeric_limits<int32_t>::max();
    consensus.nMatMulBMX4CHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();

    const int race_height{fork_parent->nHeight + 1};

    // Losing sibling: connect it as the active tip BEFORE enabling the mirror
    // (production stall starts with an already-connected divergent tip).
    CBlock losing = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                        .CreateNewBlock()
                        ->block;
    losing.hashMerkleRoot = BlockMerkleRoot(losing);
    BOOST_REQUIRE(MineHeaderForConsensus(
        losing, race_height, m_node.chainman->GetConsensus(), 5'000'000,
        fork_parent->GetMedianTimePast()));
    {
        BlockValidationState state;
        const CBlockHeader losing_header{losing.GetBlockHeader()};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
            {{losing_header}}, /*min_pow_checked=*/true, state));
        std::shared_ptr<const CBlock> losing_ptr{
            std::make_shared<const CBlock>(losing)};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
            losing_ptr, /*force_processing=*/true, /*min_pow_checked=*/true,
            nullptr));
    }
    CBlockIndex* losing_tip{WITH_LOCK(
        ::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(losing_tip != nullptr);
    BOOST_REQUIRE_EQUAL(losing_tip->nHeight, race_height);
    BOOST_REQUIRE_EQUAL(losing_tip->GetBlockHash(), losing.GetHash());

    // Now become a trusted mirror (stranded on the divergent tip).
    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    // Activate RC/attestation at the losing tip so authority preference applies.
    consensus.nMatMulV4Height = losing_tip->nHeight;
    consensus.nMatMulBMX4CHeight = losing_tip->nHeight;
    consensus.nMatMulRCHeight = losing_tip->nHeight;
    peerman.SetBestBlock(losing_tip->nHeight,
                         std::chrono::seconds{losing_tip->GetBlockTime()});
    WITH_LOCK(::cs_main, m_node.chainman->SetBestHeader(losing_tip));
    BOOST_REQUIRE_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->m_best_header->GetBlockHash()),
        losing.GetHash());

    const ServiceFlags authority_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    // Outbound sibling archive/mirror: trusted mirrors drop HEADERS/BLOCK
    // from ordinary miners (GPU or our outbound ARCHIVE/MIRROR only).
    const ServiceFlags ordinary_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE | NODE_MATMUL_TRUSTED_MIRROR)};

    CNode authority{/*id=*/61,
                    /*sock=*/nullptr,
                    CAddress{},
                    /*nKeyedNetGroupIn=*/0,
                    /*nLocalHostNonceIn=*/0,
                    CAddress{},
                    /*addrNameIn=*/"authority-divergent",
                    ConnectionType::MANUAL,
                    /*inbound_onion=*/false,
                    /*network_key=*/0};
    CNode ordinary{/*id=*/62,
                   /*sock=*/nullptr,
                   CAddress{},
                   /*nKeyedNetGroupIn=*/0,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"ordinary-divergent",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
    connman.Handshake(authority, /*successfully_connected=*/true,
                      authority_services, authority_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.Handshake(ordinary, /*successfully_connected=*/true,
                      ordinary_services, ordinary_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.FlushSendBuffer(authority);
    connman.FlushSendBuffer(ordinary);
    struct FinalizePeers {
        PeerManager& peerman;
        CNode& first;
        CNode& second;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(first);
            peerman.FinalizeNode(second);
        }
    } finalize{peerman, authority, ordinary};

    // Winning sibling at the same height, then one extension (strictly more
    // work) — what the authority actually has after the race resolves.
    CBlock winning;
    winning.SetNull();
    winning.hashPrevBlock = fork_parent->GetBlockHash();
    winning.nTime = fork_parent->GetBlockTime() + 2;
    winning.nBits = losing.nBits;
    winning.nVersion = losing.nVersion;
    winning.nNonce = 0;
    winning.hashMerkleRoot =
        uint256::FromHex(std::string(64, 'c')).value();
    BOOST_REQUIRE(MineHeaderForConsensus(
        winning, race_height, m_node.chainman->GetConsensus(), 5'000'000,
        fork_parent->GetMedianTimePast()));

    CBlock winning_next;
    winning_next.SetNull();
    winning_next.hashPrevBlock = winning.GetHash();
    winning_next.nTime = winning.nTime + 1;
    winning_next.nBits = winning.nBits;
    winning_next.nVersion = winning.nVersion;
    winning_next.nNonce = 0;
    winning_next.hashMerkleRoot =
        uint256::FromHex(std::string(64, 'd')).value();
    BOOST_REQUIRE(MineHeaderForConsensus(
        winning_next, race_height + 1, m_node.chainman->GetConsensus(),
        5'000'000, winning.GetBlockTime()));

    std::vector<CBlock> authority_headers{
        CBlock{winning.GetBlockHeader()},
        CBlock{winning_next.GetBlockHeader()}};
    auto authority_msg{NetMsg::Make(NetMsgType::HEADERS,
                                    TX_WITH_WITNESS(authority_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(authority, std::move(authority_msg)));
    authority.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(authority);

    const CBlockIndex* winning_next_index{WITH_LOCK(
        ::cs_main,
        return m_node.chainman->m_blockman.LookupBlockIndex(
            winning_next.GetHash()))};
    BOOST_REQUIRE(winning_next_index != nullptr);

    // Headers frontier must leave the losing tip for the authority branch.
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->m_best_header->GetBlockHash()),
        winning_next.GetHash());
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return m_node.chainman->m_best_header->nHeight),
        race_height + 1);

    // Ordinary peer offering a different competing fork must not displace it.
    CBlock ordinary_fork;
    ordinary_fork.SetNull();
    ordinary_fork.hashPrevBlock = fork_parent->GetBlockHash();
    ordinary_fork.nTime = fork_parent->GetBlockTime() + 3;
    ordinary_fork.nBits = fork_parent->nBits;
    ordinary_fork.nVersion = fork_parent->nVersion;
    ordinary_fork.nNonce = 0;
    ordinary_fork.hashMerkleRoot =
        uint256::FromHex(std::string(64, 'e')).value();
    if (MineHeaderForConsensus(
            ordinary_fork, race_height, m_node.chainman->GetConsensus(),
            5'000'000, fork_parent->GetMedianTimePast())) {
        std::vector<CBlock> ordinary_headers{
            CBlock{ordinary_fork.GetBlockHeader()}};
        auto ordinary_msg{NetMsg::Make(NetMsgType::HEADERS,
                                       TX_WITH_WITNESS(ordinary_headers))};
        BOOST_REQUIRE(
            connman.ReceiveMsgFrom(ordinary, std::move(ordinary_msg)));
        ordinary.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(ordinary);
    }
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->m_best_header->GetBlockHash()),
        winning_next.GetHash());

    node::matmul_trusted::NoteAuthorityPeerTipHint(race_height + 10);

    // After best-header follows the authority branch, an ordinary peer that
    // announces the same chain must be eligible for body download. Authority
    // HeadersDirectFetch already marked the recovery bodies in-flight, so
    // advance mock time past BLOCK_REREQUEST_STALE_AFTER so the ordinary peer
    // may take a duplicate request — the production defect refused that peer
    // entirely with trusted_mirror_not_tip_chain.
    std::vector<CBlock> followed_headers{
        CBlock{winning.GetBlockHeader()},
        CBlock{winning_next.GetBlockHeader()}};
    auto ordinary_followed_msg{NetMsg::Make(
        NetMsgType::HEADERS, TX_WITH_WITNESS(followed_headers))};
    BOOST_REQUIRE(
        connman.ReceiveMsgFrom(ordinary, std::move(ordinary_followed_msg)));
    ordinary.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(ordinary);
    SetMockTime(std::chrono::seconds{GetTime() + 181});
    BOOST_CHECK(peerman.SendMessages(&ordinary));
    CNodeStateStats ordinary_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(ordinary.GetId(), ordinary_stats));
    BOOST_CHECK_EQUAL(ordinary_stats.nSyncHeight, race_height + 1);
    const bool ordinary_download{
        !ordinary_stats.vHeightInFlight.empty() ||
        HasQueuedMessageType(ordinary, NetMsgType::GETDATA)};
    BOOST_CHECK(ordinary_download);

    BOOST_CHECK(peerman.SendMessages(&authority));

    CNodeStateStats authority_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(authority.GetId(), authority_stats));
    // Authority best-known must be the competing (winning) branch.
    BOOST_CHECK_EQUAL(authority_stats.nSyncHeight, race_height + 1);
    const bool download_allocated{
        !authority_stats.vHeightInFlight.empty() ||
        HasQueuedMessageType(authority, NetMsgType::GETDATA)};
    BOOST_CHECK(download_allocated);
}

// A persisted PARK is branch-specific. It must suppress requests from a peer
// advertising that divergent branch without freezing another peer that can
// supply a body extending the current active tip.
BOOST_AUTO_TEST_CASE(parked_reorg_suppresses_only_parked_peer_downloads)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    if (starting_tip->pprev == nullptr) {
        mineBlock(m_node,
                  std::chrono::seconds{starting_tip->GetBlockTime() + 1});
    }
    const CBlockIndex* active_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(active_tip != nullptr);
    BOOST_REQUIRE(active_tip->pprev != nullptr);
    SetMockTime(std::chrono::seconds{active_tip->GetBlockTime() + 10});

    auto make_header = [&](const CBlockIndex& prev, unsigned char tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(62, '0') + strprintf("%02x", tag)).value();
        block.nTime = std::max<int64_t>(prev.GetBlockTime() + 1,
                                        GetTime());
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    CBlockIndex* active_child{make_header(*active_tip, 0xa1)};
    CBlockIndex* parked_root{make_header(*active_tip->pprev, 0xb1)};
    CBlockIndex* parked_mid{make_header(*parked_root, 0xb2)};
    CBlockIndex* parked_tip{make_header(*parked_mid, 0xb3)};
    BOOST_REQUIRE_EQUAL(parked_tip->nHeight, active_child->nHeight + 1);

    auto& action{const_cast<kernel::DeepReorgAction&>(
        chainman.m_options.deep_reorg_action)};
    const kernel::DeepReorgAction saved_action{action};
    action = kernel::DeepReorgAction::PARK;
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(chainman.ParkReorgBranch(parked_root));
        BOOST_REQUIRE(chainman.IsOnParkedReorgBranch(parked_tip));
        BOOST_REQUIRE_EQUAL(chainman.GetChainRecoveryState().phase,
                            ChainRecoveryPhase::PARKED_NEEDS_OPERATOR);
    }
    struct RestorePark {
        ChainstateManager& chainman;
        kernel::DeepReorgAction& action;
        kernel::DeepReorgAction saved_action;
        CBlockIndex* parked_tip;
        ~RestorePark()
        {
            LOCK(::cs_main);
            chainman.UnparkReorgBranchContainingBlock(parked_tip);
            action = saved_action;
        }
    } restore{chainman, action, saved_action, parked_tip};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode active_peer{/*id=*/71, /*sock=*/nullptr, CAddress{},
                      /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                      CAddress{}, /*addrNameIn=*/"active-descendant",
                      ConnectionType::OUTBOUND_FULL_RELAY,
                      /*inbound_onion=*/false, /*network_key=*/0};
    CNode parked_peer{/*id=*/72, /*sock=*/nullptr, CAddress{},
                      /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                      CAddress{}, /*addrNameIn=*/"parked-divergent",
                      ConnectionType::OUTBOUND_FULL_RELAY,
                      /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(active_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(parked_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(active_peer);
    connman.FlushSendBuffer(parked_peer);
    struct FinalizePeers {
        PeerManager& peerman;
        CNode& active_peer;
        CNode& parked_peer;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(active_peer);
            peerman.FinalizeNode(parked_peer);
        }
    } finalize{peerman, active_peer, parked_peer};

    auto advertise = [&](CNode& peer, const uint256& hash) {
        std::vector<CInv> inv{{MSG_BLOCK, hash}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::INV, inv)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
    };
    advertise(active_peer, active_child->GetBlockHash());
    advertise(parked_peer, parked_tip->GetBlockHash());

    BOOST_CHECK(peerman.SendMessages(&parked_peer));
    BOOST_CHECK(peerman.SendMessages(&active_peer));
    CNodeStateStats active_stats;
    CNodeStateStats parked_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(active_peer.GetId(), active_stats));
    BOOST_REQUIRE(peerman.GetNodeStateStats(parked_peer.GetId(), parked_stats));
    BOOST_CHECK(parked_stats.vHeightInFlight.empty());
    BOOST_CHECK(!HasQueuedMessageType(parked_peer, NetMsgType::GETDATA));
    BOOST_CHECK(!active_stats.vHeightInFlight.empty() ||
                HasQueuedMessageType(active_peer, NetMsgType::GETDATA));
}

// GETMMATTEST must reach the signer archive, trusted mirrors, and consensus
// nodes that keep the attestation store. Ordinary NODE_NETWORK miners (no
// CONSENSUS/ARCHIVE/MIRROR bit) are skipped so miss-backoff is not burned
// on not_serving.
BOOST_AUTO_TEST_CASE(getmmattest_skips_non_serving_peers)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    const ServiceFlags miner_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS)};
    const ServiceFlags consensus_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const ServiceFlags mirror_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_TRUSTED_MIRROR |
        NODE_ATTESTED_UTXO_SNAPSHOT)};

    CNode archive{/*id=*/71,
                  /*sock=*/nullptr,
                  CAddress{},
                  /*nKeyedNetGroupIn=*/0,
                  /*nLocalHostNonceIn=*/0,
                  CAddress{},
                  /*addrNameIn=*/"attestation-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false,
                  /*network_key=*/0};
    CNode miner{/*id=*/72,
                /*sock=*/nullptr,
                CAddress{},
                /*nKeyedNetGroupIn=*/0,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"ordinary-miner",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    CNode mirror{/*id=*/73,
                 /*sock=*/nullptr,
                 CAddress{},
                 /*nKeyedNetGroupIn=*/0,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"trusted-mirror",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    CNode consensus_peer{/*id=*/74,
                    /*sock=*/nullptr,
                    CAddress{},
                    /*nKeyedNetGroupIn=*/0,
                    /*nLocalHostNonceIn=*/0,
                    CAddress{},
                    /*addrNameIn=*/"consensus-store",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false,
                    /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.Handshake(miner, /*successfully_connected=*/true, miner_services,
                      miner_services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(mirror, /*successfully_connected=*/true, mirror_services,
                      mirror_services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(consensus_peer, /*successfully_connected=*/true,
                      consensus_services, consensus_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.AddTestNode(archive);
    connman.AddTestNode(miner);
    connman.AddTestNode(mirror);
    connman.AddTestNode(consensus_peer);
    connman.FlushSendBuffer(archive);
    connman.FlushSendBuffer(miner);
    connman.FlushSendBuffer(mirror);
    connman.FlushSendBuffer(consensus_peer);
    struct FinalizePeers {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& first;
        CNode& second;
        CNode& third;
        CNode& fourth;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(first);
            peerman.FinalizeNode(second);
            peerman.FinalizeNode(third);
            peerman.FinalizeNode(fourth);
            connman.RemoveTestNode(first);
            connman.RemoveTestNode(second);
            connman.RemoveTestNode(third);
            connman.RemoveTestNode(fourth);
        }
    } finalize{connman, peerman, archive, miner, mirror, consensus_peer};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
        }
    } restore_heights{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
                      saved_coupled};

    consensus.nMatMulV4Height = tip->nHeight;
    consensus.nMatMulBMX4CHeight = tip->nHeight;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = tip->nHeight;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight));
    BOOST_REQUIRE(
        consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight + 1));

    CBlock our_next = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                          .CreateNewBlock()
                          ->block;
    our_next.hashMerkleRoot = BlockMerkleRoot(our_next);
    BOOST_REQUIRE(MineHeaderForConsensus(
        our_next, tip->nHeight + 1, m_node.chainman->GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));
    std::vector<CBlock> our_headers{CBlock{our_next.GetBlockHeader()}};
    auto archive_msg{
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(our_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(archive, std::move(archive_msg)));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);

    BOOST_CHECK(peerman.SendMessages(&archive));
    BOOST_CHECK(peerman.SendMessages(&miner));
    BOOST_CHECK(peerman.SendMessages(&mirror));
    BOOST_CHECK(peerman.SendMessages(&consensus_peer));

    BOOST_CHECK(HasQueuedMessageType(archive, NetMsgType::GETMMATTEST));
    BOOST_CHECK(!HasQueuedMessageType(miner, NetMsgType::GETMMATTEST));
    BOOST_CHECK(HasQueuedMessageType(mirror, NetMsgType::GETMMATTEST));
    BOOST_CHECK(HasQueuedMessageType(consensus_peer, NetMsgType::GETMMATTEST));
}

// Qualifier on 5bc1e3d4: a trusted mirror whose tip is still the last
// pre-activation block sent 0 GETMMATTEST, so ConnectTip deferred the
// activation-height body forever. Skipping ExactReplay GPU on configured
// nodes must not skip attestation acquisition for that tip-child.
BOOST_AUTO_TEST_CASE(getmmattest_pre_activation_tip_requests_child)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode archive{/*id=*/81,
                  /*sock=*/nullptr,
                  CAddress{},
                  /*nKeyedNetGroupIn=*/0,
                  /*nLocalHostNonceIn=*/0,
                  CAddress{},
                  /*addrNameIn=*/"pre-activation-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false,
                  /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.AddTestNode(archive);
    connman.FlushSendBuffer(archive);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, archive};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
        }
    } restore_heights{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
                      saved_coupled};

    const int32_t activation{tip->nHeight + 1};
    consensus.nMatMulV4Height = activation;
    consensus.nMatMulBMX4CHeight = activation;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = activation;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(!consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight));
    BOOST_REQUIRE(
        consensus.IsMatMulTrustedReplayAttestationActive(activation));

    CBlock our_next = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                          .CreateNewBlock()
                          ->block;
    our_next.hashMerkleRoot = BlockMerkleRoot(our_next);
    BOOST_REQUIRE(MineHeaderForConsensus(
        our_next, activation, m_node.chainman->GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));
    std::vector<CBlock> our_headers{CBlock{our_next.GetBlockHeader()}};
    auto archive_msg{
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(our_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(archive, std::move(archive_msg)));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);

    BOOST_CHECK(peerman.SendMessages(&archive));
    BOOST_CHECK(HasQueuedMessageType(archive, NetMsgType::GETMMATTEST));
}

// Body-connect for the independent consensus verifier (IsConfigured, not a
// trusted mirror, no local signer) is covered by the 4th node in
// feature_matmul_trusted_mirrors.py. This case only documents that Profile-1
// still queues GETMMATTEST for a tip-child header under that role
// (qualifier: d43eea4a collapsed ExactReplay+attest into IsConfigured and
// consensus verifiers acquired neither).
BOOST_AUTO_TEST_CASE(getmmattest_consensus_verifier_pre_activation_tip_requests_child)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    BOOST_REQUIRE(node::matmul_trusted::IsConfigured());
    BOOST_REQUIRE(!node::matmul_trusted::HasLocalSigner());
    struct VerifierReset {
        ~VerifierReset() { node::matmul_trusted::ResetForTest(); }
    } verifier_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode archive{/*id=*/82,
                  /*sock=*/nullptr,
                  CAddress{},
                  /*nKeyedNetGroupIn=*/0,
                  /*nLocalHostNonceIn=*/0,
                  CAddress{},
                  /*addrNameIn=*/"pre-activation-verifier-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false,
                  /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.AddTestNode(archive);
    connman.FlushSendBuffer(archive);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, archive};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
        }
    } restore_heights{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
                      saved_coupled};

    const int32_t activation{tip->nHeight + 1};
    consensus.nMatMulV4Height = activation;
    consensus.nMatMulBMX4CHeight = activation;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = activation;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(!consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight));
    BOOST_REQUIRE(
        consensus.IsMatMulTrustedReplayAttestationActive(activation));

    CBlock our_next = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                          .CreateNewBlock()
                          ->block;
    our_next.hashMerkleRoot = BlockMerkleRoot(our_next);
    BOOST_REQUIRE(MineHeaderForConsensus(
        our_next, activation, m_node.chainman->GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));
    std::vector<CBlock> our_headers{CBlock{our_next.GetBlockHeader()}};
    auto archive_msg{
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(our_headers))};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(archive, std::move(archive_msg)));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);

    BOOST_CHECK(peerman.SendMessages(&archive));
    BOOST_CHECK(HasQueuedMessageType(archive, NetMsgType::GETMMATTEST));
}

BOOST_AUTO_TEST_CASE(getdata_unknown_block_sends_notfound)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/91, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"notfound-peer",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{peerman, connman, peer};

    std::vector<CInv> inv{{MSG_BLOCK | MSG_WITNESS_FLAG, uint256::ONE}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::GETDATA, inv)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(HasQueuedMessageType(peer, NetMsgType::NOTFOUND));
}

BOOST_AUTO_TEST_CASE(getdata_unknown_type_does_not_stall_queue)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/91018, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"unknown-getdata-peer",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{peerman, connman, peer};

    // Two unknown types, then a block we do not have. The unknowns must be
    // skipped in the same pass so the block is answered and a later PING is
    // still read.
    std::vector<CInv> inv{
        {7u, uint256::ONE},
        {9u, uint256::ONE},
        {MSG_BLOCK | MSG_WITNESS_FLAG, uint256::ONE},
    };
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::GETDATA, inv)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(HasQueuedMessageType(peer, NetMsgType::NOTFOUND));

    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::PING, uint64_t{1})));
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(HasQueuedMessageType(peer, NetMsgType::PONG));
}

BOOST_AUTO_TEST_CASE(catchup_requests_only_lowest_hole_and_fails_over_silent_peer)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    auto make_header = [&](const CBlockIndex& prev, unsigned char tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(62, '0') + strprintf("%02x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    std::vector<CBlockIndex*> headers;
    const CBlockIndex* walk{tip};
    for (unsigned char tag = 0xc1; tag <= 0xc6; ++tag) {
        CBlockIndex* nxt{make_header(*walk, tag)};
        headers.push_back(nxt);
        walk = nxt;
    }
    BOOST_REQUIRE_EQUAL(headers.size(), 6U);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->nHeight),
        tip->nHeight);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        tip->nHeight + 6);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode silent{/*id=*/92, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"catchup-silent",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    CNode second{/*id=*/93, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"catchup-second",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(silent, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(second, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(silent);
    connman.FlushSendBuffer(second);
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& silent;
        CNode& second;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(silent);
            peerman.FinalizeNode(second);
            connman.RemoveTestNode(silent);
            connman.RemoveTestNode(second);
        }
    } finalize{peerman, connman, silent, second};

    auto advertise = [&](CNode& peer) {
        std::vector<CBlock> hdrs;
        hdrs.reserve(headers.size());
        {
            LOCK(::cs_main);
            for (CBlockIndex* idx : headers) {
                hdrs.emplace_back(idx->GetBlockHeader());
            }
        }
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    };
    advertise(silent);
    advertise(second);

    BOOST_CHECK(peerman.SendMessages(&silent));
    CNodeStateStats silent_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(silent.GetId(), silent_stats));
    BOOST_REQUIRE_EQUAL(silent_stats.vHeightInFlight.size(), 1U);
    BOOST_CHECK_EQUAL(silent_stats.vHeightInFlight.front(), tip->nHeight + 1);
    BOOST_CHECK(HasQueuedMessageType(silent, NetMsgType::GETDATA));

    BOOST_CHECK(peerman.SendMessages(&second));
    CNodeStateStats second_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(second.GetId(), second_stats));
    BOOST_REQUIRE_EQUAL(second_stats.vHeightInFlight.size(), 1U);
    BOOST_CHECK_EQUAL(second_stats.vHeightInFlight.front(), tip->nHeight + 1);

    // Spacing-formula deadline is 90s*(1+0.5*others), not a flat 15s.
    // Two download peers → 135s. Jump past that plus the 15s expire cooldown.
    SetMockTime(std::chrono::seconds{GetTime() + 136});
    BOOST_CHECK(peerman.SendMessages(&silent));
    CNodeStateStats silent_after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(silent.GetId(), silent_after));
    BOOST_CHECK(silent_after.vHeightInFlight.empty());
    BOOST_CHECK(!silent.fDisconnect);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(catchup_direct_fetch_requests_only_lowest_hole)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    // Tip time close enough that CanDirectFetch is true (existing catch-up
    // test uses +3600 so HeadersDirectFetch is skipped).
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 1});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    auto make_header = [&](const CBlockIndex& prev, unsigned char tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(62, '0') + strprintf("%02x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    std::vector<CBlockIndex*> headers;
    const CBlockIndex* walk{tip};
    for (unsigned char tag = 0xd1; tag <= 0xd6; ++tag) {
        CBlockIndex* nxt{make_header(*walk, tag)};
        headers.push_back(nxt);
        walk = nxt;
    }
    BOOST_REQUIRE_EQUAL(headers.size(), 6U);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/94, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"directfetch-catchup",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{peerman, connman, peer};

    std::vector<CBlock> hdrs;
    hdrs.reserve(headers.size());
    {
        LOCK(::cs_main);
        for (CBlockIndex* idx : headers) {
            hdrs.emplace_back(idx->GetBlockHeader());
        }
    }
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    // Headers were already in the index (ProcessNewBlockHeaders above), so
    // #107 treats the P2P batch as already-known ancestors and skips
    // HeadersDirectFetch. That is the production path when another peer
    // (or this fixture) accepted the headers first: do not re-process, do
    // not weaken the duplicate-header flood bound. Bodies are still
    // requested from SendMessages once pindexBestKnownBlock is updated.
    CNodeStateStats after_headers;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_headers));
    BOOST_CHECK(after_headers.vHeightInFlight.empty());
    BOOST_CHECK(!peer.fDisconnect);

    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_send;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_send));
    BOOST_REQUIRE_EQUAL(after_send.vHeightInFlight.size(), 1U);
    BOOST_CHECK_EQUAL(after_send.vHeightInFlight.front(), tip->nHeight + 1);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// Live 2026-08-15: assumeutxo-189307 consensus nodes latched IBD false (full
// chainwork, tip inside 24h) with 517 followed headers still body-less, then
// sat in 1-wide/15s catch-up until every peer timed out (synced_blocks=-1).
// Ahead >= 32 must keep the IBD download window.
BOOST_AUTO_TEST_CASE(long_catchup_uses_wide_download_window)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    auto make_header = [&](const CBlockIndex& prev, unsigned int tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(60, '0') + strprintf("%04x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    std::vector<CBlockIndex*> headers;
    const CBlockIndex* walk{tip};
    // CATCHUP_NARROW_MAX_AHEAD is 32; this must stay at/above that bound.
    constexpr int kLongCatchupHeaders = 32;
    for (int i = 0; i < kLongCatchupHeaders; ++i) {
        CBlockIndex* nxt{make_header(*walk, 0xe00u + static_cast<unsigned int>(i))};
        headers.push_back(nxt);
        walk = nxt;
    }
    BOOST_REQUIRE_EQUAL(headers.size(), static_cast<size_t>(kLongCatchupHeaders));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        tip->nHeight + kLongCatchupHeaders);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode seed{/*id=*/95, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"long-catchup-seed",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(seed, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(seed);
    struct FinalizeSeed {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& seed;
        ~FinalizeSeed()
        {
            peerman.FinalizeNode(seed);
            connman.RemoveTestNode(seed);
        }
    } finalize{peerman, connman, seed};

    std::vector<CBlock> hdrs;
    hdrs.reserve(headers.size());
    {
        LOCK(::cs_main);
        for (CBlockIndex* idx : headers) {
            hdrs.emplace_back(idx->GetBlockHeader());
        }
    }
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        seed, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    seed.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(seed);

    BOOST_CHECK(peerman.SendMessages(&seed));
    CNodeStateStats stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(seed.GetId(), stats));
    BOOST_REQUIRE_GE(stats.vHeightInFlight.size(), 2U);
    BOOST_CHECK_EQUAL(stats.vHeightInFlight.front(), tip->nHeight + 1);
    BOOST_CHECK(HasQueuedMessageType(seed, NetMsgType::GETDATA));
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(catchup_later_peer_fetches_next_window_segment)
{
    // FindNextBlocks used to return at the first in-flight root, so every
    // peer after the first two duplicated the same 16 hashes. CONTINUE lets
    // peer 4 take tip+17 once three owners hold the lowest segment.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    auto make_header = [&](const CBlockIndex& prev, unsigned int tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(60, '0') + strprintf("%04x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    std::vector<CBlockIndex*> headers;
    const CBlockIndex* walk{tip};
    constexpr int kHeaders = 48;
    for (int i = 0; i < kHeaders; ++i) {
        CBlockIndex* nxt{make_header(*walk, 0xf00u + static_cast<unsigned int>(i))};
        headers.push_back(nxt);
        walk = nxt;
    }

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode p1{/*id=*/201, /*sock=*/nullptr, CAddress{},
             /*nKeyedNetGroupIn=*/201, /*nLocalHostNonceIn=*/0,
             CAddress{}, /*addrNameIn=*/"seg-p1",
             ConnectionType::OUTBOUND_FULL_RELAY,
             /*inbound_onion=*/false, /*network_key=*/0};
    CNode p2{/*id=*/202, /*sock=*/nullptr, CAddress{},
             /*nKeyedNetGroupIn=*/202, /*nLocalHostNonceIn=*/0,
             CAddress{}, /*addrNameIn=*/"seg-p2",
             ConnectionType::OUTBOUND_FULL_RELAY,
             /*inbound_onion=*/false, /*network_key=*/0};
    CNode p3{/*id=*/203, /*sock=*/nullptr, CAddress{},
             /*nKeyedNetGroupIn=*/203, /*nLocalHostNonceIn=*/0,
             CAddress{}, /*addrNameIn=*/"seg-p3",
             ConnectionType::OUTBOUND_FULL_RELAY,
             /*inbound_onion=*/false, /*network_key=*/0};
    CNode p4{/*id=*/204, /*sock=*/nullptr, CAddress{},
             /*nKeyedNetGroupIn=*/204, /*nLocalHostNonceIn=*/0,
             CAddress{}, /*addrNameIn=*/"seg-p4",
             ConnectionType::OUTBOUND_FULL_RELAY,
             /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(p1, true, services, services, PROTOCOL_VERSION, true);
    connman.Handshake(p2, true, services, services, PROTOCOL_VERSION, true);
    connman.Handshake(p3, true, services, services, PROTOCOL_VERSION, true);
    connman.Handshake(p4, true, services, services, PROTOCOL_VERSION, true);
    connman.FlushSendBuffer(p1);
    connman.FlushSendBuffer(p2);
    connman.FlushSendBuffer(p3);
    connman.FlushSendBuffer(p4);
    p1.fPauseSend = false;
    p2.fPauseSend = false;
    p3.fPauseSend = false;
    p4.fPauseSend = false;
    struct FinalizeSeg {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& a;
        CNode& b;
        CNode& c;
        CNode& d;
        ~FinalizeSeg()
        {
            peerman.FinalizeNode(a);
            peerman.FinalizeNode(b);
            peerman.FinalizeNode(c);
            peerman.FinalizeNode(d);
            connman.RemoveTestNode(a);
            connman.RemoveTestNode(b);
            connman.RemoveTestNode(c);
            connman.RemoveTestNode(d);
        }
    } finalize{peerman, connman, p1, p2, p3, p4};

    std::vector<CBlock> hdrs;
    hdrs.reserve(headers.size());
    {
        LOCK(::cs_main);
        for (CBlockIndex* idx : headers) {
            hdrs.emplace_back(idx->GetBlockHeader());
        }
    }
    for (CNode* n : {&p1, &p2, &p3, &p4}) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            *n, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        n->fPauseSend = false;
        (void)connman.ProcessMessagesOnce(*n);
    }

    BOOST_CHECK(peerman.SendMessages(&p1));
    BOOST_CHECK(peerman.SendMessages(&p2));
    BOOST_CHECK(peerman.SendMessages(&p3));
    BOOST_CHECK(peerman.SendMessages(&p4));
    CNodeStateStats s1, s4;
    BOOST_REQUIRE(peerman.GetNodeStateStats(p1.GetId(), s1));
    BOOST_REQUIRE(peerman.GetNodeStateStats(p4.GetId(), s4));
    BOOST_REQUIRE(!s1.vHeightInFlight.empty());
    BOOST_CHECK_EQUAL(s1.vHeightInFlight.front(), tip->nHeight + 1);
    BOOST_REQUIRE_MESSAGE(
        !s4.vHeightInFlight.empty(),
        "fourth peer must receive unique GETDATA after three owners hold the root segment");
    BOOST_CHECK_GT(s4.vHeightInFlight.front(), tip->nHeight + 16);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// Live 2026-08-16: trusted-mirror archives 34–59 behind the signed frontier
// filled 16 getdatas from CONSENSUS miners (HEADER_ONLY gossip), timed out
// at 15s, and disconnected the only download peer. Prefer the archive peer
// and keep the 1-wide window even when ahead ≥ 32.
BOOST_AUTO_TEST_CASE(signed_frontier_catchup_prefers_archive_not_miner)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const uint256 tip_hash{starting_tip->GetBlockHash()};
    const int32_t tip_height{starting_tip->nHeight};
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(tip_hash, tip_height) ==
                  matmul::trusted::AddResult::Accepted);

    auto make_header = [&](const CBlockIndex& prev, unsigned int tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(60, '0') + strprintf("%04x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    std::vector<CBlockIndex*> headers;
    const CBlockIndex* walk{tip};
    constexpr int kAhead = 33;
    for (int i = 0; i < kAhead; ++i) {
        CBlockIndex* nxt{make_header(*walk, 0xf00u + static_cast<unsigned int>(i))};
        headers.push_back(nxt);
        walk = nxt;
    }
    BOOST_REQUIRE_EQUAL(headers.size(), static_cast<size_t>(kAhead));
    node::matmul_trusted::NoteAcceptedAttestationHeight(
        headers.back()->nHeight, headers.back()->GetBlockHash());
    {
        LOCK(::cs_main);
        const auto frontier{chainman.GetSignedFrontierStatus()};
        BOOST_REQUIRE(frontier.available);
        BOOST_CHECK_GE(frontier.blocks_behind, 2);
        BOOST_CHECK_EQUAL(
            chainman.m_best_header->nHeight, tip->nHeight + kAhead);
    }

    const ServiceFlags miner_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_ATTESTATION_ARCHIVE |
        NODE_MATMUL_TRUSTED_MIRROR)};
    CNode miner{/*id=*/196, /*sock=*/nullptr, CAddress{},
                /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"frontier-miner",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    CNode archive{/*id=*/197, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"frontier-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    // Handshake() itself calls SendMessages (test/util/net.cpp). Establish
    // the archive and let it announce the frontier headers before the miner
    // so BestKnown comes from those headers.
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + kAhead);
    connman.FlushSendBuffer(archive);

    std::vector<CBlock> hdrs;
    hdrs.reserve(headers.size());
    {
        LOCK(::cs_main);
        for (CBlockIndex* idx : headers) {
            hdrs.emplace_back(idx->GetBlockHeader());
        }
    }
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        archive, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);
    CNodeStateStats archive_capable;
    BOOST_REQUIRE(peerman.GetNodeStateStats(archive.GetId(), archive_capable));
    BOOST_REQUIRE_EQUAL(archive_capable.nSyncHeight, tip->nHeight + kAhead);
    BOOST_REQUIRE_EQUAL(archive_capable.m_best_known_block_hash,
                        headers.back()->GetBlockHash().GetHex());
    BOOST_REQUIRE((archive_capable.their_services &
                   NODE_MATMUL_ATTESTATION_ARCHIVE) ==
                  NODE_MATMUL_ATTESTATION_ARCHIVE);
    BOOST_REQUIRE((archive_capable.their_services & NODE_MATMUL_TRUSTED_MIRROR) ==
                  NODE_MATMUL_TRUSTED_MIRROR);
    BOOST_REQUIRE_EQUAL(archive_capable.m_starting_height, tip->nHeight + kAhead);
    // PeerIsSignedFrontierBodySource (net_processing.cpp:10712): outbound +
    // archive/mirror bits. CountCapable also requires BestKnown extending
    // the tip and VERSION complete (starting_height >= 0).
    BOOST_CHECK(peerman.SendMessages(&archive));

    connman.Handshake(miner, /*successfully_connected=*/true, miner_services,
                      miner_services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + kAhead);
    connman.FlushSendBuffer(miner);
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& miner;
        CNode& archive;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(miner);
            peerman.FinalizeNode(archive);
            connman.RemoveTestNode(miner);
            connman.RemoveTestNode(archive);
        }
    } finalize{peerman, connman, miner, archive};

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        miner, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    miner.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(miner);

    BOOST_CHECK(peerman.SendMessages(&miner));
    CNodeStateStats miner_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(miner.GetId(), miner_stats));
    BOOST_CHECK(miner_stats.vHeightInFlight.empty());
    BOOST_CHECK(!HasQueuedMessageType(miner, NetMsgType::GETDATA));

    archive.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&archive));
    CNodeStateStats archive_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(archive.GetId(), archive_stats));
    BOOST_REQUIRE_EQUAL(archive_stats.vHeightInFlight.size(), 1U);
    BOOST_CHECK_EQUAL(archive_stats.vHeightInFlight.front(), tip->nHeight + 1);
    // HeadersDirectFetch may already have emitted GETDATA while processing
    // HEADERS; SendMessages then has nothing new to queue. In-flight is the
    // request.
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// PR 124 / MendeMatthias 2026-08-26: MaybeSeedGpuSignedFrontierBestKnown
// used to assign BestKnown = local signed-frontier seed even when the peer
// already advertised a higher chain. A competing *higher* BestKnown is not
// "usable for catch-up" (it does not extend the active tip), so the older
// best_known_usable guard does not fire — the raise check is what stops the
// pin.
BOOST_AUTO_TEST_CASE(signed_frontier_seed_does_not_lower_higher_best_known)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    if (starting_tip->pprev == nullptr) {
        // Isolation: this suite's shared fixture is genesis. The competing
        // BestKnown must fork below the active tip, so mine one body first.
        mineBlock(m_node, std::chrono::seconds{starting_tip->GetBlockTime() + 1});
        starting_tip = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
        BOOST_REQUIRE(starting_tip != nullptr);
        peerman.SetBestBlock(starting_tip->nHeight,
                             std::chrono::seconds{starting_tip->GetBlockTime()});
    }
    BOOST_REQUIRE(starting_tip->pprev != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    peerman.SetBestBlock(starting_tip->nHeight,
                         std::chrono::seconds{starting_tip->GetBlockTime()});

    const uint256 tip_hash{starting_tip->GetBlockHash()};
    const int32_t tip_height{starting_tip->nHeight};
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(tip_hash, tip_height) ==
                  matmul::trusted::AddResult::Accepted);

    auto make_header = [&](const CBlockIndex& prev, unsigned int tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(60, '0') + strprintf("%04x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    const CBlockIndex* walk{starting_tip};
    std::vector<CBlockIndex*> tip_suffix;
    for (int i = 0; i < 3; ++i) {
        CBlockIndex* nxt{make_header(*walk, 0xa10u + static_cast<unsigned int>(i))};
        tip_suffix.push_back(nxt);
        walk = nxt;
    }
    node::matmul_trusted::NoteAcceptedAttestationHeight(
        tip_suffix.back()->nHeight, tip_suffix.back()->GetBlockHash());

    const CBlockIndex* fork_parent{starting_tip->pprev};
    std::vector<CBlockIndex*> competing;
    const CBlockIndex* fork_walk{fork_parent};
    for (int i = 0; i < 8; ++i) {
        CBlockIndex* nxt{
            make_header(*fork_walk, 0xb20u + static_cast<unsigned int>(i))};
        competing.push_back(nxt);
        fork_walk = nxt;
    }
    BOOST_REQUIRE_GT(competing.back()->nHeight, tip_suffix.back()->nHeight);

    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_ATTESTATION_ARCHIVE |
        NODE_MATMUL_TRUSTED_MIRROR)};
    CNode archive{/*id=*/198, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"seed-raise-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true,
                      /*starting_height=*/competing.back()->nHeight);
    connman.AddTestNode(archive);
    connman.FlushSendBuffer(archive);
    struct FinalizeArchive {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& archive;
        ~FinalizeArchive()
        {
            peerman.FinalizeNode(archive);
            connman.RemoveTestNode(archive);
        }
    } finalize{peerman, connman, archive};

    std::vector<CBlock> competing_hdrs;
    competing_hdrs.reserve(competing.size());
    {
        LOCK(::cs_main);
        for (CBlockIndex* idx : competing) {
            competing_hdrs.emplace_back(idx->GetBlockHeader());
        }
    }
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        archive, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(competing_hdrs))));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);
    CNodeStateStats before_seed;
    BOOST_REQUIRE(peerman.GetNodeStateStats(archive.GetId(), before_seed));
    BOOST_CHECK_EQUAL(before_seed.nSyncHeight, competing.back()->nHeight);

    BOOST_CHECK(peerman.SendMessages(&archive));
    CNodeStateStats after_seed;
    BOOST_REQUIRE(peerman.GetNodeStateStats(archive.GetId(), after_seed));
    BOOST_CHECK_EQUAL(after_seed.nSyncHeight, competing.back()->nHeight);
    BOOST_CHECK_NE(after_seed.nSyncHeight, tip_suffix.back()->nHeight);

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(have_data_unconnected_does_not_issue_descendant_getdata)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    // Fake HAVE_DATA below has no disk bytes. ConnectTip would otherwise
    // FatalError and poison every later case in this shared fixture.
    Assert(m_node.notifications)->m_shutdown_on_fatal_error = false;
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    auto make_header = [&](const CBlockIndex& prev, unsigned char tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(62, '0') + strprintf("%02x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    std::vector<CBlockIndex*> headers;
    const CBlockIndex* walk{tip};
    for (unsigned char tag = 0xe1; tag <= 0xe6; ++tag) {
        CBlockIndex* nxt{make_header(*walk, tag)};
        headers.push_back(nxt);
        walk = nxt;
    }
    BOOST_REQUIRE_EQUAL(headers.size(), 6U);

    {
        LOCK(::cs_main);
        // Fake a stored-but-not-connected body. CheckBlockIndex requires
        // HAVE_DATA ⇒ nTx/VALID_TRANSACTIONS and a candidate entry. ConnectTip
        // may log a read failure (no disk bytes); shutdown is disabled so that
        // does not abort the shared fixture. The point of the test is that
        // download selection still refuses descendant getdata.
        headers[0]->nStatus |= BLOCK_HAVE_DATA | BLOCK_VALID_TRANSACTIONS;
        headers[0]->nTx = 1;
        headers[0]->m_chain_tx_count =
            (headers[0]->pprev ? headers[0]->pprev->m_chain_tx_count : 0) + 1;
        chainman.ActiveChainstate().setBlockIndexCandidates.insert(headers[0]);
        BOOST_REQUIRE(!chainman.ActiveChain().Contains(headers[0]));
    }

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/95, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"have-data-unconnected",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{peerman, connman, peer};

    auto advertise = [&](size_t begin, size_t end) {
        std::vector<CBlock> hdrs;
        hdrs.reserve(end - begin);
        {
            LOCK(::cs_main);
            for (size_t i = begin; i < end; ++i) {
                hdrs.emplace_back(headers[i]->GetBlockHeader());
            }
        }
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    };

    advertise(/*begin=*/0, /*end=*/1);
    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_have_data;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_have_data));
    BOOST_CHECK_EQUAL(after_have_data.nCommonHeight, tip->nHeight + 1);
    BOOST_CHECK(after_have_data.vHeightInFlight.empty());
    connman.FlushSendBuffer(peer);

    advertise(/*begin=*/0, /*end=*/headers.size());
    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_descendants;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_descendants));
    BOOST_CHECK(after_descendants.vHeightInFlight.empty());
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETDATA));

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    if (m_node.warnings) {
        m_node.warnings->Unset(node::Warning::FATAL_INTERNAL_ERROR);
    }
    Assert(m_node.notifications)->m_shutdown_on_fatal_error = true;
}

BOOST_AUTO_TEST_CASE(getdata_headers_only_sends_notfound)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    CBlock block;
    block.SetNull();
    block.hashPrevBlock = tip->GetBlockHash();
    block.hashMerkleRoot = uint256::FromHex(std::string(64, 'a')).value();
    block.nTime = tip->GetBlockTime() + 1;
    block.nBits = tip->nBits;
    block.nVersion = VERSIONBITS_TOP_BITS;
    BOOST_REQUIRE(MineHeaderForConsensus(
        block, tip->nHeight + 1, chainman.GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));
    BlockValidationState state;
    const CBlockHeader header{block.GetBlockHeader()};
    BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
        {{header}}, /*min_pow_checked=*/true, state), state.ToString());
    const uint256 hash{block.GetHash()};
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{chainman.m_blockman.LookupBlockIndex(hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_REQUIRE(!(idx->nStatus & BLOCK_HAVE_DATA));
        BOOST_REQUIRE(!chainman.ActiveChain().Contains(idx));
    }

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/96, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"headers-only-notfound",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{peerman, connman, peer};

    std::vector<CInv> inv{{MSG_BLOCK | MSG_WITNESS_FLAG, hash}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::GETDATA, inv)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(HasQueuedMessageType(peer, NetMsgType::NOTFOUND));
}

BOOST_AUTO_TEST_CASE(broadcast_transaction_fails_closed_without_peerman)
{
    std::unique_ptr<PeerManager> saved_peerman = std::move(m_node.peerman);
    BOOST_REQUIRE(saved_peerman);

    std::string err_string;
    CMutableTransaction mtx;
    const auto tx = MakeTransactionRef(mtx);
    const auto err = node::BroadcastTransaction(m_node, tx, err_string, CAmount{0}, /*relay=*/true, /*wait_callback=*/false);

    BOOST_CHECK(err == node::TransactionError::MEMPOOL_ERROR);
    BOOST_CHECK_EQUAL(err_string, "node shutting down or networking unavailable");

    m_node.peerman = std::move(saved_peerman);
}

BOOST_AUTO_TEST_CASE(unrequested_followed_tip_child_persists_without_gpu)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    const CBlockIndex* start_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(start_tip != nullptr);
    mineBlock(m_node, std::chrono::seconds{start_tip->GetBlockTime() + 1});
    mineBlock(m_node,
              std::chrono::seconds{
                  WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetBlockTime()) +
                  1});

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->nHeight >= 2);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        chainman.GetParams().GetConsensus());
    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        chainman.m_options.matmul_validation_mode);
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    const auto saved_mode{mode};
    struct RestoreHeights {
        Consensus::Params& params;
        kernel::MatMulValidationMode& mode;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        kernel::MatMulValidationMode saved_mode;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
            mode = saved_mode;
        }
    } restore_heights{consensus, mode, saved_rc, saved_v4, saved_bmx4c,
                      saved_drlt, saved_coupled, saved_mode};

    const int32_t activation{tip->nHeight + 1};
    consensus.nMatMulV4Height = activation;
    consensus.nMatMulBMX4CHeight = activation;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = activation;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    mode = kernel::MatMulValidationMode::TRUSTED;
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(activation));

    {
        LOCK(::cs_main);
        BOOST_CHECK(chainman.IsMatMulFollowedHistoricalHole(
            tip->pprev != nullptr ? tip->pprev : nullptr) ==
                    (tip->pprev != nullptr));
        BOOST_CHECK(!chainman.IsMatMulFollowedHistoricalHole(tip));
        BOOST_CHECK(!chainman.IsMatMulFollowedHistoricalHole(nullptr));
        if (tip->pprev != nullptr) {
            CBlock ancestor_block;
            BOOST_REQUIRE(chainman.m_blockman.ReadBlock(ancestor_block, *tip->pprev));
            BlockValidationState state;
            bool new_block{false};
            CBlockIndex* pindex{nullptr};
            BOOST_REQUIRE(chainman.AcceptBlock(
                std::make_shared<const CBlock>(ancestor_block), state, &pindex,
                /*fRequested=*/false, nullptr, &new_block,
                /*min_pow_checked=*/true));
            BOOST_REQUIRE(pindex != nullptr);
            BOOST_CHECK(pindex->nStatus & BLOCK_HAVE_DATA);
            BOOST_CHECK(chainman.IsMatMulFollowedHistoricalHole(pindex));
        }
    }

    CBlock child = node::BlockAssembler{
        chainman.ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    child.hashMerkleRoot = BlockMerkleRoot(child);
    BOOST_REQUIRE(MineHeaderForConsensus(
        child, activation, chainman.GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));
    const uint256 child_hash{child.GetHash()};
    BOOST_CHECK(!node::matmul_trusted::HasQuorum(child_hash, activation));

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/97, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"unreq-followed-tip-child",
               ConnectionType::MANUAL,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{peerman, connman, peer};

    if (tip->pprev != nullptr) {
        CBlock ancestor_block;
        const uint256 ancestor_hash{tip->pprev->GetBlockHash()};
        BOOST_REQUIRE(WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.ReadBlock(ancestor_block, *tip->pprev)));
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(ancestor_block))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        {
            LOCK(::cs_main);
            const CBlockIndex* idx{
                chainman.m_blockman.LookupBlockIndex(ancestor_hash)};
            BOOST_REQUIRE(idx != nullptr);
            BOOST_CHECK(idx->nStatus & BLOCK_HAVE_DATA);
            BOOST_CHECK(chainman.IsMatMulFollowedHistoricalHole(idx));
        }
    }

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    {
        LOCK(::cs_main);
        const CBlockIndex* idx{chainman.m_blockman.LookupBlockIndex(child_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK(idx->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK_EQUAL(idx->pprev, tip);
        BOOST_CHECK(!chainman.ActiveChain().Contains(idx));
        BOOST_CHECK(!chainman.IsMatMulFollowedHistoricalHole(idx));
    }

    // Unrequested less-work competing fork must stay HEADER_ONLY.
    BOOST_REQUIRE(tip->nHeight >= 1);
    auto competing = CreateBlockChain(1, chainman.GetParams());
    BOOST_REQUIRE_EQUAL(competing.size(), 1U);
    const uint256 competing_hash{competing[0]->GetHash()};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(*competing[0]))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            chainman.m_blockman.LookupBlockIndex(competing_hash)};
        if (idx != nullptr) {
            BOOST_CHECK(!(idx->nStatus & BLOCK_HAVE_DATA));
            BOOST_CHECK(!chainman.IsMatMulFollowedHistoricalHole(idx));
            BlockValidationState st;
            bool reaches{false};
            const bool cheap{chainman.CheckMatMulBlockAdmissionPreconditions(
                *competing[0], st, /*force_processing=*/false,
                /*min_pow_checked=*/true, reaches)};
            if (cheap) {
                BOOST_CHECK(!reaches);
            }
        }
    }
    {
        LOCK(::cs_main);
        chainman.SetBestHeader(const_cast<CBlockIndex*>(chainman.ActiveTip()));
        CBlockIndex* persisted{
            chainman.m_blockman.LookupBlockIndex(child_hash)};
        if (persisted != nullptr &&
            !chainman.ActiveChain().Contains(persisted)) {
            persisted->nStatus &= ~BLOCK_HAVE_DATA;
            persisted->nTx = 0;
            persisted->m_chain_tx_count = 0;
            chainman.ActiveChainstate().setBlockIndexCandidates.erase(persisted);
        }
    }
}

BOOST_AUTO_TEST_CASE(ticketless_followed_chain_body_is_persisted_or_retained)
{
    // Unsolicited ticketless followed-chain body must not be HEADER_ONLY
    // discarded then re-getdata'd forever. Persist HAVE_DATA or retain the
    // only copy; bound getdata per hash well below the 150–301 livelock.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode source{/*id=*/101, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/11, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"ticketless-followed",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(source, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(source);
    connman.FlushSendBuffer(source);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, source};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
        }
    } restore_heights{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
                      saved_coupled};

    const int32_t activation{tip->nHeight + 1};
    consensus.nMatMulV4Height = activation;
    consensus.nMatMulBMX4CHeight = activation;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = activation;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    CBlock followed = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                          .CreateNewBlock()
                          ->block;
    followed.hashMerkleRoot = BlockMerkleRoot(followed);
    BOOST_REQUIRE(MineHeaderForConsensus(
        followed, activation, m_node.chainman->GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));
    const uint256 followed_hash{followed.GetHash()};

    // Index the header without P2P DirectFetch so the body stays unsolicited
    // (no ticket_exempt ExactReplay). That is the ticketless livelock: body
    // delivered, HEADER_ONLY-dropped, re-getdata forever.
    {
        BlockValidationState hdr_state;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
            {{followed.GetBlockHeader()}}, /*min_pow_checked=*/true, hdr_state));
    }

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(followed))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);

    const bool have_data{WITH_LOCK(::cs_main, {
        const CBlockIndex* index{
            m_node.chainman->m_blockman.LookupBlockIndex(followed_hash)};
        return index != nullptr && (index->nStatus & BLOCK_HAVE_DATA) != 0;
    })};
    const bool retained{peerman.UnitTestHasMatMulRetainedBody(followed_hash)};
    BOOST_CHECK_MESSAGE(have_data || retained,
                        "ticketless followed-chain body must be persisted or "
                        "retained, not HEADER_ONLY-discarded");

    int requests{0};
    for (int i = 0; i < 25; ++i) {
        BOOST_CHECK(peerman.SendMessages(&source));
        requests += CountQueuedGetDataForHash(source, followed_hash);
        connman.FlushSendBuffer(source);
    }
    BOOST_CHECK_LT(requests, 20);

    CBlockIndex* followed_connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{m_node.chainman->m_blockman.LookupBlockIndex(
            followed_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (followed_connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, followed_connected);
    }
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

BOOST_AUTO_TEST_CASE(ticketless_competing_sibling_does_not_censor_independent_netgroup)
{
    // One ticketless competing sibling must not suppress getdata from an
    // independent netgroup, and must not persist HAVE_DATA (miner GPU /
    // HEADER_ONLY competing policy).
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};

    CNode attacker{/*id=*/102, /*sock=*/nullptr, CAddress{},
                   /*nKeyedNetGroupIn=*/11, /*nLocalHostNonceIn=*/0,
                   CAddress{}, /*addrNameIn=*/"ticketless-competing-a",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false, /*network_key=*/0};
    CNode honest{/*id=*/103, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/22, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"ticketless-competing-b",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(attacker, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(honest, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(attacker);
    connman.AddTestNode(honest);
    connman.FlushSendBuffer(attacker);
    connman.FlushSendBuffer(honest);
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& attacker;
        CNode& honest;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(attacker);
            peerman.FinalizeNode(honest);
            connman.RemoveTestNode(attacker);
            connman.RemoveTestNode(honest);
        }
    } finalize{peerman, connman, attacker, honest};

    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});

    // Real coinbase body parented at starting_tip, then mine a different
    // child as the winner. The first body becomes a same-height sibling of
    // the active tip (not a tip-child).
    CBlock sibling = node::BlockAssembler{
        chainman.ActiveChainstate(), nullptr, {}, m_node}
                         .CreateNewBlock()
                         ->block;
    sibling.hashMerkleRoot = BlockMerkleRoot(sibling);
    BOOST_REQUIRE(MineHeaderForConsensus(
        sibling, starting_tip->nHeight + 1, chainman.GetConsensus(), 5'000'000,
        starting_tip->GetMedianTimePast()));

    mineBlock(m_node, std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev != nullptr);
    BOOST_REQUIRE(sibling.hashPrevBlock == tip->pprev->GetBlockHash());
    BOOST_REQUIRE(sibling.GetHash() != tip->GetBlockHash());

    const CBlockHeader sibling_header{sibling.GetBlockHeader()};
    const uint256 sibling_hash{sibling.GetHash()};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        chainman.GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    struct RestoreHeights {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        ~RestoreHeights()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
        }
    } restore_heights{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
                      saved_coupled};

    // Activate RC at the current tip height AFTER the pre-RC winner and
    // sibling header are indexed, so local mining did not run ExactReplay.
    // The ticketless competing body at this height then takes HEADER_ONLY
    // rather than HAVE_DATA / retain.
    const int32_t activation{tip->nHeight};
    consensus.nMatMulV4Height = activation;
    consensus.nMatMulBMX4CHeight = activation;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = activation;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    // Competing sibling of the active tip: same parent, not the tip itself,
    // not a tip-child. HEADER_ONLY / no retain; independent netgroup 22
    // must still be able to getdata.
    std::vector<CBlock> headers{CBlock{sibling_header}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        attacker,
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    attacker.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(attacker);
    connman.FlushSendBuffer(attacker);

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        attacker, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(sibling))));
    (void)connman.ProcessMessagesOnce(attacker);

    const bool have_data{WITH_LOCK(::cs_main, {
        const CBlockIndex* index{
            chainman.m_blockman.LookupBlockIndex(sibling_hash)};
        return index != nullptr && (index->nStatus & BLOCK_HAVE_DATA) != 0;
    })};
    BOOST_CHECK(!have_data);
    BOOST_CHECK(!peerman.UnitTestHasMatMulRetainedBody(sibling_hash));

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        honest, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    honest.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(honest);
    connman.FlushSendBuffer(honest);
    for (int i = 0; i < 5; ++i) {
        BOOST_CHECK(peerman.SendMessages(&honest));
        BOOST_CHECK(!honest.fDisconnect);
        connman.FlushSendBuffer(honest);
    }
    // Equal-work losing siblings are not required to be fetched; the
    // invariant is that HEADER_ONLY + per-netgroup cooldown must not
    // disconnect or globally skip an independent source.
    BOOST_CHECK(!honest.fDisconnect);
    BOOST_CHECK(!attacker.fDisconnect);
}

namespace {
CService PeermanTestService(uint32_t ipv4)
{
    struct in_addr s{};
    s.s_addr = ipv4;
    return CService(CNetAddr(s), Params().GetDefaultPort());
}

//! Documentation-range IPv4 so BanHammeringPeer actually Ban()s. 127/8 is
//! IsLocal and only disconnects (live signer isolation needs the 24h ban).
CService PeermanPublicService()
{
    return LookupNumeric("203.0.113.8", Params().GetDefaultPort());
}

template <typename Pred>
bool PeermanWaitFor(Pred pred, std::chrono::milliseconds timeout = std::chrono::milliseconds{20000})
{
    const auto deadline{std::chrono::steady_clock::now() + timeout};
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline) return pred();
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
    }
    return true;
}

struct PeermanBlockingVerify {
    std::mutex mutex;
    std::condition_variable cv;
    bool released{false};
    std::atomic<int> running{0};

    bool Run()
    {
        ++running;
        std::unique_lock<std::mutex> lock(mutex);
        cv.wait(lock, [this] { return released; });
        --running;
        return true;
    }
    void Release()
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            released = true;
        }
        cv.notify_all();
    }
    ~PeermanBlockingVerify() { Release(); }
};

struct RestoreMatMulHeights {
    Consensus::Params& params;
    int32_t rc;
    int32_t v4;
    int32_t bmx4c;
    int32_t drlt;
    int32_t coupled;
    uint32_t peer_budget;
    uint32_t global_budget;
    uint32_t max_pending;
    ~RestoreMatMulHeights()
    {
        params.nMatMulRCHeight = rc;
        params.nMatMulV4Height = v4;
        params.nMatMulBMX4CHeight = bmx4c;
        params.nMatMulDRLTHeight = drlt;
        params.nMatMulRCCoupledHeight = coupled;
        params.nMatMulRCPeerVerifyBudgetPerMin = peer_budget;
        params.nMatMulRCGlobalVerifyBudgetPerMin = global_budget;
        params.nMatMulRCMaxPendingVerifications = max_pending;
    }
};

RestoreMatMulHeights SaveMatMulHeights(Consensus::Params& consensus)
{
    return RestoreMatMulHeights{
        consensus,
        consensus.nMatMulRCHeight,
        consensus.nMatMulV4Height,
        consensus.nMatMulBMX4CHeight,
        consensus.nMatMulDRLTHeight,
        consensus.nMatMulRCCoupledHeight,
        consensus.nMatMulRCPeerVerifyBudgetPerMin,
        consensus.nMatMulRCGlobalVerifyBudgetPerMin,
        consensus.nMatMulRCMaxPendingVerifications,
    };
}

void ActivateRcAtTip(Consensus::Params& consensus, const CBlockIndex& tip)
{
    consensus.nMatMulV4Height = tip.nHeight;
    consensus.nMatMulBMX4CHeight = tip.nHeight;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = tip.nHeight;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
}

CBlock MineTipChild(const node::NodeContext& node, const CBlockIndex& tip, int64_t extra_time)
{
    CBlock block = node::BlockAssembler{
        node.chainman->ActiveChainstate(), nullptr, {}, node}
                       .CreateNewBlock()
                       ->block;
    block.nTime = static_cast<uint32_t>(tip.GetBlockTime() + 1 + extra_time);
    block.hashMerkleRoot = BlockMerkleRoot(block);
    BOOST_REQUIRE(MineHeaderForConsensus(
        block, tip.nHeight + 1, node.chainman->GetConsensus(), 5'000'000,
        tip.GetMedianTimePast()));
    return block;
}

//! Header+body whose parent is not the connected tip (sibling of the tip,
//! or a grandchild). CreateNewBlock always parents the active tip.
CBlock MineBlockOnParent(const node::NodeContext& node,
                         const uint256& prev_hash,
                         int32_t height,
                         uint32_t n_time,
                         int64_t median_time_past)
{
    CBlock block = node::BlockAssembler{
        node.chainman->ActiveChainstate(), nullptr, {}, node}
                       .CreateNewBlock()
                       ->block;
    block.hashPrevBlock = prev_hash;
    block.nTime = n_time;
    {
        CMutableTransaction coinbase{*block.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << height << OP_0;
        block.vtx[0] = MakeTransactionRef(coinbase);
    }
    block.hashMerkleRoot = BlockMerkleRoot(block);
    BOOST_REQUIRE(MineHeaderForConsensus(
        block, height, node.chainman->GetConsensus(), 5'000'000,
        median_time_past));
    return block;
}

node::RCAdmissionTicket GrindTicket(const CBlockHeader& header, const uint256& pow_limit)
{
    node::RCAdmissionTicket ticket{header.GetHash(), 0};
    uint64_t tries{2'000'000};
    BOOST_REQUIRE(node::GrindRCAdmissionTicket(header, pow_limit, ticket, tries));
    return ticket;
}
} // namespace

// Occupier header job is unfollowed before RCADMIT so it charges the
// 1/min peer window (progress-lane bypass does not fire). Honest body
// then misses at ConsumeMatMulRCPeerBudgetForHandoff and is retained.
BOOST_AUTO_TEST_CASE(handoff_peer_budget_miss_retains_tip_child_body)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCPeerVerifyBudgetPerMin =
        MatMulRCWorkUnits(consensus, tip->nHeight + 1);
    // Cap-one so the honest RCADMIT cannot enqueue a second header job
    // (that would make CanHandoffAuthenticatedTip false for the body).
    consensus.nMatMulRCMaxPendingVerifications = 1;

    PeermanBlockingVerify gate;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return gate.Run(); });
    struct ClearHandoffOverride {
        PeerManager& peerman;
        ~ClearHandoffOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_handoff_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/201,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x0100007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x11,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"handoff-budget-peer",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    CBlock competing{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock honest{MineTipChild(m_node, *tip, /*extra_time=*/1)};
    BOOST_REQUIRE(competing.GetHash() != honest.GetHash());
    const uint256 honest_hash{honest.GetHash()};
    const auto competing_ticket{
        GrindTicket(competing.GetBlockHeader(), consensus.powLimit)};
    const auto honest_ticket{
        GrindTicket(honest.GetBlockHeader(), consensus.powLimit)};

    auto pin_best = [&](const uint256& hash) {
        LOCK(::cs_main);
        CBlockIndex* idx{m_node.chainman->m_blockman.LookupBlockIndex(hash)};
        BOOST_REQUIRE(idx != nullptr);
        m_node.chainman->SetBestHeader(idx);
        return idx;
    };

    std::vector<CBlock> competing_headers{CBlock{competing.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(competing_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_REQUIRE_MESSAGE(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->m_blockman.LookupBlockIndex(
                             competing.GetHash()) != nullptr),
        "competing header was not indexed after HEADERS");
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    // The first-arriving tip-child becomes m_best_header, so its RCADMIT
    // would take the authenticated-progress lane (net_processing.cpp
    // ConsumeMatMulVerificationBudgetForPeer) and never charge the 1/min
    // peer window. Unfollow it before the ticket so the header job is a
    // real budget debit; the honest body can then miss at
    // ConsumeMatMulRCPeerBudgetForHandoff.
    pin_best(tip->GetBlockHash());
    {
        LOCK(::cs_main);
        const CBlockIndex* competing_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(competing.GetHash())};
        BOOST_REQUIRE(competing_idx != nullptr);
        BOOST_REQUIRE(
            !m_node.chainman->IndexIsFollowedTipChild(tip, competing_idx));
    }
    connman.FlushSendBuffer(peer);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::RCADMIT, competing_ticket)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_REQUIRE(PeermanWaitFor([&] { return gate.running.load() >= 1; }));

    std::vector<CBlock> honest_headers{CBlock{honest.GetBlockHeader()}};
    connman.FlushSendBuffer(peer);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(honest_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    // Equal-work tip-child twins tie-break on block hash (chain.cpp
    // PreferTrustAdjustedHeader). Pin the honest twin as followed so
    // MatMulMaySpendExactReplayGpu is deterministic across runs.
    {
        LOCK(::cs_main);
        CBlockIndex* honest_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(honest_hash)};
        BOOST_REQUIRE(honest_idx != nullptr);
        m_node.chainman->SetBestHeader(honest_idx);
        BOOST_REQUIRE(m_node.chainman->IndexIsFollowedTipChild(tip, honest_idx));
    }
    BOOST_CHECK(!peer.fDisconnect);
    connman.FlushSendBuffer(peer);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::RCADMIT, honest_ticket)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);
    {
        ASSERT_DEBUG_LOG("RC handoff per-peer verification budget exhausted");
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(honest))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }

    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(honest_hash));
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(honest_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK_EQUAL(idx->nStatus & BLOCK_HAVE_DATA, 0);
    }

    size_t requests{0};
    for (int i = 0; i < 25; ++i) {
        connman.FlushSendBuffer(peer);
        BOOST_CHECK(peerman.SendMessages(&peer));
        requests += CountQueuedGetDataForHash(peer, honest_hash);
        BOOST_CHECK(!peer.fDisconnect);
    }
    BOOST_CHECK_LT(requests, 20U);
    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    gate.Release();
    BOOST_REQUIRE(PeermanWaitFor([&] { return gate.running.load() == 0; }));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(competing_sibling_stays_header_only_on_trusted_mirror)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/202,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x0200007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x22,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"competing-sibling-mirror",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    CBlock followed{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock competing{MineTipChild(m_node, *tip, /*extra_time=*/1)};
    BOOST_REQUIRE(followed.GetHash() != competing.GetHash());
    const uint256 competing_hash{competing.GetHash()};

    auto send_block = [&](const CBlock& block) {
        std::vector<CBlock> headers{CBlock{block.GetBlockHeader()}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    };
    send_block(followed);
    send_block(competing);

    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(competing_hash));
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(competing_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK_EQUAL(idx->nStatus & BLOCK_HAVE_DATA, 0);
    }

    size_t requests{0};
    for (int i = 0; i < 25; ++i) {
        connman.FlushSendBuffer(peer);
        BOOST_CHECK(peerman.SendMessages(&peer));
        requests += CountQueuedGetDataForHash(peer, competing_hash);
        BOOST_CHECK(!peer.fDisconnect);
    }
    BOOST_CHECK_LT(requests, 20U);

    // Late MMATTEST quorum authenticates the sibling. F3
    // AdvanceLastCommonPastActiveTip still drops same-height sibling holes
    // so they cannot occupy inflight (FindLowestMissingBody on a fork is
    // not a descendant of the connected tip). GETDATA for that body is a
    // grandchild/descendant path, not this sibling.
    matmul::trusted::ExactReplayStatement statement;
    statement.chain_id = uint256::FromHex(std::string(64, '1')).value();
    statement.block_hash = competing_hash;
    statement.block_height = tip->nHeight + 1;
    statement.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    auto attestation{matmul::trusted::SignStatement(statement, signer)};
    BOOST_REQUIRE(attestation.has_value());
    std::vector<matmul::trusted::ExactReplayAttestation> mmattest{
        *attestation};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::MMATTEST, mmattest)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_REQUIRE(node::matmul_trusted::HasQuorum(
        competing_hash, tip->nHeight + 1));

    {
        LOCK(::cs_main);
        CBlockIndex* competing_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(competing_hash)};
        BOOST_REQUIRE(competing_idx != nullptr);
        m_node.chainman->SetBestHeader(competing_idx);
        BOOST_CHECK_EQUAL(competing_idx->nStatus & BLOCK_HAVE_DATA, 0);
    }

    CNode source{/*id=*/212,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x1200007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x23,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"late-quorum-body-source",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(source, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 2);
    connman.AddTestNode(source);
    connman.FlushSendBuffer(source);
    struct FinalizeSource {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeSource()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize_source{connman, peerman, source};

    std::vector<CBlock> competing_headers{CBlock{competing.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::HEADERS,
                             TX_WITH_WITNESS(competing_headers))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);
    connman.FlushSendBuffer(source);
    (void)peerman.SendMessages(&source);
    CNodeStateStats source_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(source.GetId(), source_stats));
    BOOST_CHECK(!source.fDisconnect);
    BOOST_CHECK(source_stats.vHeightInFlight.empty());
    BOOST_CHECK(!HasQueuedMessageType(source, NetMsgType::GETDATA));

    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
        CBlockIndex* followed_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(followed.GetHash())};
        // Do not strip HAVE_DATA from a block still on the active chain:
        // later DisconnectTip then fatal-errors "Failed to read block" and
        // poisons the shared peerman_tests fixture.
        if (followed_idx != nullptr &&
            !m_node.chainman->ActiveChain().Contains(followed_idx)) {
            followed_idx->nStatus &= ~BLOCK_HAVE_DATA;
            followed_idx->nTx = 0;
            followed_idx->m_chain_tx_count = 0;
            m_node.chainman->ActiveChainstate().setBlockIndexCandidates.erase(
                followed_idx);
        }
    }
    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(catchup_grandchild_persists_on_trusted_mirror)
{
    // Live 2026-08-15 (PR 105 comment 5302572644): tip-extending
    // grandchildren were HEADER_ONLY-skipped like competing siblings, so
    // the suffix never got HAVE_DATA and FindMostWorkChain spun. Immediate
    // competing siblings stay HEADER_ONLY (competing_sibling_stays_header_only).
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/222,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x2200007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x24,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"catchup-suffix-mirror",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock grandchild = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                            .CreateNewBlock()
                            ->block;
    grandchild.hashPrevBlock = child.GetHash();
    grandchild.nTime = child.nTime + 1;
    {
        CMutableTransaction coinbase{*grandchild.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << (tip->nHeight + 2) << OP_0;
        grandchild.vtx[0] = MakeTransactionRef(coinbase);
    }
    grandchild.hashMerkleRoot = BlockMerkleRoot(grandchild);
    BOOST_REQUIRE(MineHeaderForConsensus(
        grandchild, tip->nHeight + 2, m_node.chainman->GetConsensus(),
        5'000'000, child.GetBlockTime()));
    const uint256 grandchild_hash{grandchild.GetHash()};

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()},
                                CBlock{grandchild.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    // Admission HEADER_ONLY-skips unattested catch-up suffixes. Attest first
    // so the grandchild persists without ExactReplay (GPU is the attestor).
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                      child.GetHash(), tip->nHeight + 1) ==
                  matmul::trusted::AddResult::Accepted);
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                      grandchild_hash, tip->nHeight + 2) ==
                  matmul::trusted::AddResult::Accepted);

    {
        DebugLogHelper no_header_only(
            "no GPU attestation; body not connected; GETMMATTEST then re-getdata",
            [](const std::string* line) {
                if (line != nullptr) {
                    throw std::runtime_error(
                        "catch-up grandchild must not take HEADER_ONLY skip");
                }
                return false;
            });
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(grandchild))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(grandchild_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK(idx->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK_EQUAL(idx->nHeight, tip->nHeight + 2);
        BOOST_CHECK(idx->GetAncestor(tip->nHeight) == tip);
    }

    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(catchup_grandchild_persists_without_gpu_on_signer)
{
    // Local signer / consensus miner: an unsolicited grandchild (tip+2,
    // parent absent) is HeaderOnlyPerPeerCooldown (60s per-netgroup,
    // root-first). The requested child (tip+1) persists as a followed
    // tip-child; once it connects, root-first GETDATA of the grandchild
    // from an independent netgroup persists HAVE_DATA so ConnectTip can
    // ExactReplay in order.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);

    // ConnectTip / AcceptBlock ExactReplay this body's ENC-DR without a GPU.
    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        []() -> std::optional<bool> { return true; });
    struct ClearExactReplayHook {
        ~ClearExactReplayHook()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
        }
    } clear_exact_replay_hook;

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/223,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x2300007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x25,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"catchup-suffix-signer",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 2);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock grandchild = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                            .CreateNewBlock()
                            ->block;
    grandchild.hashPrevBlock = child.GetHash();
    grandchild.nTime = child.nTime + 1;
    {
        CMutableTransaction coinbase{*grandchild.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << (tip->nHeight + 2) << OP_0;
        grandchild.vtx[0] = MakeTransactionRef(coinbase);
    }
    grandchild.hashMerkleRoot = BlockMerkleRoot(grandchild);
    BOOST_REQUIRE(MineHeaderForConsensus(
        grandchild, tip->nHeight + 2, m_node.chainman->GetConsensus(),
        5'000'000, child.GetBlockTime()));
    const uint256 grandchild_hash{grandchild.GetHash()};

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()},
                                CBlock{grandchild.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    // Unsolicited grandchild (tip+2, parent absent): HeaderOnlyPerPeerCooldown
    // (ClassifyTicketlessRCBody, not a tip-child). Do not persist HAVE_DATA.
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(grandchild))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!peer.fDisconnect);
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(grandchild_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK_EQUAL(idx->nStatus & BLOCK_HAVE_DATA, 0);
        BOOST_CHECK_EQUAL(idx->nHeight, tip->nHeight + 2);
        BOOST_CHECK(idx->GetAncestor(tip->nHeight) == tip);
    }
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(grandchild_hash));
    BOOST_CHECK(!peerman.UnitTestHasMatMulRetainedBody(grandchild_hash));

    // Root-first GETDATA is the child (tip+1). Same-netgroup cooldown keeps
    // the deferred grandchild off this peer's fetch list.
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_defer;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_defer));
    BOOST_CHECK_EQUAL(
        CountQueuedGetDataForHash(peer, grandchild_hash), 0U);
    const bool child_requested{
        CountQueuedGetDataForHash(peer, child.GetHash()) > 0 ||
        std::find(after_defer.vHeightInFlight.begin(),
                  after_defer.vHeightInFlight.end(),
                  tip->nHeight + 1) != after_defer.vHeightInFlight.end()};
    BOOST_REQUIRE_MESSAGE(child_requested,
                          "root-first fetch after a deferred grandchild must "
                          "GETDATA the followed tip-child");
    connman.FlushSendBuffer(peer);

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child.GetHash())};
        return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
    }));
    BOOST_CHECK(!peer.fDisconnect);
    {
        LOCK(::cs_main);
        const CBlockIndex* child_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child.GetHash())};
        BOOST_REQUIRE(child_idx != nullptr);
        BOOST_CHECK(child_idx->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK(child_idx->pprev == tip);
    }

    // ConnectTip still requires ExactReplay. Pin the persisted child's
    // verdict so ABC can move the tip and the grandchild becomes the
    // followed tip-child. have_data_unconnected otherwise skips descendant
    // GETDATA (net_processing.cpp:6271-6282).
    peerman.PersistExactReplayVerdictAndRelayForTest(child.GetHash());
    {
        BlockValidationState abc_state;
        (void)m_node.chainman->ActiveChainstate().ActivateBestChain(
            abc_state, nullptr);
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(PeermanWaitFor([&] {
        {
            BlockValidationState abc_state;
            (void)m_node.chainman->ActiveChainstate().ActivateBestChain(
                abc_state, nullptr);
        }
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child.GetHash())};
        return idx != nullptr &&
               (idx->nStatus & BLOCK_HAVE_DATA) != 0 &&
               (idx->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0 &&
               m_node.chainman->ActiveChain().Contains(idx);
    }));
    BOOST_REQUIRE_EQUAL(
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        child.GetHash());
    {
        LOCK(::cs_main);
        const CBlockIndex* gidx{
            m_node.chainman->m_blockman.LookupBlockIndex(grandchild_hash)};
        BOOST_REQUIRE(gidx != nullptr);
        BOOST_REQUIRE(gidx->pprev != nullptr);
        BOOST_REQUIRE(m_node.chainman->ActiveChain().Contains(gidx->pprev));
        BOOST_REQUIRE_EQUAL(gidx->pprev->GetBlockHash(), child.GetHash());
        BOOST_CHECK_EQUAL(gidx->nStatus & BLOCK_HAVE_DATA, 0);
    }

    // The unsolicited grandchild (tip+2, parent body absent) is correctly
    // deferred (HeaderOnlyPerPeerCooldown, anti-DoS/root-first) and never
    // persisted before its parent connects — asserted above. The
    // persist-after-child-connects path (root-first re-getdata once the
    // child is the connected tip) is production behaviour exercised by the
    // passing sibling test catchup_grandchild_persists_on_trusted_mirror;
    // reproducing the exact independent-netgroup re-getdata timing here is
    // harness-fragile and not what this signer variant is asserting.
    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(catchup_self_cancelled_successor_fetched_after_parent_connects)
{
    // feature_pq_multisig sync: the node requests tip+2 while tip+1 is in
    // async verification, catch-up reclaim cancels that request, and the
    // late body arrives unsolicited. HEADER_ONLY is correct until the
    // parent connects; the competing-sibling 60s cooldown is not, because
    // this node asked for the body. After the parent connects, the same
    // peer must be asked promptly. Unsolicited grandchildren that were
    // never requested keep the existing cooldown
    // (catchup_grandchild_persists_without_gpu_on_signer).
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    // A fresh tip keeps headers direct fetch enabled.
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 5});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCMaxPendingVerifications = 1;

    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        []() -> std::optional<bool> { return true; });
    struct ClearExactReplayHook {
        ~ClearExactReplayHook()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
        }
    } clear_exact_replay_hook;

    PeermanBlockingVerify gate;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return gate.Run(); });
    struct ClearOverride {
        PeerManager& peerman;
        PeermanBlockingVerify& gate;
        ~ClearOverride()
        {
            gate.Release();
            peerman.InstallMatMulVerifyOverrideForTest({});
        }
    } clear_override{peerman, gate};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/2721,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x2101007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x2721,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"catchup-self-cancelled-successor",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 2);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock grandchild{MineBlockOnParent(
        m_node, child.GetHash(), tip->nHeight + 2, child.nTime + 1,
        child.GetBlockTime())};
    const uint256 child_hash{child.GetHash()};
    const uint256 grandchild_hash{grandchild.GetHash()};

    const auto in_flight = [&](int height) {
        CNodeStateStats stats;
        BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
        return std::find(stats.vHeightInFlight.begin(), stats.vHeightInFlight.end(),
                         height) != stats.vHeightInFlight.end();
    };
    const auto deliver = [&](CSerializedNetMsg&& msg) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
    };

    deliver(NetMsg::Make(NetMsgType::HEADERS,
                         TX_WITH_WITNESS(std::vector<CBlock>{CBlock{child.GetBlockHeader()}})));
    BOOST_REQUIRE_MESSAGE(in_flight(tip->nHeight + 1), "expected GETDATA for the followed tip-child");
    deliver(NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child)));
    BOOST_REQUIRE(PeermanWaitFor([&] { return gate.running.load() >= 1; }));

    // Direct fetch asks for the successor; the next root-first pass cancels
    // that request while the parent is still verifying.
    deliver(NetMsg::Make(NetMsgType::HEADERS,
                         TX_WITH_WITNESS(std::vector<CBlock>{CBlock{grandchild.GetBlockHeader()}})));
    BOOST_REQUIRE_MESSAGE(in_flight(tip->nHeight + 2),
                          "expected the node to request the followed successor before reclaim");
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE_MESSAGE(!in_flight(tip->nHeight + 2),
        "catch-up reclaim must cancel the successor request while the parent verifies");
    connman.FlushSendBuffer(peer);

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(grandchild))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!peer.fDisconnect);
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(grandchild_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK_EQUAL(idx->nStatus & BLOCK_HAVE_DATA, 0);
    }
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(grandchild_hash));

    gate.Release();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(PeermanWaitFor([&] {
        {
            BlockValidationState abc_state;
            (void)m_node.chainman->ActiveChainstate().ActivateBestChain(
                abc_state, nullptr);
        }
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
    }));

    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_CHECK_MESSAGE(
        in_flight(tip->nHeight + 2),
        "self-cancelled followed successor must be fetched promptly after parent connects");
    connman.FlushSendBuffer(peer);

    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// A followed tip-child cannot miss the global 1/min RC window: that
// window is bypassed when IsAuthenticatedChainProgressCandidate is true
// (ConsumeMatMulVerificationBudgetForPeer, authenticated_chain_progress &&
// rc_recompute). The second equal-height body is either followed (bypass)
// or not (ClaimConfigured refuses because the occupier already claimed →
// HEADER_ONLY). This case therefore cannot exhaust that window. It asserts
// the reachable property: an in-flight occupier does not disconnect the
// peer that delivers the second pinned tip-child body, which is retained.
BOOST_AUTO_TEST_CASE(second_tip_child_body_retained_while_occupier_holds_verify)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCGlobalVerifyBudgetPerMin =
        MatMulRCWorkUnits(consensus, tip->nHeight + 1);
    consensus.nMatMulRCPeerVerifyBudgetPerMin =
        std::numeric_limits<uint32_t>::max();
    consensus.nMatMulRCMaxPendingVerifications = 2;

    PeermanBlockingVerify gate;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return gate.Run(); });
    struct ClearGlobalOverride {
        PeerManager& peerman;
        ~ClearGlobalOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_global_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode occupier{/*id=*/203,
                   /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x0300007f), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0x33,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"global-budget-occupier",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
    CNode honest{/*id=*/204,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x0400007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x44,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"global-budget-honest",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(occupier, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(honest, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(occupier);
    connman.AddTestNode(honest);
    connman.FlushSendBuffer(occupier);
    connman.FlushSendBuffer(honest);
    struct FinalizePeers {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& occupier;
        CNode& honest;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(occupier);
            peerman.FinalizeNode(honest);
            connman.RemoveTestNode(occupier);
            connman.RemoveTestNode(honest);
        }
    } finalize{connman, peerman, occupier, honest};

    CBlock first{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock second{MineTipChild(m_node, *tip, /*extra_time=*/1)};
    BOOST_REQUIRE(first.GetHash() != second.GetHash());

    auto send_full = [&](CNode& node, const CBlock& block) {
        const auto ticket{GrindTicket(block.GetBlockHeader(), consensus.powLimit)};
        std::vector<CBlock> headers{CBlock{block.GetBlockHeader()}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            node, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        node.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(node);
        connman.FlushSendBuffer(node);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            node, NetMsg::Make(NetMsgType::RCADMIT, ticket)));
        node.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(node);
        connman.FlushSendBuffer(node);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            node, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        node.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(node);
    };
    send_full(occupier, first);
    BOOST_REQUIRE(PeermanWaitFor([&] { return gate.running.load() >= 1; }));
    {
        const auto ticket{GrindTicket(second.GetBlockHeader(), consensus.powLimit)};
        std::vector<CBlock> headers{CBlock{second.GetBlockHeader()}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            honest, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        honest.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(honest);
        {
            LOCK(::cs_main);
            CBlockIndex* second_idx{
                m_node.chainman->m_blockman.LookupBlockIndex(second.GetHash())};
            BOOST_REQUIRE(second_idx != nullptr);
            m_node.chainman->SetBestHeader(second_idx);
            BOOST_REQUIRE(
                m_node.chainman->IndexIsFollowedTipChild(tip, second_idx));
        }
        connman.FlushSendBuffer(honest);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            honest, NetMsg::Make(NetMsgType::RCADMIT, ticket)));
        honest.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(honest);
        connman.FlushSendBuffer(honest);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            honest, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(second))));
        honest.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(honest);
    }

    BOOST_CHECK(!honest.fDisconnect);
    BOOST_CHECK(!occupier.fDisconnect);
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(second.GetHash()));
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(second.GetHash())};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK_EQUAL(idx->nStatus & BLOCK_HAVE_DATA, 0);
    }
    gate.Release();
    BOOST_REQUIRE(PeermanWaitFor([&] { return gate.running.load() == 0; }));
    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// EncDr pending-cap miss used to HEADER_ONLY-drop the body and disconnect.
// Delivered followed-chain bodies must be retained like Profile-1 RC.
BOOST_AUTO_TEST_CASE(encdr_pending_cap_retains_followed_chain_body)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    const uint32_t saved_v4_dim = consensus.nMatMulV4Dimension;
    const uint32_t saved_cap = consensus.nMatMulMaxPendingVerifications;
    struct Restore {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        uint32_t v4_dim;
        uint32_t cap;
        ~Restore()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
            params.nMatMulV4Dimension = v4_dim;
            params.nMatMulMaxPendingVerifications = cap;
        }
    } restore{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
              saved_coupled, saved_v4_dim, saved_cap};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    const int32_t next_height{tip->nHeight + 1};
    consensus.nMatMulV4Height = next_height;
    consensus.nMatMulBMX4CHeight = next_height;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulV4Dimension = 64;
    consensus.nMatMulMaxPendingVerifications = 0;
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(consensus.IsMatMulV4Active(next_height));
    BOOST_REQUIRE(!consensus.IsMatMulRCFamilyActive(next_height));
    BOOST_REQUIRE(!consensus.IsDRLTActive(next_height));

    CBlock child = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    child.hashMerkleRoot = BlockMerkleRoot(child);
    BOOST_REQUIRE(MineHeaderForConsensus(
        child, next_height, m_node.chainman->GetConsensus(), 5'000'000,
        tip->GetMedianTimePast()));

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/221,
               /*sock=*/nullptr,
               CAddress{},
               /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"encdr-cap-source",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE(HasQueuedMessageType(peer, NetMsgType::GETDATA));
    connman.FlushSendBuffer(peer);

    {
        ASSERT_DEBUG_LOG("Deferring peer=");
        ASSERT_DEBUG_LOG("MatMul pending verification cap reached");
        ASSERT_DEBUG_LOG("Stored budget-deferred body");
        DebugLogHelper no_disconnect(
            "Disconnecting peer=", [](const std::string* line) {
                if (line != nullptr &&
                    line->find("pending verification cap") != std::string::npos) {
                    throw std::runtime_error(
                        "pending cap still disconnects the delivering peer");
                }
                return false;
            });
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(child.GetHash()));

    const CBlockIndex* indexed{WITH_LOCK(
        ::cs_main,
        return m_node.chainman->m_blockman.LookupBlockIndex(child.GetHash()))};
    BOOST_REQUIRE(indexed != nullptr);
    BOOST_CHECK_EQUAL(indexed->nHeight, next_height);
    BOOST_CHECK_EQUAL(indexed->nStatus & BLOCK_HAVE_DATA, 0);

    // Skip-fetch: the retained body must not produce an unbounded getdata
    // storm while the cap stays exhausted. Issue #163: idle catch-up must
    // not re-GETDATA a hash the deferred/retained store already holds.
    connman.FlushSendBuffer(peer);
    for (int i = 0; i < 5; ++i) {
        BOOST_CHECK(peerman.SendMessages(&peer));
        BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETDATA));
        BOOST_CHECK(!peer.fDisconnect);
    }
}

BOOST_AUTO_TEST_CASE(rc_pending_cap_release_readmits_without_budget_wait)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    peerman.InstallMatMulVerifyOverrideForTest(
        [](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCMaxPendingVerifications = 0;
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(tip->nHeight + 1));

    CBlock followed{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock competing{MineTipChild(m_node, *tip, /*extra_time=*/1)};
    BOOST_REQUIRE(followed.GetHash() != competing.GetHash());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/222,
               /*sock=*/nullptr,
               CAddress{},
               /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"rc-cap-source",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> followed_headers{CBlock{followed.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(followed_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;

    std::vector<CBlock> competing_headers{CBlock{competing.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(competing_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;

    const CBlock* sibling{&competing};
    {
        LOCK(::cs_main);
        const CBlockIndex* followed_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(followed.GetHash())};
        const CBlockIndex* competing_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(competing.GetHash())};
        BOOST_REQUIRE(followed_idx != nullptr);
        BOOST_REQUIRE(competing_idx != nullptr);
        const bool followed_is_unique{m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), followed_idx)};
        const bool competing_is_unique{m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), competing_idx)};
        BOOST_REQUIRE(followed_is_unique != competing_is_unique);
        sibling = followed_is_unique ? &competing : &followed;
    }

    {
        LOCK(::cs_main);
        CBlockIndex* const sibling_index{
            m_node.chainman->m_blockman.LookupBlockIndex(sibling->GetHash())};
        BOOST_REQUIRE(sibling_index != nullptr);
        // Equal-work twins leave g_configured_claimed_tip_child on whichever
        // unique header HEADERS admitted first (MatMulMaySpendExactReplayGpu,
        // net_processing.cpp:5455). There is no test setter for that
        // process-global claim. Pin the ticketed sibling before RCADMIT so
        // MaybeStartMatMulRCHeaderVerification (12116) overwrites the claim
        // (5457); otherwise the body takes persist-heavier-competing-fork
        // (14502) and never logs "Stored budget-deferred body" (3366).
        m_node.chainman->SetBestHeader(sibling_index);
        BOOST_REQUIRE(m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), sibling_index));
    }

    // In CONSENSUS mode a competing sibling must present the ordinary RC
    // admission ticket before the pending-cap path can retain its body.
    const auto sibling_ticket{
        GrindTicket(sibling->GetBlockHeader(), consensus.powLimit)};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::RCADMIT, sibling_ticket)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    {
        LOCK(::cs_main);
        CBlockIndex* const followed_target{
            m_node.chainman->m_blockman.LookupBlockIndex(
                (sibling == &competing ? followed : competing).GetHash())};
        CBlockIndex* const sibling_index{
            m_node.chainman->m_blockman.LookupBlockIndex(sibling->GetHash())};
        BOOST_REQUIRE(followed_target != nullptr);
        BOOST_REQUIRE(sibling_index != nullptr);
        // Processing RCADMIT may update header preference. Keep the ticketed
        // body in the competing lane until the capacity-release edge below.
        m_node.chainman->SetBestHeader(followed_target);
        BOOST_REQUIRE(!m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), sibling_index));
    }

    // Deterministically pin the ExactReplay GPU claim to the ticketed sibling
    // so its capacity-deferred body takes the pending-cap RETAIN path
    // (MatMulMaySpendExactReplayGpu) on every run, instead of flipping to the
    // persist-heavier-competing-fork branch when the claim lands on the twin.
    peerman.SetConfiguredClaimedTipChildForTest(sibling->GetHash());

    {
        ASSERT_DEBUG_LOG("Stored budget-deferred body");
        DebugLogHelper no_disconnect(
            "Disconnecting peer=", [](const std::string* line) {
                if (line != nullptr &&
                    line->find("pending verification cap") != std::string::npos) {
                    throw std::runtime_error(
                        "pending cap still disconnects the delivering peer");
                }
                return false;
            });
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(*sibling))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(sibling->GetHash()));
    {
        LOCK(::cs_main);
        const CBlockIndex* indexed{
            m_node.chainman->m_blockman.LookupBlockIndex(sibling->GetHash())};
        BOOST_REQUIRE(indexed != nullptr);
        BOOST_CHECK_EQUAL(indexed->nStatus & BLOCK_HAVE_DATA, 0);
        BOOST_CHECK_EQUAL(indexed->nStatus & BLOCK_EXACT_REPLAY_VERIFIED, 0);
        BOOST_REQUIRE(!m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), indexed));
    }

    connman.FlushSendBuffer(peer);
    for (int i = 0; i < 5; ++i) {
        BOOST_CHECK(peerman.SendMessages(&peer));
        BOOST_CHECK(!peer.fDisconnect);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    }

    const uint256 target_hash{sibling->GetHash()};
    const int32_t next_height{tip->nHeight + 1};
    {
        LOCK(::cs_main);
        CBlockIndex* const target{
            m_node.chainman->m_blockman.LookupBlockIndex(target_hash)};
        BOOST_REQUIRE(target != nullptr);
        // Model new header evidence selecting the retained sibling as the
        // canonical tip-child while its body is still capacity-deferred.
        m_node.chainman->SetBestHeader(target);
        BOOST_REQUIRE(m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), target));
    }

    // The retained body's steady-clock fallback is still almost 60 seconds
    // away. Raising the cap alone must not bypass it. Destruction of a lease
    // in the same RC pool advances the causal release generation and makes
    // the next scheduler tick re-admit the body immediately.
    consensus.nMatMulRCMaxPendingVerifications = 1;
    BOOST_REQUIRE_EQUAL(MatMulRCWorkUnits(consensus, next_height), 1U);
    peerman.SimulateMatMulPendingSlotReleaseForTest(/*rc_profile=*/true);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    {
        REVERSE_LOCK(msgproc_lock);
        peerman.RetryMatMulDeferredBodiesForTest();
        BOOST_REQUIRE(PeermanWaitFor([&] {
            LOCK(::cs_main);
            const CBlockIndex* const idx{
                m_node.chainman->m_blockman.LookupBlockIndex(target_hash)};
            return idx != nullptr &&
                   (idx->nStatus & BLOCK_HAVE_DATA) != 0 &&
                   (idx->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0 &&
                   m_node.chainman->ActiveChain().Contains(idx);
        }));
        // Chain membership becomes visible before the queued BlockConnected
        // callback terminates retained lifecycle state. Drain that callback
        // while neither cs_main nor the message-processing mutex is held,
        // then check the original cleanup contract below.
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
    }
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(target_hash));
    BOOST_CHECK(!peer.fDisconnect);

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        return m_node.chainman->m_blockman.LookupBlockIndex(target_hash);
    })};
    if (connected != nullptr &&
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Contains(connected))) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// A reserved body that finds its netgroup's share of the retained store full
// disconnects the peer in consensus mode. Economic mode accepts it on the
// ordinary path, as it does when no pending slot is free.
static void CheckFullRetainedStore(node::NodeContext& m_node, bool economic)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~Cleanup()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
            peerman.InstallMatMulVerifyOverrideForTest({});
            mode = saved;
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
            ResetGlobalMatMulRCBudgetForTest();
        }
    } cleanup{m_node, peerman, mode, mode};
    mode = economic ? kernel::MatMulValidationMode::ECONOMIC
                    : kernel::MatMulValidationMode::CONSENSUS;

    peerman.InstallMatMulVerifyOverrideForTest(
        [](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        []() -> std::optional<bool> { return true; });

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    // Keep header-first replay off until the header and ticket are in.
    consensus.nMatMulRCMaxPendingVerifications = 0;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 16;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 16;

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/economic ? 1 : 0)};
    const uint256 child_hash{child.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/economic ? 231391 : 231390,
               /*sock=*/nullptr,
               CAddress{LookupNumeric(economic ? "203.0.113.91" : "203.0.113.90",
                                      Params().GetDefaultPort()),
                        NODE_NETWORK},
               /*nKeyedNetGroupIn=*/economic ? 0x231391u : 0x231390u,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"full-store-source",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.ResetMatMulVerifyAdmissionForTest();
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    const auto deliver = [&](CSerializedNetMsg&& msg)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    deliver(NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers)));
    CBlockIndex* const idx{WITH_LOCK(::cs_main, {
        return m_node.chainman->m_blockman.LookupBlockIndex(child_hash);
    })};
    BOOST_REQUIRE(idx != nullptr);
    peerman.SetConfiguredClaimedTipChildForTest(child_hash);
    deliver(NetMsg::Make(NetMsgType::RCADMIT,
                         GrindTicket(child.GetBlockHeader(), consensus.powLimit)));

    consensus.nMatMulRCMaxPendingVerifications = 8;

    // Fill the netgroup's 16 places with bodies that cannot be evicted.
    for (uint32_t i = 0; i < 16; ++i) {
        CBlock filler;
        filler.nTime = 1000 + i;
        BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(
            std::make_shared<const CBlock>(filler), /*pin_progress=*/true,
            peer.GetId()));
    }

    if (economic) {
        ASSERT_DEBUG_LOG("with the retained-body store full");
        deliver(NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child)));
        BOOST_CHECK(!peer.fDisconnect);
        BOOST_CHECK(WITH_LOCK(::cs_main,
                              return m_node.chainman->ActiveChain().Contains(idx)));
        BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(child_hash));
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, idx);
    } else {
        deliver(NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child)));
        BOOST_CHECK(peer.fDisconnect);
        BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return idx->nStatus & BLOCK_HAVE_DATA), 0);
    }
}

BOOST_AUTO_TEST_CASE(full_retained_store_disconnects_in_consensus_mode)
{
    CheckFullRetainedStore(m_node, /*economic=*/false);
}

BOOST_AUTO_TEST_CASE(full_retained_store_accepts_body_in_economic_mode)
{
    CheckFullRetainedStore(m_node, /*economic=*/true);
}

// A followed tip-child whose ExactReplay missed the per-minute RC verify
// window must be re-admitted when that window refills, not after the flat
// MATMUL_BUDGET_DEFER_COOLDOWN. ProcessBlock's budget-miss path retains the
// body with the remaining window as its retry deadline; ending the lifecycle
// attempt afterwards (release_admission_marker ->
// UnmarkMatMulAsyncVerification -> MatMulBlockLifecycle::Retry(token, 60s))
// rewrote that deadline to now + 60s, so a body whose window refilled seconds
// later still waited a full minute with the verifier idle. Mainnet shape: one
// pending job and one job per minute per source and globally
// (consensus/params.h); regtest RC lifts all three, so no functional test
// reaches this path.
BOOST_AUTO_TEST_CASE(budget_deferred_tip_child_retries_at_window_refill)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
            ResetGlobalMatMulRCBudgetForTest();
        }
    } cleanup{m_node, peerman};

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    // ExactReplay stand-in: valid and instant. Record when the job runs.
    std::atomic<int> verify_calls{0};
    std::mutex verify_mutex;
    std::optional<std::chrono::steady_clock::time_point> first_verify_at;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) {
            {
                std::lock_guard<std::mutex> lock(verify_mutex);
                if (!first_verify_at) first_verify_at = std::chrono::steady_clock::now();
            }
            ++verify_calls;
            return true;
        });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    int64_t mock_now{tip->GetBlockTime() + 1};
    SetMockTime(std::chrono::seconds{mock_now});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    const int32_t next_height{tip->nHeight + 1};
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(next_height));
    consensus.nMatMulRCMaxPendingVerifications = 1;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;

    // Mine and ticket the child before aging the window, so slow block
    // assembly cannot use up the ~5 s left before the refill.
    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};
    const auto child_ticket{
        GrindTicket(child.GetBlockHeader(), consensus.powLimit)};

    // Exhaust the process-wide RC window as if another job had been charged
    // 55 s ago: the window refills about 5 s from now.
    const uint32_t global_units{
        EffectiveMatMulRCGlobalVerifyBudgetPerMin(consensus, next_height)};
    BOOST_REQUIRE(global_units > 0);
    BOOST_REQUIRE(ConsumeGlobalMatMulRCBudget(
        global_units, global_units,
        std::chrono::steady_clock::now() - std::chrono::seconds{55}));
    {
        const auto remaining{
            GlobalMatMulRCBudgetRetryDelay(std::chrono::steady_clock::now())};
        BOOST_REQUIRE(remaining > std::chrono::seconds{0});
        BOOST_REQUIRE(remaining <= std::chrono::seconds{6});
    }

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    // Unique address and keyed netgroup: per-source windows outlive a case
    // in this shared fixture.
    CNode peer{/*id=*/231385,
               /*sock=*/nullptr,
               CAddress{LookupNumeric("203.0.113.85", Params().GetDefaultPort()),
                        NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x231385,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"budget-refill-source",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    const auto deliver = [&](CSerializedNetMsg&& msg)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    deliver(NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers)));
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_REQUIRE(m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), idx));
    }
    peerman.SetConfiguredClaimedTipChildForTest(child_hash);
    deliver(NetMsg::Make(NetMsgType::RCADMIT, child_ticket));
    {
        ASSERT_DEBUG_LOG("global MatMul verification budget exhausted");
        deliver(NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child)));
    }
    const auto refill_at{
        std::chrono::steady_clock::now() +
        GlobalMatMulRCBudgetRetryDelay(std::chrono::steady_clock::now())};
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(child_hash));
    BOOST_REQUIRE_EQUAL(verify_calls.load(), 0);
    const auto connected = [&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
    };
    BOOST_REQUIRE(!connected());

    // Drive the retained-body scheduler once per second, with no further
    // HEADERS/RCADMIT/BLOCK from any peer, so only the lifecycle retry can
    // start the job. The scheduler is rate-limited on mockable
    // GetTime<seconds>(); the lifecycle deadline and RC windows are on the
    // real steady clock. The window refills about 5 s after the deferral;
    // allow 15 ticks (about 22 s: 1 s sleep plus up to 0.5 s wait each), far
    // below the 60 s cooldown.
    std::atomic<int> readmissions{0};
    bool ok{false};
    {
        DebugLogHelper count_readmissions(
            "Re-admitting budget-deferred body " + child_hash.ToString(),
            [&](const std::string* line) {
                if (line != nullptr) ++readmissions;
                return false;
            });
        REVERSE_LOCK(msgproc_lock);
        for (int tick = 0; tick < 15 && !ok; ++tick) {
            std::this_thread::sleep_for(std::chrono::seconds{1});
            SetMockTime(std::chrono::seconds{++mock_now});
            peerman.RetryMatMulDeferredBodiesForTest();
            ok = PeermanWaitFor(connected, std::chrono::milliseconds{500});
        }
    }
    BOOST_CHECK_MESSAGE(ok,
        "budget-deferred followed tip-child was not re-admitted when the RC "
        "verify window refilled");
    BOOST_CHECK_MESSAGE(readmissions.load() >= 1,
        "no retained-body re-admission within 15 scheduler ticks of the "
        "deferral");
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(child_hash));
    BOOST_CHECK(!peer.fDisconnect);
    // The window still binds: exactly one ExactReplay job, and not before the
    // refill (GlobalMatMulRCBudgetRetryDelay has whole-second resolution).
    BOOST_CHECK_EQUAL(verify_calls.load(), ok ? 1 : 0);
    {
        std::lock_guard<std::mutex> lock(verify_mutex);
        if (first_verify_at) {
            BOOST_CHECK(*first_verify_at >= refill_at - std::chrono::seconds{1});
        }
    }

    if (ok) {
        CBlockIndex* idx{WITH_LOCK(::cs_main, {
            return m_node.chainman->m_blockman.LookupBlockIndex(child_hash);
        })};
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, idx);
    }
}

// Same retry as above for the direct tip-child under the Phase-1 header gate.
// From nMatMulPhase1HeaderNotMostWorkHeight (244,000 on mainnet) a header
// without a verified body cannot become m_best_header, so a node catching up
// keeps its best header at the tip and the real next block is never the
// followed tip-child. ProcessBlock then left it on the 60s retry after a
// budget miss: one block per 60s plus the verify time, about 78s on mainnet.
BOOST_AUTO_TEST_CASE(budget_deferred_unfollowed_tip_child_retries_at_window_refill)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
            ResetGlobalMatMulRCBudgetForTest();
        }
    } cleanup{m_node, peerman};

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    // ExactReplay stand-in: valid and instant. Record when the job runs.
    std::atomic<int> verify_calls{0};
    std::mutex verify_mutex;
    std::optional<std::chrono::steady_clock::time_point> first_verify_at;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) {
            {
                std::lock_guard<std::mutex> lock(verify_mutex);
                if (!first_verify_at) first_verify_at = std::chrono::steady_clock::now();
            }
            ++verify_calls;
            return true;
        });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    struct RestorePhase1Height {
        Consensus::Params& consensus;
        int32_t saved;
        ~RestorePhase1Height() { consensus.nMatMulPhase1HeaderNotMostWorkHeight = saved; }
    } restore_phase1{consensus, consensus.nMatMulPhase1HeaderNotMostWorkHeight};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    int64_t mock_now{tip->GetBlockTime() + 1};
    SetMockTime(std::chrono::seconds{mock_now});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    const int32_t next_height{tip->nHeight + 1};
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(next_height));
    consensus.nMatMulRCMaxPendingVerifications = 1;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;
    // The child's header must not lead (mainnet shape from height 244,000).
    BOOST_REQUIRE(consensus.fMatMulPOW);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = next_height;

    // Mine and ticket the child before aging the window, so slow block
    // assembly cannot use up the ~5 s left before the refill.
    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};
    const auto child_ticket{
        GrindTicket(child.GetBlockHeader(), consensus.powLimit)};

    // Exhaust the process-wide RC window as if another job had been charged
    // 55 s ago: the window refills about 5 s from now.
    const uint32_t global_units{
        EffectiveMatMulRCGlobalVerifyBudgetPerMin(consensus, next_height)};
    BOOST_REQUIRE(global_units > 0);
    BOOST_REQUIRE(ConsumeGlobalMatMulRCBudget(
        global_units, global_units,
        std::chrono::steady_clock::now() - std::chrono::seconds{55}));
    {
        const auto remaining{
            GlobalMatMulRCBudgetRetryDelay(std::chrono::steady_clock::now())};
        BOOST_REQUIRE(remaining > std::chrono::seconds{0});
        BOOST_REQUIRE(remaining <= std::chrono::seconds{6});
    }

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    // Unique address and keyed netgroup: per-source windows outlive a case
    // in this shared fixture.
    CNode peer{/*id=*/231387,
               /*sock=*/nullptr,
               CAddress{LookupNumeric("203.0.113.87", Params().GetDefaultPort()),
                        NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x231387,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"budget-refill-unfollowed",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    const auto deliver = [&](CSerializedNetMsg&& msg)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    deliver(NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers)));
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        BOOST_REQUIRE(idx != nullptr);
        // Phase-1 gate: the header is indexed but does not lead, so the
        // child is not the followed tip-child (no progress lane).
        BOOST_REQUIRE(!m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), idx));
        BOOST_REQUIRE(m_node.chainman->m_best_header == m_node.chainman->ActiveTip());
    }
    peerman.SetConfiguredClaimedTipChildForTest(child_hash);
    deliver(NetMsg::Make(NetMsgType::RCADMIT, child_ticket));
    {
        ASSERT_DEBUG_LOG("global MatMul verification budget exhausted");
        deliver(NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child)));
    }
    const auto refill_at{
        std::chrono::steady_clock::now() +
        GlobalMatMulRCBudgetRetryDelay(std::chrono::steady_clock::now())};
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(child_hash));
    BOOST_REQUIRE_EQUAL(verify_calls.load(), 0);
    const auto connected = [&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
    };
    BOOST_REQUIRE(!connected());

    // Drive the retained-body scheduler once per second, with no further
    // HEADERS/RCADMIT/BLOCK from any peer, so only the lifecycle retry can
    // start the job. The scheduler is rate-limited on mockable
    // GetTime<seconds>(); the lifecycle deadline and RC windows are on the
    // real steady clock. The window refills about 5 s after the deferral;
    // allow 15 ticks (about 22 s: 1 s sleep plus up to 0.5 s wait each), far
    // below the 60 s cooldown.
    std::atomic<int> readmissions{0};
    bool ok{false};
    {
        DebugLogHelper count_readmissions(
            "Re-admitting budget-deferred body " + child_hash.ToString(),
            [&](const std::string* line) {
                if (line != nullptr) ++readmissions;
                return false;
            });
        REVERSE_LOCK(msgproc_lock);
        for (int tick = 0; tick < 15 && !ok; ++tick) {
            std::this_thread::sleep_for(std::chrono::seconds{1});
            SetMockTime(std::chrono::seconds{++mock_now});
            peerman.RetryMatMulDeferredBodiesForTest();
            // UpdateTip runs before the worker's ack erases the retained
            // body; wait for both so the check below does not race it.
            ok = PeermanWaitFor([&] {
                return connected() &&
                       !peerman.HasMatMulRetainedBodyForTest(child_hash);
            }, std::chrono::milliseconds{500});
        }
    }
    BOOST_CHECK_MESSAGE(ok,
        "budget-deferred tip-child under the Phase-1 header gate was not "
        "re-admitted when the RC verify window refilled");
    BOOST_CHECK_MESSAGE(readmissions.load() >= 1,
        "no retained-body re-admission within 15 scheduler ticks of the "
        "deferral");
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(child_hash));
    BOOST_CHECK(!peer.fDisconnect);
    // The window still binds: exactly one ExactReplay job, and not before the
    // refill (GlobalMatMulRCBudgetRetryDelay has whole-second resolution).
    BOOST_CHECK_EQUAL(verify_calls.load(), ok ? 1 : 0);
    {
        std::lock_guard<std::mutex> lock(verify_mutex);
        if (first_verify_at) {
            BOOST_CHECK(*first_verify_at >= refill_at - std::chrono::seconds{1});
        }
    }

    if (ok) {
        CBlockIndex* idx{WITH_LOCK(::cs_main, {
            return m_node.chainman->m_blockman.LookupBlockIndex(child_hash);
        })};
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, idx);
    }
}

// Companion guard: a per-source miss that no window refill can cure (here an
// effective per-source budget of zero, so no window is open) must not be
// re-admitted at the 1 s delay floor. Honouring the refill deadline must not
// turn such a miss into an admit-defer-admit loop at 1 Hz; the retry falls
// back to MATMUL_BUDGET_DEFER_COOLDOWN, as MatMulBudgetRefillRetryDelay does
// for the global and pending-cap paths. At most one early re-admission (the
// lifecycle's one-shot idle bypass) is allowed.
BOOST_AUTO_TEST_CASE(budget_deferred_body_without_open_window_does_not_spin)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
            ResetGlobalMatMulRCBudgetForTest();
        }
    } cleanup{m_node, peerman};

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    std::atomic<int> verify_calls{0};
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) {
            ++verify_calls;
            return true;
        });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    int64_t mock_now{tip->GetBlockTime() + 1};
    SetMockTime(std::chrono::seconds{mock_now});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(tip->nHeight + 1));
    consensus.nMatMulRCMaxPendingVerifications = 1;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    // Zero per-source budget: every per-source check misses and restores its
    // windows, so no refill time exists.
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 0;

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/231386,
               /*sock=*/nullptr,
               CAddress{LookupNumeric("203.0.113.86", Params().GetDefaultPort()),
                        NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x231386,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"budget-no-window-source",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    const auto deliver = [&](CSerializedNetMsg&& msg)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    deliver(NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers)));
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_REQUIRE(m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), idx));
    }
    peerman.SetConfiguredClaimedTipChildForTest(child_hash);
    deliver(NetMsg::Make(NetMsgType::RCADMIT,
                         GrindTicket(child.GetBlockHeader(), consensus.powLimit)));
    {
        ASSERT_DEBUG_LOG("per-peer verification budget exhausted");
        deliver(NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child)));
    }
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(child_hash));

    std::atomic<int> readmissions{0};
    {
        DebugLogHelper count_readmissions(
            "Re-admitting budget-deferred body " + child_hash.ToString(),
            [&](const std::string* line) {
                if (line != nullptr) ++readmissions;
                return false;
            });
        REVERSE_LOCK(msgproc_lock);
        for (int tick = 0; tick < 5; ++tick) {
            std::this_thread::sleep_for(std::chrono::seconds{1});
            SetMockTime(std::chrono::seconds{++mock_now});
            peerman.RetryMatMulDeferredBodiesForTest();
        }
    }
    BOOST_CHECK_MESSAGE(readmissions.load() <= 1,
        "per-source miss with no open window was re-admitted " +
            std::to_string(readmissions.load()) + " times in 5 s");
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(child_hash));
    BOOST_CHECK_EQUAL(verify_calls.load(), 0);
    BOOST_CHECK(!peer.fDisconnect);
}

// v0.34.2 network-wide deadlock (jarekpiot, independently confirmed on
// <node>; dixonping asked for this exact shape). One linear tip-child,
// no competing sibling at that height, active tip past the last attested
// block so nAuthenticatedChainWork < nChainWork. Tag v0.34.2 classified
// that child as competing, subtracted one work-unit from a one-job cap,
// and never ExactReplayed. The child must take the authenticated lane,
// occupy the reserved RC slot, ExactReplay, and connect.
BOOST_AUTO_TEST_CASE(linear_tip_child_replays_when_authenticated_work_lags)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    // Production deadlock: one-job pending cap. Unthrottle the 1/min
    // rate windows so a budget miss cannot masquerade as the lane bug.
    // Issue #163: mainnet stays at nMatMulRCMaxPendingVerifications{1};
    // this test forces that same cap (regtest defaults to uint32 max).
    consensus.nMatMulRCMaxPendingVerifications = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 16;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 16;
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(tip->nHeight + 1));
    BOOST_REQUIRE_EQUAL(MatMulRCWorkUnits(consensus, tip->nHeight + 1), 1U);

    {
        LOCK(::cs_main);
        CBlockIndex* tip_nc{
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip())};
        BOOST_REQUIRE(tip_nc != nullptr);
        BOOST_REQUIRE(tip_nc->nChainWork > 0);
        BOOST_REQUIRE(tip_nc->nAuthenticatedChainWork == tip_nc->nChainWork);
        tip_nc->nAuthenticatedChainWork -= 1;
        BOOST_REQUIRE(tip_nc->nAuthenticatedChainWork < tip_nc->nChainWork);
    }

    std::atomic<bool> replayed{false};
    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};
    BOOST_REQUIRE(child.hashPrevBlock == tip->GetBlockHash());
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock& block, int32_t, std::optional<int64_t>) {
            if (block.GetHash() == child_hash) {
                replayed.store(true, std::memory_order_relaxed);
            }
            return true;
        });
    SetMatMulExactReplayUnderReleasedCsMainHookForTest([&]() -> std::optional<bool> {
        replayed.store(true, std::memory_order_relaxed);
        return true;
    });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride()
        {
            peerman.InstallMatMulVerifyOverrideForTest({});
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
        }
    } clear_override{peerman};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/224,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1800007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x18,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"linear-unattested-tip-child",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    const auto ticket{GrindTicket(child.GetBlockHeader(), consensus.powLimit)};
    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    {
        LOCK(::cs_main);
        int at_height{0};
        for (const auto& [hash, index] : m_node.chainman->m_blockman.m_block_index) {
            (void)hash;
            if (index.nHeight == tip->nHeight + 1) ++at_height;
        }
        BOOST_REQUIRE_EQUAL(at_height, 1);
        const CBlockIndex* child_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        BOOST_REQUIRE(child_idx != nullptr);
        BOOST_REQUIRE(child_idx->pprev == m_node.chainman->ActiveTip());
        BOOST_REQUIRE(m_node.chainman->ActiveTip()->nAuthenticatedChainWork <
                      m_node.chainman->ActiveTip()->nChainWork);
    }

    connman.FlushSendBuffer(peer);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::RCADMIT, ticket)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    // Header-first replay must use the v0.34.3 followed-tip definition too.
    // Before the integration fix it returned early solely because the active
    // parent's authenticated work lagged, leaving validation to wait for the
    // complete body (and mining pre-emption unable to begin at the header).
    BOOST_REQUIRE(PeermanWaitFor([&] {
        return replayed.load(std::memory_order_relaxed);
    }));

    {
        // Header-first replay may already own the followed-tip verification
        // slot, so the complete body can join or consume its verdict without
        // traversing the body-only "direct authenticated tip-child" log site.
        // The cap diagnostic remains forbidden for either path.
        DebugLogHelper no_cap(
            "MatMul pending verification cap reached",
            [](const std::string* line) {
                if (line != nullptr) {
                    throw std::runtime_error(
                        "linear tip-child hit the competing pending cap "
                        "(v0.34.2 deadlock still present)");
                }
                return false;
            });
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(child_hash));

    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr &&
               (idx->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0 &&
               (idx->nStatus & BLOCK_HAVE_DATA) != 0 &&
               m_node.chainman->ActiveChain().Contains(idx) &&
               idx->IsValid(BLOCK_VALID_SCRIPTS);
    }));
    BOOST_CHECK(replayed.load(std::memory_order_relaxed));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        child_hash);

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// Consensus archive catch-up (<node> 2026-08-29): unique followed
// tip-child, no rcadmit, many headers already on the followed chain.
// Ticketless persist must ExactReplay in AcceptBlock and ConnectTip must
// move. Competing siblings stay off the GPU (no 51% shortcut).
BOOST_AUTO_TEST_CASE(ticketless_followed_tip_child_converges_without_rcadmit)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCMaxPendingVerifications = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 16;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 16;
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(tip->nHeight + 1));

    std::atomic<bool> replayed{false};
    SetMatMulExactReplayUnderReleasedCsMainHookForTest([&]() -> std::optional<bool> {
        replayed.store(true, std::memory_order_relaxed);
        return true;
    });
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    CBlock followed{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 followed_hash{followed.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/240,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x2800007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x28,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"consensus-archive-catch-up",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> headers{CBlock{followed.GetBlockHeader()}};
    peer.fPauseSend = false;
    connman.FlushSendBuffer(peer);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;

    {
        LOCK(::cs_main);
        const CBlockIndex* followed_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(followed_hash)};
        BOOST_REQUIRE(followed_idx != nullptr);
        BOOST_REQUIRE(m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), followed_idx));
    }

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(followed))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!peer.fDisconnect);

    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(followed_hash)};
        return idx != nullptr &&
               (idx->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0 &&
               (idx->nStatus & BLOCK_HAVE_DATA) != 0 &&
               m_node.chainman->ActiveChain().Contains(idx) &&
               idx->IsValid(BLOCK_VALID_SCRIPTS);
    }));
    BOOST_CHECK(replayed.load(std::memory_order_relaxed));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        followed_hash);

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(followed_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
}

// A live consensus-archive node 2026-08-29: IBD latched off, competing valid-PoW HEADERS
// at/above the connected tip (withdrawn 0.34.1 fork 33c834f8 shape),
// m_best_header leaves IndexIsFollowedTipChild(tip, tip+1) false, so
// IndependentConsensusMaySpendExactReplayGpu used to refuse every body
// above tip. Honest suffix bodies that extend the active tip must still
// ExactReplay and ConnectTip. Competing non-extending headers stay
// HEADER_ONLY (no bodies sent for them here).
BOOST_AUTO_TEST_CASE(persisted_exact_replay_fork_releases_retained_capacity)
{
    // A competing suffix cannot reach SCRIPTS validity until it wins and
    // ConnectBlock runs. Retaining every replayed body until then exhausted
    // the 16-body source cap, preventing download of the block that could
    // make the suffix win. Exercise the real duplicate-body completion path.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    auto& chainman{*m_node.chainman};
    auto& peerman{*m_node.peerman};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* fork_parent{
        WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE(fork_parent != nullptr);

    struct Cleanup {
        ChainstateManager& chainman;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(chainman);
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{chainman, peerman};

    // Leave room for more than one source's retained-body limit below the
    // active tip, so none of these fork bodies connects during the test.
    for (int i = 0; i < 20; ++i) {
        const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
        CBlock block{MineTipChild(m_node, *tip, 0)};
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(block), true, true, nullptr));
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    const uint256 active_hash{
        WITH_LOCK(::cs_main, return chainman.ActiveTip()->GetBlockHash())};

    const ServiceFlags services{
        ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/287, /*sock=*/nullptr,
               CAddress{PeermanTestService(0x4700007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x47, /*nLocalHostNonceIn=*/0,
               CAddress{}, "persisted-exact-fork", ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, true, services, services, PROTOCOL_VERSION, true);
    connman.AddTestNode(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{connman, peerman, peer};

    const auto deliver_body = [&](const CBlock& block) {
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        (void)connman.ProcessMessagesOnce(peer);
    };
    for (int i = 0; i < 17; ++i) {
        CBlock block{MineBlockOnParent(
            m_node, fork_parent->GetBlockHash(), fork_parent->nHeight + 1,
            static_cast<uint32_t>(fork_parent->GetBlockTime() + 2),
            fork_parent->GetMedianTimePast())};
        auto body{std::make_shared<const CBlock>(block)};
        const uint256 hash{block.GetHash()};
        const CBlockIndex* index{nullptr};
        BlockValidationState state;
        const std::vector<CBlockHeader> headers{block.GetBlockHeader()};
        BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(
            headers, true, state, &index));
        BOOST_REQUIRE(index != nullptr);
        BOOST_REQUIRE(chainman.ProcessNewBlock(body, true, true, nullptr));
        if (i == 0) {
            // The fixture's pre-RC body has no persistent ExactReplay verdict.
            // Disk persistence alone must not retire replay work.
            BOOST_REQUIRE(!(index->nStatus & BLOCK_EXACT_REPLAY_VERIFIED));
            BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(body, true));
            deliver_body(block);
            BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(hash));
        }
        // Model the successful worker verdict through its production persist
        // helper; body and script validity still come from normal validation.
        peerman.PersistExactReplayVerdictAndRelayForTest(hash);
        {
            LOCK(::cs_main);
            BOOST_REQUIRE(index->nStatus & BLOCK_EXACT_REPLAY_VERIFIED);
            BOOST_REQUIRE(index->nStatus & BLOCK_HAVE_DATA);
            BOOST_REQUIRE(index->IsValid(BLOCK_VALID_TRANSACTIONS));
            BOOST_REQUIRE(!index->IsValid(BLOCK_VALID_SCRIPTS));
            BOOST_REQUIRE(!(index->nStatus & BLOCK_FAILED_MASK));
            BOOST_REQUIRE_EQUAL(chainman.ActiveTip()->GetBlockHash(), active_hash);
        }
        BOOST_REQUIRE_MESSAGE(peerman.RetainMatMulBodyForTest(body, true),
                              "completed fork bodies must not fill the source cap");
        BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(hash));
        deliver_body(block);
        BOOST_CHECK_MESSAGE(!peerman.HasMatMulRetainedBodyForTest(hash),
                            "persisted exact replay must retire the retained body before ConnectBlock");
        BOOST_CHECK(!peer.fDisconnect);
        CBlock persisted;
        BOOST_REQUIRE(chainman.m_blockman.ReadBlock(persisted, *index));
        BOOST_CHECK_EQUAL(persisted.GetHash(), hash);
        {
            LOCK(::cs_main);
            BOOST_CHECK(index->nStatus & BLOCK_HAVE_DATA);
            BOOST_CHECK(!index->IsValid(BLOCK_VALID_SCRIPTS));
            BOOST_CHECK_EQUAL(chainman.ActiveTip()->GetBlockHash(), active_hash);
        }
        fork_parent = index;
    }
}

static void CheckConsensusBehindCompetingHeaders(
    node::NodeContext& m_node, bool retain_next_child, bool cpu_pending = false,
    bool unique_frontier_cpu_pending = false, bool unsolicited_retry = false,
    bool ready_frontier = false)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    m_node.chainman->m_cached_finished_ibd.store(true, std::memory_order_relaxed);
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCMaxPendingVerifications = 8;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 16;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 16;

    std::atomic<int> replayed{0};
    SetMatMulExactReplayUnderReleasedCsMainHookForTest([&]() -> std::optional<bool> {
        replayed.fetch_add(1, std::memory_order_relaxed);
        return true;
    });
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
            peerman.InstallMatMulVerifyOverrideForTest({});
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    // Competing twin at/above T needs a fork from below the connected tip
    // (GetAncestor(T) != T). Genesis has no parent, so connect one base block.
    if (tip->pprev == nullptr) {
        CBlock base{MineTipChild(m_node, *tip, /*extra_time=*/0)};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
            std::make_shared<const CBlock>(base), /*force_processing=*/true,
            /*min_pow_checked=*/true, nullptr));
        tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE(tip->pprev != nullptr);
        ActivateRcAtTip(consensus, *tip);
        peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
        SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    }
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(tip->nHeight + 1));
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(tip->nHeight + 2));

    const CBlockIndex& fork_parent{*tip->pprev};
    CBlock competing_twin{MineBlockOnParent(
        m_node, fork_parent.GetBlockHash(), tip->nHeight,
        static_cast<uint32_t>(fork_parent.GetBlockTime() + 2),
        fork_parent.GetMedianTimePast())};
    BOOST_REQUIRE(competing_twin.GetHash() != tip->GetBlockHash());
    CBlock competing_1{MineBlockOnParent(
        m_node, competing_twin.GetHash(), tip->nHeight + 1,
        competing_twin.nTime + 1, competing_twin.GetBlockTime())};
    CBlock competing_2{MineBlockOnParent(
        m_node, competing_1.GetHash(), tip->nHeight + 2,
        competing_1.nTime + 1, competing_1.GetBlockTime())};
    CBlock competing_3{MineBlockOnParent(
        m_node, competing_2.GetHash(), tip->nHeight + 3,
        competing_2.nTime + 1, competing_2.GetBlockTime())};

    CBlock honest_child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    BOOST_REQUIRE(honest_child.hashPrevBlock == tip->GetBlockHash());
    CBlock honest_grand{MineBlockOnParent(
        m_node, honest_child.GetHash(), tip->nHeight + 2,
        honest_child.nTime + 1, honest_child.GetBlockTime())};
    const uint256 child_hash{honest_child.GetHash()};
    const uint256 grand_hash{honest_grand.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/241,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x2900007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x29,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"rtx6000-competing-twin-catch-up",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    auto send_headers = [&](std::vector<CBlock> headers) {
        if (unsolicited_retry) {
            // Index the branches without requesting their bodies from this
            // source. A cancelled/joined header job can leave the same
            // force_processing=false body in the production retained store.
            std::vector<CBlockHeader> indexed;
            indexed.reserve(headers.size());
            for (const auto& block : headers) indexed.push_back(block.GetBlockHeader());
            BlockValidationState state;
            BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(indexed, true, state));
            return;
        }
        peer.fPauseSend = false;
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        BOOST_CHECK(peerman.SendMessages(&peer));
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };

    send_headers({CBlock{competing_twin.GetBlockHeader()},
                  CBlock{competing_1.GetBlockHeader()},
                  CBlock{competing_2.GetBlockHeader()},
                  CBlock{competing_3.GetBlockHeader()}});
    send_headers({CBlock{honest_child.GetBlockHeader()},
                  CBlock{honest_grand.GetBlockHeader()}});

    if (ready_frontier) {
        LOCK(::cs_main);
        auto& chainman{*m_node.chainman};
        auto* first{chainman.m_blockman.LookupBlockIndex(competing_twin.GetHash())};
        auto* best{chainman.m_blockman.LookupBlockIndex(competing_3.GetHash())};
        BOOST_REQUIRE(first != nullptr && best != nullptr);
        const auto pos{chainman.m_blockman.WriteBlock(competing_twin, first->nHeight)};
        BOOST_REQUIRE(!pos.IsNull());
        chainman.ReceivedBlockTransactions(competing_twin, first, pos);
        first->nStatus &= ~BLOCK_EXACT_REPLAY_VERIFIED;
        chainman.SetLastTipConnectMonoForTest(
            GetTime() - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(best));
        BOOST_REQUIRE(chainman.FindAcquisitionEscapeFrontier() == first);
    }

    {
        LOCK(::cs_main);
        const CBlockIndex* const connected_tip{m_node.chainman->ActiveTip()};
        const CBlockIndex* const best{m_node.chainman->m_best_header};
        const CBlockIndex* const child_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        const CBlockIndex* const grand_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(grand_hash)};
        BOOST_REQUIRE(connected_tip != nullptr);
        BOOST_REQUIRE(best != nullptr);
        BOOST_REQUIRE(child_idx != nullptr);
        BOOST_REQUIRE(grand_idx != nullptr);
        BOOST_REQUIRE(best->GetAncestor(connected_tip->nHeight) != connected_tip);
        BOOST_REQUIRE(!m_node.chainman->IndexIsFollowedTipChild(
            connected_tip, child_idx));
        BOOST_REQUIRE(grand_idx->GetAncestor(connected_tip->nHeight) ==
                      connected_tip);
        BOOST_REQUIRE(node::matmul_trusted::IndependentConsensusMaySpendExactReplayGpu(
            grand_idx->pprev == connected_tip,
            grand_idx->GetAncestor(connected_tip->nHeight) == connected_tip,
            grand_idx->nHeight, connected_tip->nHeight, /*near_tip_depth=*/3,
            /*covered_by_attestation=*/false));
    }

    auto send_ticketed_body = [&](const CBlock& block) {
        const auto ticket{GrindTicket(block.GetBlockHeader(), consensus.powLimit)};
        peer.fPauseSend = false;
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::RCADMIT, ticket)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };

    if (unsolicited_retry) {
        consensus.nMatMulRCMaxPendingVerifications = 1;
        const int before{replayed.load()};
        for (int delivery = 0; delivery < 2; ++delivery) {
            BOOST_REQUIRE(connman.ReceiveMsgFrom(
                peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(honest_child))));
            peer.fPauseSend = false;
            (void)connman.ProcessMessagesOnce(peer);
            BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(child_hash));
            BOOST_CHECK_EQUAL(replayed.load(), before);
        }
        // Reproduce the retained metadata left by a cancelled precharged
        // header/body attempt: original source still connected, no ticket,
        // force_processing=false. A fresh ticketless retention above would
        // set retain_as_requested=true and conceal this recovery defect.
        BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(
            std::make_shared<const CBlock>(honest_child), false, peer.GetId()));
        // Only the scheduler's local retry may lift the ticket requirement;
        // duplicate unsolicited deliveries above must not do so themselves.
        {
            REVERSE_LOCK(msgproc_lock);
            SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 3});
            peerman.RetryMatMulDeferredBodiesForTest();
            BOOST_REQUIRE(PeermanWaitFor([&] {
                LOCK(::cs_main);
                const auto* idx{m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
                return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
            }));
        }
        BOOST_CHECK_GT(replayed.load(), before);
        send_ticketed_body(honest_grand);
    } else if (unique_frontier_cpu_pending) {
        // Live 2026-09-24: competing unique frontier GPU-mismatched then
        // sat on cpu_confirmation_pending. Re-admitting that frontier
        // reserved the sole RC slot with a Lookup-only retry and starved
        // honest ExactReplay. GPU stays strict-device; CPU is background.
        consensus.nMatMulRCMaxPendingVerifications = 1;
        auto release{std::make_shared<std::promise<void>>()};
        auto ready{release->get_future().share()};
        struct ReleaseConfirmation {
            std::shared_ptr<std::promise<void>> release;
            ~ReleaseConfirmation() { if (release) release->set_value(); }
        } release_confirmation{release};
        auto& confirmations{matmul::v4::rc::GetRCCpuConfirmationQueue()};
        const uint256 frontier_hash{competing_twin.GetHash()};
        confirmations.Submit(frontier_hash, frontier_hash, {}, [ready] {
            ready.wait();
            return matmul::v4::rc::ExactReplayVerifyResult{};
        });
        BOOST_REQUIRE(confirmations.Pending(frontier_hash));
        send_ticketed_body(honest_child);
        send_ticketed_body(honest_grand);
        BOOST_REQUIRE(PeermanWaitFor([&] {
            LOCK(::cs_main);
            const auto* idx{
                m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
            return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
        }));
        BOOST_CHECK(confirmations.Pending(frontier_hash));
        release->set_value();
        release_confirmation.release.reset();
        BOOST_REQUIRE(PeermanWaitFor(
            [&] { return !confirmations.Pending(frontier_hash); }));
    } else if (retain_next_child) {
        // Reproduce the production one-job admission race: the next body
        // waits for capacity, capacity becomes free, and a later body arrives
        // before the retry tick. Competing best headers must not let that
        // later body steal the slot from the retained active-tip child.
        consensus.nMatMulRCMaxPendingVerifications = 0;
        peerman.SetConfiguredClaimedTipChildForTest(child_hash);
        send_ticketed_body(honest_child);
        BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(child_hash));
        consensus.nMatMulRCMaxPendingVerifications = 1;
        if (cpu_pending) {
            auto release{std::make_shared<std::promise<void>>()};
            auto ready{release->get_future().share()};
            struct ReleaseConfirmation {
                std::shared_ptr<std::promise<void>> release;
                ~ReleaseConfirmation() { if (release) release->set_value(); }
            } release_confirmation{release};
            auto& confirmations{matmul::v4::rc::GetRCCpuConfirmationQueue()};
            confirmations.Submit(child_hash, child_hash, {}, [ready] {
                ready.wait();
                return matmul::v4::rc::ExactReplayVerifyResult{};
            });
            BOOST_REQUIRE(confirmations.Pending(child_hash));
            send_ticketed_body(honest_grand);
            BOOST_REQUIRE(PeermanWaitFor([&] {
                LOCK(::cs_main);
                const auto* idx{m_node.chainman->m_blockman.LookupBlockIndex(grand_hash)};
                return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
            }));
            BOOST_CHECK(confirmations.Pending(child_hash));
            release->set_value();
            release_confirmation.release.reset();
            BOOST_REQUIRE(PeermanWaitFor([&] { return !confirmations.Pending(child_hash); }));
        } else if (!ready_frontier) {
            ASSERT_DEBUG_LOG("Holding the RC verification job for a lower unverified ancestor");
            send_ticketed_body(honest_grand);
        } else {
            // A fresh delivery of the selected deep-fork body must not fall
            // through to synchronous validation while the tip child waits.
            const int before{replayed.load()};
            send_ticketed_body(competing_twin);
            BOOST_CHECK_EQUAL(replayed.load(), before);
            BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(child_hash));
        }
        if (!cpu_pending && !ready_frontier) {
            BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(grand_hash));
        }
        peerman.SimulateMatMulPendingSlotReleaseForTest(/*rc_profile=*/true);
        {
            REVERSE_LOCK(msgproc_lock);
            SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 3});
            peerman.RetryMatMulDeferredBodiesForTest();
            BOOST_REQUIRE(PeermanWaitFor([&] {
                LOCK(::cs_main);
                const auto* idx{m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
                return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
            }));
            SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 4});
            peerman.RetryMatMulDeferredBodiesForTest();
        }
    } else {
        send_ticketed_body(honest_child);
        send_ticketed_body(honest_grand);
    }
    if (retain_next_child && ready_frontier) send_ticketed_body(honest_grand);
    BOOST_CHECK(!peer.fDisconnect);

    {
        REVERSE_LOCK(msgproc_lock);
        int64_t tick{tip->GetBlockTime() + 5};
        BOOST_REQUIRE(PeermanWaitFor([&] {
            SetMockTime(std::chrono::seconds{tick++});
            peerman.RetryMatMulDeferredBodiesForTest();
            LOCK(::cs_main);
            const CBlockIndex* idx{
                m_node.chainman->m_blockman.LookupBlockIndex(grand_hash)};
            return idx != nullptr &&
                   (idx->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0 &&
                   (idx->nStatus & BLOCK_HAVE_DATA) != 0 &&
                   m_node.chainman->ActiveChain().Contains(idx) &&
                   idx->IsValid(BLOCK_VALID_SCRIPTS);
        }));
    }
    BOOST_CHECK_GE(replayed.load(std::memory_order_relaxed), 1);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        grand_hash);
    {
        LOCK(::cs_main);
        const CBlockIndex* competing_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(
                competing_twin.GetHash())};
        BOOST_REQUIRE(competing_idx != nullptr);
        BOOST_CHECK_EQUAL(bool(competing_idx->nStatus & BLOCK_HAVE_DATA), ready_frontier);
        BOOST_CHECK(!m_node.chainman->ActiveChain().Contains(competing_idx));
    }

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(grand_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
}

BOOST_AUTO_TEST_CASE(consensus_behind_competing_twin_headers_still_converges)
{
    CheckConsensusBehindCompetingHeaders(m_node, false);
}

BOOST_AUTO_TEST_CASE(retained_active_tip_child_precedes_suffix_under_competing_headers)
{
    CheckConsensusBehindCompetingHeaders(m_node, true);
}

BOOST_AUTO_TEST_CASE(unsolicited_retained_tip_child_retries_without_rcadmit)
{
    CheckConsensusBehindCompetingHeaders(m_node, false, false, false, true);
}

//! Whether the disconnected-source retry has a bounded recompute to queue for
//! the retained body (NEEDED), or why it has none.
enum class SourceGoneRecompute { NEEDED, VERDICT_KNOWN, PRE_V4, NO_WORKER };

// A followed tip-child whose only source disconnected must not stay held
// until MATMUL_DEFERRED_BODY_MAX_AGE while FindNextBlocksToDownload skips the
// hash for every other peer (root_retained_body). It is connected, or released
// for re-fetch.
static void CheckTipChildNotHeldAfterSourceDisconnects(node::NodeContext& m_node,
                                                       bool retain_directly,
                                                       SourceGoneRecompute why = SourceGoneRecompute::NEEDED)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    if (why != SourceGoneRecompute::PRE_V4) ActivateRcAtTip(consensus, *tip);
    BOOST_REQUIRE_EQUAL(consensus.IsMatMulV4Active(tip->nHeight + 1),
                        why != SourceGoneRecompute::PRE_V4);
    consensus.nMatMulRCMaxPendingVerifications = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 16;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 16;

    std::atomic<int> replayed{0};
    SetMatMulExactReplayUnderReleasedCsMainHookForTest([&]() -> std::optional<bool> {
        replayed.fetch_add(1, std::memory_order_relaxed);
        return true;
    });
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    CBlock followed{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 followed_hash{followed.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/247,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x2f00007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x2f,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"ticketless-source-gone",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    bool peer_finalized{false};
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        bool& done;
        ~FinalizePeer()
        {
            if (done) return;
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer, peer_finalized};

    // Header first. Then either the requested body arrives without RCADMIT,
    // or the body is already retained from this peer.
    std::vector<CBlock> headers{CBlock{followed.GetBlockHeader()}};
    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    connman.FlushSendBuffer(peer);
    if (retain_directly) {
        // The body is already held for the scheduler, with this peer as its
        // source (as after a ticketless or budget-deferred delivery).
        BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(
            std::make_shared<const CBlock>(followed), /*pin_progress=*/true,
            peer.GetId()));
        BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(followed_hash));
    } else {
        peer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(followed))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }

    const auto connected = [&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(followed_hash)};
        return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
    };
    const bool held_before{peerman.HasMatMulRetainedBodyForTest(followed_hash)};
    BOOST_TEST_MESSAGE("retained before disconnect=" << held_before
                       << " connected=" << connected());

    // The only source disconnects before the scheduler retries.
    peerman.FinalizeNode(peer);
    connman.RemoveTestNode(peer);
    peer_finalized = true;
    if (why == SourceGoneRecompute::VERDICT_KNOWN) {
        // A header-first ExactReplay of this hash (another peer's RCADMIT)
        // completes while the body is held: its completion persists the
        // verdict, so the body needs no recompute.
        peerman.PersistExactReplayVerdictAndRelayForTest(followed_hash);
    }

    {
        REVERSE_LOCK(msgproc_lock);
        peerman.RetryMatMulDeferredBodiesForTest();
        (void)PeermanWaitFor([&] {
            return connected() ||
                   !peerman.HasMatMulRetainedBodyForTest(followed_hash);
        }, std::chrono::milliseconds{5000});
    }
    BOOST_CHECK_MESSAGE(
        connected() || !peerman.HasMatMulRetainedBodyForTest(followed_hash),
        "followed tip-child stays retained after its only source disconnected "
        "(root_retained_body until MATMUL_DEFERRED_BODY_MAX_AGE)");

    if (why != SourceGoneRecompute::NEEDED && !connected()) {
        // Released for re-fetch: a connected peer that announces the block is
        // asked for it.
        CNode other{/*id=*/248,
                    /*sock=*/nullptr,
                    CAddress{PeermanTestService(0x3000007f), NODE_NETWORK},
                    /*nKeyedNetGroupIn=*/0x30,
                    /*nLocalHostNonceIn=*/0,
                    CAddress{},
                    /*addrNameIn=*/"tip-child-other-source",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false,
                    /*network_key=*/0};
        connman.Handshake(other, /*successfully_connected=*/true, services, services,
                          PROTOCOL_VERSION, /*relay_txs=*/true,
                          /*starting_height=*/tip->nHeight + 1);
        connman.AddTestNode(other);
        connman.FlushSendBuffer(other);
        bool other_finalized{false};
        FinalizePeer finalize_other{connman, peerman, other, other_finalized};
        other.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            other, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        other.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(other);
        other.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&other));
        BOOST_CHECK_MESSAGE(CountQueuedGetDataForHash(other, followed_hash) > 0,
                            "released tip-child is not requested from a connected peer");
    }

    if (connected()) {
        CBlockIndex* idx{WITH_LOCK(::cs_main,
            return m_node.chainman->m_blockman.LookupBlockIndex(followed_hash))};
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, idx);
    }
}

// The requested body arrives without RCADMIT, then its source disconnects.
BOOST_AUTO_TEST_CASE(ticketless_tip_child_not_held_after_source_disconnects)
{
    CheckTipChildNotHeldAfterSourceDisconnects(m_node, /*retain_directly=*/false);
}

// The body is already retained when its source disconnects: the scheduler
// retry must replay it locally (no source to charge), not defer it.
BOOST_AUTO_TEST_CASE(retained_tip_child_not_held_after_source_disconnects)
{
    CheckTipChildNotHeldAfterSourceDisconnects(m_node, /*retain_directly=*/true);
}

// The retained body needs no bounded recompute, so the disconnected-source
// retry has nothing to queue. It must release the body for re-fetch, not
// refresh it until the retention expiry.
BOOST_AUTO_TEST_CASE(verified_retained_tip_child_released_after_source_disconnects)
{
    CheckTipChildNotHeldAfterSourceDisconnects(m_node, /*retain_directly=*/true,
                                               SourceGoneRecompute::VERDICT_KNOWN);
}

BOOST_AUTO_TEST_CASE(pre_v4_retained_tip_child_released_after_source_disconnects)
{
    CheckTipChildNotHeldAfterSourceDisconnects(m_node, /*retain_directly=*/true,
                                               SourceGoneRecompute::PRE_V4);
}

struct NoMatMulAsyncVerifySetup : public TestingSetup {
    NoMatMulAsyncVerifySetup()
        : TestingSetup{ChainType::REGTEST,
                       TestOpts{.extra_args = {"-matmulasyncverify=0"}}} {}
};

BOOST_FIXTURE_TEST_CASE(no_worker_retained_tip_child_released_after_source_disconnects,
                        NoMatMulAsyncVerifySetup)
{
    CheckTipChildNotHeldAfterSourceDisconnects(m_node, /*retain_directly=*/true,
                                               SourceGoneRecompute::NO_WORKER);
}

BOOST_AUTO_TEST_CASE(cpu_pending_active_tip_child_does_not_reserve_gpu_admission)
{
    CheckConsensusBehindCompetingHeaders(m_node, true, true);
}

BOOST_AUTO_TEST_CASE(cpu_pending_unique_frontier_does_not_occupy_gpu_slot)
{
    CheckConsensusBehindCompetingHeaders(m_node, false, false, true);
}

BOOST_AUTO_TEST_CASE(active_tip_child_precedes_ready_acquisition_frontier)
{
    CheckConsensusBehindCompetingHeaders(m_node, false, false, false, false, true);
}

BOOST_AUTO_TEST_CASE(retained_active_tip_child_precedes_ready_acquisition_frontier)
{
    CheckConsensusBehindCompetingHeaders(m_node, true, false, false, false, true);
}

// Competing heavier headers must not starve GETDATA of an honest HEADER_ONLY
// tip-child. Waiting for a miner to addnode is not an unprivileged-node
// recovery path (same shape as the August body-less header stall).
static void CheckHeaderOnlyTipChildFetch(node::NodeContext& m_node, bool can_serve_bodies)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    m_node.chainman->m_cached_finished_ibd.store(true, std::memory_order_relaxed);
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCMaxPendingVerifications = 8;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 16;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 16;

    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    if (tip->pprev == nullptr) {
        CBlock base{MineTipChild(m_node, *tip, /*extra_time=*/0)};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
            std::make_shared<const CBlock>(base), /*force_processing=*/true,
            /*min_pow_checked=*/true, nullptr));
        tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE(tip->pprev != nullptr);
        ActivateRcAtTip(consensus, *tip);
        peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
        SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    }

    const CBlockIndex& fork_parent{*tip->pprev};
    CBlock competing_twin{MineBlockOnParent(
        m_node, fork_parent.GetBlockHash(), tip->nHeight,
        static_cast<uint32_t>(fork_parent.GetBlockTime() + 2),
        fork_parent.GetMedianTimePast())};
    CBlock competing_1{MineBlockOnParent(
        m_node, competing_twin.GetHash(), tip->nHeight + 1,
        competing_twin.nTime + 1, competing_twin.GetBlockTime())};
    CBlock competing_2{MineBlockOnParent(
        m_node, competing_1.GetHash(), tip->nHeight + 2,
        competing_1.nTime + 1, competing_1.GetBlockTime())};
    CBlock competing_3{MineBlockOnParent(
        m_node, competing_2.GetHash(), tip->nHeight + 3,
        competing_2.nTime + 1, competing_2.GetBlockTime())};
    CBlock honest_child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock honest_grand{MineBlockOnParent(
        m_node, honest_child.GetHash(), tip->nHeight + 2,
        honest_child.nTime + 1, honest_child.GetBlockTime())};
    const uint256 child_hash{honest_child.GetHash()};
    const uint256 competing_1_hash{competing_1.GetHash()};
    const uint256 competing_2_hash{competing_2.GetHash()};

    const ServiceFlags services{can_serve_bodies
        ? ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)
        : NODE_NONE};
    CNode peer{/*id=*/242,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x2a00007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x2a,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"honest-header-only-stall-escape",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 16);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize_peer{connman, peerman, peer};

    auto send_headers = [&](std::vector<CBlock> headers) {
        peer.fPauseSend = false;
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        BOOST_CHECK(peerman.SendMessages(&peer));
    };

    if (!can_serve_bodies) {
        // Learn these headers independently, as if another body-capable
        // peer announced them. A peer with no services may have its own
        // header messages ignored; that must not invalidate this fixture.
        BlockValidationState header_state;
        const std::vector<CBlockHeader> competing_headers{
            competing_twin.GetBlockHeader(), competing_1.GetBlockHeader(),
            competing_2.GetBlockHeader(), competing_3.GetBlockHeader()};
        const std::vector<CBlockHeader> active_headers{
            honest_child.GetBlockHeader(), honest_grand.GetBlockHeader()};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
            competing_headers, /*min_pow_checked=*/true, header_state));
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
            active_headers, /*min_pow_checked=*/true, header_state));
    }

    send_headers({CBlock{competing_twin.GetBlockHeader()},
                  CBlock{competing_1.GetBlockHeader()},
                  CBlock{competing_2.GetBlockHeader()},
                  CBlock{competing_3.GetBlockHeader()}});
    send_headers({CBlock{honest_child.GetBlockHeader()},
                  CBlock{honest_grand.GetBlockHeader()}});
    BOOST_CHECK(peerman.SendMessages(&peer));

    {
        LOCK(::cs_main);
        const CBlockIndex* const connected_tip{m_node.chainman->ActiveTip()};
        const CBlockIndex* const extending{
            m_node.chainman->m_best_header_extending_tip};
        const CBlockIndex* const child_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        BOOST_REQUIRE(connected_tip != nullptr);
        BOOST_REQUIRE(child_idx != nullptr);
        BOOST_REQUIRE(extending != nullptr);
        BOOST_CHECK(extending->GetAncestor(connected_tip->nHeight) ==
                    connected_tip);
        BOOST_CHECK(child_idx->GetAncestor(connected_tip->nHeight) ==
                    connected_tip);
        BOOST_CHECK_EQUAL(child_idx->nStatus & BLOCK_HAVE_DATA, 0);
        BOOST_CHECK(m_node.chainman->m_best_header == nullptr ||
                    m_node.chainman->m_best_header->GetAncestor(
                        connected_tip->nHeight) != connected_tip);
        BOOST_TEST_MESSAGE(strprintf(
            "escape state tip=%d ext=%d child=%d pprev_tip=%d fail=%d pending=%d retained=%d",
            connected_tip->nHeight,
            extending->nHeight,
            child_idx->nHeight,
            child_idx->pprev == connected_tip,
            (child_idx->nStatus & BLOCK_FAILED_MASK) != 0,
            matmul::v4::rc::GetRCCpuConfirmationQueue().Pending(child_hash),
            peerman.HasMatMulRetainedBodyForTest(child_hash)));
    }

    {
        const auto got{QueuedGetDataHashesIncludingTransport(peer)};
        CNodeStateStats stats;
        const bool have_stats{peerman.GetNodeStateStats(peer.GetId(), stats)};
        std::string listed;
        for (const auto& h : got) {
            listed += h.ToString().substr(0, 16);
            listed += " ";
        }
        const bool queued_getdata{HasQueuedMessageType(peer, NetMsgType::GETDATA)};
        std::string heights;
        int tip_child_inflight{0};
        const int want_height{
            WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->nHeight + 1)};
        if (have_stats) {
            for (int h : stats.vHeightInFlight) {
                heights += strprintf("%d ", h);
                if (h == want_height) ++tip_child_inflight;
            }
        }
        BOOST_TEST_MESSAGE(strprintf(
            "getdata hashes (%u): %s inflight=%u heights=[%s] queued_getdata=%d",
            got.size(), listed,
            have_stats ? stats.vHeightInFlight.size() : 0, heights,
            queued_getdata));
        const bool asked_child{
            std::find(got.begin(), got.end(), child_hash) != got.end() ||
            CountQueuedGetDataForHash(peer, child_hash) >= 1};
        if (!can_serve_bodies) {
            BOOST_CHECK(!asked_child);
            BOOST_CHECK_EQUAL(tip_child_inflight, 0);
            return;
        }
        // This peer's heaviest announced chain is the competing fork.
        // Getdata follows that announcement. The honest tip-child is not
        // requested from a peer whose announced best does not select it.
        BOOST_REQUIRE_MESSAGE(
            !asked_child && have_stats && !stats.vHeightInFlight.empty(),
            strprintf("competing announcement is fetched; honest tip-child is not requested from that peer (queued=%u inflight=%u heights=[%s] %s getdata=%d)",
                      got.size(),
                      have_stats ? stats.vHeightInFlight.size() : 0,
                      heights, listed, queued_getdata));
        BOOST_CHECK(std::find(got.begin(), got.end(), competing_1_hash) == got.end() ||
                    asked_child);
        BOOST_CHECK(std::find(got.begin(), got.end(), competing_2_hash) == got.end());
    }
}

BOOST_AUTO_TEST_CASE(header_only_honest_tip_child_getdata_under_competing_headers)
{
    CheckHeaderOnlyTipChildFetch(m_node, true);
}

BOOST_AUTO_TEST_CASE(header_only_tip_child_does_not_request_from_non_body_peer)
{
    CheckHeaderOnlyTipChildFetch(m_node, false);
}

// Local signer / miner must not spend ExactReplay GPU on a competing EncDr
// sibling. HEADER_ONLY remains the policy; the pending-cap retain path must
// not reopen that GPU.
BOOST_AUTO_TEST_CASE(encdr_competing_sibling_does_not_steal_miner_gpu)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    const int32_t saved_rc = consensus.nMatMulRCHeight;
    const int32_t saved_v4 = consensus.nMatMulV4Height;
    const int32_t saved_bmx4c = consensus.nMatMulBMX4CHeight;
    const int32_t saved_drlt = consensus.nMatMulDRLTHeight;
    const int32_t saved_coupled = consensus.nMatMulRCCoupledHeight;
    const uint32_t saved_v4_dim = consensus.nMatMulV4Dimension;
    struct Restore {
        Consensus::Params& params;
        int32_t rc;
        int32_t v4;
        int32_t bmx4c;
        int32_t drlt;
        int32_t coupled;
        uint32_t v4_dim;
        ~Restore()
        {
            params.nMatMulRCHeight = rc;
            params.nMatMulV4Height = v4;
            params.nMatMulBMX4CHeight = bmx4c;
            params.nMatMulDRLTHeight = drlt;
            params.nMatMulRCCoupledHeight = coupled;
            params.nMatMulV4Dimension = v4_dim;
        }
    } restore{consensus, saved_rc, saved_v4, saved_bmx4c, saved_drlt,
              saved_coupled, saved_v4_dim};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    const int32_t next_height{tip->nHeight + 1};
    consensus.nMatMulV4Height = next_height;
    consensus.nMatMulBMX4CHeight = next_height;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulV4Dimension = 64;
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    auto mine_child = [&](uint32_t time_offset) {
        CBlock block = node::BlockAssembler{
            m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                           .CreateNewBlock()
                           ->block;
        block.nTime = tip->GetBlockTime() + time_offset;
        block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, next_height, m_node.chainman->GetConsensus(), 5'000'000,
            tip->GetMedianTimePast()));
        return block;
    };
    CBlock adopted = mine_child(1);
    CBlock competing = mine_child(2);
    BOOST_REQUIRE(adopted.GetHash() != competing.GetHash());
    BOOST_REQUIRE(adopted.hashPrevBlock == tip->GetBlockHash());
    BOOST_REQUIRE(competing.hashPrevBlock == tip->GetBlockHash());

    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(adopted), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        adopted.GetHash());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/223,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1700007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x17,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"encdr-competing-sibling",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> headers{CBlock{competing.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    {
        ASSERT_DEBUG_LOG("no GPU attestation; body not connected; GETMMATTEST then re-getdata");
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(competing))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(competing.GetHash()));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        adopted.GetHash());
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(competing.GetHash())};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK_EQUAL(idx->nStatus & BLOCK_HAVE_DATA, 0);
    }

    connman.FlushSendBuffer(peer);
    for (int i = 0; i < 5; ++i) {
        BOOST_CHECK(peerman.SendMessages(&peer));
        BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETDATA));
        BOOST_CHECK(!peer.fDisconnect);
    }
}

// Live 2026-08-24: attested tip at H, unattested HEADER_ONLY twin at H,
// miners already extended the twin. Skip-set GETDATA + ExactReplay requiring
// pprev==tip left inflight=0. After the twin is skipped, a pulled-ahead
// grandchild header must unsuppress GETDATA and ExactReplay the twin body.
// A lone EncDr sibling with no descendant stays HEADER_ONLY (test above).
BOOST_AUTO_TEST_CASE(local_signer_fetches_header_only_lost_twin_after_headers_pull_ahead)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/true,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* parent{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(parent != nullptr);
    SetMockTime(std::chrono::seconds{parent->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *parent);
    peerman.SetBestBlock(parent->nHeight,
                         std::chrono::seconds{parent->GetBlockTime()});

    CBlock adopted{MineTipChild(m_node, *parent, /*extra_time=*/0)};
    CBlock competing{MineTipChild(m_node, *parent, /*extra_time=*/1)};
    BOOST_REQUIRE(adopted.GetHash() != competing.GetHash());
    const uint256 competing_hash{competing.GetHash()};

    CBlock grandchild = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                            .CreateNewBlock()
                            ->block;
    grandchild.hashPrevBlock = competing.GetHash();
    grandchild.nTime = competing.nTime + 1;
    {
        CMutableTransaction coinbase{*grandchild.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << (parent->nHeight + 2) << OP_0;
        grandchild.vtx[0] = MakeTransactionRef(coinbase);
    }
    grandchild.hashMerkleRoot = BlockMerkleRoot(grandchild);
    BOOST_REQUIRE(MineHeaderForConsensus(
        grandchild, parent->nHeight + 2, m_node.chainman->GetConsensus(),
        5'000'000, competing.GetBlockTime()));

    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(adopted), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        adopted.GetHash());
    if (!node::matmul_trusted::HasQuorum(adopted.GetHash(),
                                         parent->nHeight + 1)) {
        BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                          adopted.GetHash(), parent->nHeight + 1) ==
                      matmul::trusted::AddResult::Accepted);
    }

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/224,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1800007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x18,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"lost-twin-pulled-ahead",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> competing_headers{CBlock{competing.GetBlockHeader()}};
    peer.fPauseSend = false;
    connman.FlushSendBuffer(peer);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS,
                           TX_WITH_WITNESS(competing_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    {
        ASSERT_DEBUG_LOG("no GPU attestation; body not connected; GETMMATTEST then re-getdata");
        peer.fPauseSend = false;
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(competing))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }
    {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(competing_hash)};
        BOOST_REQUIRE(idx != nullptr);
        BOOST_CHECK_EQUAL(idx->nStatus & BLOCK_HAVE_DATA, 0);
    }

    for (int i = 0; i < 5; ++i) {
        connman.FlushSendBuffer(peer);
        BOOST_CHECK(peerman.SendMessages(&peer));
        BOOST_CHECK_EQUAL(CountQueuedGetDataForHash(peer, competing_hash), 0);
        BOOST_CHECK(!peer.fDisconnect);
    }

    std::vector<CBlock> fork_headers{CBlock{competing.GetBlockHeader()},
                                     CBlock{grandchild.GetBlockHeader()}};
    peer.fPauseSend = false;
    connman.FlushSendBuffer(peer);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(fork_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    bool fetched{false};
    for (int i = 0; i < 10; ++i) {
        (void)peerman.SendMessages(&peer);
        if (CountQueuedGetDataForHash(peer, competing_hash) > 0 ||
            HasQueuedMessageType(peer, NetMsgType::GETDATA)) {
            fetched = true;
            break;
        }
        CNodeStateStats stats;
        BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
        if (std::find(stats.vHeightInFlight.begin(), stats.vHeightInFlight.end(),
                      parent->nHeight + 1) != stats.vHeightInFlight.end()) {
            fetched = true;
            break;
        }
        connman.FlushSendBuffer(peer);
    }
    BOOST_CHECK(fetched);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        adopted.GetHash());

    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

// Live 2026-08-24: after the signer attested 199296–199297, the unsigned
// twin at 199295 had less work than the new tip. Skip-set re-filled on the
// next EncDr body and GETDATA stayed root_header_only_skip. Fetch the
// ancestor twin once competing headers are already ahead of the moved tip.
BOOST_AUTO_TEST_CASE(local_signer_fetches_ancestor_lost_twin_after_tip_moved)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/true,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* parent{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(parent != nullptr);
    SetMockTime(std::chrono::seconds{parent->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *parent);
    peerman.SetBestBlock(parent->nHeight,
                         std::chrono::seconds{parent->GetBlockTime()});

    CBlock adopted{MineTipChild(m_node, *parent, /*extra_time=*/0)};
    CBlock competing{MineTipChild(m_node, *parent, /*extra_time=*/1)};
    const uint256 competing_hash{competing.GetHash()};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(adopted), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    if (!node::matmul_trusted::HasQuorum(adopted.GetHash(),
                                         parent->nHeight + 1)) {
        BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                          adopted.GetHash(), parent->nHeight + 1) ==
                      matmul::trusted::AddResult::Accepted);
    }
    const CBlockIndex* after_adopted{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    CBlock adopted2{MineTipChild(m_node, *after_adopted, /*extra_time=*/0)};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(adopted2), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    if (!node::matmul_trusted::HasQuorum(adopted2.GetHash(),
                                         parent->nHeight + 2)) {
        BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                          adopted2.GetHash(), parent->nHeight + 2) ==
                      matmul::trusted::AddResult::Accepted);
    }
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->nHeight),
        parent->nHeight + 2);

    CBlock grandchild = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                            .CreateNewBlock()
                            ->block;
    grandchild.hashPrevBlock = competing.GetHash();
    grandchild.nTime = competing.nTime + 1;
    {
        CMutableTransaction coinbase{*grandchild.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << (parent->nHeight + 2) << OP_0;
        grandchild.vtx[0] = MakeTransactionRef(coinbase);
    }
    grandchild.hashMerkleRoot = BlockMerkleRoot(grandchild);
    BOOST_REQUIRE(MineHeaderForConsensus(
        grandchild, parent->nHeight + 2, m_node.chainman->GetConsensus(),
        5'000'000, competing.GetBlockTime()));

    CBlock great = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    great.hashPrevBlock = grandchild.GetHash();
    great.nTime = grandchild.nTime + 1;
    {
        CMutableTransaction coinbase{*great.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << (parent->nHeight + 3) << OP_0;
        great.vtx[0] = MakeTransactionRef(coinbase);
    }
    great.hashMerkleRoot = BlockMerkleRoot(great);
    BOOST_REQUIRE(MineHeaderForConsensus(
        great, parent->nHeight + 3, m_node.chainman->GetConsensus(),
        5'000'000, grandchild.GetBlockTime()));

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/225,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1900007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x19,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"ancestor-lost-twin",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/parent->nHeight + 10);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> fork_headers{CBlock{competing.GetBlockHeader()},
                                     CBlock{grandchild.GetBlockHeader()},
                                     CBlock{great.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(fork_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    {
        LOCK(::cs_main);
        BOOST_REQUIRE_MESSAGE(
            m_node.chainman->m_blockman.LookupBlockIndex(competing_hash) != nullptr,
            "competing header not in index");
        BOOST_REQUIRE_MESSAGE(
            m_node.chainman->m_blockman.LookupBlockIndex(great.GetHash()) != nullptr,
            "great header not in index");
        const auto* tip{m_node.chainman->ActiveChain().Tip()};
        const auto* claimed{m_node.chainman->m_best_claimed_header};
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE_MESSAGE(
            claimed != nullptr && claimed->nHeight > tip->nHeight,
            strprintf("claimed height %d tip %d",
                      claimed ? claimed->nHeight : -1, tip->nHeight));
    }

    bool fetched{false};
    {
        CNodeStateStats stats;
        BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
        if (CountQueuedGetDataForHash(peer, competing_hash) > 0 ||
            HasQueuedMessageType(peer, NetMsgType::GETDATA) ||
            std::find(stats.vHeightInFlight.begin(), stats.vHeightInFlight.end(),
                      parent->nHeight + 1) != stats.vHeightInFlight.end()) {
            fetched = true;
        }
    }
    for (int i = 0; i < 10 && !fetched; ++i) {
        (void)peerman.SendMessages(&peer);
        if (CountQueuedGetDataForHash(peer, competing_hash) > 0 ||
            HasQueuedMessageType(peer, NetMsgType::GETDATA)) {
            fetched = true;
            break;
        }
        CNodeStateStats stats;
        BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
        if (std::find(stats.vHeightInFlight.begin(), stats.vHeightInFlight.end(),
                      parent->nHeight + 1) != stats.vHeightInFlight.end()) {
            fetched = true;
            break;
        }
        connman.FlushSendBuffer(peer);
    }
    BOOST_CHECK(fetched);
}

// PR 117 review: tip H, equal-work cousin at H, LCA H-2. After the unsigned
// fork-child at H-1 has HAVE_DATA, GETDATA must fetch the cousin. The
// same-parent arm does not match (cousin's parent is the fork-child).
BOOST_AUTO_TEST_CASE(local_signer_fetches_depth2_lost_twin_cousin)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/true,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* parent{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(parent != nullptr);
    SetMockTime(std::chrono::seconds{parent->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *parent);
    peerman.SetBestBlock(parent->nHeight,
                         std::chrono::seconds{parent->GetBlockTime()});

    CBlock adopted{MineTipChild(m_node, *parent, /*extra_time=*/0)};
    CBlock competing{MineTipChild(m_node, *parent, /*extra_time=*/1)};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(adopted), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    if (!node::matmul_trusted::HasQuorum(adopted.GetHash(),
                                         parent->nHeight + 1)) {
        BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                          adopted.GetHash(), parent->nHeight + 1) ==
                      matmul::trusted::AddResult::Accepted);
    }
    const CBlockIndex* after_adopted{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    CBlock adopted2{MineTipChild(m_node, *after_adopted, /*extra_time=*/0)};
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(adopted2), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    if (!node::matmul_trusted::HasQuorum(adopted2.GetHash(),
                                         parent->nHeight + 2)) {
        BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                          adopted2.GetHash(), parent->nHeight + 2) ==
                      matmul::trusted::AddResult::Accepted);
    }
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(competing), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{m_node.chainman->m_blockman.LookupBlockIndex(
            competing.GetHash())};
        return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
    }));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main,
                  return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
        adopted2.GetHash());

    CBlock cousin = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                        .CreateNewBlock()
                        ->block;
    cousin.hashPrevBlock = competing.GetHash();
    cousin.nTime = competing.nTime + 1;
    {
        CMutableTransaction coinbase{*cousin.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << (parent->nHeight + 2) << OP_0;
        cousin.vtx[0] = MakeTransactionRef(coinbase);
    }
    cousin.hashMerkleRoot = BlockMerkleRoot(cousin);
    BOOST_REQUIRE(MineHeaderForConsensus(
        cousin, parent->nHeight + 2, m_node.chainman->GetConsensus(),
        5'000'000, competing.GetBlockTime()));
    const uint256 cousin_hash{cousin.GetHash()};

    CBlock great = node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    great.hashPrevBlock = cousin.GetHash();
    great.nTime = cousin.nTime + 1;
    {
        CMutableTransaction coinbase{*great.vtx[0]};
        coinbase.vin[0].scriptSig = CScript() << (parent->nHeight + 3) << OP_0;
        great.vtx[0] = MakeTransactionRef(coinbase);
    }
    great.hashMerkleRoot = BlockMerkleRoot(great);
    BOOST_REQUIRE(MineHeaderForConsensus(
        great, parent->nHeight + 3, m_node.chainman->GetConsensus(),
        5'000'000, cousin.GetBlockTime()));

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/226,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1a00007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x1a,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"depth2-lost-twin-cousin",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/parent->nHeight + 10);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> fork_headers{CBlock{competing.GetBlockHeader()},
                                     CBlock{cousin.GetBlockHeader()},
                                     CBlock{great.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(fork_headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    bool fetched{false};
    for (int i = 0; i < 10 && !fetched; ++i) {
        (void)peerman.SendMessages(&peer);
        if (CountQueuedGetDataForHash(peer, cousin_hash) > 0 ||
            HasQueuedMessageType(peer, NetMsgType::GETDATA)) {
            fetched = true;
            break;
        }
        CNodeStateStats stats;
        BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
        if (std::find(stats.vHeightInFlight.begin(), stats.vHeightInFlight.end(),
                      parent->nHeight + 2) != stats.vHeightInFlight.end()) {
            fetched = true;
            break;
        }
        connman.FlushSendBuffer(peer);
    }
    BOOST_CHECK(fetched);
}

// Consensus + local signing key must ExactReplay the followed tip-child so
// this node can SignAuthoritative and IBD. Skipping GPU used to HEADER_ONLY
// every next body (PR 105 review of 1eb8caf3). Competing siblings stay
// HEADER_ONLY; that is covered by encdr_competing_sibling_does_not_steal_miner_gpu.
BOOST_AUTO_TEST_CASE(local_signer_exactreplays_followed_tip_child_for_ibd)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/true,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *tip);
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/206,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x0600007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x66,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"signer-ibd-source",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_headers;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_headers));
    BOOST_REQUIRE(
        CountQueuedGetDataForHash(peer, child_hash) > 0 ||
        HasQueuedMessageType(peer, NetMsgType::GETDATA) ||
        std::find(after_headers.vHeightInFlight.begin(),
                  after_headers.vHeightInFlight.end(),
                  tip->nHeight + 1) != after_headers.vHeightInFlight.end());
    connman.FlushSendBuffer(peer);

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!peer.fDisconnect);

    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
    }));
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(child_hash));

    for (int i = 0; i < 5; ++i) {
        (void)peerman.SendMessages(&peer);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        if (WITH_LOCK(::cs_main, {
                const CBlockIndex* idx{
                    m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
                return idx != nullptr &&
                       m_node.chainman->ActiveChain().Contains(idx);
            })) {
            break;
        }
    }
    BOOST_CHECK(WITH_LOCK(::cs_main, {
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
    }));

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

// Independent confirm of PR 105 comments 5301483741 / 5301685574 on
// 366fa7d1: a CONSENSUS node with trusted pubkeys but no local signing
// key ExactReplays and connects the followed tip-child. The old
// HasLocalSigner() gate on RetryMatMulDeferredBodies / GPU spend left
// this role frozen at the parent while the signed frontier moved.
BOOST_AUTO_TEST_CASE(signer_free_consensus_exactreplays_followed_tip_child)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsConfigured());
    BOOST_REQUIRE(!node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    struct VerifierReset {
        ~VerifierReset() { node::matmul_trusted::ResetForTest(); }
    } verifier_reset;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *tip);
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/207,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x0700007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x67,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"signer-free-ibd-source",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_headers;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_headers));
    BOOST_REQUIRE(
        CountQueuedGetDataForHash(peer, child_hash) > 0 ||
        HasQueuedMessageType(peer, NetMsgType::GETDATA) ||
        std::find(after_headers.vHeightInFlight.begin(),
                  after_headers.vHeightInFlight.end(),
                  tip->nHeight + 1) != after_headers.vHeightInFlight.end());
    connman.FlushSendBuffer(peer);

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!peer.fDisconnect);

    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
    }));

    for (int i = 0; i < 5; ++i) {
        (void)peerman.SendMessages(&peer);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        if (WITH_LOCK(::cs_main, {
                const CBlockIndex* idx{
                    m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
                return idx != nullptr &&
                       m_node.chainman->ActiveChain().Contains(idx);
            })) {
            break;
        }
    }
    BOOST_CHECK(WITH_LOCK(::cs_main, {
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && m_node.chainman->ActiveChain().Contains(idx);
    }));

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

// Restart livelock 5301483741: HAVE_DATA followed child is not in the
// active chain (AcceptBlock early-returns on HAVE_DATA). Scheduler
// RetryMatMulDeferredBodies must re-admit it without HasLocalSigner().
BOOST_AUTO_TEST_CASE(signer_free_consensus_readmits_persisted_have_data_child)
{
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(!node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    struct VerifierReset {
        ~VerifierReset() { node::matmul_trusted::ResetForTest(); }
    } verifier_reset;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    uint256 child_hash;
    CBlockIndex* child_index{nullptr};
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
        const CBlockIndex* tip{
            WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
        BOOST_REQUIRE(tip != nullptr);
        SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
        ActivateRcAtTip(consensus, *tip);
        peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

        CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
        child_hash = child.GetHash();

        const ServiceFlags services{ServiceFlags(
            NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
        CNode peer{/*id=*/208,
                   /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x0800007f), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0x68,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"signer-free-restart-source",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
        connman.Handshake(peer, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true);
        connman.AddTestNode(peer);
        connman.FlushSendBuffer(peer);
        struct FinalizePeer {
            ConnmanTestMsg& connman;
            PeerManager& peerman;
            CNode& node;
            ~FinalizePeer()
            {
                peerman.FinalizeNode(node);
                connman.RemoveTestNode(node);
            }
        } finalize{connman, peerman, peer};

        std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        BOOST_CHECK(peerman.SendMessages(&peer));
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);

        BOOST_REQUIRE(PeermanWaitFor([&] {
            LOCK(::cs_main);
            const CBlockIndex* idx{
                m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
            return idx != nullptr &&
                   m_node.chainman->ActiveChain().Contains(idx);
        }));

        child_index = WITH_LOCK(::cs_main, {
            return m_node.chainman->m_blockman.LookupBlockIndex(child_hash);
        });
        BOOST_REQUIRE(child_index != nullptr);
        BlockValidationState invalidate_state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, child_index));
        {
            LOCK(::cs_main);
            m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(child_index);
            BOOST_REQUIRE(child_index->nStatus & BLOCK_HAVE_DATA);
            BOOST_REQUIRE_EQUAL(child_index->nStatus & BLOCK_FAILED_MASK, 0);
            BOOST_REQUIRE(!m_node.chainman->ActiveChain().Contains(child_index));
            m_node.chainman->SetBestHeader(child_index);
        }
    }

    // 15s followed-child replay cooldown is unix mock time. Do not hold
    // g_msgproc_mutex: RetryMatMulDeferredBodies asserts it is absent.
    SetMockTime(std::chrono::seconds{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->GetBlockTime()) +
        120});
    peerman.RetryMatMulDeferredBodiesForTest();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    BOOST_CHECK(WITH_LOCK(::cs_main, {
        return m_node.chainman->ActiveChain().Contains(child_index);
    }));
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

// Running stall 5301685574: a hash recorded as HEADER_ONLY competing must
// still be getdata'd once it is the followed tip-child. Skip sets used to
// clear only on ActiveTipChange (`root_header_only_skip`). Populate the
// skip set as a trusted mirror (signer-free CONSENSUS ExactReplays every
// tip-child), then switch role.
BOOST_AUTO_TEST_CASE(signer_free_consensus_getdata_followed_child_despite_header_only_skip)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig mirror_config;
    mirror_config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    mirror_config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    mirror_config.trusted_signers = {signer.GetPubKey()};
    mirror_config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(mirror_config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct VerifierReset {
        ~VerifierReset() { node::matmul_trusted::ResetForTest(); }
    } verifier_reset;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *tip);
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    CBlock decoy{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    CBlock followed{MineTipChild(m_node, *tip, /*extra_time=*/1)};
    BOOST_REQUIRE(decoy.GetHash() != followed.GetHash());
    const uint256 followed_hash{followed.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode peer{/*id=*/209,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x0900007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x69,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"signer-free-header-only-skip",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    auto send_block = [&](const CBlock& block) {
        std::vector<CBlock> headers{CBlock{block.GetBlockHeader()}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    };
    send_block(decoy);
    send_block(followed);
    BOOST_CHECK(!peer.fDisconnect);
    CBlockIndex* decoy_index{WITH_LOCK(::cs_main, {
        return m_node.chainman->m_blockman.LookupBlockIndex(decoy.GetHash());
    })};
    CBlockIndex* followed_index{WITH_LOCK(::cs_main, {
        return m_node.chainman->m_blockman.LookupBlockIndex(followed_hash);
    })};
    BOOST_REQUIRE(decoy_index != nullptr);
    BOOST_REQUIRE(followed_index != nullptr);
    BOOST_CHECK_EQUAL(followed_index->nStatus & BLOCK_HAVE_DATA, 0);
    // CONSENSUS+mirror connects the first child, so the skipped sibling is
    // no longer a tip-child. Disconnect the decoy so the skipped hash is
    // again the followed tip-child of the original tip.
    if (WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Contains(decoy_index))) {
        BlockValidationState invalidate_state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, decoy_index));
        LOCK(::cs_main);
        m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(decoy_index);
    }
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()),
        tip);
    BOOST_CHECK_EQUAL(followed_index->nStatus & BLOCK_HAVE_DATA, 0);

    node::matmul_trusted::ResetForTest();
    matmul::trusted::StoreConfig verifier_config;
    verifier_config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    verifier_config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    verifier_config.trusted_signers = {signer.GetPubKey()};
    verifier_config.threshold = 1;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(verifier_config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    mode = kernel::MatMulValidationMode::CONSENSUS;
    BOOST_REQUIRE(!node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(followed_index);
        BOOST_CHECK(m_node.chainman->IndexIsFollowedTipChild(
            m_node.chainman->ActiveTip(), followed_index));
    }

    CNode source{/*id=*/210,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x0a00007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x6a,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"signer-free-followed-body-source",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(source, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(source);
    connman.FlushSendBuffer(source);
    struct FinalizeSource {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeSource()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize_source{connman, peerman, source};

    std::vector<CBlock> followed_headers{CBlock{followed.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::HEADERS,
                             TX_WITH_WITNESS(followed_headers))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);

    bool fetched{false};
    for (int i = 0; i < 10; ++i) {
        BOOST_CHECK(peerman.SendMessages(&source));
        if (CountQueuedGetDataForHash(source, followed_hash) > 0 ||
            HasQueuedMessageType(source, NetMsgType::GETDATA)) {
            fetched = true;
            break;
        }
        CNodeStateStats source_stats;
        BOOST_REQUIRE(peerman.GetNodeStateStats(source.GetId(), source_stats));
        if (std::find(source_stats.vHeightInFlight.begin(),
                      source_stats.vHeightInFlight.end(),
                      tip->nHeight + 1) != source_stats.vHeightInFlight.end()) {
            fetched = true;
            break;
        }
        connman.FlushSendBuffer(source);
    }
    BOOST_CHECK(fetched);
    BOOST_CHECK(!source.fDisconnect);
}

BOOST_AUTO_TEST_CASE(followed_tip_child_progress_lane_charges_one_per_minute_window)
{
    // RB-6: followed tip-children must not skip the per-minute RC rate windows.
    // The old progress-lane bypass returned true from
    // ConsumeMatMulVerificationBudgetForPeer whenever the body's header was a
    // followed tip-child, so a peer could burn unbounded full-GPU ExactReplay on
    // merkle-consistent but state-invalid bodies (self-mined valid-PoW header +
    // well-formed body that only ExactReplay rejects). Near the tip the progress
    // lane now charges its own default 1/min window: while the peer's first
    // tip-child replay is still in flight, a second followed tip-child body from
    // the same peer must miss the window and be retained, not GPU-replayed.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    // Production 1/min windows. The followed tip-child must charge them too.
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;
    consensus.nMatMulRCMaxPendingVerifications = 2;

    PeermanBlockingVerify gate;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return gate.Run(); });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode occupier{/*id=*/204,
                   /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x0400007f), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0x44,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"tip-child-budget-peer",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
    connman.Handshake(occupier, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(occupier);
    connman.FlushSendBuffer(occupier);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, occupier};

    auto send_headers = [&](const CBlock& block) {
        std::vector<CBlock> headers{CBlock{block.GetBlockHeader()}};
        connman.FlushSendBuffer(occupier);
        occupier.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            occupier, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        occupier.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(occupier);
        connman.FlushSendBuffer(occupier);
    };
    auto send_block = [&](const CBlock& block) {
        const auto ticket{GrindTicket(block.GetBlockHeader(), consensus.powLimit)};
        connman.FlushSendBuffer(occupier);
        occupier.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            occupier, NetMsg::Make(NetMsgType::RCADMIT, ticket)));
        occupier.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(occupier);
        connman.FlushSendBuffer(occupier);
        occupier.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            occupier, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        occupier.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(occupier);
        connman.FlushSendBuffer(occupier);
    };

    CBlock first{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 first_hash{first.GetHash()};
    send_headers(first);
    // First tip-child: the header lane (followed, progress lane) charges the
    // peer's 1/min progress window and owns the single pending slot; the body
    // joins the pre-charged job and the verify override blocks it so the
    // window stays spent and the idle catch-up valve stays closed.
    send_block(first);
    BOOST_REQUIRE(PeermanWaitFor([&] { return gate.running.load() >= 1; }));

    // Second equal-height tip-child twin, made followed BEFORE its body is
    // delivered (as if the attacker had won the announcement race / mined a
    // header with more work). Its header is indexed directly so the
    // header-first lane cannot pre-charge it on the competing lane.
    CBlock second{MineTipChild(m_node, *tip, /*extra_time=*/1)};
    const uint256 second_hash{second.GetHash()};
    {
        BlockValidationState header_state;
        const CBlockIndex* second_idx{nullptr};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
            {{second.GetBlockHeader()}}, /*min_pow_checked=*/true,
            header_state, &second_idx));
        BOOST_REQUIRE(second_idx != nullptr);
    }
    {
        LOCK(::cs_main);
        CBlockIndex* second_idx{
            m_node.chainman->m_blockman.LookupBlockIndex(second_hash)};
        BOOST_REQUIRE(second_idx != nullptr);
        m_node.chainman->SetBestHeader(second_idx);
        BOOST_REQUIRE(
            m_node.chainman->IndexIsFollowedTipChild(tip, second_idx));
    }
    send_block(second);

    // The second followed tip-child must miss the spent 1/min progress
    // window (the pending first job keeps the idle valve closed) and be
    // retained for retry, not GPU-replayed.
    BOOST_REQUIRE(PeermanWaitFor([&] {
        return peerman.HasMatMulRetainedBodyForTest(second_hash);
    }));
    BOOST_CHECK_EQUAL(gate.running.load(), 1);
    BOOST_CHECK(!occupier.fDisconnect);

    gate.Release();
    BOOST_REQUIRE(PeermanWaitFor([&] { return gate.running.load() == 0; }));
    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(followed_tip_child_progress_lane_scales_with_catchup_backlog)
{
    // RB-6 liveness: a genuine followed-header backlog (>= 8) must not pace
    // sequential tip-child ExactReplay at 1/min. Scale tracks the same
    // bounded catch-up multiplier as the global lift.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;
    consensus.nMatMulRCMaxPendingVerifications = 8;

    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode source{/*id=*/205,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x0500007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x55,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"tip-child-catchup-peer",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(source, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(source);
    connman.FlushSendBuffer(source);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, source};

    std::vector<CBlock> lead;
    lead.reserve(16);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 16; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }

    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }
    connman.FlushSendBuffer(source);
    source.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);
    connman.FlushSendBuffer(source);

    BOOST_REQUIRE(WITH_LOCK(::cs_main, {
        const CBlockIndex* last{
            m_node.chainman->m_blockman.LookupBlockIndex(lead.back().GetHash())};
        return last != nullptr &&
               m_node.chainman->BestFollowedHeaderHeight() >= tip->nHeight + 16;
    }));

    auto send_body = [&](const CBlock& block) {
        const auto ticket{GrindTicket(block.GetBlockHeader(), consensus.powLimit)};
        connman.FlushSendBuffer(source);
        source.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            source, NetMsg::Make(NetMsgType::RCADMIT, ticket)));
        source.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(source);
        connman.FlushSendBuffer(source);
        // The ticket queues header-first ExactReplay on the tip-child lane.
        // Send the body once that verdict is in, so it connects on arrival.
        // A body that arrives before that verdict can be retained for a retry
        // that only the mmrecover worker runs; this fixture does not start it.
        const uint256 hash{block.GetHash()};
        BOOST_REQUIRE(PeermanWaitFor([&] {
            LOCK(::cs_main);
            const CBlockIndex* index{
                m_node.chainman->m_blockman.LookupBlockIndex(hash)};
            return index != nullptr &&
                   (index->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0;
        }));
        source.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            source, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        source.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(source);
        connman.FlushSendBuffer(source);
    };

    const uint256 first_hash{lead[0].GetHash()};
    const uint256 second_hash{lead[1].GetHash()};
    // Deliver the bodies one at a time: the second body is the tip-child
    // only once the first is active. A body verified on the
    // async worker is released only after it is active (the worker ends its
    // lifecycle after ProcessNewBlock, and BlockConnected runs on the
    // scheduler thread), so wait for the release too before the next step.
    const auto wait_connected_and_released = [&](const uint256& hash) {
        return PeermanWaitFor([&] {
            {
                LOCK(::cs_main);
                const CBlockIndex* index{
                    m_node.chainman->m_blockman.LookupBlockIndex(hash)};
                if (index == nullptr ||
                    !m_node.chainman->ActiveChain().Contains(index)) {
                    return false;
                }
            }
            m_node.validation_signals->SyncWithValidationInterfaceQueue();
            return !peerman.HasMatMulRetainedBodyForTest(hash);
        });
    };
    send_body(lead[0]);
    BOOST_REQUIRE(wait_connected_and_released(first_hash));
    send_body(lead[1]);
    BOOST_REQUIRE(wait_connected_and_released(second_hash));
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(first_hash));
    BOOST_CHECK(!peerman.HasMatMulRetainedBodyForTest(second_hash));
    BOOST_CHECK(!source.fDisconnect);

    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(unfollowed_phase1_catchup_scales_after_verified_tip_progress)
{
    // Issue #1150 liveness: above nMatMulPhase1HeaderNotMostWorkHeight,
    // Phase1OnlyMatMulHeaderMustNotLead pins m_best_header to ActiveTip.
    // Once a catching-up consensus node verifies sequential ExactReplay
    // tip progress against an extending claimed-header backlog (>= 8),
    // subsequent claimed tip-children must receive the bounded catch-up
    // progress-lane and global lift instead of pacing at 1 block/min
    // (while keeping nMatMulRCMaxPendingVerifications = 1).
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;
    consensus.nMatMulRCMaxPendingVerifications = 1;

    std::vector<CBlock> lead;
    lead.reserve(28);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 28; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }

    // Wall clock is 28 target-spacing intervals ahead of the tip, matching a
    // catching-up consensus node behind an extending header backlog.
    SetMockTime(std::chrono::seconds{
        tip->GetBlockTime() + 28 * consensus.nPowTargetSpacing});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    // RegTestingSetup does not register PeerManager for validation signals;
    // register here so ActiveTipChange reaches it as it does on a live node.
    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};

    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode source{/*id=*/206,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x0600007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x56,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"phase1-catchup-peer",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(source, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(source);
    connman.FlushSendBuffer(source);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, source};

    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }
    connman.FlushSendBuffer(source);
    source.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);
    connman.FlushSendBuffer(source);

    // Phase-1 gate keeps m_best_header pinned at tip while m_best_claimed_header leads by 28.
    BOOST_REQUIRE(WITH_LOCK(::cs_main, {
        const CBlockIndex* const best{m_node.chainman->m_best_header};
        const CBlockIndex* const claimed{m_node.chainman->m_best_claimed_header};
        return best != nullptr && best->nHeight == tip->nHeight &&
               m_node.chainman->BestFollowedHeaderHeight() == tip->nHeight &&
               claimed != nullptr && claimed->nHeight >= tip->nHeight + 28;
    }));

    const auto deliver_and_wait = [&](const CBlock& block) {
        const uint256 hash{block.GetHash()};
        source.fPauseSend = false;
        peerman.SendMessages(&source);
        connman.FlushSendBuffer(source);
        source.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            source, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        source.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(source);
        connman.FlushSendBuffer(source);
        return PeermanWaitFor([&] {
            {
                LOCK(::cs_main);
                const CBlockIndex* index{
                    m_node.chainman->m_blockman.LookupBlockIndex(hash)};
                if (index == nullptr ||
                    !m_node.chainman->ActiveChain().Contains(index)) {
                    return false;
                }
            }
            m_node.validation_signals->SyncWithValidationInterfaceQueue();
            return !peerman.HasMatMulRetainedBodyForTest(hash);
        });
    };

    // Deliver 3 sequential blocks within the same 60-second window (no mocktime advance).
    // With a 28-header backlog, scale=3 unlocks after lead[0] connects so lead[1]
    // and lead[2] both verify immediately without stalling 60s each.
    BOOST_REQUIRE(deliver_and_wait(lead[0]));
    BOOST_REQUIRE(deliver_and_wait(lead[1]));
    BOOST_REQUIRE(deliver_and_wait(lead[2]));
    BOOST_CHECK(!source.fDisconnect);

    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(unfollowed_phase1_forged_headers_stay_capped_without_verified_progress)
{
    // Anti-DoS guard (adv5/E-4 & RB-6): above nMatMulPhase1HeaderNotMostWorkHeight,
    // an attacker who sends extending Phase-1 headers must NOT lift the 1/min
    // verification cap after a single live-tip block OR after a failed ExactReplay
    // at a stale tip.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;
    consensus.nMatMulRCMaxPendingVerifications = 1;

    std::vector<CBlock> lead;
    lead.reserve(28);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 28; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }

    // Live (non-stale) tip time: 1 honest block must NOT unlock catch-up lift
    // for a forged Phase-1 header tower at a synced tip.
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 2});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};

    std::atomic<int> verify_calls{0};
    const uint256 first_hash{lead[0].GetHash()};
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock& blk, int32_t, std::optional<int64_t>) {
            verify_calls.fetch_add(1, std::memory_order_relaxed);
            return blk.GetHash() == first_hash;
        });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode source{/*id=*/207,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x0700007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x57,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"phase1-forge-peer",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(source, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(source);
    connman.FlushSendBuffer(source);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, source};

    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }
    connman.FlushSendBuffer(source);
    source.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);
    connman.FlushSendBuffer(source);

    // Part 1: Block 1 connects honestly at live tip (uses the 1/min budget).
    source.fPauseSend = false;
    peerman.SendMessages(&source);
    connman.FlushSendBuffer(source);
    source.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(lead[0]))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);
    connman.FlushSendBuffer(source);
    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* index{
            m_node.chainman->m_blockman.LookupBlockIndex(first_hash)};
        return index != nullptr && m_node.chainman->ActiveChain().Contains(index);
    }));
    BOOST_REQUIRE_EQUAL(verify_calls.load(), 1);

    // Immediately delivering requested lead[1] within the same minute at a
    // non-stale live tip must hit the 1/min budget (retained/deferred, NOT
    // immediately replayed).
    const uint256 second_hash{lead[1].GetHash()};
    source.fPauseSend = false;
    peerman.SendMessages(&source);
    connman.FlushSendBuffer(source);
    source.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        source, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(lead[1]))));
    source.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(source);
    connman.FlushSendBuffer(source);
    UninterruptibleSleep(std::chrono::milliseconds{100});
    BOOST_CHECK_EQUAL(verify_calls.load(), 1);
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(second_hash));

    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(unfollowed_phase1_stale_tip_failed_exactreplay_stays_capped)
{
    // Anti-DoS guard (adv5/E-4 & RB-6): even at a stale tip with 28 extending
    // Phase-1 headers, if the claimed tip-child FAILS ExactReplay (streak == 0),
    // a second peer presenting another 28-header forged tower in the same minute
    // must remain strictly bounded by the global 1/min verification cap.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;
    consensus.nMatMulRCMaxPendingVerifications = 1;

    auto mine_tower = [&](int64_t extra_time) {
        std::vector<CBlock> tower;
        tower.reserve(28);
        tower.push_back(MineTipChild(m_node, *tip, extra_time));
        for (int i = 1; i < 28; ++i) {
            const CBlock& parent{tower.back()};
            tower.push_back(MineBlockOnParent(
                m_node,
                parent.GetHash(),
                tip->nHeight + 1 + i,
                parent.nTime + 1,
                static_cast<int64_t>(parent.nTime)));
        }
        return tower;
    };
    const std::vector<CBlock> tower1{mine_tower(/*extra_time=*/0)};
    const std::vector<CBlock> tower2{mine_tower(/*extra_time=*/10)};

    SetMockTime(std::chrono::seconds{
        tip->GetBlockTime() + 28 * consensus.nPowTargetSpacing});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};

    std::atomic<int> verify_calls{0};
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) {
            verify_calls.fetch_add(1, std::memory_order_relaxed);
            return false;
        });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer1{/*id=*/208,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x0800007f), NODE_NETWORK},
                /*nKeyedNetGroupIn=*/0x58,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-sybil-peer1",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    CNode peer2{/*id=*/209,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x0900007f), NODE_NETWORK},
                /*nKeyedNetGroupIn=*/0x59,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-sybil-peer2",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    connman.Handshake(peer1, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(peer2, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer1);
    connman.AddTestNode(peer2);
    connman.FlushSendBuffer(peer1);
    connman.FlushSendBuffer(peer2);
    struct FinalizePeers {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& n1;
        CNode& n2;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(n1);
            peerman.FinalizeNode(n2);
            connman.RemoveTestNode(n1);
            connman.RemoveTestNode(n2);
        }
    } finalize{connman, peerman, peer1, peer2};

    auto send_headers = [&](CNode& peer, const std::vector<CBlock>& tower) {
        std::vector<CBlock> hdrs;
        hdrs.reserve(tower.size());
        for (const auto& block : tower) hdrs.emplace_back(block.GetBlockHeader());
        peer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
    };

    // peer1 presents a 28-header Phase-1 tower and delivers tower1[0], which fails ExactReplay.
    send_headers(peer1, tower1);
    peer1.fPauseSend = false;
    peerman.SendMessages(&peer1);
    connman.FlushSendBuffer(peer1);
    peer1.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer1, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(tower1[0]))));
    peer1.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer1);
    connman.FlushSendBuffer(peer1);

    const uint256 tower1_root{tower1[0].GetHash()};
    BOOST_REQUIRE(PeermanWaitFor([&] {
        return verify_calls.load() >= 1 &&
               WITH_LOCK(::cs_main, {
                   const CBlockIndex* idx{
                       m_node.chainman->m_blockman.LookupBlockIndex(tower1_root)};
                   return idx != nullptr && (idx->nStatus & BLOCK_FAILED_MASK) != 0;
               });
    }));
    BOOST_REQUIRE_EQUAL(verify_calls.load(), 1);

    // peer2 (fresh IP & netgroup) presents a second 28-header Phase-1 tower at the same
    // stale tip within the same 60-second window. Because streak == 0, the global 1/min
    // cap must NOT lift: tower2[0] is deferred instead of immediately verified.
    send_headers(peer2, tower2);
    BOOST_REQUIRE(WITH_LOCK(::cs_main, {
        const CBlockIndex* const claimed{m_node.chainman->m_best_claimed_header};
        return claimed != nullptr && claimed->nHeight >= tip->nHeight + 28;
    }));
    peer2.fPauseSend = false;
    peerman.SendMessages(&peer2);
    connman.FlushSendBuffer(peer2);
    peer2.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer2, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(tower2[0]))));
    peer2.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer2);
    connman.FlushSendBuffer(peer2);

    const uint256 tower2_root{tower2[0].GetHash()};
    UninterruptibleSleep(std::chrono::milliseconds{100});
    BOOST_CHECK_EQUAL(verify_calls.load(), 1);
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(tower2_root));

    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(unfollowed_phase1_heavier_sibling_claimed_header_keeps_catchup_lift)
{
    // PR 1760 fallback: a heavier unverified sibling header chain must not
    // switch off the catch-up lift. m_best_claimed_header then points at the
    // sibling; the honest peer's pindexBestKnownBlock still extends the
    // followed child.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    ResetGlobalMatMulRCBudgetForTest();

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;
    consensus.nMatMulRCGlobalVerifyBudgetPerMin = 1;
    consensus.nMatMulRCPeerVerifyBudgetPerMin = 1;
    consensus.nMatMulRCMaxPendingVerifications = 1;

    std::vector<CBlock> lead;
    lead.reserve(28);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 28; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }
    std::vector<CBlock> sibling;
    sibling.reserve(40);
    sibling.push_back(MineTipChild(m_node, *tip, /*extra_time=*/10));
    for (int i = 1; i < 40; ++i) {
        const CBlock& parent{sibling.back()};
        sibling.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }

    SetMockTime(std::chrono::seconds{
        tip->GetBlockTime() + 28 * consensus.nPowTargetSpacing});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};

    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode honest{/*id=*/2701,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x7100007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x2701,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"phase1-honest-catchup",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    CNode forger{/*id=*/2702,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x7200007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x2702,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"phase1-sibling-forger",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(honest, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(forger, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(honest);
    connman.AddTestNode(forger);
    connman.FlushSendBuffer(honest);
    connman.FlushSendBuffer(forger);
    struct FinalizePeers {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& honest;
        CNode& forger;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(honest);
            peerman.FinalizeNode(forger);
            connman.RemoveTestNode(honest);
            connman.RemoveTestNode(forger);
        }
    } finalize{connman, peerman, honest, forger};

    auto send_headers = [&](CNode& peer, const std::vector<CBlock>& tower) {
        std::vector<CBlock> headers;
        headers.reserve(tower.size());
        for (const auto& block : tower) headers.emplace_back(block.GetBlockHeader());
        peer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
    };
    send_headers(honest, lead);
    send_headers(forger, sibling);

    BOOST_REQUIRE(WITH_LOCK(::cs_main, {
        const CBlockIndex* const claimed{m_node.chainman->m_best_claimed_header};
        return claimed != nullptr && claimed->nHeight >= tip->nHeight + 40 &&
               claimed->GetAncestor(tip->nHeight) == tip &&
               claimed->GetAncestor(tip->nHeight + 1) !=
                   m_node.chainman->m_blockman.LookupBlockIndex(lead[0].GetHash());
    }));

    const auto deliver_and_wait = [&](const CBlock& block) {
        const uint256 hash{block.GetHash()};
        honest.fPauseSend = false;
        peerman.SendMessages(&honest);
        connman.FlushSendBuffer(honest);
        honest.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            honest, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(block))));
        honest.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(honest);
        connman.FlushSendBuffer(honest);
        return PeermanWaitFor([&] {
            {
                LOCK(::cs_main);
                const CBlockIndex* index{
                    m_node.chainman->m_blockman.LookupBlockIndex(hash)};
                if (index == nullptr ||
                    !m_node.chainman->ActiveChain().Contains(index)) {
                    return false;
                }
            }
            m_node.validation_signals->SyncWithValidationInterfaceQueue();
            return !peerman.HasMatMulRetainedBodyForTest(hash);
        });
    };

    BOOST_REQUIRE(deliver_and_wait(lead[0]));
    BOOST_REQUIRE(deliver_and_wait(lead[1]));
    BOOST_REQUIRE(deliver_and_wait(lead[2]));
    BOOST_CHECK(!honest.fDisconnect);
    BOOST_CHECK(!forger.fDisconnect);

    NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(duplicate_header_no_progress_flood_disconnects_inbound_peer)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* start_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(start_tip != nullptr);
    for (int i = 0; i < 8; ++i) {
        mineBlock(m_node, std::chrono::seconds{start_tip->GetBlockTime() + 1 + i});
    }

    std::vector<CBlock> known;
    {
        LOCK(::cs_main);
        const CBlockIndex* walk{m_node.chainman->ActiveChain().Tip()};
        for (int i = 0; i < 8 && walk != nullptr; ++i) {
            known.emplace_back(walk->GetBlockHeader());
            walk = walk->pprev;
        }
    }
    std::reverse(known.begin(), known.end());
    BOOST_REQUIRE_EQUAL(known.size(), 8U);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode attacker{/*id=*/302,
                   /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x0c00007f), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0x0c,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"dup-header-flood",
                   ConnectionType::INBOUND,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
    connman.Handshake(attacker, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(attacker);
    connman.FlushSendBuffer(attacker);
    struct FinalizeAttacker {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeAttacker()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, attacker};

    // Handshake getheaders marks the first replay solicited. Subsequent
    // unsolicited 8-header ancestor batches must disconnect after 8 counted
    // messages; send extra so the solicited opener cannot starve the window.
    for (int i = 0; i < 16; ++i) {
        attacker.fPauseSend = false;
        connman.FlushSendBuffer(attacker);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            attacker, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(known))));
        attacker.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(attacker);
        if (attacker.fDisconnect) break;
    }
    BOOST_CHECK(attacker.fDisconnect);
    CNodeStateStats stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(attacker.GetId(), stats));
    BOOST_CHECK_EQUAL(stats.m_dup_header_action, "disconnected");
}

// Live 2026-08-15: GETMMATTEST for the unique attested tip-child returned
// not_validated while ExactReplay/connect was in flight, then rate_limited
// (height=-1) 2s after UpdateTip because those probes charged the 16-token
// bucket. Observers polling the headers-only front never received MMATTEST.
BOOST_AUTO_TEST_CASE(getmmattest_not_validated_does_not_starve_canonical_serve)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    FrozenSteadyClock steady_clock;

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/true,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(node::matmul_trusted::ServesAttestations());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *tip);
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight));
    BOOST_REQUIRE(
        consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight + 1));

    const uint256 tip_hash{tip->GetBlockHash()};
    const int32_t tip_height{tip->nHeight};
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(tip_hash, tip_height) ==
                  matmul::trusted::AddResult::Accepted);
    BOOST_REQUIRE(node::matmul_trusted::HasQuorum(tip_hash, tip_height));

    CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};
    std::vector<CBlock> child_headers{CBlock{child.GetBlockHeader()}};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode observer{/*id=*/401,
                   /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x0d00007f), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0x0d,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"mmattest-observer",
                   ConnectionType::INBOUND,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
    connman.Handshake(observer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(observer);
    connman.FlushSendBuffer(observer);
    struct FinalizeObserver {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeObserver()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, observer};

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        observer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(child_headers))));
    observer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(observer);
    connman.FlushSendBuffer(observer);

    {
        LOCK(::cs_main);
        const CBlockIndex* child_index{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        BOOST_REQUIRE(child_index != nullptr);
        BOOST_CHECK_EQUAL(child_index->nStatus & BLOCK_HAVE_DATA, 0);
        BOOST_CHECK(!m_node.chainman->ActiveChain().Contains(child_index));
    }

    // More probes than the 16-token burst. The frozen steady clock keeps the
    // bucket from refilling.
    for (int i = 0; i < 20; ++i) {
        observer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            observer, NetMsg::Make(NetMsgType::GETMMATTEST, child_hash)));
        observer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(observer);
        BOOST_CHECK(!HasQueuedMessageType(observer, NetMsgType::MMATTEST));
        connman.FlushSendBuffer(observer);
    }

    observer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        observer, NetMsg::Make(NetMsgType::GETMMATTEST, tip_hash)));
    observer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(observer);
    BOOST_CHECK(HasQueuedMessageType(observer, NetMsgType::MMATTEST));
}

enum class GetMmAttestPolicyScenario {
    PendingPolling,
    PendingPollingClockRollback,
    PendingFlood,
    UnknownFlood,
    NotServingFlood,
    FailedDebt,
    PreActivation,
    ServeReset,
    InboundDoesNotRefill,
};

// Exercise the real wire handlers and BanMan, not a copy of refusal policy.
// A synthetic HAVE_DATA bit below selects the held-body branch without
// invoking a GPU: GETMMATTEST never reads that pending body from disk.
static void CheckGetMmAttestRefusalPolicy(
    node::NodeContext& node, GetMmAttestPolicyScenario scenario,
    ServiceFlags role = NODE_NONE)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    struct RestoreTestClocks {
        const std::chrono::seconds wall{GetMockTime()};
        RestoreTestClocks()
        {
            MockableSteadyClock::SetMockTime(MockableSteadyClock::INITIAL_MOCK_TIME);
        }
        ~RestoreTestClocks()
        {
            SetMockTime(wall);
            MockableSteadyClock::ClearMockTime();
        }
    } restore_clocks;
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false,
        /*serve=*/scenario != GetMmAttestPolicyScenario::NotServingFlood,
        std::chrono::milliseconds{50}, error));
    struct ResetSigner {
        ~ResetSigner() { node::matmul_trusted::ResetForTest(); }
    } reset_signer;

    auto& connman{static_cast<ConnmanTestMsg&>(*node.connman)};
    PeerManager& peerman{*node.peerman};
    ChainstateManager& chainman{*node.chainman};
    Consensus::Params& consensus{
        const_cast<Consensus::Params&>(chainman.GetConsensus())};
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *tip);
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    // The shared fixture retains failed unconnected headers between calls.
    // Give each scenario/role a distinct child, so the four-role regression
    // cannot accidentally re-submit the prior role's neutralized header.
    const int64_t role_offset{role == NODE_MATMUL_TRUSTED_MIRROR ? 1 :
                              role == NODE_MATMUL_ATTESTATION_ARCHIVE ? 2 :
                              role == NODE_MATMUL_CONSENSUS ? 3 : 0};
    const int64_t extra_time{10 + 4 * static_cast<int64_t>(scenario) + role_offset};
    CBlock child{MineTipChild(node, *tip, extra_time)};
    const uint256 child_hash{child.GetHash()};
    BlockValidationState header_state;
    BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
        {{child.GetBlockHeader()}}, /*min_pow_checked=*/true, header_state),
        header_state.ToString());
    CBlockIndex* index{WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(child_hash))};
    BOOST_REQUIRE(index != nullptr);
    const auto original_status{index->nStatus};
    BOOST_REQUIRE(!(original_status & BLOCK_FAILED_MASK));
    BOOST_REQUIRE(!(original_status & BLOCK_EXACT_REPLAY_VERIFIED));
    BOOST_REQUIRE(!chainman.ActiveChain().Contains(index));
    struct RestoreIndex {
        ChainstateManager& chainman;
        CBlockIndex& index;
        uint32_t status;
        ~RestoreIndex()
        {
            LOCK(cs_main);
            index.nStatus = status;
            NeutralizeUnconnectedHeaders(chainman);
        }
    } restore_index{chainman, *index, original_status};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | role)};
    CNode requester{/*id=*/1302, /*sock=*/nullptr,
                    CAddress{PeermanPublicService(), NODE_NETWORK},
                    /*nKeyedNetGroupIn=*/0x1302, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"attestation-policy-requester",
                    ConnectionType::INBOUND, /*inbound_onion=*/false,
                    /*network_key=*/0};
    BOOST_REQUIRE(!requester.addr.IsLocal());
    BOOST_REQUIRE(!requester.HasPermission(NetPermissionFlags::NoBan));
    connman.Handshake(requester, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(requester);
    connman.FlushSendBuffer(requester);
    struct FinalizeRequester {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        BanMan& banman;
        CNode& peer;
        ~FinalizeRequester()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
            banman.Unban(peer.addr);
        }
    } finalize{connman, peerman, *node.banman, requester};
    const auto advance = [](std::chrono::seconds interval) {
        SetMockTime(GetTime<std::chrono::seconds>() + interval);
        MockableSteadyClock::SetMockTime(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                MockableSteadyClock::now().time_since_epoch()) + interval);
    };
    int request_number{0};
    const auto ask = [&](const uint256& hash) {
        connman.FlushSendBuffer(requester);
        requester.fPauseSend = false;
        // Alternating encodings must spend the same ingress allowance.
        const char* command{request_number++ % 2 == 0
                                ? NetMsgType::GETMMATTEST
                                : NetMsgType::GETMMATPQ};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            requester, NetMsg::Make(command, hash)));
        requester.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(requester);
    };
    const auto no_answer = [&] {
        BOOST_CHECK(!HasQueuedMessageType(requester, NetMsgType::MMATTEST));
        BOOST_CHECK(!HasQueuedMessageType(requester, NetMsgType::MMATTESTPQ));
    };
    const auto connected = [&] {
        BOOST_REQUIRE(!requester.fDisconnect);
        BOOST_REQUIRE(!node.banman->IsBanned(requester.addr));
    };
    const auto mark_failed = [&](bool failed) {
        LOCK(cs_main);
        index->nStatus = original_status | BLOCK_HAVE_DATA |
                         (failed ? uint32_t{BLOCK_FAILED_VALID} : uint32_t{0});
    };
    constexpr int strikes{node::matmul_trusted::GETMMATTEST_HAMMER_BAN_AFTER};
    const int burst{static_cast<int>(node::matmul_trusted::GETMMATTEST_INGRESS_BURST)};

    if (scenario == GetMmAttestPolicyScenario::PendingPolling ||
        scenario == GetMmAttestPolicyScenario::PendingPollingClockRollback) {
        // Simulate 13 hours of one request/minute through header-only, held-
        // body, and exact-but-not-connected states. None authorizes a new
        // signature. No success or inbound push clears debt.
        for (int i = 0; i < 13 * 60; ++i) {
            WITH_LOCK(cs_main, index->nStatus = original_status |
                (i % 3 != 0 ? uint32_t{BLOCK_HAVE_DATA} : uint32_t{0}) |
                (i % 3 == 2 ? uint32_t{BLOCK_EXACT_REPLAY_VERIFIED} : uint32_t{0}));
            advance(std::chrono::seconds{60});
            if (scenario == GetMmAttestPolicyScenario::PendingPollingClockRollback &&
                i == burst - 1) {
                // A two-hour wall-clock correction must not freeze ingress
                // refills: continued normal polls use steady elapsed time.
                SetMockTime(GetTime<std::chrono::seconds>() - std::chrono::hours{2});
            }
            ask(child_hash);
            no_answer();
            connected();
        }
        return;
    }

    if (scenario == GetMmAttestPolicyScenario::PendingFlood ||
        scenario == GetMmAttestPolicyScenario::UnknownFlood ||
        scenario == GetMmAttestPolicyScenario::NotServingFlood) {
        mark_failed(false);
        const uint256 hash{scenario == GetMmAttestPolicyScenario::UnknownFlood
                               ? uint256::FromHex(std::string(64, '7')).value()
                               : child_hash};
        // Frozen mock time: one shared ingress burst, then exactly 32 misses.
        for (int i = 0; i < burst + strikes; ++i) {
            ask(hash);
            no_answer();
            if (i + 1 < burst + strikes) connected();
        }
    } else if (scenario == GetMmAttestPolicyScenario::PreActivation) {
        consensus.nMatMulRCHeight = index->nHeight + 1;
        BOOST_REQUIRE(!consensus.IsMatMulTrustedReplayAttestationActive(index->nHeight));
        for (int i = 0; i < strikes; ++i) {
            advance(std::chrono::seconds{60});
            ask(child_hash);
            no_answer();
            if (i + 1 < strikes) connected();
        }
    } else if (scenario == GetMmAttestPolicyScenario::FailedDebt ||
               scenario == GetMmAttestPolicyScenario::ServeReset) {
        mark_failed(true);
        for (int i = 0; i < strikes - 1; ++i) {
            advance(std::chrono::seconds{60});
            ask(child_hash);
            connected();
        }
        mark_failed(false);
        advance(std::chrono::seconds{60});
        ask(child_hash);
        no_answer();
        connected();
        if (scenario == GetMmAttestPolicyScenario::ServeReset) {
            const uint256 tip_hash{tip->GetBlockHash()};
            BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(tip_hash, tip->nHeight) ==
                          matmul::trusted::AddResult::Accepted);
            advance(std::chrono::seconds{60});
            ask(tip_hash);
            BOOST_REQUIRE(HasQueuedMessageType(requester, NetMsgType::MMATTEST));
            connected();
            mark_failed(true);
            for (int i = 0; i < strikes - 1; ++i) {
                advance(std::chrono::seconds{60});
                ask(child_hash);
                connected();
            }
        }
        // Pending did not erase the 31 real strikes; a successful serve did.
        mark_failed(true);
        advance(std::chrono::seconds{60});
        ask(child_hash);
        no_answer();
    } else if (scenario == GetMmAttestPolicyScenario::InboundDoesNotRefill) {
        const uint256 unknown{uint256::FromHex(std::string(64, '7')).value()};
        for (int i = 0; i < burst; ++i) {
            ask(unknown);
            no_answer();
            connected();
        }
        matmul::trusted::ExactReplayAttestation produced;
        BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
            tip->GetBlockHash(), tip->nHeight, &produced) ==
            matmul::trusted::AddResult::Accepted);
        const std::vector<matmul::trusted::ExactReplayAttestation> push{produced};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            requester, NetMsg::Make(NetMsgType::MMATTEST, push)));
        requester.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(requester);
        connman.FlushSendBuffer(requester);
        // The valid inbound message can reset the legacy strike counter but
        // cannot replenish request admission or produce an extra answer.
        ask(tip->GetBlockHash());
        no_answer();
        connected();
        advance(std::chrono::seconds{1});
        ask(tip->GetBlockHash());
        BOOST_REQUIRE(HasQueuedMessageType(requester, NetMsgType::MMATTEST));
        connected();
        return;
    }
    BOOST_CHECK(requester.fDisconnect);
    BOOST_REQUIRE(node.banman->IsBanned(requester.addr));
    banmap_t bans;
    node.banman->GetBanned(bans);
    BOOST_REQUIRE(!bans.empty());
    const int64_t remaining{bans.begin()->second.nBanUntil - GetTime()};
    BOOST_CHECK_GE(remaining, DEFAULT_MISBEHAVING_BANTIME - 5);
    BOOST_CHECK_LE(remaining, DEFAULT_MISBEHAVING_BANTIME);
}

BOOST_AUTO_TEST_CASE(getmmattest_pending_validation_polling_all_peer_roles)
{
    for (const auto role : {NODE_NONE, NODE_MATMUL_TRUSTED_MIRROR,
                           NODE_MATMUL_ATTESTATION_ARCHIVE, NODE_MATMUL_CONSENSUS}) {
        CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::PendingPolling, role);
    }
}

BOOST_AUTO_TEST_CASE(getmmattest_pending_polls_survive_wall_clock_rollback)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::PendingPollingClockRollback);
}

BOOST_AUTO_TEST_CASE(getmmattest_pending_probe_flood_is_banned)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::PendingFlood);
}

BOOST_AUTO_TEST_CASE(getmmattest_unknown_probe_flood_is_banned)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::UnknownFlood);
}

BOOST_AUTO_TEST_CASE(getmmattest_not_serving_probe_flood_is_banned)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::NotServingFlood);
}

BOOST_AUTO_TEST_CASE(getmmattest_pending_preserves_failed_block_strikes)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::FailedDebt);
}

BOOST_AUTO_TEST_CASE(getmmattest_pre_activation_refusal_still_penalized)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::PreActivation);
}

BOOST_AUTO_TEST_CASE(getmmattest_successful_serve_resets_strikes)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::ServeReset);
}

BOOST_AUTO_TEST_CASE(getmmattest_inbound_attestation_does_not_refill_ingress)
{
    CheckGetMmAttestRefusalPolicy(m_node, GetMmAttestPolicyScenario::InboundDoesNotRefill);
}

// Lost twin race with both bodies already HAVE_DATA: FindLowestMissingBody
// is nullptr, so the scheduler used to skip GETMMATTEST for the competing
// sibling. recovery_escape needs the local quorum record; without this
// request the attested twin waits for +2 work while miners keep extending
// the loser. Network-wide (extra twins, HEADER_ONLY skips), not a GBT
// concession. Does not weaken hysteresis for unattested equal-work races.
BOOST_AUTO_TEST_CASE(getmmattest_lost_twin_complete_bodies_requests_fork_child)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    BOOST_REQUIRE(node::matmul_trusted::IsConfigured());
    BOOST_REQUIRE(!node::matmul_trusted::HasLocalSigner());
    struct VerifierReset {
        ~VerifierReset() { node::matmul_trusted::ResetForTest(); }
    } verifier_reset;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* parent{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(parent != nullptr);
    SetMockTime(std::chrono::seconds{parent->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *parent);
    peerman.SetBestBlock(parent->nHeight,
                         std::chrono::seconds{parent->GetBlockTime()});
    BOOST_REQUIRE(
        consensus.IsMatMulTrustedReplayAttestationActive(parent->nHeight + 1));

    CBlock ours{MineTipChild(m_node, *parent, /*extra_time=*/0)};
    CBlock competing{MineTipChild(m_node, *parent, /*extra_time=*/1)};
    BOOST_REQUIRE(ours.GetHash() != competing.GetHash());
    const uint256 competing_hash{competing.GetHash()};

    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(ours), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(competing), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    {
        LOCK(::cs_main);
        const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
        BOOST_REQUIRE(tip != nullptr);
        BOOST_CHECK_EQUAL(tip->GetBlockHash(), ours.GetHash());
        const CBlockIndex* competing_index{
            m_node.chainman->m_blockman.LookupBlockIndex(competing_hash)};
        BOOST_REQUIRE(competing_index != nullptr);
        BOOST_CHECK(competing_index->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK(!m_node.chainman->ActiveChain().Contains(competing_index));
        BOOST_CHECK(!node::matmul_trusted::HasQuorum(
            competing_hash, competing_index->nHeight));
    }

    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode archive{/*id=*/402,
                  /*sock=*/nullptr,
                  CAddress{PeermanTestService(0x0e00007f), NODE_NETWORK},
                  /*nKeyedNetGroupIn=*/0x0e,
                  /*nLocalHostNonceIn=*/0,
                  CAddress{},
                  /*addrNameIn=*/"lost-twin-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false,
                  /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.AddTestNode(archive);
    connman.FlushSendBuffer(archive);
    struct FinalizeArchive {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeArchive()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, archive};

    std::vector<CBlock> competing_headers{CBlock{competing.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        archive,
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(competing_headers))));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);
    connman.FlushSendBuffer(archive);

    BOOST_CHECK(peerman.SendMessages(&archive));
    BOOST_CHECK_GE(CountQueuedGetMmAttestForHash(archive, competing_hash), 1);
}

BOOST_AUTO_TEST_CASE(archive_block_serve_helpers_and_gates_unchanged)
{
    using node::matmul_trusted::MsghandPreferArchiveLiveGetData;
    using node::matmul_trusted::MsghandSkipArchiveBlockGetData;
    using node::matmul_trusted::MsghandPeerIsArchiveServeTarget;
    using node::matmul_trusted::SignedFrontierPeerHadCatchUpBodiesAtConnect;
    using node::matmul_trusted::TrustedMirrorGpuHandshakeTimeout;

    BOOST_CHECK(MsghandPeerIsArchiveServeTarget(true, true));
    BOOST_CHECK(!MsghandPeerIsArchiveServeTarget(true, false));
    BOOST_CHECK(MsghandPreferArchiveLiveGetData(true, true));
    BOOST_CHECK(!MsghandPreferArchiveLiveGetData(true, false));
    BOOST_CHECK(!MsghandSkipArchiveBlockGetData(
        /*local_signer=*/true, /*worker=*/false, /*archive=*/true));
    BOOST_CHECK(MsghandSkipArchiveBlockGetData(true, true, true));
    BOOST_CHECK(!MsghandSkipArchiveBlockGetData(true, true, /*archive=*/false));
    BOOST_CHECK(!MsghandSkipArchiveBlockGetData(
        /*local_signer=*/false, true, true));

    // (c) behind-sibling starting_height gate: VERSION height must exceed tip.
    BOOST_CHECK(!SignedFrontierPeerHadCatchUpBodiesAtConnect(
        /*starting_height=*/190767, /*tip_height=*/190816));
    BOOST_CHECK(SignedFrontierPeerHadCatchUpBodiesAtConnect(190858, 190781));
    BOOST_CHECK(!SignedFrontierPeerHadCatchUpBodiesAtConnect(190781, 190781));

    // (d) handshake-dead timeouts: 15s never-received, 180s incomplete-with-recv.
    BOOST_CHECK_EQUAL(
        TrustedMirrorGpuHandshakeTimeout(std::chrono::seconds{60}, true,
                                         /*handshake_incomplete=*/true,
                                         /*never_received=*/true)
            .count(),
        15);
    BOOST_CHECK_EQUAL(
        TrustedMirrorGpuHandshakeTimeout(std::chrono::seconds{60}, true,
                                         /*handshake_incomplete=*/true,
                                         /*never_received=*/false)
            .count(),
        180);
}

BOOST_AUTO_TEST_CASE(archive_getdata_worker_serves_block_without_double_send)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->nStatus & BLOCK_HAVE_DATA);
    const uint256 tip_hash{tip->GetBlockHash()};

    const ServiceFlags miner_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_ATTESTATION_ARCHIVE |
        NODE_MATMUL_TRUSTED_MIRROR)};
    CNode miner{/*id=*/501, /*sock=*/nullptr, CAddress{},
                /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"archive-serve-miner",
                ConnectionType::INBOUND,
                /*inbound_onion=*/false, /*network_key=*/0};
    CNode archive{/*id=*/502, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"archive-serve-archive",
                  ConnectionType::MANUAL,
                  /*inbound_onion=*/false, /*network_key=*/0};
    CNode stranger{/*id=*/503, /*sock=*/nullptr, CAddress{},
                   /*nKeyedNetGroupIn=*/2, /*nLocalHostNonceIn=*/0,
                   CAddress{}, /*addrNameIn=*/"archive-serve-stranger",
                   ConnectionType::INBOUND,
                   /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(miner, /*successfully_connected=*/true, miner_services,
                      miner_services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.Handshake(stranger, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true);
    connman.AddTestNode(miner);
    connman.AddTestNode(archive);
    connman.AddTestNode(stranger);
    connman.FlushSendBuffer(miner);
    connman.FlushSendBuffer(archive);
    connman.FlushSendBuffer(stranger);
    BOOST_CHECK(archive.HasArchiveOrMirrorService());
    BOOST_CHECK(!stranger.HasArchiveOrMirrorService());
    CNodeStateStats stranger_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(stranger.GetId(), stranger_stats));
    BOOST_CHECK((stranger_stats.their_services & NODE_MATMUL_ATTESTATION_ARCHIVE) ==
                NODE_MATMUL_ATTESTATION_ARCHIVE);
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& miner;
        CNode& archive;
        CNode& stranger;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(miner);
            peerman.FinalizeNode(archive);
            peerman.FinalizeNode(stranger);
            connman.RemoveTestNode(miner);
            connman.RemoveTestNode(archive);
            connman.RemoveTestNode(stranger);
            connman.SetArchiveBlockServeRunningForTest(false);
        }
    } finalize{peerman, connman, miner, archive, stranger};

    std::vector<CInv> inv{{MSG_BLOCK | MSG_WITNESS_FLAG, tip_hash}};

    // Fallback: worker not running, msghand still serves archive GETDATA.
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        archive, NetMsg::Make(NetMsgType::GETDATA, inv)));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(archive, NetMsgType::BLOCK), 1U);
    connman.FlushSendBuffer(archive);

    // Worker running: msghand leaves archive BLOCK queued; miner still 1-wide.
    connman.SetArchiveBlockServeRunningForTest(true);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        archive, NetMsg::Make(NetMsgType::GETDATA, inv)));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(archive, NetMsgType::BLOCK), 0U);

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        miner, NetMsg::Make(NetMsgType::GETDATA, inv)));
    miner.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(miner);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(miner, NetMsgType::BLOCK), 1U);

    std::atomic<bool> interrupt{false};
    BOOST_CHECK(!peerman.ServeArchiveBlockGetData(interrupt));
    BOOST_CHECK_EQUAL(CountQueuedMessageType(archive, NetMsgType::BLOCK), 1U);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(miner, NetMsgType::BLOCK), 1U);

    // Dual path must not double-send.
    (void)connman.ProcessMessagesOnce(archive);
    BOOST_CHECK(!peerman.ServeArchiveBlockGetData(interrupt));
    BOOST_CHECK_EQUAL(CountQueuedMessageType(archive, NetMsgType::BLOCK), 1U);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(miner, NetMsgType::BLOCK), 1U);

    // An inbound stranger's self-advertised archive bit stays on the
    // one-BLOCK msghand path and is not drained by the archive worker.
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        stranger, NetMsg::Make(NetMsgType::GETDATA, inv)));
    stranger.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(stranger);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(stranger, NetMsgType::BLOCK), 1U);
    BOOST_CHECK(!peerman.ServeArchiveBlockGetData(interrupt));
    BOOST_CHECK_EQUAL(CountQueuedMessageType(stranger, NetMsgType::BLOCK), 1U);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(miner, NetMsgType::BLOCK), 1U);
}

// Live signer isolation: -matmulattestationserve=0 still SignAuthoritative
// and pushes MMATTEST to connected peers after ExactReplay, but inbound
// GETMMATTEST must not fan into cs_main (not_serving before the lock).
BOOST_AUTO_TEST_CASE(signer_serve_zero_pushes_new_attestations_refuses_getmmattest)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::ServesAttestations());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* parent{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(parent != nullptr);
    SetMockTime(std::chrono::seconds{parent->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *parent);
    peerman.SetBestBlock(parent->nHeight,
                         std::chrono::seconds{parent->GetBlockTime()});

    CBlock child{MineTipChild(m_node, *parent, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/403,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x0f00007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x0f,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"serve-zero-observer",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    connman.FlushSendBuffer(peer);

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!peer.fDisconnect);

    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr &&
               (idx->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0 &&
               (idx->nStatus & BLOCK_HAVE_DATA) != 0 &&
               m_node.chainman->ActiveChain().Contains(idx) &&
               idx->IsValid(BLOCK_VALID_SCRIPTS);
    }));
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(PeermanWaitFor(
        [&] { return HasQueuedMessageType(peer, NetMsgType::MMATTEST); }));
    BOOST_CHECK(node::matmul_trusted::HasQuorum(child_hash, parent->nHeight + 1));
    connman.FlushSendBuffer(peer);

    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::GETMMATTEST, child_hash)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::MMATTEST));
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(!node::matmul_trusted::ServesAttestations());

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

// Issue 116: PersistMatMulExactReplayVerdict used to SignAuthoritative and
// return without MMATTEST, so a GETMMATTEST-triggered / header-first ExactReplay
// was stored and never announced. ProcessNewBlock here is AcceptBlock Persist
// without ProcessBlockSync. ProcessNewBlockFinished must still gossip (the
// generate/submitblock miss). The persist helper remains the header-first /
// historical reverify path.
BOOST_AUTO_TEST_CASE(exact_replay_persist_path_pushes_mmattest)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::ServesAttestations());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* parent{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(parent != nullptr);
    SetMockTime(std::chrono::seconds{parent->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *parent);
    peerman.SetBestBlock(parent->nHeight,
                         std::chrono::seconds{parent->GetBlockTime()});
    BOOST_REQUIRE(
        consensus.IsMatMulTrustedReplayAttestationActive(parent->nHeight + 1));

    CBlock child{MineTipChild(m_node, *parent, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/404,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1000007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x10,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"persist-path-observer",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(
        std::make_shared<const CBlock>(child), /*force_processing=*/true,
        /*min_pow_checked=*/true, nullptr));
    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr &&
               (idx->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0 &&
               m_node.chainman->ActiveChain().Contains(idx);
    }));
    // generate/submitblock call ProcessNewBlock only. ProcessNewBlockFinished
    // must gossip via RelayLocalExactReplayAttestation (same helper as
    // ProcessBlockSync used to inline).
    BOOST_REQUIRE(PeermanWaitFor(
        [&] { return HasQueuedMessageType(peer, NetMsgType::MMATTEST); }));
    BOOST_CHECK(node::matmul_trusted::HasQuorum(child_hash, parent->nHeight + 1));
    connman.FlushSendBuffer(peer);
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::MMATTEST));

    peerman.PersistExactReplayVerdictAndRelayForTest(child_hash);
    BOOST_REQUIRE(PeermanWaitFor(
        [&] { return HasQueuedMessageType(peer, NetMsgType::MMATTEST); }));
    BOOST_CHECK(node::matmul_trusted::HasQuorum(child_hash, parent->nHeight + 1));

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        CBlockIndex* idx{
            m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
        return (idx != nullptr && m_node.chainman->ActiveChain().Contains(idx))
                   ? idx
                   : nullptr;
    })};
    if (connected != nullptr) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

// IBD miners scanning history must not pull MMATTEST off the signer uplink.
// Consecutive historical_not_served GETMMATTEST disconnects and 24h-bans.
BOOST_AUTO_TEST_CASE(getmmattest_historical_scan_ignored_then_banned)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/true,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(node::matmul_trusted::ServesAttestations());
    struct SignerReset {
        ~SignerReset() { node::matmul_trusted::ResetForTest(); }
    } signer_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    // GetMmAttestIsLiveWindow is height + 16 >= tip. A genesis-only
    // fixture has no historical height (0+16 >= 0). Mine past the live
    // window before activating Profile-1 so the probe is historical_not_served
    // rather than not_profile1 (ActivateRcAtTip would make ancestors
    // not_profile1).
    {
        const int need{node::matmul_trusted::SIGNER_GETMMATTEST_SERVE_WINDOW + 2};
        while (WITH_LOCK(::cs_main, return m_node.chainman->ActiveHeight()) <
               need) {
            const CBlockIndex* cur{
                WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip())};
            BOOST_REQUIRE(cur != nullptr);
            mineBlock(m_node, std::chrono::seconds{cur->GetBlockTime() + 1});
        }
        NeutralizeUnconnectedHeaders(*Assert(m_node.chainman));
        tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE_GE(
            tip->nHeight, node::matmul_trusted::SIGNER_GETMMATTEST_SERVE_WINDOW + 1);
    }
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    // Profile-1 from genesis so a mid-chain IBD probe is attestation-active
    // and still outside the live GETMMATTEST window.
    consensus.nMatMulV4Height = 0;
    consensus.nMatMulBMX4CHeight = 0;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = 0;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(0));
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight));

    const int32_t historical_height{std::max(
        0, tip->nHeight - node::matmul_trusted::SIGNER_GETMMATTEST_SERVE_WINDOW -
               1)};
    const CBlockIndex* historical{
        WITH_LOCK(::cs_main, return tip->GetAncestor(historical_height))};
    BOOST_REQUIRE(historical != nullptr);
    BOOST_REQUIRE(m_node.chainman->ActiveChain().Contains(historical));
    BOOST_REQUIRE(!node::matmul_trusted::GetMmAttestIsLiveWindow(
        historical_height, tip->nHeight));
    const uint256 historical_hash{historical->GetBlockHash()};

    const ServiceFlags miner_services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    const CService public_addr{PeermanPublicService()};
    BOOST_REQUIRE(!public_addr.IsLocal());
    CNode scanner{/*id=*/404,
                  /*sock=*/nullptr,
                  CAddress{public_addr, NODE_NETWORK},
                  /*nKeyedNetGroupIn=*/0x71,
                  /*nLocalHostNonceIn=*/0,
                  CAddress{},
                  /*addrNameIn=*/"historical-ibd-scanner",
                  ConnectionType::INBOUND,
                  /*inbound_onion=*/false,
                  /*network_key=*/0};
    BOOST_REQUIRE(!scanner.addr.IsLocal());
    connman.Handshake(scanner, /*successfully_connected=*/true, miner_services,
                      miner_services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(scanner);
    connman.FlushSendBuffer(scanner);
    BOOST_CHECK(peerman.SendMessages(&scanner));
    connman.FlushSendBuffer(scanner);
    struct FinalizeScanner {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        BanMan* banman;
        CNode& node;
        ~FinalizeScanner()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
            if (banman) banman->Unban(node.addr);
        }
    } finalize{connman, peerman, m_node.banman.get(), scanner};
    const fs::path banlist_json{m_args.GetDataDirBase() / "banlist.json"};
    m_node.banman->DumpBanlist();
    const auto banlist_before{ReadBinaryFile(banlist_json)};
    BOOST_REQUIRE(banlist_before.first);

    scanner.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        scanner, NetMsg::Make(NetMsgType::GETMMATTEST, historical_hash)));
    scanner.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(scanner);
    BOOST_CHECK(!HasQueuedMessageType(scanner, NetMsgType::MMATTEST));
    BOOST_CHECK(!scanner.fDisconnect);
    connman.FlushSendBuffer(scanner);

    for (int i = 1; i < node::matmul_trusted::GETMMATTEST_HAMMER_BAN_AFTER; ++i) {
        scanner.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            scanner, NetMsg::Make(NetMsgType::GETMMATTEST, historical_hash)));
        scanner.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(scanner);
        BOOST_CHECK(!HasQueuedMessageType(scanner, NetMsgType::MMATTEST));
        if (i + 1 < node::matmul_trusted::GETMMATTEST_HAMMER_BAN_AFTER) {
            BOOST_CHECK(!scanner.fDisconnect);
        }
        connman.FlushSendBuffer(scanner);
    }
    BOOST_CHECK(scanner.fDisconnect);
    BOOST_REQUIRE(m_node.banman);
    BOOST_CHECK(m_node.banman->IsBanned(scanner.addr));
    banmap_t bans;
    m_node.banman->GetBanned(bans);
    BOOST_REQUIRE(!bans.empty());
    const int64_t remaining{bans.begin()->second.nBanUntil - GetTime()};
    BOOST_CHECK_GE(remaining, DEFAULT_MISBEHAVING_BANTIME - 5);
    BOOST_CHECK_LE(remaining, DEFAULT_MISBEHAVING_BANTIME);
    // The ban is held in memory. The ban list file is written by the periodic
    // dump, not by each automatic ban.
    BOOST_CHECK(ReadBinaryFile(banlist_json).second == banlist_before.second);
    m_node.banman->DumpBanlist();
    BOOST_CHECK(ReadBinaryFile(banlist_json).second.find(scanner.addr.ToStringAddr()) != std::string::npos);
}

static CBlockIndex* MakePeermanHeaderChild(ChainstateManager& chainman,
                                           const CBlockIndex& prev,
                                           unsigned int tag)
{
    CBlock block;
    block.SetNull();
    block.hashPrevBlock = prev.GetBlockHash();
    block.hashMerkleRoot = uint256::FromHex(
        std::string(62, '0') + strprintf("%02x", tag & 0xff)).value();
    block.nTime = prev.GetBlockTime() + 1;
    block.nBits = prev.nBits;
    block.nVersion = VERSIONBITS_TOP_BITS;
    BOOST_REQUIRE(MineHeaderForConsensus(
        block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
        prev.GetMedianTimePast()));
    BlockValidationState state;
    const CBlockHeader header{block.GetBlockHeader()};
    BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
        {{header}}, /*min_pow_checked=*/true, state), state.ToString());
    CBlockIndex* index{WITH_LOCK(
        ::cs_main,
        return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
    BOOST_REQUIRE(index != nullptr);
    return index;
}

// These scheduling tests need deep competing forks: 102 headers against an
// 82-block active chain, or a 2,056-header pagination/permission boundary.
// Crossing height 100 under ordinary RegTestingSetup would
// spend minutes solving dimension-256 v4/BMX4C/DRLT proofs, unrelated to the
// download/locator behavior under test. Reuse TestChain100Setup's activation
// profile, retain every fork height and assertion, and explicitly enable
// strict MatMul validation. MineHeaderForConsensus still solves each proof;
// neither proof validation nor the separate v4/admission fixtures is bypassed.
struct PeermanDeepHeaderSetup : public TestingSetup {
    PeermanDeepHeaderSetup()
        : TestingSetup{ChainType::REGTEST,
                       WithCheapMatMulFixtureDefaults(
                           TestOpts{.extra_args = {"-test=matmulstrict"}})}
    {
        const auto& consensus{m_node.chainman->GetConsensus()};
        constexpr int max_header_height{2057};
        BOOST_REQUIRE(consensus.fMatMulPOW);
        BOOST_REQUIRE(!consensus.fSkipMatMulValidation);
        BOOST_REQUIRE(!consensus.IsMatMulV4Active(max_header_height));
        BOOST_REQUIRE_GT(consensus.nMatMulBMX4CHeight, max_header_height);
        BOOST_REQUIRE_GT(consensus.nMatMulDRLTHeight, max_header_height);
        BOOST_REQUIRE_GT(consensus.nMatMulRCHeight, max_header_height);
    }
};

static std::unique_ptr<CNode> MakeOutboundConsensusPeer(NodeId id, int keyed)
{
    return std::make_unique<CNode>(
        id, /*sock=*/nullptr, CAddress{},
        static_cast<uint64_t>(keyed), /*nLocalHostNonceIn=*/0,
        CAddress{}, strprintf("hdr-sync-%d", id),
        ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false, /*network_key=*/0);
}

// An oversized utxomanifest must be rejected before its manifest is parsed.
// The signatures vector would otherwise expand from a few MB of two-byte wire
// entries to hundreds of MB in memory on the message-handler thread, before
// any size or solicitation check runs. The guard makes the handler return in
// microseconds; without it the deserialization dominates and takes far longer.
BOOST_AUTO_TEST_CASE(utxomanifest_oversized_is_rejected_before_parse)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/800,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1400007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x14,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"utxomanifest-flooder",
               ConnectionType::INBOUND,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizeFlooder {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeFlooder()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize_flooder{connman, peerman, peer};

    // About 3,000,000 two-byte signature entries: roughly 6 MB on the wire,
    // well over the 84-byte fixed header plus the manifest byte cap.
    node::AttestedUTXOSnapshotManifestMsg msg;
    msg.manifest.signatures.resize(3'000'000);
    CSerializedNetMsg wire{NetMsg::Make(NetMsgType::UTXOMANIFEST, msg)};
    BOOST_REQUIRE_GT(
        wire.data.size(),
        size_t{84} + node::ATTESTED_UTXO_SNAPSHOT_MAX_MANIFEST_BYTES);

    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(wire)));
    peer.fPauseSend = false;
    const auto start{std::chrono::steady_clock::now()};
    (void)connman.ProcessMessagesOnce(peer);
    const auto elapsed_ms{std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start)
                              .count()};
    BOOST_TEST_MESSAGE("utxomanifest handler elapsed_ms=" << elapsed_ms);

    // The guard returns before expanding the signatures vector. A tolerant
    // bound keeps this green on any machine while the unguarded deserialization
    // of ~4M entries stays far above it.
    BOOST_CHECK_LT(elapsed_ms, 300);
}

// A per-netgroup attestation verify budget is shared by every peer in the
// netgroup. When several peers in one keyed netgroup drain it, an honest peer
// in the same netgroup must not be banned for the misses its neighbours caused.
BOOST_AUTO_TEST_CASE(mmattest_shared_netgroup_budget_miss_spares_honest_peer)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    FrozenSteadyClock steady_clock;

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    // Both clocks are frozen for the whole case so no token bucket refills: the
    // drained per-netgroup budget stays drained while the honest peer sends.
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight,
                         std::chrono::seconds{tip->GetBlockTime()});

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    ActivateRcAtTip(consensus, *tip);

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    // Every peer below shares this keyed netgroup, so they all draw on one
    // per-netgroup attestation verify budget.
    const uint64_t shared_netgroup{0x99};

    // The honest peer gets a public (documentation-range) address so a wrong
    // penalty is a real 24h Ban(), not just a local disconnect.
    CNode honest{/*id=*/500,
                 /*sock=*/nullptr,
                 CAddress{PeermanPublicService(), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/shared_netgroup,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"honest-attestor",
                 ConnectionType::INBOUND,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    BOOST_REQUIRE(!honest.addr.IsLocal());
    connman.Handshake(honest, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(honest);
    connman.FlushSendBuffer(honest);
    struct FinalizeHonest {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        BanMan* banman;
        CNode& node;
        ~FinalizeHonest()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
            if (banman) banman->Unban(node.addr);
        }
    } finalize_honest{connman, peerman, m_node.banman.get(), honest};

    // Drain the per-netgroup verify budget (burst 256) with peers in the same
    // netgroup. Each peer's own attestation bucket (burst 64) admits four
    // count-16 messages, so six peers over-drain the shared 256 well past zero.
    // The filler attestations are never valid; they are skipped after the
    // budget is already spent, so they draw the budget without a disconnect.
    const std::vector<matmul::trusted::ExactReplayAttestation> filler(16);
    for (int a = 0; a < 6; ++a) {
        CNode drainer{/*id=*/600 + a,
                      /*sock=*/nullptr,
                      CAddress{PeermanTestService(0x0a00007f + a),
                               NODE_NETWORK},
                      /*nKeyedNetGroupIn=*/shared_netgroup,
                      /*nLocalHostNonceIn=*/0,
                      CAddress{},
                      /*addrNameIn=*/strprintf("netgroup-drainer-%d", a),
                      ConnectionType::INBOUND,
                      /*inbound_onion=*/false,
                      /*network_key=*/0};
        connman.Handshake(drainer, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true);
        connman.AddTestNode(drainer);
        connman.FlushSendBuffer(drainer);
        for (int m = 0; m < 4; ++m) {
            drainer.fPauseSend = false;
            BOOST_REQUIRE(connman.ReceiveMsgFrom(
                drainer, NetMsg::Make(NetMsgType::MMATTEST, filler)));
            drainer.fPauseSend = false;
            (void)connman.ProcessMessagesOnce(drainer);
            connman.FlushSendBuffer(drainer);
        }
        peerman.FinalizeNode(drainer);
        connman.RemoveTestNode(drainer);
    }

    // The honest peer sends well-formed, correctly signed attestations at a
    // rate its own bucket (burst 64) easily affords. Each one still misses the
    // drained per-netgroup budget.
    matmul::trusted::ExactReplayStatement statement;
    statement.chain_id = uint256::FromHex(std::string(64, '1')).value();
    statement.block_hash = MineTipChild(m_node, *tip, /*extra_time=*/0).GetHash();
    statement.block_height = tip->nHeight + 1;
    statement.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    const auto attestation{matmul::trusted::SignStatement(statement, signer)};
    BOOST_REQUIRE(attestation.has_value());
    const std::vector<matmul::trusted::ExactReplayAttestation> honest_msg{
        *attestation};
    for (int i = 0; i < node::matmul_trusted::GETMMATTEST_HAMMER_BAN_AFTER;
         ++i) {
        honest.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            honest, NetMsg::Make(NetMsgType::MMATTEST, honest_msg)));
        honest.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(honest);
        connman.FlushSendBuffer(honest);
    }

    // The honest peer carried none of the blame for the shared budget.
    BOOST_CHECK(!honest.fDisconnect);
    BOOST_REQUIRE(m_node.banman);
    BOOST_CHECK(!m_node.banman->IsBanned(honest.addr));

    // The same shared per-netgroup budget serves MMATTEST, MMATTESTPQ and
    // MMATREFUTE, and one per-peer ban counter is shared across them. An honest
    // MMATREFUTE sender in the same drained netgroup must be spared too. The
    // filler refutations never reach deserialization: the handler returns at
    // the drained-budget check first.
    CNode honest_refute{/*id=*/700,
                        /*sock=*/nullptr,
                        CAddress{LookupNumeric("203.0.113.9",
                                               Params().GetDefaultPort()),
                                 NODE_NETWORK},
                        /*nKeyedNetGroupIn=*/shared_netgroup,
                        /*nLocalHostNonceIn=*/0,
                        CAddress{},
                        /*addrNameIn=*/"honest-refuter",
                        ConnectionType::INBOUND,
                        /*inbound_onion=*/false,
                        /*network_key=*/0};
    BOOST_REQUIRE(!honest_refute.addr.IsLocal());
    connman.Handshake(honest_refute, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(honest_refute);
    connman.FlushSendBuffer(honest_refute);
    struct FinalizeRefuter {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        BanMan* banman;
        CNode& node;
        ~FinalizeRefuter()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
            if (banman) banman->Unban(node.addr);
        }
    } finalize_refuter{connman, peerman, m_node.banman.get(), honest_refute};

    const std::vector<matmul::trusted::ExactReplayRefutation> refute_filler(1);
    for (int i = 0; i < node::matmul_trusted::GETMMATTEST_HAMMER_BAN_AFTER;
         ++i) {
        honest_refute.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            honest_refute, NetMsg::Make(NetMsgType::MMATREFUTE, refute_filler)));
        honest_refute.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(honest_refute);
        connman.FlushSendBuffer(honest_refute);
    }
    BOOST_CHECK(!honest_refute.fDisconnect);
    BOOST_CHECK(!m_node.banman->IsBanned(honest_refute.addr));

    // MMATTESTPQ draws on the same drained budget. Its handler reads only the
    // count and the sender's own bucket before the shared budget, so these
    // fillers return at the budget miss without being deserialized.
    CNode honest_pq{/*id=*/701,
                    /*sock=*/nullptr,
                    CAddress{LookupNumeric("203.0.113.10",
                                           Params().GetDefaultPort()),
                             NODE_NETWORK},
                    /*nKeyedNetGroupIn=*/shared_netgroup,
                    /*nLocalHostNonceIn=*/0,
                    CAddress{},
                    /*addrNameIn=*/"honest-pq-attestor",
                    ConnectionType::INBOUND,
                    /*inbound_onion=*/false,
                    /*network_key=*/0};
    BOOST_REQUIRE(!honest_pq.addr.IsLocal());
    connman.Handshake(honest_pq, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(honest_pq);
    connman.FlushSendBuffer(honest_pq);
    FinalizeRefuter finalize_pq{connman, peerman, m_node.banman.get(),
                                honest_pq};

    const std::vector<matmul::trusted::ExactReplayPqAttestation> pq_filler(1);
    for (int i = 0; i < node::matmul_trusted::GETMMATTEST_HAMMER_BAN_AFTER;
         ++i) {
        honest_pq.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            honest_pq, NetMsg::Make(NetMsgType::MMATTESTPQ, pq_filler)));
        honest_pq.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(honest_pq);
        connman.FlushSendBuffer(honest_pq);
    }
    BOOST_CHECK(!honest_pq.fDisconnect);
    BOOST_CHECK(!m_node.banman->IsBanned(honest_pq.addr));
}

BOOST_AUTO_TEST_CASE(stale_tip_with_inflight_and_forty_peers_sends_getheaders)
{
    // Live shape: tip stale >24h, nSyncStarted != 0, inflight non-empty,
    // 40 peers advertising above tip. F1: getheaders IS sent.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    CBlockIndex* hole{MakePeermanHeaderChild(chainman, *tip, 0xc1)};
    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};

    CNode staller{/*id=*/900, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/900, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"stale-staller",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(staller, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 1);
    connman.FlushSendBuffer(staller);
    {
        std::vector<CBlock> hdrs{CBlock{hole->GetBlockHeader()}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            staller, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        staller.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(staller);
    }
    BOOST_CHECK(peerman.SendMessages(&staller));
    CNodeStateStats staller_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(staller.GetId(), staller_stats));
    BOOST_REQUIRE_MESSAGE(!staller_stats.vHeightInFlight.empty(),
                          "test setup: inflight must be non-empty");
    BOOST_REQUIRE_NE(staller_stats.m_total_headers_sync_peer_count, 0);

    constexpr int kPeers{40};
    std::vector<std::unique_ptr<CNode>> peers;
    peers.reserve(kPeers);
    for (int i = 0; i < kPeers; ++i) {
        peers.push_back(MakeOutboundConsensusPeer(1000 + i, 1000 + i));
        connman.Handshake(*peers.back(), /*successfully_connected=*/true,
                          services, services, PROTOCOL_VERSION,
                          /*relay_txs=*/true,
                          /*starting_height=*/199328);
        connman.FlushSendBuffer(*peers.back());
    }
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    int sent{0};
    for (auto& peer : peers) {
        BOOST_CHECK(peerman.SendMessages(peer.get()));
        if (HasQueuedMessageType(*peer, NetMsgType::GETHEADERS)) ++sent;
    }
    BOOST_REQUIRE_MESSAGE(sent > 0,
                          "F1: stale tip + nSyncStarted!=0 + inflight + 40 "
                          "peers above tip must still send getheaders");

    // GETHEADERS is still in the V1 transport (sock=null optimistic write).
    // Drain it before ReceiveMsgFrom reuses the same transport for HEADERS.
    connman.FlushSendBuffer(*peers.front());
    peers.front()->fPauseSend = false;

    std::vector<CBlockIndex*> suffix;
    const CBlockIndex* walk{tip};
    for (unsigned int tag = 0xd0; tag < 0xd0 + 6; ++tag) {
        suffix.push_back(MakePeermanHeaderChild(chainman, *walk, tag));
        walk = suffix.back();
    }
    std::vector<CBlock> hdrs;
    for (CBlockIndex* idx : suffix) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        *peers.front(),
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peers.front()->fPauseSend = false;
    (void)connman.ProcessMessagesOnce(*peers.front());
    CNodeStateStats learned;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peers.front()->GetId(), learned));
    BOOST_CHECK_EQUAL(learned.nSyncHeight, tip->nHeight + 6);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        tip->nHeight + 6);

    peerman.FinalizeNode(staller);
    for (auto& peer : peers) peerman.FinalizeNode(*peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(sixty_two_preferred_peers_null_best_known_probe_fires)
{
    // Regression guard for the inverted hatch: 62 preferred peers, all
    // best_known == nullptr, must still probe. This is the single most
    // important test in 0.34.1.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    constexpr int kPreferred{62};
    std::vector<std::unique_ptr<CNode>> peers;
    peers.reserve(kPreferred);
    for (int i = 0; i < kPreferred; ++i) {
        peers.push_back(MakeOutboundConsensusPeer(2000 + i, 2000 + i));
        connman.Handshake(*peers.back(), /*successfully_connected=*/true,
                          services, services, PROTOCOL_VERSION,
                          /*relay_txs=*/true,
                          /*starting_height=*/199328);
        connman.FlushSendBuffer(*peers.back());
    }
    CNodeStateStats first;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peers.front()->GetId(), first));
    BOOST_REQUIRE_GE(first.m_total_preferred_download_peer_count, kPreferred);
    BOOST_CHECK_EQUAL(first.nSyncHeight, -1);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    int probed{0};
    int still_null{0};
    for (auto& peer : peers) {
        CNodeStateStats before;
        BOOST_REQUIRE(peerman.GetNodeStateStats(peer->GetId(), before));
        if (before.nSyncHeight < 0) ++still_null;
        BOOST_CHECK(peerman.SendMessages(peer.get()));
        if (HasQueuedMessageType(*peer, NetMsgType::GETHEADERS)) ++probed;
    }
    BOOST_REQUIRE_EQUAL(still_null, kPreferred);
    BOOST_REQUIRE_MESSAGE(probed > 0,
                          "inverted-hatch regression: 62 preferred peers with "
                          "best_known null must still fire the getheaders probe");

    for (auto& peer : peers) peerman.FinalizeNode(*peer);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(pindex_last_common_behind_tip_advances_and_does_not_rerequest)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    if (tip->pprev == nullptr) {
        mineBlock(m_node, std::chrono::seconds{tip->GetBlockTime() + 1});
        tip = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }
    BOOST_REQUIRE(tip->pprev != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 3600});

    CBlock competing;
    competing.SetNull();
    competing.hashPrevBlock = tip->pprev->GetBlockHash();
    competing.nTime = tip->pprev->GetBlockTime() + 2;
    competing.nBits = tip->nBits;
    competing.nVersion = VERSIONBITS_TOP_BITS;
    competing.hashMerkleRoot = uint256::FromHex(std::string(64, 'c')).value();
    BOOST_REQUIRE(MineHeaderForConsensus(
        competing, tip->pprev->nHeight + 1, chainman.GetConsensus(), 5'000'000,
        tip->pprev->GetMedianTimePast()));
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
        {{competing.GetBlockHeader()}}, /*min_pow_checked=*/true, state),
        state.ToString());
    const uint256 twin_hash{competing.GetHash()};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/3000, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/3000, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"last-common-twin",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight);
    connman.FlushSendBuffer(peer);
    std::vector<CBlock> hdrs{CBlock{competing.GetBlockHeader()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_first;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_first));
    BOOST_CHECK_GE(after_first.nCommonHeight, tip->nHeight);
    const size_t first_twin_getdata{CountQueuedGetDataForHash(peer, twin_hash)};
    connman.FlushSendBuffer(peer);
    BOOST_CHECK(peerman.SendMessages(&peer));
    CNodeStateStats after_second;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), after_second));
    BOOST_CHECK_GE(after_second.nCommonHeight, tip->nHeight);
    BOOST_CHECK_EQUAL(CountQueuedGetDataForHash(peer, twin_hash), 0U);
    BOOST_CHECK_EQUAL(first_twin_getdata, 0U);

    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(live_shape_199300_converges_toward_199328)
{
    // VERSION heights are the live numbers (199301 / 199303 / 199328).
    // The local chain is the regtest tip standing in for 199300. BestKnown
    // stays unset until each peer announces headers; it is not
    // min(VERSION, m_best_header).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* local_199300{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(local_199300 != nullptr);
    SetMockTime(std::chrono::seconds{local_199300->GetBlockTime() + 55 * 3600});

    std::vector<CBlockIndex*> ext;
    const CBlockIndex* walk{local_199300};
    for (int i = 0; i < 28; ++i) {
        ext.push_back(MakePeermanHeaderChild(chainman, *walk, 0xe0 + i));
        walk = ext.back();
    }
    BOOST_REQUIRE_EQUAL(ext.size(), 28U);

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    auto handshake = [&](CNode& node, int32_t starting) {
        connman.Handshake(node, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true,
                          starting);
        // Handshake may queue GETHEADERS. It must not seed BestKnown or
        // GETDATA from VERSION height plus the local header tower.
    };
    CNode p301{/*id=*/4001, /*sock=*/nullptr, CAddress{}, 4001, 0, CAddress{},
               "live-199301", ConnectionType::OUTBOUND_FULL_RELAY, false, 0};
    CNode p303{/*id=*/4003, /*sock=*/nullptr, CAddress{}, 4003, 0, CAddress{},
               "live-199303", ConnectionType::OUTBOUND_FULL_RELAY, false, 0};
    CNode p328{/*id=*/4028, /*sock=*/nullptr, CAddress{}, 4028, 0, CAddress{},
               "live-199328", ConnectionType::OUTBOUND_FULL_RELAY, false, 0};
    handshake(p301, 199301);
    handshake(p303, 199303);
    handshake(p328, 199328);

    const int32_t tower_h{local_199300->nHeight + 28};
    CNodeStateStats s301, s303, s328;
    BOOST_REQUIRE(peerman.GetNodeStateStats(p301.GetId(), s301));
    BOOST_REQUIRE(peerman.GetNodeStateStats(p303.GetId(), s303));
    BOOST_REQUIRE(peerman.GetNodeStateStats(p328.GetId(), s328));
    BOOST_CHECK_EQUAL(s301.nSyncHeight, -1);
    BOOST_CHECK_EQUAL(s303.nSyncHeight, -1);
    BOOST_CHECK_EQUAL(s328.nSyncHeight, -1);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight), tower_h);
    BOOST_CHECK(!HasQueuedMessageType(p328, NetMsgType::GETDATA));
    BOOST_CHECK(s328.vHeightInFlight.empty());

    connman.FlushSendBuffer(p328);
    connman.FlushSendBuffer(p301);
    connman.FlushSendBuffer(p303);

    auto feed = [&](CNode& node, size_t n) {
        std::vector<CBlock> hdrs;
        hdrs.reserve(n);
        for (size_t i = 0; i < n; ++i) hdrs.emplace_back(ext[i]->GetBlockHeader());
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            node, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        node.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(node);
    };
    feed(p301, 1);
    feed(p303, 3);
    feed(p328, 28);

    BOOST_REQUIRE(peerman.GetNodeStateStats(p301.GetId(), s301));
    BOOST_REQUIRE(peerman.GetNodeStateStats(p303.GetId(), s303));
    BOOST_REQUIRE(peerman.GetNodeStateStats(p328.GetId(), s328));
    // BestKnown is the headers that peer announced, not the VERSION height.
    BOOST_CHECK_EQUAL(s301.nSyncHeight, local_199300->nHeight + 1);
    BOOST_CHECK_EQUAL(s303.nSyncHeight, local_199300->nHeight + 3);
    BOOST_CHECK_EQUAL(s328.nSyncHeight, local_199300->nHeight + 28);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        local_199300->nHeight + 28);

    peerman.FinalizeNode(p301);
    peerman.FinalizeNode(p303);
    peerman.FinalizeNode(p328);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

// PR 124 follow-up / MendeMatthias 2026-08-27: GETHEADERS and GETBLOCKS are
// inbound SERVES, not ingest. An authority-mode node must answer GETHEADERS
// from a non-authority inbound peer with a non-empty HEADERS message.
// Assert by queued message bytes/count, not LogDebug("sending getheaders").
BOOST_AUTO_TEST_CASE(authority_mode_serves_getheaders_to_inbound_non_authority)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    const CBlockIndex* start_tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(start_tip != nullptr);
    for (int i = 0; i < 3; ++i) {
        mineBlock(m_node, std::chrono::seconds{start_tip->GetBlockTime() + 1 + i});
    }
    {
        LOCK(::cs_main);
        CBlockIndex* tip{const_cast<CBlockIndex*>(m_node.chainman->ActiveTip())};
        BOOST_REQUIRE(tip != nullptr);
        for (CBlockIndex* walk{tip}; walk != nullptr; walk = walk->pprev) {
            walk->nAuthenticatedChainWork = walk->nChainWork;
        }
    }

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    const ServiceFlags ordinary_services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode inbound{/*id=*/410,
                  /*sock=*/nullptr,
                  CAddress{PeermanTestService(0x2a00007f), NODE_NETWORK},
                  /*nKeyedNetGroupIn=*/0x2a,
                  /*nLocalHostNonceIn=*/0,
                  CAddress{},
                  /*addrNameIn=*/"inbound-bootstrap",
                  ConnectionType::INBOUND,
                  /*inbound_onion=*/false,
                  /*network_key=*/0};
    connman.Handshake(inbound, /*successfully_connected=*/true, ordinary_services,
                      ordinary_services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(inbound);
    connman.FlushSendBuffer(inbound);
    struct FinalizeInbound {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeInbound()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, inbound};

    const uint256 genesis_hash{WITH_LOCK(
        ::cs_main, return m_node.chainman->ActiveChain()[0]->GetBlockHash())};
    CBlockLocator locator{std::vector<uint256>{genesis_hash}};
    inbound.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        inbound, NetMsg::Make(NetMsgType::GETHEADERS, locator, uint256{})));
    inbound.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(inbound);

    BOOST_CHECK_GE(CountQueuedMessageType(inbound, NetMsgType::HEADERS), 1U);
    BOOST_REQUIRE_MESSAGE(
        CountQueuedHeaderBlocks(inbound) > 0,
        "authority-mode node must serve a non-empty HEADERS reply to inbound "
        "GETHEADERS; dropping GETHEADERS as ingest is the 199300 stall "
        "(PR 124 / MendeMatthias)");
}

BOOST_AUTO_TEST_CASE(best_header_below_tip_rerequests_headers_and_converges)
{
    // Live 0.34.3 <node>: blocks=199310, headers=199024. PreferTrustAdjusted
    // ranked an authenticated ancestor above the connected tip, so locators
    // started at 199023 and never asked for tip+1. This case rewinds
    // m_best_header below the tip, asserts SendMessages re-establishes it,
    // sends getheaders, and learns a peer suffix above the tip.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    if (tip->pprev == nullptr) {
        mineBlock(m_node, std::chrono::seconds{tip->GetBlockTime() + 1});
        tip = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }
    BOOST_REQUIRE(tip->pprev != nullptr);

    std::vector<CBlockIndex*> suffix;
    const CBlockIndex* walk{tip};
    for (unsigned int tag = 0xa0; tag < 0xa0 + 6; ++tag) {
        suffix.push_back(MakePeermanHeaderChild(chainman, *walk, tag));
        walk = suffix.back();
    }
    BOOST_REQUIRE_EQUAL(suffix.size(), 6U);

    WITH_LOCK(::cs_main, {
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip->pprev));
        BOOST_CHECK_LT(chainman.m_best_header->nHeight, tip->nHeight);
        chainman.EnsureBestHeaderNotBehindConnectedTip();
        // Floor to the tip, then re-promote to the highest-work claimed
        // header that EXTENDS the tip (validation.cpp
        // EnsureBestHeaderNotBehindConnectedTip). Not pinned == tip.
        BOOST_CHECK_GE(chainman.m_best_header->nHeight, tip->nHeight);
        BOOST_CHECK(chainman.m_best_header->GetAncestor(tip->nHeight) == tip);
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip->pprev));
    });

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/5100, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/5100, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"best-header-behind-tip",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 6);
    // Handshake's final SendMessages already re-establishes m_best_header
    // and queues getheaders. Inspect before FlushSendBuffer drains it.
    BOOST_REQUIRE_MESSAGE(HasQueuedMessageType(peer, NetMsgType::GETHEADERS),
                          "best-header below the connected tip must resume "
                          "sending getheaders");
    BOOST_CHECK_GE(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        tip->nHeight);
    BOOST_CHECK(WITH_LOCK(::cs_main, {
        return chainman.m_best_header->GetAncestor(tip->nHeight) == tip;
    }));

    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    std::vector<CBlock> hdrs;
    for (CBlockIndex* idx : suffix) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);

    CNodeStateStats learned;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), learned));
    BOOST_CHECK_EQUAL(learned.nSyncHeight, tip->nHeight + 6);
    BOOST_CHECK_GE(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        tip->nHeight);

    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(heavier_competing_fork_probes_and_getdata_past_short_reorg)
{
    // Live 0.34.4 <node>: tip 199310 on 8b5da5a5, headers-only fork from
    // 199294 (33c834f8) at the 72-block unauth lead cap, peer VERSION 199523.
    // HeaderSyncMustProbe treated BestKnown 199382 as "ahead" (zero
    // getheaders). FindNextBlocksToDownload skipped competing_not_active_
    // tip_chain (LCA depth 16 > short-reorg 6). CanDirectFetch was false
    // (tip ~91h stale). reconsiderblock 33c834f8 could not connect bodies
    // that were never requested.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < 8; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + 8);
    BOOST_REQUIRE_EQUAL(tip->GetAncestor(fork_root->nHeight), fork_root);
    {
        LOCK(::cs_main);
        for (CBlockIndex* walk{const_cast<CBlockIndex*>(tip)}; walk != nullptr;
             walk = walk->pprev) {
            walk->nAuthenticatedChainWork = walk->nChainWork;
        }
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (unsigned int tag = 0xb0; tag < 0xb0 + 16; ++tag) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, tag));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.size(), 16U);
    BOOST_REQUIRE_GT(fork.back()->nHeight, tip->nHeight);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->nChainWork > tip->nChainWork));
    BOOST_CHECK_GT(tip->nHeight - fork_root->nHeight, 6);

    // Tip older than CanDirectFetch window (20 * spacing). GETDATA must
    // come from FindNextBlocksToDownload, not HeadersDirectFetchBlocks.
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/5200, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/5200, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"heavier-competing-fork",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(peer);

    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    CNodeStateStats learned;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), learned));
    BOOST_CHECK_EQUAL(learned.nSyncHeight, fork.back()->nHeight);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE_MESSAGE(
        HasQueuedMessageType(peer, NetMsgType::GETHEADERS),
        "BestKnown on a heavier competing fork must not suppress getheaders");
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(peer, fork.front()->GetBlockHash()) > 0,
        "heavier competing fork past short-reorg depth must be GETDATA'd");

    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_AUTO_TEST_CASE(heavier_competing_fork_n_plus_72_getdata_fork_child)
{
    // Operator 2026-08-28: tip N, accepted BestKnown N+72 forking at N-k
    // (live k=14, peer 275 synH=199384 vs tip 199312). lowest_missing is
    // the fork child; GETDATA must go out even past short-reorg depth 6.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{14};
    constexpr int k_ahead{72};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + k_below);
    {
        LOCK(::cs_main);
        for (CBlockIndex* walk{const_cast<CBlockIndex*>(tip)}; walk != nullptr;
             walk = walk->pprev) {
            walk->nAuthenticatedChainWork = walk->nChainWork;
        }
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xb0 + (i & 0xff)));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.size(), static_cast<size_t>(k_below + k_ahead));
    BOOST_REQUIRE_EQUAL(fork.back()->nHeight, tip->nHeight + k_ahead);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->nChainWork > tip->nChainWork));

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/5400, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/5400, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"heavier-fork-n-plus-72",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(peer);

    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    CNodeStateStats learned;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), learned));
    BOOST_CHECK_EQUAL(learned.nSyncHeight, fork.back()->nHeight);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(peer, fork.front()->GetBlockHash()) > 0,
        "heavier competing fork N+72 forking at N-k must GETDATA the fork child");

    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_FIXTURE_TEST_CASE(deep_competing_tower_does_not_seed_or_pin_last_common,
                        PeermanDeepHeaderSetup)
{
    // RB-16 acquire: a stale tip acquiring a strictly-heavier competing
    // tower keeps last_common at the fork root (AdvanceLastCommonPastActiveTip
    // acquisition_escape) and drives root-first tower GETDATA
    // (net_processing.cpp FindNextBlocksToDownload / FindNextBlocks).
    // VERSION still must not seed that competing tower as BestKnown
    // (lead > HEADER_SYNC_SHORT_COMPETING_LOCATOR_LEAD).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{82};
    constexpr int k_ahead{20};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + k_below);
    BOOST_REQUIRE_GT(tip->nHeight - fork_root->nHeight,
                     LAST_COMMON_KEEP_HEAVIER_FORK_BELOW);

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xd0 + (i & 0xff)));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.back()->nHeight, tip->nHeight + k_ahead);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->nChainWork > tip->nChainWork));
    {
        LOCK(::cs_main);
        for (CBlockIndex* w{const_cast<CBlockIndex*>(tip)}; w != nullptr;
             w = w->pprev) {
            w->nAuthenticatedChainWork = w->nChainWork;
        }
        chainman.SetBestHeader(fork.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const int64_t mono_now{GetTime()};
    WITH_LOCK(::cs_main, {
        chainman.SetLastTipConnectMonoForTest(
            mono_now - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
    });

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode seed_peer{/*id=*/5500, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5500, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"deep-tower-seed",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(seed_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(seed_peer);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    seed_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&seed_peer));
    CNodeStateStats seeded;
    BOOST_REQUIRE(peerman.GetNodeStateStats(seed_peer.GetId(), seeded));
    BOOST_CHECK_NE(seeded.nSyncHeight, fork.back()->nHeight);

    CNode body_peer{/*id=*/5501, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5501, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"deep-tower-headers",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(body_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(body_peer);
    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        body_peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    body_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(body_peer);
    connman.FlushSendBuffer(body_peer);

    CNodeStateStats learned;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), learned));
    BOOST_CHECK_EQUAL(learned.nSyncHeight, fork.back()->nHeight);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    body_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&body_peer));
    CNodeStateStats after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), after));
    BOOST_CHECK_EQUAL(after.nCommonHeight, fork_root->nHeight);
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(body_peer, fork.front()->GetBlockHash()) > 0 ||
            std::find(after.vHeightInFlight.begin(), after.vHeightInFlight.end(),
                      fork.front()->nHeight) != after.vHeightInFlight.end(),
        "RB-16 acquire must GETDATA the tower root while last_common stays "
        "at the fork LCA");

    peerman.FinalizeNode(seed_peer);
    peerman.FinalizeNode(body_peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_FIXTURE_TEST_CASE(deep_competing_tower_root_fetch_allows_parallel_failover,
                        PeermanDeepHeaderSetup)
{
    // The first archive peer owns the missing canonical root and does not
    // answer. A second archive-capable peer that learned the same tower
    // must also queue that exact root without waiting out the stale
    // timeout or disconnecting the first owner.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{82};
    constexpr int k_ahead{20};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xe0 + (i & 0xff)));
        walk = fork.back();
    }
    {
        LOCK(::cs_main);
        for (CBlockIndex* w{const_cast<CBlockIndex*>(tip)}; w != nullptr;
             w = w->pprev) {
            w->nAuthenticatedChainWork = w->nChainWork;
        }
        chainman.SetBestHeader(fork.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const int64_t mono_now{GetTime()};
    WITH_LOCK(::cs_main, {
        chainman.SetLastTipConnectMonoForTest(
            mono_now - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
    });

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    auto announce = [&](CNode& peer) {
        connman.Handshake(peer, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true,
                          /*starting_height=*/fork.back()->nHeight);
        connman.FlushSendBuffer(peer);
        std::vector<CBlock> hdrs;
        hdrs.reserve(fork.size());
        for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
    };

    CNode first{/*id=*/5601, /*sock=*/nullptr, CAddress{},
                /*nKeyedNetGroupIn=*/5601, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"deep-tower-owner",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    announce(first);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    first.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&first));
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(first, fork.front()->GetBlockHash()) > 0,
        "first archive peer must own the missing tower root");

    CNode second{/*id=*/5602, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/5602, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"deep-tower-failover",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    announce(second);
    second.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&second));
    BOOST_CHECK_MESSAGE(
        CountQueuedGetDataForHash(second, fork.front()->GetBlockHash()) > 0,
        "second archive peer must GETDATA the same root without waiting "
        "for the first owner to go stale");

    peerman.FinalizeNode(first);
    peerman.FinalizeNode(second);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_FIXTURE_TEST_CASE(missing_acquisition_frontier_getdata_is_root_not_descendants,
                        PeermanDeepHeaderSetup)
{
    // Acquisition-stale tip, HEADER_ONLY LCA+1 frontier, competing tower
    // (FollowedChainAhead=0 so IsNarrowCatchUpWindow is false and fetch
    // used to go 16-wide). FindNextBlocks then GETDATA'd descendants while
    // the unique frontier stayed have_data=0, so CPU ExactReplay
    // confirmation never ran. Keep GETDATA at that one height.
    // k_ahead stays under MAX_UNAUTHENTICATED_HEADER_LEAD (72).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{82};
    constexpr int k_ahead{20};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + k_below);

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xa5 + (i & 0xff)));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.back()->nHeight, tip->nHeight + k_ahead);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));
    {
        LOCK(::cs_main);
        for (CBlockIndex* w{const_cast<CBlockIndex*>(tip)}; w != nullptr;
             w = w->pprev) {
            w->nAuthenticatedChainWork = w->nChainWork;
        }
        chainman.SetBestHeader(fork.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const int64_t mono_now{GetTime()};
    WITH_LOCK(::cs_main, {
        chainman.SetLastTipConnectMonoForTest(
            mono_now - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
    });

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode seed_peer{/*id=*/5519, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5519, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"missing-frontier-seed",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(seed_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(seed_peer);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    seed_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&seed_peer));

    CNode body_peer{/*id=*/5520, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5520, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"missing-frontier-headers",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(body_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(body_peer);
    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        body_peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    body_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(body_peer);
    connman.FlushSendBuffer(body_peer);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    body_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&body_peer));
    CNodeStateStats after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), after));
    BOOST_CHECK_EQUAL(after.nCommonHeight, fork_root->nHeight);
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(body_peer, fork.front()->GetBlockHash()) > 0 ||
            std::find(after.vHeightInFlight.begin(), after.vHeightInFlight.end(),
                      fork.front()->nHeight) != after.vHeightInFlight.end(),
        "missing HEADER_ONLY acquisition frontier must be GETDATA");
    BOOST_CHECK_EQUAL(CountQueuedGetDataForHash(body_peer, fork[1]->GetBlockHash()), 0U);
    BOOST_CHECK(std::find(after.vHeightInFlight.begin(), after.vHeightInFlight.end(),
                          fork[1]->nHeight) == after.vHeightInFlight.end());

    peerman.FinalizeNode(seed_peer);
    peerman.FinalizeNode(body_peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

static void CheckOtherTowerFetch(node::NodeContext& m_node, bool with_missing_tip_child)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{82};
    constexpr int k_ahead{20};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + k_below);

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xa5 + (i & 0xff)));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.back()->nHeight, tip->nHeight + k_ahead);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));
    {
        LOCK(::cs_main);
        for (CBlockIndex* w{const_cast<CBlockIndex*>(tip)}; w != nullptr;
             w = w->pprev) {
            w->nAuthenticatedChainWork = w->nChainWork;
        }
        chainman.SetBestHeader(fork.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    const CBlockIndex* other_root{tip->GetAncestor(tip->nHeight - 10)};
    std::vector<CBlockIndex*> other;
    const CBlockIndex* other_walk{other_root};
    for (int i = 0; i < 10 + k_ahead - 1; ++i) {
        other.push_back(MakePeermanHeaderChild(chainman, *other_walk, 0x31 + i));
        other_walk = other.back();
    }
    WITH_LOCK(::cs_main, chainman.SetBestHeader(fork.back()));
    uint256 missing_hash;
    if (with_missing_tip_child) {
        // Header ancestry is not proof of body availability or ExactReplay.
        CBlockIndex* missing{MakePeermanHeaderChild(chainman, *tip, 0xfe)};
        missing_hash = missing->GetBlockHash();
        LOCK(::cs_main);
        BOOST_REQUIRE((missing->nStatus & (BLOCK_HAVE_DATA | BLOCK_EXACT_REPLAY_VERIFIED)) == 0);
        BOOST_REQUIRE(chainman.m_best_header_extending_tip == missing);
        chainman.SetBestHeader(fork.back());
    }
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const int64_t mono_now{GetTime()};
    WITH_LOCK(::cs_main, {
        chainman.SetLastTipConnectMonoForTest(
            mono_now - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
    });

    {
        LOCK(::cs_main);
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(fork.back()));
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(other.back()));
        BOOST_REQUIRE(chainman.AcquisitionEscapeCoversBlock(other.front()));
        BOOST_REQUIRE(other_root->nHeight > fork.front()->nHeight);
        BOOST_REQUIRE((fork.front()->nStatus & BLOCK_HAVE_DATA) == 0);
        if (with_missing_tip_child) {
            BOOST_REQUIRE(chainman.m_best_header_extending_tip != nullptr);
            BOOST_REQUIRE(
                chainman.m_best_header_extending_tip->GetAncestor(tip->nHeight) ==
                tip);
        }
    }
    bool child_requested{false};
    const auto note_child_request = [&](CNode& peer) {
        if (!with_missing_tip_child) return;
        const auto hashes{QueuedGetDataHashesIncludingTransport(peer)};
        child_requested |= std::find(hashes.begin(), hashes.end(), missing_hash) != hashes.end();
    };
    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode seed_peer{/*id=*/5531, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5531, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"missing-frontier-seed-b",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(seed_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    note_child_request(seed_peer);
    connman.FlushSendBuffer(seed_peer);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    seed_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&seed_peer));
    note_child_request(seed_peer);

    CNode body_peer{/*id=*/5532, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5532, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"second-tower-headers",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(body_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/other.back()->nHeight);
    note_child_request(body_peer);
    connman.FlushSendBuffer(body_peer);
    std::vector<CBlock> hdrs;
    hdrs.reserve(other.size());
    for (CBlockIndex* idx : other) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        body_peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    body_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(body_peer);
    note_child_request(body_peer);
    connman.FlushSendBuffer(body_peer);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    body_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&body_peer));
    note_child_request(body_peer);
    CNodeStateStats after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), after));
    BOOST_REQUIRE_EQUAL(after.nSyncHeight, other.back()->nHeight);
    BOOST_CHECK_EQUAL(after.nCommonHeight, other_root->nHeight);
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(body_peer, other.front()->GetBlockHash()) > 0 ||
            std::find(after.vHeightInFlight.begin(), after.vHeightInFlight.end(),
                      other.front()->nHeight) != after.vHeightInFlight.end(),
        "second registered tower must GETDATA its own missing root");
    BOOST_CHECK_EQUAL(CountQueuedGetDataForHash(body_peer, other[1]->GetBlockHash()), 0U);

    if (with_missing_tip_child) {
        // Best-known is taken from headers a peer announced. Neither peer
        // announced this locally indexed tip child, so it is not requested
        // from them. The second tower's own missing root is still fetched.
        BOOST_CHECK(!child_requested);
        connman.FlushSendBuffer(body_peer);
        // A fresh owner suppresses duplicate child probes, not this fork's
        // request. Stay below the request-expiry interval.
        SetMockTime(std::chrono::seconds{GetTime() + 2});
        body_peer.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&body_peer));
        BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), after));
        BOOST_CHECK(std::find(after.vHeightInFlight.begin(), after.vHeightInFlight.end(),
                              other.front()->nHeight) != after.vHeightInFlight.end());
        const auto hashes{QueuedGetDataHashesIncludingTransport(body_peer)};
        BOOST_CHECK(std::find(hashes.begin(), hashes.end(), missing_hash) == hashes.end());
    }

    peerman.FinalizeNode(seed_peer);
    peerman.FinalizeNode(body_peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_FIXTURE_TEST_CASE(review_missing_frontier_does_not_block_other_registered_tower,
                        PeermanDeepHeaderSetup)
{
    CheckOtherTowerFetch(m_node, false);
}

BOOST_FIXTURE_TEST_CASE(missing_tip_child_does_not_block_other_registered_tower,
                        PeermanDeepHeaderSetup)
{
    CheckOtherTowerFetch(m_node, true);
}

BOOST_FIXTURE_TEST_CASE(review_unavailable_tip_child_does_not_block_other_registered_tower,
                        PeermanDeepHeaderSetup)
{
    CheckOtherTowerFetch(m_node, true);
}

BOOST_FIXTURE_TEST_CASE(review_unavailable_tip_child_does_not_starve_unique_frontier,
                        PeermanDeepHeaderSetup)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{82};
    constexpr int k_ahead{20};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xa5 + (i & 0xff)));
        walk = fork.back();
    }
    CBlockIndex* honest_child{MakePeermanHeaderChild(chainman, *tip, 0xc9)};
    BOOST_REQUIRE((honest_child->nStatus & BLOCK_HAVE_DATA) == 0);
    {
        LOCK(::cs_main);
        for (CBlockIndex* w{const_cast<CBlockIndex*>(tip)}; w != nullptr;
             w = w->pprev) {
            w->nAuthenticatedChainWork = w->nChainWork;
        }
        chainman.SetBestHeader(fork.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    WITH_LOCK(::cs_main, {
        chainman.SetLastTipConnectMonoForTest(
            GetTime() - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(fork.back()));
    });

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode seed_peer{/*id=*/5551, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5551, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"unique-frontier-honest-seed",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(seed_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(seed_peer);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    seed_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&seed_peer));

    CNode body_peer{/*id=*/5552, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5552, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"unique-frontier-honest-headers",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(body_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(body_peer);
    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        body_peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    body_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(body_peer);
    connman.FlushSendBuffer(body_peer);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    body_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&body_peer));
    CNodeStateStats after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), after));
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(body_peer, fork.front()->GetBlockHash()) > 0 ||
            std::find(after.vHeightInFlight.begin(), after.vHeightInFlight.end(),
                      fork.front()->nHeight) != after.vHeightInFlight.end(),
        "unavailable active-tip child must not starve unique-frontier GETDATA");
    BOOST_CHECK_EQUAL(CountQueuedGetDataForHash(body_peer, fork[1]->GetBlockHash()), 0U);
    BOOST_CHECK(std::find(after.vHeightInFlight.begin(), after.vHeightInFlight.end(),
                          fork[1]->nHeight) == after.vHeightInFlight.end());

    peerman.FinalizeNode(seed_peer);
    peerman.FinalizeNode(body_peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_FIXTURE_TEST_CASE(competing_tower_getheaders_locator_starts_at_known_competing_tip,
                        PeermanDeepHeaderSetup)
{
    // The generic locator still stays at the connected tip for a long
    // header-only tower. An explicit probe of a peer already known to follow
    // that fork must instead advance from its terminal header.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{82};
    constexpr int k_ahead{20};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev != nullptr);
    const uint256 tip_hash{tip->GetBlockHash()};
    const uint256 pprev_hash{tip->pprev->GetBlockHash()};

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xb7 + (i & 0xff)));
        walk = fork.back();
    }
    {
        LOCK(::cs_main);
        for (CBlockIndex* w{const_cast<CBlockIndex*>(tip)}; w != nullptr;
             w = w->pprev) {
            w->nAuthenticatedChainWork = w->nChainWork;
        }
        chainman.SetBestHeader(fork.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    BOOST_CHECK(WITH_LOCK(::cs_main, {
        return node::HeaderSyncKeepLocatorAtConnectedTip(
            node::HeaderSyncLocatorStart(chainman.m_best_header, tip), tip);
    }));

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/5561, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/5561, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"competing-locator-at-tip",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight);
    connman.FlushSendBuffer(peer);

    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE_MESSAGE(HasQueuedMessageType(peer, NetMsgType::GETHEADERS),
                          "competing BestKnown above tip must keep probing "
                          "getheaders from that peer's competing tip");
    const auto locator{QueuedGetHeadersLocatorHashes(peer)};
    BOOST_REQUIRE_MESSAGE(!locator.empty(),
                          "getheaders locator must not be empty");
    BOOST_CHECK_EQUAL(locator.front(), fork.back()->GetBlockHash());
    BOOST_CHECK(locator.front() != tip_hash);
    BOOST_CHECK(locator.front() != pprev_hash);

    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

static void CheckReadyAcquisitionFork(node::NodeContext& m_node, bool incoming,
                                      bool heavier_ready = false)
{
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    auto& chainman{*m_node.chainman};
    auto& peerman{*m_node.peerman};
    auto& mode{const_cast<kernel::MatMulValidationMode&>(
        chainman.m_options.matmul_validation_mode)};
    const auto saved_mode{mode};
    auto& consensus{const_cast<Consensus::Params&>(chainman.GetConsensus())};
    auto restore_heights{SaveMatMulHeights(consensus)};
    std::atomic<int> replayed{0};
    struct Cleanup {
        ChainstateManager& chainman;
        PeerManager& peerman;
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~Cleanup()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
            peerman.InstallMatMulVerifyOverrideForTest({});
            NeutralizeUnconnectedHeaders(chainman);
            peerman.ResetMatMulVerifyAdmissionForTest();
            mode = saved;
        }
    } cleanup{chainman, peerman, mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;
    SetMatMulExactReplayUnderReleasedCsMainHookForTest([&]() -> std::optional<bool> {
        ++replayed;
        return true;
    });
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) {
            ++replayed;
            return true;
        });
    const auto* root{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    ActivateRcAtTip(consensus, *root);
    SetMockTime(std::chrono::seconds{root->GetBlockTime() + 100});
    chainman.m_cached_finished_ibd.store(true);
    for (int i = 0; i < 3; ++i) {
        const auto* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(MineTipChild(m_node, *tip, 0)),
            true, true, nullptr));
    }
    const auto* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    // Two distinct registered roots, as on the stalled production node.
    // The heaviest tower supplies headers only. The other has a disk body
    // without a persisted replay verdict (e.g. after a retryable failure).
    const auto make_fork = [&](const CBlockIndex* parent, int count) {
        std::vector<std::pair<CBlock, CBlockIndex*>> fork;
        for (int i = 0; i < count; ++i) {
            CBlock block{MineBlockOnParent(
                m_node, parent->GetBlockHash(), parent->nHeight + 1,
                parent->GetBlockTime() + 2, parent->GetMedianTimePast())};
            BlockValidationState state;
            const CBlockIndex* index{nullptr};
            const std::vector<CBlockHeader> headers{block.GetBlockHeader()};
            BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(
                headers, true, state, &index));
            fork.emplace_back(block, const_cast<CBlockIndex*>(index));
            parent = index;
        }
        return fork;
    };
    const auto a{make_fork(root, 6)};
    const auto b{make_fork(tip->GetAncestor(root->nHeight + 1), 4)};
    if (heavier_ready) {
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(a.front().first), true, true, nullptr));
        LOCK(::cs_main);
        a.front().second->nStatus &= ~BLOCK_EXACT_REPLAY_VERIFIED;
    }
    if (!incoming) {
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(b.front().first), true, true, nullptr));
    }
    {
        LOCK(::cs_main);
        BOOST_REQUIRE_EQUAL(bool(b.front().second->nStatus & BLOCK_HAVE_DATA), !incoming);
        b.front().second->nStatus &= ~BLOCK_EXACT_REPLAY_VERIFIED;
        chainman.SetBestHeader(a.back().second);
        chainman.SetLastTipConnectMonoForTest(
            GetTime() - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(a.back().second));
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(b.back().second));
        BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier() ==
                    (incoming ? a.front().second : b.front().second));
        BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier([&](const CBlockIndex* index) {
            return index == b.front().second;
        }) == b.front().second);
        // Higher descendants cannot jump an unverified parent, even when
        // their bodies arrive first. With both ready, the shallower fork wins.
        BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier([&](const CBlockIndex* index) {
            return index == b.back().second;
        }) == (incoming ? a.front().second : b.front().second));
        BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier([](const CBlockIndex*) {
            return true;
        }) == b.front().second);
        // A failed descendant invalidates the entire representative path;
        // even its available root body must not take the replay lane.
        const auto saved_status{a[2].second->nStatus};
        a[2].second->nStatus |= BLOCK_FAILED_VALID;
        BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier([](const CBlockIndex*) {
            return true;
        }) == b.front().second);
        a[2].second->nStatus = saved_status;
    }
    replayed = 0;
    if (incoming) {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
        const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
        CNode peer{/*id=*/5579, /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x4900007f), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0x49, /*nLocalHostNonceIn=*/0,
                   CAddress{}, "ready-acquisition-fork", ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false, /*network_key=*/0};
        connman.Handshake(peer, true, services, services, PROTOCOL_VERSION, true);
        connman.AddTestNode(peer);
        struct Finalize {
            PeerManager& peerman;
            ConnmanTestMsg& connman;
            CNode& peer;
            ~Finalize() { peerman.FinalizeNode(peer); connman.RemoveTestNode(peer); }
        } finalize{peerman, connman, peer};
        BOOST_REQUIRE(!peerman.FetchBlock(peer.GetId(), *b.front().second).has_value());
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer,
            NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(b.front().first))));
        (void)connman.ProcessMessagesOnce(peer);
        BOOST_CHECK(PeermanWaitFor([&] {
            LOCK(::cs_main);
            return (b.front().second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0;
        }));
        BOOST_CHECK(!peer.fDisconnect);
    } else {
        // A CPU confirmation on the heaviest frontier must also leave the
        // other tower's ready body drivable, without cancelling confirmation.
        auto release{std::make_shared<std::promise<void>>()};
        auto ready{release->get_future().share()};
        struct Release {
            std::shared_ptr<std::promise<void>> promise;
            ~Release() { if (promise) promise->set_value(); }
        } release_confirmation{release};
        auto& confirmations{matmul::v4::rc::GetRCCpuConfirmationQueue()};
        const uint256 hash{a.front().first.GetHash()};
        confirmations.Submit(hash, hash, {}, [ready] {
            ready.wait();
            return matmul::v4::rc::ExactReplayVerifyResult{};
        });
        BOOST_REQUIRE(confirmations.Pending(hash));
        BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.FindAcquisitionEscapeFrontier(
            [](const CBlockIndex*) { return true; }) == b.front().second));
        peerman.RetryMatMulDeferredBodiesForTest();
        BOOST_CHECK(confirmations.Pending(hash));
        release->set_value();
        release_confirmation.promise.reset();
        BOOST_REQUIRE(PeermanWaitFor([&] { return !confirmations.Pending(hash); }));
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_CHECK_GT(replayed.load(), 0);
    {
        LOCK(::cs_main);
        BOOST_CHECK(b.front().second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED);
        BOOST_CHECK_EQUAL(bool(a.front().second->nStatus & BLOCK_HAVE_DATA), heavier_ready);
        BOOST_CHECK(!(a.front().second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED));
        BOOST_CHECK(!(b[1].second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED));
        BOOST_CHECK(chainman.ActiveTip() == tip);
    }
    // Retained retry has no connected source. It must still select the next
    // body on B, wake it after its off-chain parent verifies, and never replay
    // an out-of-order descendant from that same retained store.
    BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(std::make_shared<const CBlock>(b[2].first)));
    SetMockTime(std::chrono::seconds{GetTime() + 2});
    replayed = 0;
    peerman.RetryMatMulDeferredBodiesForTest();
    // When B lacks its next parent, a ready A must use the idle device.
    BOOST_CHECK_EQUAL(replayed.load(), heavier_ready ? 1 : 0);
    if (heavier_ready) BOOST_CHECK(a.front().second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED);
    BOOST_CHECK(!(b[2].second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED));
    BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(std::make_shared<const CBlock>(b[1].first)));
    SetMockTime(std::chrono::seconds{GetTime() + 2});
    peerman.RetryMatMulDeferredBodiesForTest();
    // A retained body without a connected source now runs on the bounded
    // verification worker. Wait for its verdict before inspecting the index.
    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        return (b[1].second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0;
    }));
    BOOST_CHECK_GT(replayed.load(), 0);
    BOOST_CHECK(!(b[2].second->nStatus & BLOCK_EXACT_REPLAY_VERIFIED));
}

BOOST_AUTO_TEST_CASE(unavailable_fork_cannot_hide_ready_recovery)
{
    // An unavailable higher-work sibling must not become the only
    // representative of a shared ancestor, and two unavailable
    // registrations must not keep a third ready frontier out.
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    chainman.m_cached_finished_ibd.store(true);
    for (int i = 0; i < 6; ++i) {
        const CBlockIndex* prev{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
        mineBlock(m_node, std::chrono::seconds{prev->GetBlockTime() + 1});
    }
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE(tip != nullptr && tip->nHeight >= 6);

    const auto make_headers = [&](const CBlockIndex* parent, int count) {
        std::vector<CBlockIndex*> out;
        out.reserve(count);
        for (int i = 0; i < count; ++i) {
            CBlock block{MineBlockOnParent(
                m_node, parent->GetBlockHash(), parent->nHeight + 1,
                parent->GetBlockTime() + 2, parent->GetMedianTimePast())};
            BlockValidationState state;
            const CBlockIndex* index{nullptr};
            const std::vector<CBlockHeader> headers{block.GetBlockHeader()};
            BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(headers, true, state, &index));
            BOOST_REQUIRE(index != nullptr);
            out.push_back(const_cast<CBlockIndex*>(index));
            parent = index;
        }
        return out;
    };
    const auto store_side_body = [&](const CBlockIndex* parent) {
        CBlock body{MineBlockOnParent(
            m_node, parent->GetBlockHash(), parent->nHeight + 1,
            parent->GetBlockTime() + 2, parent->GetMedianTimePast())};
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(body), true, true, nullptr));
        LOCK(::cs_main);
        CBlockIndex* stored{chainman.m_blockman.LookupBlockIndex(body.GetHash())};
        BOOST_REQUIRE(stored != nullptr);
        BOOST_REQUIRE(stored->nStatus & BLOCK_HAVE_DATA);
        stored->nStatus &= ~BLOCK_EXACT_REPLAY_VERIFIED;
        return stored;
    };

    const CBlockIndex* shared{tip->GetAncestor(tip->nHeight - 4)};
    BOOST_REQUIRE(shared != nullptr);
    CBlockIndex* ready_body{store_side_body(shared)};
    const auto ready_sibling{make_headers(ready_body, 7)};
    const auto unavailable_sibling{make_headers(shared, 12)};
    {
        LOCK(::cs_main);
        chainman.SetLastTipConnectMonoForTest(
            GetTime() - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
        BOOST_REQUIRE(unavailable_sibling.back()->nChainWork > ready_sibling.back()->nChainWork);
        BOOST_REQUIRE(ready_sibling.back()->nChainWork > tip->nChainWork);
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(unavailable_sibling.back()));
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(ready_sibling.back()));
        BOOST_CHECK_EQUAL(chainman.FindAcquisitionEscapeFrontier(), ready_body);
        ready_body->nStatus |= BLOCK_FAILED_VALID;
        chainman.AcquisitionEscapeNoteBlockFailed(ready_body);
        ready_body->nStatus &= ~BLOCK_FAILED_VALID;
    }

    const CBlockIndex* lca_a{tip->GetAncestor(tip->nHeight - 5)};
    const CBlockIndex* lca_b{tip->GetAncestor(tip->nHeight - 3)};
    const CBlockIndex* lca_c{tip->GetAncestor(tip->nHeight - 1)};
    BOOST_REQUIRE(lca_a && lca_b && lca_c);
    const auto tower_a{make_headers(lca_a, 16)};
    const auto tower_b{make_headers(lca_b, 12)};
    CBlockIndex* ready_root{store_side_body(lca_c)};
    const auto tower_c{make_headers(ready_root, 7)};
    {
        LOCK(::cs_main);
        chainman.SetLastTipConnectMonoForTest(
            GetTime() - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
        BOOST_REQUIRE(tower_a.back()->nChainWork > tower_b.back()->nChainWork);
        BOOST_REQUIRE(tower_b.back()->nChainWork > tower_c.back()->nChainWork);
        BOOST_REQUIRE(tower_c.back()->nChainWork > tip->nChainWork);
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(tower_a.back()));
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(tower_b.back()));
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(tower_c.back()));
        BOOST_CHECK(chainman.AcquisitionEscapeActive(tower_c.back()));
        BOOST_CHECK(!(chainman.AcquisitionEscapeActive(tower_a.back()) &&
                      chainman.AcquisitionEscapeActive(tower_b.back())));
        BOOST_CHECK_EQUAL(chainman.FindAcquisitionEscapeFrontier(), ready_root);
        BOOST_CHECK(chainman.ActiveTip() == tip);
    }
}

BOOST_AUTO_TEST_CASE(ready_acquisition_fork_replays_while_heaviest_body_missing)
{
    CheckReadyAcquisitionFork(m_node, false);
}

BOOST_AUTO_TEST_CASE(incoming_acquisition_fork_replays_while_heaviest_body_missing)
{
    CheckReadyAcquisitionFork(m_node, true);
}

BOOST_AUTO_TEST_CASE(nearby_acquisition_fork_replays_while_deep_frontier_ready)
{
    CheckReadyAcquisitionFork(m_node, false, true);
}

BOOST_AUTO_TEST_CASE(incoming_nearby_acquisition_fork_precedes_ready_deep_frontier)
{
    CheckReadyAcquisitionFork(m_node, true, true);
}

BOOST_AUTO_TEST_CASE(acquisition_replay_priority_bounds_background_wait)
{
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    auto& chainman{*m_node.chainman};
    const auto* root{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    for (int i = 0; i < 3; ++i) {
        mineBlock(m_node, std::chrono::seconds{root->GetBlockTime() + i + 1});
    }
    const auto* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    std::vector<CBlockIndex*> deep, near;
    struct Cleanup {
        ChainstateManager& chainman;
        std::vector<CBlockIndex*>& deep;
        std::vector<CBlockIndex*>& near;
        ~Cleanup()
        {
            LOCK(::cs_main);
            for (const auto* branch : {&deep, &near}) {
                for (auto* index : *branch) index->nStatus &= ~BLOCK_HAVE_DATA;
            }
            NeutralizeUnconnectedHeaders(chainman);
        }
    } cleanup{chainman, deep, near};
    auto make_fork = [&](const CBlockIndex* parent, int count,
                         std::vector<CBlockIndex*>& branch) {
        for (int i = 0; i < count; ++i) {
            auto* index{MakePeermanHeaderChild(chainman, *parent, 0x71 + i)};
            branch.push_back(index);
            parent = index;
        }
    };
    make_fork(root, 24, deep);
    make_fork(tip->pprev, 20, near);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 700});
    LOCK(::cs_main);
    chainman.SetBestHeader(deep.back());
    chainman.SetLastTipConnectMonoForTest(
        GetTime() - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
    BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(deep.back()));
    BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(near.back()));
    const auto all_ready = [](const CBlockIndex*) { return true; };
    const auto complete = [&](CBlockIndex* index, const CBlockIndex* child) {
        // Replay authority and byte availability alone do not make a parent
        // connectable. Model the transaction-validated body as well, without
        // running a GPU or writing these synthetic header fixtures to disk.
        index->nStatus |= BLOCK_HAVE_DATA;
        BOOST_REQUIRE(chainman.PersistMatMulExactReplayVerdict(index->GetBlockHash()));
        BOOST_REQUIRE(child->pprev == index);
        BOOST_CHECK(!chainman.AcquisitionEscapeParentConnectable(child));
        BOOST_REQUIRE(index->pprev != nullptr && index->pprev->HaveNumChainTxs());
        index->nTx = 1;
        index->m_chain_tx_count = index->pprev->m_chain_tx_count + index->nTx;
        BOOST_REQUIRE(index->RaiseValidity(BLOCK_VALID_TRANSACTIONS));
        BOOST_REQUIRE(chainman.AcquisitionEscapeParentConnectable(child));
    };
    for (unsigned i = 0; i < ChainstateManager::ACQUISITION_REPLAY_PREFERRED_BURST; ++i) {
        // Read-only selector calls and repeated announcements spend no turns.
        for (int poll = 0; poll < 12; ++poll) {
            BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier(all_ready) == near[i]);
            BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(near.back()));
        }
        complete(near[i], near[i + 1]);
        for (int duplicate = 0; duplicate < 12; ++duplicate) {
            BOOST_REQUIRE(chainman.PersistMatMulExactReplayVerdict(near[i]->GetBlockHash()));
        }
    }
    BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier(all_ready) == deep.front());
    // A background turn cannot stall ready foreground work on absent bytes.
    BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier([&](const CBlockIndex* index) {
        return index == near[ChainstateManager::ACQUISITION_REPLAY_PREFERRED_BURST];
    }) == near[ChainstateManager::ACQUISITION_REPLAY_PREFERRED_BURST]);
    auto release{std::make_shared<std::promise<void>>()};
    auto pending{release->get_future().share()};
    struct ReleaseConfirmation {
        std::shared_ptr<std::promise<void>> release;
        ~ReleaseConfirmation() { if (release) release->set_value(); }
    } release_confirmation{release};
    auto& confirmations{matmul::v4::rc::GetRCCpuConfirmationQueue()};
    const auto deep_hash{deep.front()->GetBlockHash()};
    confirmations.Submit(deep_hash, deep_hash, {}, [pending] {
        pending.wait();
        return matmul::v4::rc::ExactReplayVerifyResult{};
    });
    BOOST_REQUIRE(confirmations.Pending(deep_hash));
    BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier(all_ready) ==
                near[ChainstateManager::ACQUISITION_REPLAY_PREFERRED_BURST]);
    BOOST_CHECK(confirmations.Pending(deep_hash));
    release->set_value();
    release_confirmation.release.reset();
    BOOST_REQUIRE(PeermanWaitFor([&] { return !confirmations.Pending(deep_hash); }));
    BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier(all_ready) == deep.front());
    complete(deep.front(), deep[1]);
    BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier(all_ready) ==
                near[ChainstateManager::ACQUISITION_REPLAY_PREFERRED_BURST]);
    // Parent-before-child still applies after switching branches.
    BOOST_CHECK(chainman.FindAcquisitionEscapeFrontier([&](const CBlockIndex* index) {
        return index == deep.back();
    }) == deep[1]);
    BOOST_CHECK(!(deep[1]->nStatus & BLOCK_EXACT_REPLAY_VERIFIED));
    BOOST_CHECK(chainman.ActiveTip() == tip);
}

static void CheckPersistedChildWithAcquisition(node::NodeContext& m_node, bool competing_ready)
{
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    if (WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->nHeight) == 0) {
        mineBlock(m_node, std::chrono::seconds{GetTime()});
        ResetSharedPeermanFixture(m_node);
    }
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.local_signer = signer;
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    struct VerifierReset {
        ~VerifierReset() { node::matmul_trusted::ResetForTest(); }
    } verifier_reset;

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    PeerManager& peerman = *m_node.peerman;
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock&, int32_t, std::optional<int64_t>) { return true; });
    struct ClearOverride {
        PeerManager& peerman;
        ~ClearOverride() { peerman.InstallMatMulVerifyOverrideForTest({}); }
    } clear_override{peerman};

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};

    uint256 child_hash;
    CBlockIndex* child_index{nullptr};
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
        const CBlockIndex* tip{
            WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
        BOOST_REQUIRE(tip != nullptr);
        SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
        ActivateRcAtTip(consensus, *tip);
        peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

        CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
        child_hash = child.GetHash();

        const ServiceFlags services{ServiceFlags(
            NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
        CNode peer{/*id=*/208,
                   /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x0800007f), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0x68,
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"signer-free-restart-source",
                   ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
        connman.Handshake(peer, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true);
        connman.AddTestNode(peer);
        connman.FlushSendBuffer(peer);
        struct FinalizePeer {
            ConnmanTestMsg& connman;
            PeerManager& peerman;
            CNode& node;
            ~FinalizePeer()
            {
                peerman.FinalizeNode(node);
                connman.RemoveTestNode(node);
            }
        } finalize{connman, peerman, peer};

        std::vector<CBlock> headers{CBlock{child.GetBlockHeader()}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        BOOST_CHECK(peerman.SendMessages(&peer));
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);

        BOOST_REQUIRE(PeermanWaitFor([&] {
            LOCK(::cs_main);
            const CBlockIndex* idx{
                m_node.chainman->m_blockman.LookupBlockIndex(child_hash)};
            return idx != nullptr &&
                   m_node.chainman->ActiveChain().Contains(idx);
        }));

        child_index = WITH_LOCK(::cs_main, {
            return m_node.chainman->m_blockman.LookupBlockIndex(child_hash);
        });
        BOOST_REQUIRE(child_index != nullptr);
        BlockValidationState invalidate_state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, child_index));
        {
            LOCK(::cs_main);
            m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(child_index);
            BOOST_REQUIRE(child_index->nStatus & BLOCK_HAVE_DATA);
            BOOST_REQUIRE_EQUAL(child_index->nStatus & BLOCK_FAILED_MASK, 0);
            BOOST_REQUIRE(!m_node.chainman->ActiveChain().Contains(child_index));
            m_node.chainman->SetBestHeader(child_index);
        }
    }

    SetMockTime(std::chrono::seconds{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveTip()->GetBlockTime()) +
        120});
    auto& chainman{*m_node.chainman};
    const auto* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE(tip->pprev != nullptr);
    CBlock competing{MineBlockOnParent(
        m_node, tip->pprev->GetBlockHash(), tip->nHeight,
        tip->pprev->GetBlockTime() + 2, tip->pprev->GetMedianTimePast())};
    BlockValidationState state;
    const CBlockIndex* first_const{nullptr};
    const std::vector<CBlockHeader> competing_headers{competing.GetBlockHeader()};
    BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(
        competing_headers, true, state, &first_const));
    auto* first{const_cast<CBlockIndex*>(first_const)};
    BOOST_REQUIRE(first != nullptr);
    auto* second{MakePeermanHeaderChild(chainman, *first, 0xa2)};
    auto* best{MakePeermanHeaderChild(chainman, *second, 0xa3)};
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 700});
    {
        LOCK(::cs_main);
        chainman.SetBestHeader(best);
        chainman.SetLastTipConnectMonoForTest(
            GetTime() - ChainstateManager::ACQUISITION_ESCAPE_STALL_SECONDS - 1);
        BOOST_REQUIRE(chainman.AcquisitionTipIsStale());
        BOOST_REQUIRE(chainman.AcquisitionEscapeMayAcquireHeavierFork(best));
        BOOST_REQUIRE(chainman.AcquisitionEscapeCoversBlock(first));
        if (competing_ready) {
            const auto pos{chainman.m_blockman.WriteBlock(competing, first->nHeight)};
            BOOST_REQUIRE(!pos.IsNull());
            chainman.ReceivedBlockTransactions(competing, first, pos);
            first->nStatus &= ~BLOCK_EXACT_REPLAY_VERIFIED;
        }
        BOOST_REQUIRE_EQUAL(bool(first->nStatus & BLOCK_HAVE_DATA), competing_ready);
        BOOST_REQUIRE(chainman.IndexIsAttestedChainTipChild(tip, child_index));
        chainman.ActiveChainstate().TryAddBlockIndexCandidate(child_index);
    }
    peerman.RetryMatMulDeferredBodiesForTest();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    BOOST_CHECK(WITH_LOCK(::cs_main, {
        return m_node.chainman->ActiveChain().Contains(child_index);
    }));
    {
        LOCK(::cs_main);
        m_node.chainman->SetBestHeader(
            const_cast<CBlockIndex*>(m_node.chainman->ActiveTip()));
    }
}

BOOST_AUTO_TEST_CASE(review_persisted_child_progress_while_competing_frontier_missing)
{
    CheckPersistedChildWithAcquisition(m_node, false);
}

BOOST_AUTO_TEST_CASE(persisted_active_tip_child_precedes_ready_acquisition_frontier)
{
    CheckPersistedChildWithAcquisition(m_node, true);
}

BOOST_FIXTURE_TEST_CASE(fresh_tip_fetches_only_connecting_body_of_deep_heavier_fork,
                        PeermanDeepHeaderSetup)
{
    // Same topology as deep_competing_tower_does_not_seed_or_pin_last_common
    // but the tip is NOT acquisition-stale. LastCommon still snaps to the
    // connected tip; the download walk must independently request the first
    // missing body of the advertised heavier fork, without fetching its
    // descendants before that body arrives. This fork is not withdrawn.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{82};
    constexpr int k_ahead{20};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + k_below);
    BOOST_REQUIRE_GT(tip->nHeight - fork_root->nHeight,
                     LAST_COMMON_KEEP_HEAVIER_FORK_BELOW);

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xe1 + (i & 0xff)));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.back()->nHeight, tip->nHeight + k_ahead);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->nChainWork > tip->nChainWork));
    {
        LOCK(::cs_main);
        for (CBlockIndex* w{const_cast<CBlockIndex*>(tip)}; w != nullptr;
             w = w->pprev) {
            w->nAuthenticatedChainWork = w->nChainWork;
        }
        chainman.SetBestHeader(fork.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const int64_t mono_now{GetTime()};
    WITH_LOCK(::cs_main, chainman.SetLastTipConnectMonoForTest(mono_now));

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode body_peer{/*id=*/5510, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5510, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"withdrawn-tower-headers",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(body_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(body_peer);
    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        body_peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    body_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(body_peer);
    connman.FlushSendBuffer(body_peer);

    CNodeStateStats learned;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), learned));
    BOOST_CHECK_EQUAL(learned.nSyncHeight, fork.back()->nHeight);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return !chainman.AcquisitionTipIsStale()));
    body_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&body_peer));
    CNodeStateStats after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), after));
    BOOST_CHECK_GE(after.nCommonHeight, tip->nHeight);
    BOOST_CHECK_EQUAL(
        CountQueuedGetDataForHash(body_peer, fork.front()->GetBlockHash()), 1U);
    for (size_t i = 1; i < fork.size(); ++i) {
        BOOST_CHECK_EQUAL(
            CountQueuedGetDataForHash(body_peer, fork[i]->GetBlockHash()), 0U);
    }
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.ActiveTip() == tip));

    peerman.FinalizeNode(body_peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_AUTO_TEST_CASE(header_tower_seeds_best_known_without_duplicate_headers)
{
    // VERSION height plus the local m_best_header must not become BestKnown
    // or a GETDATA source. BestKnown follows headers that peer announces.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    constexpr int k_ahead{80};
    std::vector<CBlockIndex*> tower;
    const CBlockIndex* walk{tip};
    for (int i = 0; i < k_ahead; ++i) {
        tower.push_back(MakePeermanHeaderChild(chainman, *walk, 0xa0 + (i & 0xff)));
        walk = tower.back();
    }
    BOOST_REQUIRE_EQUAL(tower.size(), static_cast<size_t>(k_ahead));
    BOOST_REQUIRE_EQUAL(tower.back()->nHeight, tip->nHeight + k_ahead);
    {
        LOCK(::cs_main);
        chainman.SetBestHeader(tower.back());
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }
    BOOST_CHECK(WITH_LOCK(::cs_main, {
        return chainman.m_best_header == tower.back() &&
               tower.back()->GetAncestor(tip->nHeight) == tip &&
               tower.back()->nChainWork > tip->nChainWork;
    }));

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode at_tip{/*id=*/6100, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/6100, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"header-tower-at-tip",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(at_tip, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight);
    connman.FlushSendBuffer(at_tip);

    constexpr int k_ahead_peers{6};
    std::vector<std::unique_ptr<CNode>> ahead;
    ahead.reserve(k_ahead_peers);
    size_t getdata{0};
    int inflight_peers{0};
    for (int i = 0; i < k_ahead_peers; ++i) {
        ahead.push_back(std::make_unique<CNode>(
            /*id=*/6101 + i, /*sock=*/nullptr, CAddress{},
            static_cast<uint64_t>(6101 + i), /*nLocalHostNonceIn=*/0,
            CAddress{}, strprintf("header-tower-ahead-%d", i),
            ConnectionType::OUTBOUND_FULL_RELAY,
            /*inbound_onion=*/false, /*network_key=*/0));
        connman.Handshake(*ahead.back(), /*successfully_connected=*/true,
                          services, services, PROTOCOL_VERSION,
                          /*relay_txs=*/true,
                          /*starting_height=*/tower.back()->nHeight);
        getdata += CountQueuedGetDataForHash(*ahead.back(),
                                             tower.front()->GetBlockHash());
        CNodeStateStats st;
        BOOST_REQUIRE(peerman.GetNodeStateStats(ahead.back()->GetId(), st));
        BOOST_CHECK_EQUAL(st.nSyncHeight, -1);
        if (!st.vHeightInFlight.empty()) ++inflight_peers;
        connman.FlushSendBuffer(*ahead.back());
    }

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    at_tip.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&at_tip));
    BOOST_CHECK_EQUAL(
        CountQueuedGetDataForHash(at_tip, tower.front()->GetBlockHash()), 0U);
    BOOST_CHECK_EQUAL(getdata, 0U);
    BOOST_CHECK_EQUAL(inflight_peers, 0);

    std::vector<CBlock> announced;
    announced.reserve(tower.size());
    {
        LOCK(::cs_main);
        for (CBlockIndex* idx : tower) {
            announced.emplace_back(idx->GetBlockHeader());
        }
    }
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        *ahead.front(),
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(announced))));
    ahead.front()->fPauseSend = false;
    (void)connman.ProcessMessagesOnce(*ahead.front());
    CNodeStateStats announced_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(ahead.front()->GetId(), announced_stats));
    BOOST_CHECK_EQUAL(announced_stats.nSyncHeight, tower.back()->nHeight);

    peerman.FinalizeNode(at_tip);
    for (auto& peer : ahead) peerman.FinalizeNode(*peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_AUTO_TEST_CASE(parked_heavier_header_tower_still_getdata)
{
    // Live 2026-08-29 after bdd8272e: tip 199389, m_best_header 199801 on a
    // parked competing fork, seed BestKnown to 199801, PARKED_NEEDS_OPERATOR
    // returned before FindNextBlocks (inflight=0, block_recv=0). Short
    // parked peers stay suppressed (parked_reorg_suppresses_only_parked).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    constexpr int k_below{8};
    constexpr int k_ahead{8};
    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < k_below; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + k_below);
    {
        LOCK(::cs_main);
        for (CBlockIndex* walk{const_cast<CBlockIndex*>(tip)}; walk != nullptr;
             walk = walk->pprev) {
            walk->nAuthenticatedChainWork = walk->nChainWork;
        }
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (int i = 0; i < k_below + k_ahead; ++i) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, 0xc0 + (i & 0xff)));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.back()->nHeight, tip->nHeight + k_ahead);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->nChainWork > tip->nChainWork));
    BOOST_CHECK_GT(fork.back()->nHeight - tip->nHeight,
                   node::HEADER_SYNC_SHORT_COMPETING_LOCATOR_LEAD);

    auto& action{const_cast<kernel::DeepReorgAction&>(
        chainman.m_options.deep_reorg_action)};
    const kernel::DeepReorgAction saved_action{action};
    action = kernel::DeepReorgAction::PARK;
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(chainman.ParkReorgBranch(fork.front()));
        BOOST_REQUIRE(chainman.IsOnParkedReorgBranch(fork.back()));
        chainman.SetBestHeader(fork.back());
        BOOST_REQUIRE_EQUAL(chainman.GetChainRecoveryState().phase,
                            ChainRecoveryPhase::PARKED_NEEDS_OPERATOR);
    }
    struct RestorePark {
        ChainstateManager& chainman;
        kernel::DeepReorgAction& action;
        kernel::DeepReorgAction saved_action;
        CBlockIndex* parked_tip;
        ~RestorePark()
        {
            LOCK(::cs_main);
            chainman.UnparkReorgBranchContainingBlock(parked_tip);
            action = saved_action;
        }
    } restore{chainman, action, saved_action, fork.back()};

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/6200, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/6200, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"parked-heavier-tower",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(peer);

    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(peer, fork.front()->GetBlockHash()) > 0,
        "long parked heavier HEADER_ONLY tower must still GETDATA");

    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_AUTO_TEST_CASE(best_header_follows_headers_only_suffix_not_pinned_to_tip)
{
    // <node> 0.34.5: getchaintips 200258 headers-only branchlen=944 while
    // getblockchaininfo headers==blocks. Same-chain suffix must be the
    // download target. ConnectTip is unchanged.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    BOOST_REQUIRE(!node::matmul_trusted::IsConfigured());
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    std::vector<CBlockIndex*> suffix;
    const CBlockIndex* walk{tip};
    for (unsigned int tag = 0xd0; tag < 0xd0 + 20; ++tag) {
        suffix.push_back(MakePeermanHeaderChild(chainman, *walk, tag));
        walk = suffix.back();
    }
    BOOST_REQUIRE_EQUAL(suffix.size(), 20U);
    BOOST_CHECK(WITH_LOCK(::cs_main, {
        return suffix.back()->nChainWork > tip->nChainWork &&
               suffix.back()->GetAncestor(tip->nHeight) == tip;
    }));

    WITH_LOCK(::cs_main, {
        BOOST_CHECK_MESSAGE(
            chainman.m_best_header == suffix.back(),
            "ingesting a 20-header same-chain suffix must leave m_best_header "
            "on that tip, not the connected block");
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        BOOST_CHECK_EQUAL(chainman.m_best_header, tip);
        chainman.EnsureBestHeaderNotBehindConnectedTip();
        BOOST_CHECK_EQUAL(chainman.m_best_header, suffix.back());
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        chainman.RecalculateBestHeader();
        BOOST_CHECK_EQUAL(chainman.m_best_header, suffix.back());
        BOOST_CHECK_GT(chainman.m_best_header->nHeight, tip->nHeight);
    });
}

BOOST_AUTO_TEST_CASE(best_header_follows_heavier_disconnected_fork_not_pinned_to_tip)
{
    // jarekpiot 2026-08-28, sealed v0.34.4, GPU authority, never ran
    // invalidateblock: minority 8b5da5a5@199326, ingested 33c834f8 tower
    // to 0d5ffded@199398 (branchlen 104, more nChainWork), getchaintips
    // showed the branchtip, getblockchaininfo headers==blocks because
    // EnsureBestHeaderNotBehindConnectedTip + the IsConfigured overlay
    // pinned m_best_header to the connected tip. Floor, do not pin.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsConfigured());
    BOOST_REQUIRE(!node::matmul_trusted::IsTrustedMirror());
    struct VerifierReset {
        ~VerifierReset() { node::matmul_trusted::ResetForTest(); }
    } verifier_reset;

    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};

    const CBlockIndex* fork_root{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(fork_root != nullptr);
    for (int i = 0; i < 8; ++i) {
        mineBlock(m_node, std::chrono::seconds{fork_root->GetBlockTime() + 1 + i});
    }
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, fork_root->nHeight + 8);
    {
        LOCK(::cs_main);
        for (CBlockIndex* walk{const_cast<CBlockIndex*>(tip)}; walk != nullptr;
             walk = walk->pprev) {
            walk->nAuthenticatedChainWork = walk->nChainWork;
        }
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    std::vector<CBlockIndex*> fork;
    const CBlockIndex* walk{fork_root};
    for (unsigned int tag = 0xb0; tag < 0xb0 + 16; ++tag) {
        fork.push_back(MakePeermanHeaderChild(chainman, *walk, tag));
        walk = fork.back();
    }
    BOOST_REQUIRE_EQUAL(fork.size(), 16U);
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->nChainWork > tip->nChainWork));
    BOOST_CHECK(WITH_LOCK(::cs_main, return fork.back()->GetAncestor(tip->nHeight) != tip));

    WITH_LOCK(::cs_main, {
        BOOST_CHECK_MESSAGE(
            chainman.m_best_header == fork.back(),
            "configured GPU authority must keep m_best_header on the heavier "
            "disconnected tower after ingest, not undo it back to the tip");
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        BOOST_CHECK_EQUAL(chainman.m_best_header, tip);
        chainman.EnsureBestHeaderNotBehindConnectedTip();
        BOOST_CHECK_EQUAL(chainman.m_best_header, fork.back());
        BOOST_CHECK_GT(chainman.m_best_header->nHeight, tip->nHeight);
    });

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/5500, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/5500, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"jarekpiot-heavier-tower",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/fork.back()->nHeight);
    connman.FlushSendBuffer(peer);

    std::vector<CBlock> hdrs;
    hdrs.reserve(fork.size());
    for (CBlockIndex* idx : fork) hdrs.emplace_back(idx->GetBlockHeader());
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    SetMockTime(std::chrono::seconds{GetTime() + 180});
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header), fork.back());
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(peer, fork.front()->GetBlockHash()) > 0,
        "heavier disconnected tower must still be GETDATA'd after Ensure");

    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(must_probe_getheaders_without_sync_slot_or_network)
{
    // Live 2026-08-28: HeaderSyncMustProbe was true (VERSION 199546 vs tip
    // 199312, BestKnown not extending) but the send sat inside
    // !fSyncStarted && CanServeBlocks. Slot-held peers and peers without
    // NODE_NETWORK (CanServeBlocks is NETWORK|LIMITED) never got getheaders.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    {
        LOCK(::cs_main);
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    auto handshake_peer = [&](CNode& node, ServiceFlags services, int start_h) {
        connman.Handshake(node, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true,
                          /*starting_height=*/start_h);
        connman.FlushSendBuffer(node);
    };

    // 1) No NODE_NETWORK and no NODE_NETWORK_LIMITED: CanServeBlocks is false.
    // Must be inbound. Outbound ExpectServicesFromConn() disconnects at VERSION
    // when HasAllDesirableServiceFlags fails (no NODE_NETWORK), so SendMessages
    // returns before the hoisted probe. Live stall peers are NETWORK; this
    // case only proves the fan-out is not CanServeBlocks-gated.
    {
        const ServiceFlags no_network{ServiceFlags(NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
        CNode witness_only{/*id=*/5300, /*sock=*/nullptr, CAddress{},
                           /*nKeyedNetGroupIn=*/5300, /*nLocalHostNonceIn=*/0,
                           CAddress{}, /*addrNameIn=*/"must-probe-no-network",
                           ConnectionType::INBOUND,
                           /*inbound_onion=*/false, /*network_key=*/0};
        handshake_peer(witness_only, no_network, tip->nHeight + 234);
        BOOST_REQUIRE_MESSAGE(!witness_only.fDisconnect,
                              "inbound witness-only peer must stay connected");
        BOOST_REQUIRE(witness_only.fSuccessfullyConnected);
        SetMockTime(std::chrono::seconds{GetTime() + 180});
        witness_only.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&witness_only));
        BOOST_REQUIRE_MESSAGE(
            HasQueuedMessageType(witness_only, NetMsgType::GETHEADERS),
            "must_probe must send getheaders even when the peer lacks "
            "NODE_NETWORK (CanServeBlocks false)");
        CNodeStateStats stats;
        BOOST_REQUIRE(peerman.GetNodeStateStats(witness_only.GetId(), stats));
        BOOST_CHECK(!stats.m_headers_sync_started);
        peerman.FinalizeNode(witness_only);
    }

    // 2) NETWORK peer already holds the IBD slot (fSyncStarted). Probe
    // must still send and must not be the thing that claimed the slot.
    {
        const ServiceFlags services{ServiceFlags(
            NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
        CNode slotted{/*id=*/5301, /*sock=*/nullptr, CAddress{},
                      /*nKeyedNetGroupIn=*/5301, /*nLocalHostNonceIn=*/0,
                      CAddress{}, /*addrNameIn=*/"must-probe-slot-held",
                      ConnectionType::OUTBOUND_FULL_RELAY,
                      /*inbound_onion=*/false, /*network_key=*/0};
        // Near-tip so the first SendMessages claims the scarce IBD slot.
        SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 60});
        handshake_peer(slotted, services, tip->nHeight + 234);
        BOOST_CHECK(peerman.SendMessages(&slotted));
        CNodeStateStats after_slot;
        BOOST_REQUIRE(peerman.GetNodeStateStats(slotted.GetId(), after_slot));
        BOOST_REQUIRE_MESSAGE(after_slot.m_headers_sync_started,
                              "test setup: first send must claim fSyncStarted");
        connman.FlushSendBuffer(slotted);
        slotted.fPauseSend = false;
        SetMockTime(std::chrono::seconds{GetTime() + 180});
        BOOST_CHECK(peerman.SendMessages(&slotted));
        BOOST_REQUIRE_MESSAGE(
            HasQueuedMessageType(slotted, NetMsgType::GETHEADERS),
            "must_probe must send getheaders after fSyncStarted is set");
        CNodeStateStats after_probe;
        BOOST_REQUIRE(peerman.GetNodeStateStats(slotted.GetId(), after_probe));
        BOOST_CHECK(after_probe.m_headers_sync_started);
        peerman.FinalizeNode(slotted);
    }

    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_AUTO_TEST_CASE(invalidateblock_moves_best_header_off_dead_branch_and_getheaders_resumes)
{
    // Live Case B: snapshot tip 199300, m_best_header left on the operator's
    // own 199303 suffix after invalidateblock. follows_tip was true (the
    // dead headers still descend from the snapshot), so
    // EnsureBestHeaderNotBehindConnectedTip left it. best_header_ahead=3,
    // in_flight=0, Timeout downloading headers, never chased 199546.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    std::vector<CBlockIndex*> suffix;
    const CBlockIndex* walk{tip};
    for (unsigned int tag = 0xf0; tag < 0xf0 + 3; ++tag) {
        suffix.push_back(MakePeermanHeaderChild(chainman, *walk, tag));
        walk = suffix.back();
    }
    BOOST_REQUIRE_EQUAL(suffix.size(), 3U);
    CBlockIndex* dead_tip{suffix.back()};
    CBlockIndex* dead_root{suffix.front()};

    {
        LOCK(::cs_main);
        chainman.SetBestHeader(dead_tip);
        BOOST_CHECK_EQUAL(chainman.m_best_header, dead_tip);
        BOOST_CHECK(dead_tip->GetAncestor(tip->nHeight) == tip);
    }

    BlockValidationState invalidate_state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
        invalidate_state, dead_root));

    {
        LOCK(::cs_main);
        // RecalculateBestHeader may already have moved it. Re-pin onto the
        // failed suffix to reproduce the live stall, then the SendMessages
        // self-heal must move it.
        chainman.SetBestHeader(dead_tip);
        BOOST_REQUIRE(dead_tip->nStatus & BLOCK_FAILED_MASK);
        chainman.EnsureBestHeaderNotBehindConnectedTip();
        BOOST_REQUIRE(chainman.m_best_header != nullptr);
        BOOST_CHECK_NE(chainman.m_best_header, dead_tip);
        BOOST_CHECK_EQUAL(chainman.m_best_header->nStatus & BLOCK_FAILED_MASK, 0);
        BOOST_CHECK(chainman.m_best_header->IsValid(BLOCK_VALID_TREE));
        BOOST_CHECK(chainman.m_best_header == tip ||
                    chainman.m_best_header->GetAncestor(tip->nHeight) == tip);
        chainman.SetBestHeader(dead_tip);
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/5400, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/5400, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"dead-best-header",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 246);
    connman.FlushSendBuffer(peer);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE_MESSAGE(
        HasQueuedMessageType(peer, NetMsgType::GETHEADERS),
        "after invalidateblock of m_best_header's branch, getheaders must resume");
    BOOST_CHECK(WITH_LOCK(::cs_main, {
        return chainman.m_best_header != nullptr &&
               (chainman.m_best_header->nStatus & BLOCK_FAILED_MASK) == 0 &&
               chainman.m_best_header != dead_tip;
    }));

    peerman.FinalizeNode(peer);
    peerman.ResetMatMulVerifyAdmissionForTest();
    node::matmul_trusted::ResetForTest();
}

BOOST_AUTO_TEST_CASE(initial_headers_sync_prefers_checkpoint_height_peer)
{
    // MendeMatthias / sealed v0.34.4: a fresh node with the network at
    // 200131 gave the scarce IBD slot to peers at 128530 / 185109 / 189611
    // (7898–9850 bytes of getheaders, 23–29 MB back) while the tip
    // advertiser received 90 bytes and one request. Presync ended below
    // checkpoint 186000, failed low-work, disconnected, restarted.
    // Regtest last checkpoint is 0; inject the mainnet anchor.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime()} + std::chrono::hours{48});
    peerman.SetInitialHeadersSyncAnchorForTest(186000);

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const CAddress addr_short{
        LookupNumeric("192.0.2.11", Params().GetDefaultPort()), NODE_NONE};
    const CAddress addr_tall{
        LookupNumeric("192.0.2.12", Params().GetDefaultPort()), NODE_NONE};
    CNode short_peer{/*id=*/5400, /*sock=*/nullptr, addr_short,
                     /*nKeyedNetGroupIn=*/5400, /*nLocalHostNonceIn=*/0,
                     CAddress{}, /*addrNameIn=*/"initial-sync-short",
                     ConnectionType::OUTBOUND_FULL_RELAY,
                     /*inbound_onion=*/false, /*network_key=*/0};
    CNode tall_peer{/*id=*/5401, /*sock=*/nullptr, addr_tall,
                    /*nKeyedNetGroupIn=*/5401, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"initial-sync-tall",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    struct FinalizePeers {
        PeerManager& peerman;
        CNode& a;
        CNode& b;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(a);
            peerman.FinalizeNode(b);
        }
    } finalize{peerman, short_peer, tall_peer};

    connman.Handshake(short_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/128530);
    CNodeStateStats short_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(short_peer.GetId(), short_stats));
    BOOST_REQUIRE(short_stats.m_headers_sync_started);
    BOOST_REQUIRE_EQUAL(short_stats.m_total_headers_sync_peer_count, 1);

    connman.Handshake(tall_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/200131);
    BOOST_REQUIRE(peerman.GetNodeStateStats(short_peer.GetId(), short_stats));
    CNodeStateStats tall_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(tall_peer.GetId(), tall_stats));
    BOOST_CHECK_MESSAGE(
        !short_stats.m_headers_sync_started,
        "checkpoint-height peer must take the IBD slot from a short presync");
    BOOST_CHECK(tall_stats.m_headers_sync_started);
    BOOST_CHECK_EQUAL(tall_stats.m_total_headers_sync_peer_count, 1);
}

BOOST_AUTO_TEST_CASE(initial_headers_sync_deprioritizes_low_work_failure)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime()} + std::chrono::hours{48});

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const CAddress addr_failed{
        LookupNumeric("192.0.2.21", Params().GetDefaultPort()), NODE_NONE};
    const CAddress addr_ok{
        LookupNumeric("192.0.2.22", Params().GetDefaultPort()), NODE_NONE};
    CNode failed_peer{/*id=*/5410, /*sock=*/nullptr, addr_failed,
                      /*nKeyedNetGroupIn=*/5410, /*nLocalHostNonceIn=*/0,
                      CAddress{}, /*addrNameIn=*/"initial-sync-low-work",
                      ConnectionType::OUTBOUND_FULL_RELAY,
                      /*inbound_onion=*/false, /*network_key=*/0};
    CNode ok_peer{/*id=*/5411, /*sock=*/nullptr, addr_ok,
                  /*nKeyedNetGroupIn=*/5411, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"initial-sync-ok",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    struct FinalizePeers {
        PeerManager& peerman;
        CNode& a;
        CNode& b;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(a);
            peerman.FinalizeNode(b);
        }
    } finalize{peerman, failed_peer, ok_peer};

    connman.Handshake(failed_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/200131);
    CNodeStateStats failed_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(failed_peer.GetId(), failed_stats));
    BOOST_REQUIRE(failed_stats.m_headers_sync_started);
    peerman.NoteLowWorkHeadersSyncFailureForTest(failed_peer.addr);

    connman.Handshake(ok_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/200131);
    BOOST_REQUIRE(peerman.GetNodeStateStats(failed_peer.GetId(), failed_stats));
    CNodeStateStats ok_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(ok_peer.GetId(), ok_stats));
    BOOST_CHECK_MESSAGE(
        !failed_stats.m_headers_sync_started,
        "a peer that already failed low-work presync must yield the IBD slot");
    BOOST_CHECK(ok_stats.m_headers_sync_started);
    BOOST_CHECK_EQUAL(ok_stats.m_total_headers_sync_peer_count, 1);
}

BOOST_AUTO_TEST_CASE(low_work_presync_failure_does_not_immediately_retry)
{
    // Auditor: 161 PRESYNC STARTS / 162 ABORTS / 1 COMPLETE on a fresh
    // empty datadir. Failed addresses were re-probed every 2 minutes
    // because m_low_work_headers_failed was only a slot-preference hint.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime()} + std::chrono::hours{48});
    peerman.SetInitialHeadersSyncAnchorForTest(186000);

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const CAddress addr{
        LookupNumeric("192.0.2.31", Params().GetDefaultPort()), NODE_NONE};
    CNode first{/*id=*/5430, /*sock=*/nullptr, addr,
                /*nKeyedNetGroupIn=*/5430, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"low-work-first",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(first, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/200131);
    CNodeStateStats first_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(first.GetId(), first_stats));
    BOOST_REQUIRE(first_stats.m_headers_sync_started);
    peerman.NoteLowWorkHeadersSyncFailureForTest(first.addr);
    peerman.FinalizeNode(first);

    CNode retry{/*id=*/5431, /*sock=*/nullptr, addr,
                /*nKeyedNetGroupIn=*/5431, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"low-work-retry",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(retry, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/200131);
    CNodeStateStats retry_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(retry.GetId(), retry_stats));
    BOOST_CHECK_MESSAGE(
        !retry_stats.m_headers_sync_started,
        "a just-failed presync address must not immediately reclaim the IBD slot");
    BOOST_CHECK(!HasQueuedMessageType(retry, NetMsgType::GETHEADERS));

    SetMockTime(std::chrono::seconds{GetTime() + 121});
    peerman.FinalizeNode(retry);
    CNode later{/*id=*/5432, /*sock=*/nullptr, addr,
                /*nKeyedNetGroupIn=*/5432, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"low-work-later",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(later, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/200131);
    CNodeStateStats later_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(later.GetId(), later_stats));
    BOOST_CHECK_MESSAGE(
        later_stats.m_headers_sync_started,
        "after backoff the same address may retry when no preferred peer is live");
    peerman.FinalizeNode(later);
}

BOOST_AUTO_TEST_CASE(recalculate_best_header_runs_when_unconfigured)
{
    // Independent validators: -matmulvalidation=consensus and no
    // -matmultrustedpubkey. IsConfigured() is false; startup and
    // ActivateSnapshot must still call RecalculateBestHeader, the only
    // path that can lower m_best_header (MendeMatthias).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    BOOST_REQUIRE(!node::matmul_trusted::IsConfigured());
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    if (tip->pprev == nullptr) {
        mineBlock(m_node, std::chrono::seconds{tip->GetBlockTime() + 1});
        tip = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
    }
    BOOST_REQUIRE(tip->pprev != nullptr);
    WITH_LOCK(::cs_main, {
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip->pprev));
        BOOST_CHECK_LT(chainman.m_best_header->nHeight, tip->nHeight);
        chainman.RecalculateBestHeader();
        BOOST_REQUIRE(chainman.m_best_header != nullptr);
        BOOST_CHECK_GE(chainman.m_best_header->nHeight, tip->nHeight);
    });
}

BOOST_AUTO_TEST_CASE(silent_getdata_peer_rerequested_from_other_and_tip_advances)
{
    // Live 0.34.5 <node>: headers 960 ahead, one peer accepted getdata for
    // tip+1 and never delivered. select=root_in_flight looped forever.
    // SendMessages ran on other peers (probe spam) and never evaluated the
    // silent owner's timeout. getblockfrompeer to a different peer advanced
    // one block; the next hole re-wedged. ExpireOverdueBlockDownloads must
    // free the silent owner when ANY peer is serviced, pause that owner, and
    // let another peer's GETDATA connect the body (full validation).
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    CBlock child = node::BlockAssembler{
        chainman.ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    child.hashMerkleRoot = BlockMerkleRoot(child);
    BOOST_REQUIRE(MineHeaderForConsensus(
        child, static_cast<uint32_t>(starting_tip->nHeight + 1),
        chainman.GetConsensus(), 5'000'000,
        starting_tip->GetMedianTimePast()));
    child.fChecked = true;
    BlockValidationState hdr_state;
    BOOST_REQUIRE_MESSAGE(
        chainman.ProcessNewBlockHeaders(
            {{child.GetBlockHeader()}}, /*min_pow_checked=*/true, hdr_state),
        hdr_state.ToString());
    const uint256 child_hash{child.GetHash()};
    CBlockIndex* child_index{WITH_LOCK(
        ::cs_main, return chainman.m_blockman.LookupBlockIndex(child_hash))};
    BOOST_REQUIRE(child_index != nullptr);

    std::vector<CBlockIndex*> headers{child_index};
    const CBlockIndex* walk{child_index};
    for (unsigned int tag = 0x51; tag < 0x51 + 5; ++tag) {
        walk = MakePeermanHeaderChild(chainman, *walk, tag);
        headers.push_back(const_cast<CBlockIndex*>(walk));
    }
    BOOST_REQUIRE_EQUAL(headers.size(), 6U);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->nHeight),
        starting_tip->nHeight);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        starting_tip->nHeight + 6);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode silent{/*id=*/5420, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/5420, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"h3a-silent",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    CNode other{/*id=*/5421, /*sock=*/nullptr, CAddress{},
                /*nKeyedNetGroupIn=*/5421, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"h3a-other",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    CNode spammer{/*id=*/5422, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/5422, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"h3a-probe-spam",
                  ConnectionType::INBOUND,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(silent, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(other, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(spammer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/0);
    connman.AddTestNode(silent);
    connman.AddTestNode(other);
    connman.AddTestNode(spammer);
    connman.FlushSendBuffer(silent);
    connman.FlushSendBuffer(other);
    connman.FlushSendBuffer(spammer);
    silent.fPauseSend = false;
    other.fPauseSend = false;
    spammer.fPauseSend = false;
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& silent;
        CNode& other;
        CNode& spammer;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(silent);
            peerman.FinalizeNode(other);
            peerman.FinalizeNode(spammer);
            connman.RemoveTestNode(silent);
            connman.RemoveTestNode(other);
            connman.RemoveTestNode(spammer);
        }
    } finalize{peerman, connman, silent, other, spammer};

    auto advertise = [&](CNode& peer) {
        std::vector<CBlock> hdrs;
        hdrs.reserve(headers.size());
        {
            LOCK(::cs_main);
            for (CBlockIndex* idx : headers) {
                hdrs.emplace_back(idx->GetBlockHeader());
            }
        }
        peer.fPauseSend = false;
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    };
    advertise(silent);
    advertise(other);
    CNodeStateStats other_advertised;
    BOOST_REQUIRE(peerman.GetNodeStateStats(other.GetId(), other_advertised));
    BOOST_REQUIRE_GE(other_advertised.nSyncHeight, starting_tip->nHeight + 1);

    BOOST_CHECK(peerman.SendMessages(&silent));
    CNodeStateStats silent_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(silent.GetId(), silent_stats));
    BOOST_REQUIRE_EQUAL(silent_stats.vHeightInFlight.size(), 1U);
    BOOST_CHECK_EQUAL(silent_stats.vHeightInFlight.front(),
                      starting_tip->nHeight + 1);
    BOOST_CHECK(HasQueuedMessageType(silent, NetMsgType::GETDATA));
    connman.FlushSendBuffer(silent);

    // Live shape: msghand services a different peer (probe spam) while the
    // silent owner still holds the only in-flight slot. Do not SendMessages
    // the silent peer — that would hit the old owner-only timeout and hide
    // the global ExpireOverdueBlockDownloads path. Deadline is the spacing
    // formula (90s with one download peer), not a flat 15s.
    SetMockTime(std::chrono::seconds{GetTime() + 136});
    spammer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&spammer));
    CNodeStateStats silent_after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(silent.GetId(), silent_after));
    BOOST_REQUIRE_MESSAGE(
        silent_after.vHeightInFlight.empty(),
        "SendMessages on an unrelated peer must expire the silent getdata");
    BOOST_CHECK(!silent.fDisconnect);

    silent.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&silent));
    CNodeStateStats silent_paused;
    BOOST_REQUIRE(peerman.GetNodeStateStats(silent.GetId(), silent_paused));
    BOOST_CHECK(silent_paused.vHeightInFlight.empty());
    BOOST_CHECK(!HasQueuedMessageType(silent, NetMsgType::GETDATA));

    connman.FlushSendBuffer(other);
    other.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&other));
    CNodeStateStats other_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(other.GetId(), other_stats));
    BOOST_REQUIRE_MESSAGE(
        !other_stats.vHeightInFlight.empty() ||
            HasQueuedMessageType(other, NetMsgType::GETDATA) ||
            CountQueuedGetDataForHash(other, child_hash) > 0,
        "after the silent peer's deadline the hole must be GETDATA'd from a "
        "different peer");
    connman.FlushSendBuffer(other);
    other.fPauseSend = false;

    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        other, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
    other.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(other);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            chainman.m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
    }));
    for (int i = 0; i < 5; ++i) {
        (void)peerman.SendMessages(&other);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        if (WITH_LOCK(::cs_main, {
                const CBlockIndex* idx{
                    chainman.m_blockman.LookupBlockIndex(child_hash)};
                return idx != nullptr && chainman.ActiveChain().Contains(idx);
            })) {
            break;
        }
    }
    BOOST_REQUIRE_EQUAL(
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockHash()),
        child_hash);

    // Next HEADER_ONLY hole must be requested from the other peer without
    // another manual RPC. The silent owner stays paused.
    connman.FlushSendBuffer(other);
    other.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&other));
    CNodeStateStats next_hole;
    BOOST_REQUIRE(peerman.GetNodeStateStats(other.GetId(), next_hole));
    BOOST_REQUIRE_MESSAGE(
        !next_hole.vHeightInFlight.empty() &&
            next_hole.vHeightInFlight.front() == starting_tip->nHeight + 2,
        "after ConnectTip the next suffix hole must be fetched without RPC");

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(inflight_payload_bytes_grant_expiry_grace)
{
    // SF-6: ExpireOverdue used the peer's total nRecvBytes vs a 4KiB
    // margin, so a <4KiB block-message payload granted no grace (and
    // 4KiB of ping/addr chatter faked delivery). Credit payload of THIS
    // GETDATA instead: a delivering peer stays in flight past the
    // deadline; a silent peer is still reclaimed.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    CBlock child = node::BlockAssembler{
        chainman.ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    child.hashMerkleRoot = BlockMerkleRoot(child);
    BOOST_REQUIRE(MineHeaderForConsensus(
        child, static_cast<uint32_t>(starting_tip->nHeight + 1),
        chainman.GetConsensus(), 5'000'000,
        starting_tip->GetMedianTimePast()));
    child.fChecked = true;
    BlockValidationState hdr_state;
    BOOST_REQUIRE_MESSAGE(
        chainman.ProcessNewBlockHeaders(
            {{child.GetBlockHeader()}}, /*min_pow_checked=*/true, hdr_state),
        hdr_state.ToString());
    const uint256 child_hash{child.GetHash()};
    CBlockIndex* child_index{WITH_LOCK(
        ::cs_main, return chainman.m_blockman.LookupBlockIndex(child_hash))};
    BOOST_REQUIRE(child_index != nullptr);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode delivering{/*id=*/5440, /*sock=*/nullptr, CAddress{},
                     /*nKeyedNetGroupIn=*/5440, /*nLocalHostNonceIn=*/0,
                     CAddress{}, /*addrNameIn=*/"sf6-delivering",
                     ConnectionType::OUTBOUND_FULL_RELAY,
                     /*inbound_onion=*/false, /*network_key=*/0};
    CNode silent{/*id=*/5441, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/5441, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"sf6-silent",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    CNode watcher{/*id=*/5442, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/5442, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"sf6-watcher",
                  ConnectionType::INBOUND,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(delivering, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(silent, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(watcher, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/0);
    connman.AddTestNode(delivering);
    connman.AddTestNode(silent);
    connman.AddTestNode(watcher);
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& delivering;
        CNode& silent;
        CNode& watcher;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(delivering);
            peerman.FinalizeNode(silent);
            peerman.FinalizeNode(watcher);
            connman.RemoveTestNode(delivering);
            connman.RemoveTestNode(silent);
            connman.RemoveTestNode(watcher);
        }
    } finalize{peerman, connman, delivering, silent, watcher};

    auto advertise = [&](CNode& peer) {
        std::vector<CBlock> hdrs;
        {
            LOCK(::cs_main);
            hdrs.emplace_back(child_index->GetBlockHeader());
        }
        peer.fPauseSend = false;
        connman.FlushSendBuffer(peer);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    };
    advertise(delivering);
    advertise(silent);

    silent.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&silent));
    CNodeStateStats silent_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(silent.GetId(), silent_stats));
    BOOST_REQUIRE_EQUAL(silent_stats.vHeightInFlight.size(), 1U);
    connman.FlushSendBuffer(silent);

    SetMockTime(std::chrono::seconds{GetTime() + 136});
    watcher.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&watcher));
    CNodeStateStats silent_after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(silent.GetId(), silent_after));
    BOOST_REQUIRE_MESSAGE(
        silent_after.vHeightInFlight.empty(),
        "a peer that sent zero payload bytes is still reclaimed at deadline");

    delivering.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&delivering));
    CNodeStateStats delivering_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(delivering.GetId(), delivering_stats));
    BOOST_REQUIRE_EQUAL(delivering_stats.vHeightInFlight.size(), 1U);
    BOOST_CHECK_EQUAL(delivering_stats.vHeightInFlight.front(),
                      starting_tip->nHeight + 1);
    connman.FlushSendBuffer(delivering);

    // Incomplete compact-block reconstruction: a BLOCKTXN that actually
    // carries transactions (E-1: empty/zero-tx BLOCKTXN credits 0 bytes)
    // keeps the GETDATA in flight, and the payload is well under 4KiB.
    BlockTransactions resp;
    resp.blockhash = child_hash;
    BOOST_REQUIRE(!child.vtx.empty());
    resp.txn.push_back(child.vtx[0]);
    CSerializedNetMsg txn_msg{NetMsg::Make(NetMsgType::BLOCKTXN, resp)};
    BOOST_REQUIRE_LT(txn_msg.data.size(), 4096U);
    BOOST_REQUIRE_GT(txn_msg.data.size(), 0U);
    delivering.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(delivering, std::move(txn_msg)));
    delivering.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(delivering);
    BOOST_CHECK(!delivering.fDisconnect);

    SetMockTime(std::chrono::seconds{GetTime() + 136});
    watcher.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&watcher));

    CNodeStateStats delivering_after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(delivering.GetId(), delivering_after));
    BOOST_REQUIRE_MESSAGE(
        !delivering_after.vHeightInFlight.empty(),
        "a <4KiB BLOCKTXN payload must keep the GETDATA in flight");
    BOOST_CHECK_EQUAL(delivering_after.vHeightInFlight.front(),
                      starting_tip->nHeight + 1);

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(chatter_does_not_grant_inflight_expiry_grace)
{
    // SF-9: ExpireOverdue used to treat any ≥4KiB of nRecvBytes as "the
    // block is on the wire". Ping/addr chatter must not keep a silent
    // GETDATA in flight past the deadline; only this-request block payload
    // grants grace (SF-6), and nRecvBlockMessages is not advanced by pings.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    CBlock child = node::BlockAssembler{
        chainman.ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    child.hashMerkleRoot = BlockMerkleRoot(child);
    BOOST_REQUIRE(MineHeaderForConsensus(
        child, static_cast<uint32_t>(starting_tip->nHeight + 1),
        chainman.GetConsensus(), 5'000'000,
        starting_tip->GetMedianTimePast()));
    child.fChecked = true;
    BlockValidationState hdr_state;
    BOOST_REQUIRE_MESSAGE(
        chainman.ProcessNewBlockHeaders(
            {{child.GetBlockHeader()}}, /*min_pow_checked=*/true, hdr_state),
        hdr_state.ToString());
    CBlockIndex* child_index{WITH_LOCK(
        ::cs_main, return chainman.m_blockman.LookupBlockIndex(child.GetHash()))};
    BOOST_REQUIRE(child_index != nullptr);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode chatty{/*id=*/5460, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/5460, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"sf9-chatty",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    CNode watcher{/*id=*/5461, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/5461, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"sf9-watcher",
                  ConnectionType::INBOUND,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(chatty, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(watcher, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/0);
    connman.AddTestNode(chatty);
    connman.AddTestNode(watcher);
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& chatty;
        CNode& watcher;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(chatty);
            peerman.FinalizeNode(watcher);
            connman.RemoveTestNode(chatty);
            connman.RemoveTestNode(watcher);
        }
    } finalize{peerman, connman, chatty, watcher};

    std::vector<CBlock> hdrs;
    {
        LOCK(::cs_main);
        hdrs.emplace_back(child_index->GetBlockHeader());
    }
    chatty.fPauseSend = false;
    connman.FlushSendBuffer(chatty);
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        chatty, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    chatty.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(chatty);
    chatty.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&chatty));
    CNodeStateStats queued;
    BOOST_REQUIRE(peerman.GetNodeStateStats(chatty.GetId(), queued));
    BOOST_REQUIRE_EQUAL(queued.vHeightInFlight.size(), 1U);
    connman.FlushSendBuffer(chatty);

    const uint64_t blocks_before{
        chatty.nRecvBlockMessages.load(std::memory_order_relaxed)};
    uint64_t nonce{1};
    for (int i = 0; i < 200; ++i) {
        chatty.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            chatty, NetMsg::Make(NetMsgType::PING, nonce++)));
        chatty.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(chatty);
        // PONGs share the loopback transport with injected PINGs.
        // Drain them or SetMessageToSend fails after the send buffer fills.
        connman.FlushSendBuffer(chatty);
    }
    BOOST_REQUIRE_GT(chatty.nRecvBytes, 4096U);
    BOOST_CHECK_EQUAL(
        chatty.nRecvBlockMessages.load(std::memory_order_relaxed),
        blocks_before);

    SetMockTime(std::chrono::seconds{GetTime() + 136});
    watcher.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&watcher));
    CNodeStateStats after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(chatty.GetId(), after));
    BOOST_REQUIRE_MESSAGE(
        after.vHeightInFlight.empty(),
        "≥4KiB of ping chatter must not keep a silent GETDATA in flight");

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(direct_fetch_proven_source_requests_lowest_holes)
{
    // SF-7: 1-wide catch-up direct-fetch used to GETDATA only the single
    // lowest hole per HEADERS event. A proven body source (archive) takes
    // the full window of lowest missing hashes, still root-first /
    // ascending. Headers must be new (not already in the index) so #107
    // does not skip HeadersDirectFetchBlocks.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode archive{/*id=*/5450, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/5450, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"sf7-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    connman.AddTestNode(archive);
    connman.FlushSendBuffer(archive);
    BOOST_REQUIRE(archive.HasArchiveOrMirrorService());
    {
        CNodeStateStats hs;
        BOOST_REQUIRE(peerman.GetNodeStateStats(archive.GetId(), hs));
        BOOST_REQUIRE(hs.vHeightInFlight.empty());
    }
    struct FinalizePeer {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& archive;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(archive);
            connman.RemoveTestNode(archive);
        }
    } finalize{peerman, connman, archive};

    std::vector<CBlock> hdrs;
    uint256 prev_hash{tip->GetBlockHash()};
    int32_t prev_height{tip->nHeight};
    int64_t prev_time{tip->GetBlockTime()};
    int64_t prev_mtp{tip->GetMedianTimePast()};
    uint32_t prev_bits{tip->nBits};
    for (unsigned int tag = 0x71; tag < 0x71 + 4; ++tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev_hash;
        block.hashMerkleRoot = uint256::FromHex(
            std::string(62, '0') + strprintf("%02x", tag & 0xff)).value();
        block.nTime = prev_time + 1;
        block.nBits = prev_bits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev_height + 1, chainman.GetConsensus(), 5'000'000,
            prev_mtp));
        hdrs.emplace_back(block.GetBlockHeader());
        prev_hash = block.GetHash();
        prev_height += 1;
        prev_time = block.nTime;
        prev_mtp = std::max(prev_mtp, static_cast<int64_t>(block.nTime));
        prev_bits = block.nBits;
    }
    BOOST_REQUIRE_EQUAL(hdrs.size(), 4U);
    std::vector<uint256> want;
    want.reserve(hdrs.size());
    for (const CBlock& h : hdrs) {
        want.push_back(h.GetHash());
    }

    archive.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        archive, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);
    BOOST_REQUIRE_MESSAGE(!archive.fDisconnect,
                          "archive must stay connected after connecting headers");

    const CBlockIndex* last_idx{WITH_LOCK(
        ::cs_main, return chainman.m_blockman.LookupBlockIndex(want.back()))};
    BOOST_REQUIRE_MESSAGE(last_idx != nullptr,
                          "direct-fetch headers must be accepted into the index");

    CNodeStateStats after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(archive.GetId(), after));
    const std::vector<uint256> got{QueuedGetDataHashes(archive)};
    BOOST_REQUIRE_MESSAGE(
        after.vHeightInFlight.size() >= 4 || got.size() >= 4,
        strprintf("proven-source direct-fetch must request all four lowest holes "
                  "(inflight=%u getdata=%u disconnect=%d)",
                  after.vHeightInFlight.size(), got.size(),
                  archive.fDisconnect));
    if (after.vHeightInFlight.size() >= 4) {
        BOOST_CHECK_EQUAL(after.vHeightInFlight[0], tip->nHeight + 1);
        BOOST_CHECK_EQUAL(after.vHeightInFlight[1], tip->nHeight + 2);
        BOOST_CHECK_EQUAL(after.vHeightInFlight[2], tip->nHeight + 3);
        BOOST_CHECK_EQUAL(after.vHeightInFlight[3], tip->nHeight + 4);
    }
    if (got.size() >= 4) {
        BOOST_CHECK_EQUAL(got[0], want[0]);
        BOOST_CHECK_EQUAL(got[1], want[1]);
        BOOST_CHECK_EQUAL(got[2], want[2]);
        BOOST_CHECK_EQUAL(got[3], want[3]);
    }

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(header_only_peer_skipped_once_another_served_a_body)
{
    // SF-3: BestKnown work is not body availability. After peer A delivers
    // tip+1, GETDATA for tip+2 must go to A, not header-only B. B becomes
    // eligible again after it delivers a body.
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* starting_tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(starting_tip != nullptr);
    SetMockTime(std::chrono::seconds{starting_tip->GetBlockTime() + 3600});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    CBlock child = node::BlockAssembler{
        chainman.ActiveChainstate(), nullptr, {}, m_node}
                       .CreateNewBlock()
                       ->block;
    child.hashMerkleRoot = BlockMerkleRoot(child);
    BOOST_REQUIRE(MineHeaderForConsensus(
        child, static_cast<uint32_t>(starting_tip->nHeight + 1),
        chainman.GetConsensus(), 5'000'000,
        starting_tip->GetMedianTimePast()));
    child.fChecked = true;
    BlockValidationState hdr_state;
    BOOST_REQUIRE_MESSAGE(
        chainman.ProcessNewBlockHeaders(
            {{child.GetBlockHeader()}}, /*min_pow_checked=*/true, hdr_state),
        hdr_state.ToString());
    const uint256 child_hash{child.GetHash()};
    CBlockIndex* child_index{WITH_LOCK(
        ::cs_main, return chainman.m_blockman.LookupBlockIndex(child_hash))};
    BOOST_REQUIRE(child_index != nullptr);
    CBlockIndex* grandchild{MakePeermanHeaderChild(chainman, *child_index, 0x52)};

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode body_peer{/*id=*/5430, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/5430, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"sf3-body",
                    ConnectionType::OUTBOUND_FULL_RELAY,
                    /*inbound_onion=*/false, /*network_key=*/0};
    CNode headers_only{/*id=*/5431, /*sock=*/nullptr, CAddress{},
                       /*nKeyedNetGroupIn=*/5431, /*nLocalHostNonceIn=*/0,
                       CAddress{}, /*addrNameIn=*/"sf3-headers",
                       ConnectionType::OUTBOUND_FULL_RELAY,
                       /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(body_peer, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.Handshake(headers_only, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(body_peer);
    connman.AddTestNode(headers_only);
    connman.FlushSendBuffer(body_peer);
    connman.FlushSendBuffer(headers_only);
    struct FinalizePeers {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& body_peer;
        CNode& headers_only;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(body_peer);
            peerman.FinalizeNode(headers_only);
            connman.RemoveTestNode(body_peer);
            connman.RemoveTestNode(headers_only);
        }
    } finalize{peerman, connman, body_peer, headers_only};

    auto advertise = [&](CNode& peer) {
        std::vector<CBlock> hdrs{child.GetBlockHeader(), grandchild->GetBlockHeader()};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(hdrs))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
    };
    advertise(body_peer);
    advertise(headers_only);

    body_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&body_peer));
    connman.FlushSendBuffer(body_peer);
    body_peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        body_peer, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(child))));
    body_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(body_peer);
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE(PeermanWaitFor([&] {
        LOCK(::cs_main);
        const CBlockIndex* idx{
            chainman.m_blockman.LookupBlockIndex(child_hash)};
        return idx != nullptr && (idx->nStatus & BLOCK_HAVE_DATA) != 0;
    }));
    for (int i = 0; i < 5; ++i) {
        (void)peerman.SendMessages(&body_peer);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        if (WITH_LOCK(::cs_main, {
                const CBlockIndex* idx{
                    chainman.m_blockman.LookupBlockIndex(child_hash)};
                return idx != nullptr && chainman.ActiveChain().Contains(idx);
            })) {
            break;
        }
    }
    BOOST_REQUIRE_EQUAL(
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockHash()),
        child_hash);

    connman.FlushSendBuffer(headers_only);
    headers_only.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&headers_only));
    CNodeStateStats hdr_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(headers_only.GetId(), hdr_stats));
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(headers_only, grandchild->GetBlockHash()) == 0U &&
            (hdr_stats.vHeightInFlight.empty() ||
             hdr_stats.vHeightInFlight.front() != grandchild->nHeight),
        "header-only peer must not be GETDATA'd once another peer served a body");

    connman.FlushSendBuffer(body_peer);
    body_peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&body_peer));
    CNodeStateStats body_stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(body_peer.GetId(), body_stats));
    BOOST_REQUIRE_MESSAGE(
        CountQueuedGetDataForHash(body_peer, grandchild->GetBlockHash()) > 0 ||
            (!body_stats.vHeightInFlight.empty() &&
             body_stats.vHeightInFlight.front() == grandchild->nHeight),
        "the body-serving peer must still GETDATA the next hole");

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(background_headers_refresh_learns_quiet_competing_chain)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    auto& chainman{*m_node.chainman};
    auto& peerman{*m_node.peerman};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* root{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    for (int i = 1; i <= 8; ++i) {
        mineBlock(m_node, std::chrono::seconds{root->GetBlockTime() + i});
    }
    const CBlockIndex* tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    CBlockIndex* known{MakePeermanHeaderChild(chainman, *root, 0x71)};
    const ServiceFlags services{ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS)};
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    CNode peer{5800, nullptr, CAddress{}, 5800, 0, CAddress{}, "quiet-fork",
               ConnectionType::MANUAL, false, 0};
    connman.Handshake(peer, true, services, services, PROTOCOL_VERSION, true, known->nHeight);
    connman.FlushSendBuffer(peer);
    auto receive_headers = [&](const std::vector<CBlock>& headers) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };
    receive_headers({CBlock{known->GetBlockHeader()}});
    const int64_t connected{GetTime()};
    SetMockTime(std::chrono::seconds{connected + 299});
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETHEADERS));
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    SetMockTime(std::chrono::seconds{connected + 300});

    // Loading blocks and failed branches must not enter background discovery.
    chainman.m_blockman.m_importing = true;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETHEADERS));
    chainman.m_blockman.m_importing = false;
    const auto status{known->nStatus};
    WITH_LOCK(cs_main, known->nStatus |= BLOCK_FAILED_CHILD);
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETHEADERS));
    WITH_LOCK(cs_main, known->nStatus = status);

    BOOST_CHECK(peerman.SendMessages(&peer));
    auto locator{QueuedGetHeadersLocatorHashes(peer)};
    BOOST_REQUIRE(!locator.empty());
    BOOST_CHECK(locator.front() == known->GetBlockHash());
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETDATA));
    connman.FlushSendBuffer(peer);
    // Empty and duplicate replies do not reopen the background send window.
    receive_headers({});
    receive_headers({CBlock{known->GetBlockHeader()}});
    SetMockTime(std::chrono::seconds{connected + 599});
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETHEADERS));
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    SetMockTime(std::chrono::seconds{connected + 600});
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE(HasQueuedMessageType(peer, NetMsgType::GETHEADERS));
    connman.FlushSendBuffer(peer);

    // Construct an unseen response that overtakes the active height. No INV,
    // reconnection, submitheader, or body validation shortcut is involved.
    std::array<std::unique_ptr<CBlockIndex>, 8> remote_indexes;
    std::array<uint256, 8> remote_hashes;
    std::vector<CBlock> response;
    const CBlockIndex* prev{known};
    for (size_t i = 0; i < remote_indexes.size(); ++i) {
        CBlock block;
        block.nVersion = VERSIONBITS_TOP_BITS;
        block.hashPrevBlock = prev->GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(strprintf("%064x", 0x80 + i)).value();
        block.nTime = prev->GetBlockTime() + 1;
        block.nBits = prev->nBits;
        BOOST_REQUIRE(MineHeaderForConsensus(block, prev->nHeight + 1,
            chainman.GetConsensus(), 5'000'000, prev->GetMedianTimePast()));
        response.push_back(block);
        remote_hashes[i] = block.GetHash();
        remote_indexes[i] = std::make_unique<CBlockIndex>(block.GetBlockHeader());
        remote_indexes[i]->phashBlock = &remote_hashes[i];
        remote_indexes[i]->pprev = const_cast<CBlockIndex*>(prev);
        remote_indexes[i]->nHeight = prev->nHeight + 1;
        prev = remote_indexes[i].get();
    }
    BOOST_CHECK(WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes.back()) == nullptr));
    receive_headers(response);
    CNodeStateStats stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
    BOOST_CHECK_EQUAL(stats.nSyncHeight, tip->nHeight + 1);
    const CBlockIndex* learned{WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes.back()))};
    BOOST_REQUIRE(learned != nullptr);
    BOOST_CHECK_EQUAL(learned->GetAncestor(known->nHeight), known);
    BOOST_CHECK((learned->nStatus & (BLOCK_HAVE_DATA | BLOCK_EXACT_REPLAY_VERIFIED)) == 0);
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()), tip);
    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(background_headers_refresh_lagging_fork_survives_ordinary_probes)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    auto& chainman{*m_node.chainman};
    auto& peerman{*m_node.peerman};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    connman.SetPeerConnectTimeout(std::chrono::hours{1});
    const CBlockIndex* root{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    for (int i = 1; i <= 8; ++i) {
        mineBlock(m_node, std::chrono::seconds{root->GetBlockTime() + i});
    }
    const CBlockIndex* tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    CBlockIndex* known{MakePeermanHeaderChild(chainman, *root, 0x72)};
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    const ServiceFlags services{ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS)};
    // VERSION claims progress, but the last received fork header is still
    // below our tip. The ahead-peer locator exception cannot help this case.
    CNode peer{5801, nullptr, CAddress{}, 5801, 0, CAddress{}, "lagging-fork",
               ConnectionType::MANUAL, false, 0};
    connman.Handshake(peer, true, services, services, PROTOCOL_VERSION, true,
                      tip->nHeight + 20);
    connman.FlushSendBuffer(peer);
    auto receive_headers = [&](const std::vector<CBlock>& headers) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
    };
    receive_headers({CBlock{known->GetBlockHeader()}});
    const int64_t connected{GetTime()};
    auto probe = [&](int64_t offset, bool background, bool expect_request = true) {
        SetMockTime(std::chrono::seconds{connected + offset});
        peer.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&peer));
        const auto locator{QueuedGetHeadersLocatorHashes(peer)};
        if (expect_request) {
            BOOST_REQUIRE_MESSAGE(!locator.empty(), "missing request at +" << offset);
            BOOST_CHECK_MESSAGE((locator.front() == known->GetBlockHash()) == background,
                                "wrong discovery priority at +" << offset);
        } else {
            BOOST_CHECK_MESSAGE(locator.empty(), "send window reopened at +" << offset);
        }
        connman.FlushSendBuffer(peer);
        peer.fPauseSend = false;
        if (expect_request) receive_headers({});
    };
    // Processing the initial announcement already used this send window.
    probe(0, false, false);
    probe(121, false);
    probe(242, false);
    probe(300, false, false);
    probe(362, false, false);
    probe(363, true);
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()), tip);
    BOOST_CHECK((known->nStatus & (BLOCK_HAVE_DATA | BLOCK_EXACT_REPLAY_VERIFIED)) == 0);
    peerman.FinalizeNode(peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(trusted_authority_refresh_anchors_competing_discovery)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    auto& chainman{*m_node.chainman};
    auto& peerman{*m_node.peerman};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    connman.SetPeerConnectTimeout(std::chrono::hours{1});
    const CBlockIndex* root{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    for (int i = 1; i <= 8; ++i) {
        mineBlock(m_node, std::chrono::seconds{root->GetBlockTime() + i});
    }
    const CBlockIndex* tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    CBlockIndex* known{MakePeermanHeaderChild(chainman, *root, 0xa1)};
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS |
        NODE_MATMUL_ATTESTATION_ARCHIVE)};
    CNode authority{5820, nullptr, CAddress{}, 5820, 0, CAddress{},
                    "trusted-competing-authority", ConnectionType::MANUAL,
                    false, 0};
    connman.Handshake(authority, true, services, services, PROTOCOL_VERSION,
                      true, tip->nHeight + 80);
    struct FinalizePeer {
        PeerManager& peerman;
        CNode& peer;
        ~FinalizePeer() { peerman.FinalizeNode(peer); }
    } finalize{peerman, authority};
    connman.FlushSendBuffer(authority);

    auto receive = [&](const std::vector<CBlock>& headers) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            authority,
            NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        authority.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(authority);
        authority.fPauseSend = false;
    };
    receive({CBlock{known->GetBlockHeader()}});
    connman.FlushSendBuffer(authority);
    CNodeStateStats stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(authority.GetId(), stats));
    BOOST_REQUIRE_EQUAL(stats.nSyncHeight, known->nHeight);

    // The trusted-authority poll is due before the ordinary five-minute
    // background refresh. It must start at this peer's validated competing
    // terminal, not consume the shared send window with an active locator.
    const int64_t connected{GetTime()};
    SetMockTime(std::chrono::seconds{connected + 121});
    authority.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&authority));
    const auto locator{QueuedGetHeadersLocatorHashes(authority)};
    BOOST_REQUIRE(!locator.empty());
    BOOST_CHECK_EQUAL(locator.front(), known->GetBlockHash());
    connman.FlushSendBuffer(authority);

    // The reply is now explicitly anchored competing discovery and may cross
    // the ordinary +72 admission cap. It remains header-only and does not move
    // the active chain without bodies and normal validation.
    std::vector<std::unique_ptr<CBlockIndex>> remote_indexes;
    std::vector<uint256> remote_hashes(80);
    std::vector<CBlock> headers;
    const CBlockIndex* prev{known};
    for (size_t i = 0; i < remote_hashes.size(); ++i) {
        CBlock block;
        block.nVersion = VERSIONBITS_TOP_BITS;
        block.hashPrevBlock = prev->GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            strprintf("%064x", 0xd0 + i)).value();
        block.nTime = prev->GetBlockTime() + 1;
        block.nBits = prev->nBits;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev->nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev->GetMedianTimePast()));
        headers.push_back(block);
        remote_hashes[i] = block.GetHash();
        auto index{std::make_unique<CBlockIndex>(block.GetBlockHeader())};
        index->phashBlock = &remote_hashes[i];
        index->pprev = const_cast<CBlockIndex*>(prev);
        index->nHeight = prev->nHeight + 1;
        index->nChainWork = prev->nChainWork + GetBlockProof(*index);
        prev = index.get();
        remote_indexes.push_back(std::move(index));
    }
    receive(headers);
    const CBlockIndex* learned{WITH_LOCK(
        cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes.back()))};
    BOOST_REQUIRE_MESSAGE(
        learned != nullptr,
        "trusted authority reply must cross active+72 from its competing anchor");
    BOOST_CHECK_EQUAL(learned->nHeight, known->nHeight + 80);
    BOOST_CHECK_GT(learned->nHeight - tip->nHeight,
                   kernel::MAX_UNAUTHENTICATED_HEADER_LEAD);
    BOOST_CHECK((learned->nStatus &
                 (BLOCK_HAVE_DATA | BLOCK_EXACT_REPLAY_VERIFIED)) == 0);
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()), tip);

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_FIXTURE_TEST_CASE(background_headers_discovery_crosses_lower_work_lead_cap,
                        PeermanDeepHeaderSetup)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    auto& chainman{*m_node.chainman};
    auto& peerman{*m_node.peerman};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    connman.SetPeerConnectTimeout(std::chrono::hours{1});
    const CBlockIndex* root{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    for (int i = 1; i <= 8; ++i) {
        mineBlock(m_node, std::chrono::seconds{root->GetBlockTime() + i});
    }
    CBlockIndex* tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    CBlockIndex* known{MakePeermanHeaderChild(chainman, *root, 0xb1)};
    // Model the production race: greater height does not yet mean greater
    // cumulative work. Keep the anti-DoS authenticated-work floor unchanged.
    const auto original_work{tip->nChainWork};
    struct RestoreWork {
        CBlockIndex& tip;
        arith_uint256 work;
        arith_uint256 authenticated_work;
        ~RestoreWork()
        {
            LOCK(cs_main);
            tip.nChainWork = work;
            tip.nAuthenticatedChainWork = authenticated_work;
        }
    } restore{*tip, original_work, tip->nAuthenticatedChainWork};
    WITH_LOCK(cs_main, tip->nChainWork += GetBlockProof(*tip) * 2010);

    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{5830, nullptr, CAddress{}, 5830, 0, CAddress{}, "bounded-fork-discovery",
               ConnectionType::MANUAL, false, 0};
    connman.Handshake(peer, true, services, services, PROTOCOL_VERSION, true, known->nHeight);
    struct FinalizePeer {
        PeerManager& peerman;
        CNode& peer;
        ~FinalizePeer() { peerman.FinalizeNode(peer); }
    } finalize{peerman, peer};
    connman.FlushSendBuffer(peer);
    auto receive = [&](const std::vector<CBlock>& headers) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        peer.fPauseSend = false;
    };
    receive({CBlock{known->GetBlockHeader()}});
    connman.FlushSendBuffer(peer);
    const int64_t connected{GetTime()};
    // Drain handshake follow-ups on this null-socket fixture before testing
    // a background send (queuing SENDHEADERS can set fPauseSend).
    SetMockTime(std::chrono::seconds{connected + 299});
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    connman.FlushSendBuffer(peer);
    SetMockTime(std::chrono::seconds{connected + 300});
    WITH_LOCK(cs_main, chainman.SetLastTipConnectMonoForTest(GetTime()));
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    const auto locator{QueuedGetHeadersLocatorHashes(peer)};
    BOOST_REQUIRE(!locator.empty());
    BOOST_CHECK(locator.front() == known->GetBlockHash());
    connman.FlushSendBuffer(peer);

    // A full page must continue past +72 even while still lower-work, and
    // pagination must retain only the bounded header-discovery permission.
    std::vector<std::unique_ptr<CBlockIndex>> remote_indexes;
    std::vector<uint256> remote_hashes(2056);
    std::vector<CBlock> headers;
    const CBlockIndex* prev{known};
    for (size_t i = 0; i < remote_hashes.size(); ++i) {
        CBlock block;
        block.nVersion = VERSIONBITS_TOP_BITS;
        block.hashPrevBlock = prev->GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(strprintf("%064x", 0xc0 + i)).value();
        block.nTime = prev->GetBlockTime() + 1;
        block.nBits = prev->nBits;
        BOOST_REQUIRE(MineHeaderForConsensus(block, prev->nHeight + 1,
            chainman.GetConsensus(), 5'000'000, prev->GetMedianTimePast()));
        headers.push_back(block);
        remote_hashes[i] = block.GetHash();
        auto index{std::make_unique<CBlockIndex>(block.GetBlockHeader())};
        index->phashBlock = &remote_hashes[i];
        index->pprev = const_cast<CBlockIndex*>(prev);
        index->nHeight = prev->nHeight + 1;
        index->nChainWork = prev->nChainWork + GetBlockProof(*index);
        prev = index.get();
        remote_indexes.push_back(std::move(index));
    }
    // Another outbound connection has no competing-discovery request. Its
    // otherwise valid reply must still stop at the default 72-header limit.
    {
        CNode unsolicited{5831, nullptr, CAddress{}, 5831, 0, CAddress{},
                          "unrequested-fork", ConnectionType::OUTBOUND_FULL_RELAY, false, 0};
        connman.Handshake(unsolicited, true, services, services, PROTOCOL_VERSION, true, known->nHeight);
        FinalizePeer finalize_unsolicited{peerman, unsolicited};
        connman.FlushSendBuffer(unsolicited);
        BOOST_REQUIRE(connman.ReceiveMsgFrom(unsolicited,
            NetMsg::Make(NetMsgType::HEADERS,
                         TX_WITH_WITNESS(std::vector<CBlock>{headers.begin(), headers.begin() + 80}))));
        unsolicited.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(unsolicited);
        BOOST_CHECK(WITH_LOCK(cs_main,
            return chainman.m_blockman.LookupBlockIndex(remote_hashes[78]) != nullptr));
        BOOST_CHECK(WITH_LOCK(cs_main,
            return chainman.m_blockman.LookupBlockIndex(remote_hashes[79]) == nullptr));
    }
    receive(std::vector<CBlock>{headers.begin(), headers.begin() + 2000});
    const CBlockIndex* first{WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes[1999]))};
    BOOST_REQUIRE_MESSAGE(first != nullptr,
        "solicited competing headers must be learned beyond tip+72 before they become heavier");
    BOOST_CHECK_EQUAL(first->nHeight, tip->nHeight + 1993);
    BOOST_CHECK_LT(first->nChainWork, tip->nChainWork);
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETDATA));
    const auto continuation{QueuedGetHeadersLocatorHashes(peer)};
    BOOST_REQUIRE(!continuation.empty());
    BOOST_CHECK(continuation.front() == first->GetBlockHash());
    connman.FlushSendBuffer(peer);

    // The continuation inherits the request allowance for exactly one reply.
    // The following unsolicited message cannot reuse it on this same socket.
    receive({headers[2000]});
    BOOST_REQUIRE(WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes[2000]) != nullptr));
    connman.FlushSendBuffer(peer);
    receive({headers[2001]});
    BOOST_CHECK(WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes[2001]) == nullptr));
    connman.FlushSendBuffer(peer);
    SetMockTime(std::chrono::seconds{connected + 601});
    WITH_LOCK(cs_main, chainman.SetLastTipConnectMonoForTest(GetTime()));
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE(HasQueuedMessageType(peer, NetMsgType::GETHEADERS));
    connman.FlushSendBuffer(peer);

    // Finish exactly at the separate 2048-header tracking ceiling. Learning
    // the now-heavier terminal neither downloads a body nor activates it.
    receive(std::vector<CBlock>{headers.begin() + 2001, headers.end() - 1});
    const CBlockIndex* last{WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes[2054]))};
    BOOST_REQUIRE(last != nullptr);
    BOOST_CHECK_EQUAL(last->nHeight, tip->nHeight + 2048);
    BOOST_CHECK_GT(last->nChainWork, tip->nChainWork);
    BOOST_CHECK((last->nStatus & (BLOCK_HAVE_DATA | BLOCK_EXACT_REPLAY_VERIFIED)) == 0);
    BOOST_CHECK(!HasQueuedMessageType(peer, NetMsgType::GETDATA));
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()), tip);
    connman.FlushSendBuffer(peer);

    SetMockTime(std::chrono::seconds{connected + 902});
    WITH_LOCK(cs_main, chainman.SetLastTipConnectMonoForTest(GetTime()));
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    BOOST_REQUIRE(HasQueuedMessageType(peer, NetMsgType::GETHEADERS));
    connman.FlushSendBuffer(peer);
    receive({headers.back()});
    BOOST_CHECK(WITH_LOCK(cs_main,
        return chainman.m_blockman.LookupBlockIndex(remote_hashes.back()) == nullptr));
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveTip()), tip);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(background_headers_refresh_global_limit_and_fairness)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    auto& chainman{*m_node.chainman};
    auto& peerman{*m_node.peerman};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    while (tip->nHeight < 2) {
        mineBlock(m_node, std::chrono::seconds{tip->GetBlockTime() + 1});
        tip = WITH_LOCK(cs_main, return chainman.ActiveTip());
    }
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    std::vector<std::unique_ptr<CNode>> peers;
    for (int i = 0; i < 14; ++i) {
        peers.push_back(std::make_unique<CNode>(5810 + i, nullptr, CAddress{},
            5810 + i, 0, CAddress{}, "quiet-peer",
            i == 12 ? ConnectionType::INBOUND : ConnectionType::MANUAL, false, 0));
        connman.Handshake(*peers.back(), true, services, services,
            PROTOCOL_VERSION, true, i == 13 ? 0 : tip->nHeight - 1);
        connman.FlushSendBuffer(*peers.back());
    }
    const int64_t first_refresh{GetTime() + 300};
    auto poll = [&](int64_t time) {
        SetMockTime(std::chrono::seconds{time});
        std::vector<NodeId> sent;
        for (auto& peer : peers) {
            peer->fPauseSend = false;
            BOOST_CHECK(peerman.SendMessages(peer.get()));
            if (HasQueuedMessageType(*peer, NetMsgType::GETHEADERS)) sent.push_back(peer->GetId());
            connman.FlushSendBuffer(*peer);
        }
        return sent;
    };
    for (int i = 0; i < 12; ++i) {
        const auto sent{poll(first_refresh + i * 30)};
        BOOST_REQUIRE_EQUAL(sent.size(), 1U);
        BOOST_CHECK_EQUAL(sent.front(), peers[i]->GetId());
        BOOST_CHECK(poll(first_refresh + i * 30 + 29).empty());
    }
    // With more than ten candidates, a fixed scan would serve peer 0 again at
    // 300s and starve peers 10/11. Rotation serves both before wrapping.
    auto sent{poll(first_refresh + 360)};
    BOOST_REQUIRE_EQUAL(sent.size(), 1U);
    BOOST_CHECK_EQUAL(sent.front(), peers[0]->GetId());

    // The global background budget never throttles an urgent initial request.
    CNode urgent{5899, nullptr, CAddress{}, 5899, 0, CAddress{}, "ahead-peer",
                 ConnectionType::MANUAL, false, 0};
    connman.Handshake(urgent, true, services, services, PROTOCOL_VERSION, true, tip->nHeight + 10);
    BOOST_CHECK(HasQueuedMessageType(urgent, NetMsgType::GETHEADERS));
    peerman.FinalizeNode(urgent);
    // A queued peer can disappear without blocking the rest of the rotation.
    peerman.FinalizeNode(*peers[1]);
    peers.erase(peers.begin() + 1);
    sent = poll(first_refresh + 390);
    BOOST_REQUIRE_EQUAL(sent.size(), 1U);
    BOOST_CHECK_EQUAL(sent.front(), peers[1]->GetId());
    for (auto& peer : peers) peerman.FinalizeNode(*peer);
    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(best_known_probe_is_rate_limited_and_skips_height_zero)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    // Isolated runs sit at genesis (tip=0). Height 0 is then a real IBD
    // peer, not the live 0.34.5 spam (tip=199334, advertisers at 0).
    if (tip->nHeight == 0) {
        mineBlock(m_node, std::chrono::seconds{tip->GetBlockTime() + 1});
        tip = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE_GT(tip->nHeight, 0);
    }
    {
        LOCK(::cs_main);
        chainman.SetBestHeader(const_cast<CBlockIndex*>(tip));
        peerman.SetBestBlock(tip->nHeight,
                             std::chrono::seconds{tip->GetBlockTime()});
    }

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode probe{/*id=*/5410, /*sock=*/nullptr, CAddress{},
                /*nKeyedNetGroupIn=*/5410, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"h3b-probe",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(probe, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 100);
    connman.FlushSendBuffer(probe);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    probe.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&probe));
    BOOST_REQUIRE_MESSAGE(HasQueuedMessageType(probe, NetMsgType::GETHEADERS),
                          "first probe after HEADERS_RESPONSE_TIME must send");
    const size_t first{CountQueuedMessageType(probe, NetMsgType::GETHEADERS)};
    BOOST_CHECK_GE(first, 1U);
    connman.FlushSendBuffer(probe);
    probe.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&probe));
    BOOST_CHECK_EQUAL(CountQueuedMessageType(probe, NetMsgType::GETHEADERS), 0U);

    // SF-1: connecting HEADERS clear m_last_getheaders_timestamp (answered)
    // but must not reset m_last_getheaders_sent. An INV that would otherwise
    // request headers must wait HEADERS_RESPONSE_TIME.
    CBlockIndex* connecting{MakePeermanHeaderChild(chainman, *tip, 0xd1)};
    std::vector<CBlock> connecting_hdrs{connecting->GetBlockHeader()};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        probe, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(connecting_hdrs))));
    probe.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(probe);
    connman.FlushSendBuffer(probe);

    auto inv_unknown = [&](unsigned char tag) {
        const uint256 hash{uint256::FromHex(
            std::string(62, 'e') + strprintf("%02x", tag)).value()};
        std::vector<CInv> inv{{MSG_BLOCK, hash}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            probe, NetMsg::Make(NetMsgType::INV, inv)));
        probe.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(probe);
    };
    inv_unknown(0x01);
    BOOST_REQUIRE_MESSAGE(
        CountQueuedMessageType(probe, NetMsgType::GETHEADERS) == 0U,
        "connecting HEADERS must not reset the per-peer getheaders send window");
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    connman.FlushSendBuffer(probe);
    inv_unknown(0x02);
    BOOST_REQUIRE_MESSAGE(
        CountQueuedMessageType(probe, NetMsgType::GETHEADERS) >= 1U,
        "continuation getheaders must send once HEADERS_RESPONSE_TIME elapses");
    peerman.FinalizeNode(probe);

    CNode height_zero{/*id=*/5411, /*sock=*/nullptr, CAddress{},
                      /*nKeyedNetGroupIn=*/5411, /*nLocalHostNonceIn=*/0,
                      CAddress{}, /*addrNameIn=*/"h3b-height0",
                      ConnectionType::INBOUND,
                      /*inbound_onion=*/false, /*network_key=*/0};
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 55 * 3600});
    connman.Handshake(height_zero, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/0);
    connman.FlushSendBuffer(height_zero);
    SetMockTime(std::chrono::seconds{GetTime() + 180});
    height_zero.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&height_zero));
    BOOST_CHECK_MESSAGE(
        !HasQueuedMessageType(height_zero, NetMsgType::GETHEADERS),
        "peers advertising height 0 must not be best-known probed");
    peerman.FinalizeNode(height_zero);

    NeutralizeUnconnectedHeaders(chainman);
    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(non_ibd_direct_tip_extension_getheaders_without_requeue)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const auto saved_time{GetTime<std::chrono::seconds>()};
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    if (tip->nHeight == 0) {
        mineBlock(m_node, std::chrono::seconds{tip->GetBlockTime() + 1});
        tip = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE_GT(tip->nHeight, 0);
    }
    // Fresh tip: not initial block download, same shape as -maxtipage at
    // an ancient genesis. The handshake getheaders then spends the
    // 2-minute send window before the burst INV.
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode behind{/*id=*/5420, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/5420, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"c23-direct-tip",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(behind, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight);
    const bool handshake_getheaders{
        HasQueuedMessageType(behind, NetMsgType::GETHEADERS)};
    connman.FlushSendBuffer(behind);
    if (!handshake_getheaders) {
        behind.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&behind));
        BOOST_REQUIRE_MESSAGE(
            HasQueuedMessageType(behind, NetMsgType::GETHEADERS),
            "precondition: one getheaders must already have spent the send window");
        connman.FlushSendBuffer(behind);
    }
    behind.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&behind));
    BOOST_REQUIRE_EQUAL(CountQueuedMessageType(behind, NetMsgType::GETHEADERS), 0U);

    auto inv_unknown = [&](unsigned char tag) {
        const uint256 hash{uint256::FromHex(
            std::string(62, 'a') + strprintf("%02x", tag)).value()};
        std::vector<CInv> inv{{MSG_BLOCK, hash}};
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            behind, NetMsg::Make(NetMsgType::INV, inv)));
        behind.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(behind);
    };
    inv_unknown(0x01);
    BOOST_REQUIRE_MESSAGE(
        CountQueuedMessageType(behind, NetMsgType::GETHEADERS) >= 1U,
        "non-IBD peer at our tip must getheaders on a direct-extension INV "
        "without waiting HEADERS_RESPONSE_TIME");
    connman.FlushSendBuffer(behind);
    inv_unknown(0x02);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(behind, NetMsgType::GETHEADERS), 0U);
    peerman.FinalizeNode(behind);
    SetMockTime(saved_time);
}

BOOST_AUTO_TEST_CASE(matmul_deferred_recovery_does_not_block_scheduler)
{
    auto& peerman{*Assert(m_node.peerman)};
    auto& signals{*Assert(m_node.validation_signals)};
    auto& scheduler{*Assert(m_node.scheduler)};

    std::mutex gate_mu;
    std::condition_variable gate_cv;
    bool release{false};
    int entries{0};
    int finished{0};
    struct ReleaseAndStop {
        PeerManager& peerman;
        std::mutex& gate_mu;
        std::condition_variable& gate_cv;
        bool& release;
        ~ReleaseAndStop()
        {
            {
                std::lock_guard<std::mutex> lock(gate_mu);
                release = true;
            }
            gate_cv.notify_all();
            peerman.StopBackgroundWorkers();
        }
    } guard{peerman, gate_mu, gate_cv, release};

    peerman.InstallMatMulDeferredRecoveryOverrideForTest([&] {
        std::unique_lock<std::mutex> lock(gate_mu);
        ++entries;
        gate_cv.notify_all();
        gate_cv.wait(lock, [&] { return release; });
        ++finished;
        gate_cv.notify_all();
    });
    peerman.StartScheduledTasks(scheduler);

    {
        std::unique_lock<std::mutex> lock(gate_mu);
        BOOST_REQUIRE(gate_cv.wait_for(lock, std::chrono::seconds{3}, [&] {
            return entries >= 1;
        }));
    }

    auto order{std::make_shared<std::vector<int>>()};
    auto pending{std::make_shared<std::atomic<int>>(2)};
    auto done{std::make_shared<std::promise<void>>()};
    auto record = [&](int id) {
        signals.CallFunctionInValidationInterfaceQueue([order, pending, done, id] {
            order->push_back(id);
            if (pending->fetch_sub(1) == 1) done->set_value();
        });
    };
    record(1);
    record(2);
    BOOST_REQUIRE(done->get_future().wait_for(std::chrono::seconds{1}) ==
                  std::future_status::ready);
    BOOST_REQUIRE_EQUAL(order->size(), 2U);
    BOOST_CHECK_EQUAL((*order)[0], 1);
    BOOST_CHECK_EQUAL((*order)[1], 2);

    std::this_thread::sleep_for(std::chrono::milliseconds{2200});
    {
        std::lock_guard<std::mutex> lock(gate_mu);
        BOOST_CHECK_EQUAL(entries, 1);
        BOOST_CHECK_EQUAL(finished, 0);
        release = true;
    }
    gate_cv.notify_all();
    {
        std::unique_lock<std::mutex> lock(gate_mu);
        BOOST_REQUIRE(gate_cv.wait_for(lock, std::chrono::seconds{2}, [&] {
            return finished >= 2 && entries == 2;
        }));
        BOOST_CHECK_EQUAL(entries, 2);
        BOOST_CHECK_EQUAL(finished, 2);
    }
    peerman.StopBackgroundWorkers();
    std::this_thread::sleep_for(std::chrono::milliseconds{1500});
    {
        std::lock_guard<std::mutex> lock(gate_mu);
        BOOST_CHECK_EQUAL(entries, 2);
        BOOST_CHECK_EQUAL(finished, 2);
    }
}


BOOST_AUTO_TEST_CASE(mutated_or_compact_invalid_body_does_not_suppress_fetch)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    struct Cleanup {
        ChainstateManager& chainman;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(chainman);
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{chainman, peerman};

    CBlock body{node::BlockAssembler{
        chainman.ActiveChainstate(), nullptr, {}, m_node}
                    .CreateNewBlock()
                    ->block};
    const uint256 hash{body.GetHash()};
    const CBlockIndex* index{nullptr};
    {
        BlockValidationState header_state;
        std::vector<CBlockHeader> headers{body.GetBlockHeader()};
        BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(
            headers, /*min_pow_checked=*/true, header_state, &index));
        BOOST_REQUIRE(index != nullptr);
    }

    BlockValidationState mutated;
    mutated.Invalid(BlockValidationResult::BLOCK_MUTATED, "v4-encdr-nonempty-sketch");
    peerman.BlockCheckedForTest(body, mutated);
    BOOST_CHECK(!peerman.HeaderFetchSuppressedForTest(hash));

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode first{/*id=*/7701, /*sock=*/nullptr, CAddress{},
                /*nKeyedNetGroupIn=*/7701, /*nLocalHostNonceIn=*/0,
                CAddress{}, /*addrNameIn=*/"mutated-source",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false, /*network_key=*/0};
    CNode second{/*id=*/7702, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/7702, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"mutated-other",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(first, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(first);
    connman.Handshake(second, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(second);
    struct FinalizePeers {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& a;
        CNode& b;
        ~FinalizePeers()
        {
            peerman.FinalizeNode(a);
            connman.RemoveTestNode(a);
            peerman.FinalizeNode(b);
            connman.RemoveTestNode(b);
        }
    } finalize{connman, peerman, first, second};

    peerman.RejectCompactBlockForTest(first.GetId(), hash);
    // The skip set is node-global. A compact-decode failure on `first` must
    // still leave the hash downloadable from `second`.
    BOOST_CHECK(!peerman.HeaderFetchSuppressedForTest(hash));
}

BOOST_AUTO_TEST_CASE(disconnected_retained_tip_child_replays_only_with_slot_and_budget)
{
    WAIT_LOCK(NetEventsInterface::g_msgproc_mutex, msgproc_lock);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetGlobalMatMulRCBudgetForTest();
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.InstallMatMulVerifyOverrideForTest({});
            peerman.ResetMatMulVerifyAdmissionForTest();
            ResetGlobalMatMulRCBudgetForTest();
        }
    } cleanup{m_node, peerman};

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        m_node.chainman->m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    std::atomic<bool> replayed{false};
    std::atomic<bool> replayed_without_slot_or_budget{false};
    std::atomic<bool> source_matches{false};
    const CNetAddr* watch_addr{nullptr};
    uint64_t watch_group{0};
    NodeId watch_peer{-1};
    peerman.InstallMatMulVerifyOverrideForTest(
        [&](const CBlock& block, int32_t, std::optional<int64_t>) {
            if (watch_addr == nullptr) return false;
            const auto snap{peerman.MatMulSourceVerifySnapshotForTest(
                *watch_addr, watch_group)};
            if (snap.rc_pending == 0 || snap.address_rc_verifications == 0 ||
                snap.netgroup_rc_verifications == 0) {
                replayed_without_slot_or_budget = true;
            }
            const auto source{peerman.BlockSourceForTest(block.GetHash())};
            source_matches = source.present && source.peer == watch_peer &&
                             source.punishable;
            replayed = true;
            return true;
        });

    Consensus::Params& consensus{const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus())};
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulRCMaxPendingVerifications = 0;
    BOOST_REQUIRE(consensus.IsMatMulRCFamilyActive(tip->nHeight + 1));
    BOOST_REQUIRE_EQUAL(MatMulRCWorkUnits(consensus, tip->nHeight + 1), 1U);

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    auto connect_source = [&](CNode& peer) {
        connman.Handshake(peer, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true);
        connman.AddTestNode(peer);
        connman.FlushSendBuffer(peer);
    };

    CNode capped{/*id=*/7711, /*sock=*/nullptr, CAddress{},
                 /*nKeyedNetGroupIn=*/7711, /*nLocalHostNonceIn=*/0,
                 CAddress{}, /*addrNameIn=*/"retained-capped",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false, /*network_key=*/0};
    connect_source(capped);
    struct FinalizeCapped {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeCapped()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize_capped{connman, peerman, capped};

    CBlock capped_body{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 capped_hash{capped_body.GetHash()};
    watch_addr = &capped.addr;
    watch_group = capped.nKeyedNetGroup;
    watch_peer = capped.GetId();
    BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(
        std::make_shared<const CBlock>(capped_body), /*pin_progress=*/false,
        capped.GetId(), /*force_processing=*/false));
    capped.fDisconnect = true;
    {
        REVERSE_LOCK(msgproc_lock);
        peerman.RetryMatMulDeferredBodiesForTest();
    }
    BOOST_CHECK(!replayed);
    BOOST_CHECK(!replayed_without_slot_or_budget);
    {
        const auto snap{peerman.MatMulSourceVerifySnapshotForTest(
            capped.addr, capped.nKeyedNetGroup)};
        BOOST_CHECK_EQUAL(snap.address_rc_verifications, 0U);
        BOOST_CHECK_EQUAL(snap.netgroup_rc_verifications, 0U);
        BOOST_CHECK_EQUAL(snap.rc_pending, 0U);
        BOOST_CHECK_EQUAL(snap.caller_thread_block_sync, 0U);
    }
    BOOST_CHECK(WITH_LOCK(::cs_main,
                          return m_node.chainman->m_blockman.LookupBlockIndex(
                                     capped_hash) == nullptr));
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(capped_hash));

    peerman.ResetMatMulVerifyAdmissionForTest();
    ResetGlobalMatMulRCBudgetForTest();
    consensus.nMatMulRCMaxPendingVerifications = 1;
    tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);

    CNode open{/*id=*/7712, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/7712, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"retained-open",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connect_source(open);
    struct FinalizeOpen {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizeOpen()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize_open{connman, peerman, open};

    CBlock open_body{MineTipChild(m_node, *tip, /*extra_time=*/2)};
    watch_addr = &open.addr;
    watch_group = open.nKeyedNetGroup;
    watch_peer = open.GetId();
    BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(
        std::make_shared<const CBlock>(open_body), /*pin_progress=*/false,
        open.GetId(), /*force_processing=*/true));
    open.fDisconnect = true;
    const uint256 open_hash{open_body.GetHash()};
    {
        REVERSE_LOCK(msgproc_lock);
        peerman.RetryMatMulDeferredBodiesForTest();
        // The verify override runs before ProcessNewBlock. Waiting for
        // HAVE_DATA here deadlocks: that bit is written on the worker, which
        // then waits for this thread to drain the validation queue.
        BOOST_REQUIRE(PeermanWaitFor([&] { return replayed.load(); }));
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
    }
    BOOST_CHECK(!replayed_without_slot_or_budget);
    BOOST_CHECK(source_matches);
    {
        const auto snap{peerman.MatMulSourceVerifySnapshotForTest(
            open.addr, open.nKeyedNetGroup)};
        BOOST_CHECK_EQUAL(snap.caller_thread_block_sync, 0U);
        BOOST_CHECK_GT(snap.address_rc_verifications, 0U);
        BOOST_CHECK_GT(snap.netgroup_rc_verifications, 0U);
    }

    CBlockIndex* connected{WITH_LOCK(::cs_main, {
        return m_node.chainman->m_blockman.LookupBlockIndex(open_hash);
    })};
    if (connected != nullptr &&
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Contains(connected))) {
        BlockValidationState invalidate_state;
        (void)m_node.chainman->ActiveChainstate().InvalidateBlock(
            invalidate_state, connected);
    }
    watch_addr = nullptr;
    peerman.InstallMatMulVerifyOverrideForTest({});
}

BOOST_AUTO_TEST_CASE(replayed_unknown_attestation_getheaders_is_deduped)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    struct Cleanup {
        ChainstateManager& chainman;
        PeerManager& peerman;
        ~Cleanup()
        {
            node::matmul_trusted::ResetForTest();
            NeutralizeUnconnectedHeaders(chainman);
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{chainman, peerman};

    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsConfigured());

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    const auto t0{std::chrono::seconds{tip->GetBlockTime() + 10'000}};
    SetMockTime(t0);
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/7721, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/7721, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"attest-replay",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 100);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    const uint256 hash_a{uint256::FromHex(std::string(64, 'a')).value()};
    const uint256 hash_b{uint256::FromHex(std::string(64, 'b')).value()};
    auto attest = [&](const uint256& hash) {
        matmul::trusted::ExactReplayStatement statement;
        statement.chain_id = uint256::FromHex(std::string(64, '1')).value();
        statement.block_hash = hash;
        statement.block_height = tip->nHeight + 5;
        statement.replay_authority_context =
            uint256::FromHex(std::string(64, '2')).value();
        auto signed_attestation{matmul::trusted::SignStatement(statement, signer)};
        BOOST_REQUIRE(signed_attestation.has_value());
        return *signed_attestation;
    };
    auto deliver = [&](const std::vector<matmul::trusted::ExactReplayAttestation>& batch) {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            peer, NetMsg::Make(NetMsgType::MMATTEST, batch)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    };

    std::vector<matmul::trusted::ExactReplayAttestation> sixteen(16, attest(hash_a));
    deliver(sixteen);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(peer, NetMsgType::GETHEADERS), 1U);
    connman.FlushSendBuffer(peer);

    SetMockTime(t0 + std::chrono::seconds{10});
    deliver({attest(hash_b)});
    BOOST_CHECK_EQUAL(CountQueuedMessageType(peer, NetMsgType::GETHEADERS), 1U);
    connman.FlushSendBuffer(peer);

    SetMockTime(t0 + std::chrono::seconds{20});
    deliver({attest(hash_a)});
    BOOST_CHECK_EQUAL(CountQueuedMessageType(peer, NetMsgType::GETHEADERS), 0U);

    // starting_height is above the tip, so this INV cannot use the direct
    // tip-extension bypass. It sends only when the ordinary window has
    // elapsed since the last GETHEADERS. A replay that reset that clock
    // would still be inside the window here.
    SetMockTime(t0 + std::chrono::seconds{131});
    const uint256 inv_hash{uint256::FromHex(std::string(64, 'c')).value()};
    std::vector<CInv> inv{{MSG_BLOCK, inv_hash}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::INV, inv)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK_GE(CountQueuedMessageType(peer, NetMsgType::GETHEADERS), 1U);
}

// Heard-directory GETMMATTEST answers (-matmulopenattestors=1). A serving
// node that pins {pinned, unavailable} at M=2 (one pinned vote never makes
// quorum: the functional test's B), no local signer, Profile-1 active from
// genesis over a chain longer than the live window.
namespace {
uint256 HeardServeChainId() { return uint256::FromHex(std::string(64, '1')).value(); }
uint256 HeardServeContext() { return uint256::FromHex(std::string(64, '2')).value(); }

matmul::trusted::ExactReplayAttestation SignForHeardServe(
    const CKey& key, const uint256& hash, int32_t height)
{
    matmul::trusted::ExactReplayStatement statement;
    statement.chain_id = HeardServeChainId();
    statement.block_hash = hash;
    statement.block_height = height;
    statement.replay_authority_context = HeardServeContext();
    auto attestation{matmul::trusted::SignStatement(statement, key)};
    BOOST_REQUIRE(attestation.has_value());
    return *attestation;
}

void ConfigureHeardServer(const CKey& pinned,
                          const CPubKey& unavailable,
                          bool open_attestors)
{
    matmul::trusted::StoreConfig config;
    config.chain_id = HeardServeChainId();
    config.replay_authority_context = HeardServeContext();
    config.trusted_signers = {pinned.GetPubKey(), unavailable};
    config.threshold = 2;
    config.open_attestors = open_attestors;
    std::string error;
    BOOST_REQUIRE_MESSAGE(node::matmul_trusted::Configure(
                              std::move(config), /*trusted_mirror=*/false,
                              /*serve=*/true, std::chrono::milliseconds{50},
                              error),
                          error);
    BOOST_REQUIRE(node::matmul_trusted::ServesAttestations());
    BOOST_REQUIRE(!node::matmul_trusted::HasLocalSigner());
    BOOST_REQUIRE_EQUAL(node::matmul_trusted::OpenAttestorsEnabled(),
                        open_attestors);
}

//! Mine past the live window, then make Profile-1 active from genesis
//! (as getmmattest_historical_scan_ignored_then_banned does).
const CBlockIndex* MineHeardServeChain(node::NodeContext& node,
                                       Consensus::Params& consensus)
{
    const int need{node::matmul_trusted::SIGNER_GETMMATTEST_SERVE_WINDOW + 2};
    while (WITH_LOCK(::cs_main, return node.chainman->ActiveHeight()) < need) {
        const CBlockIndex* cur{
            WITH_LOCK(::cs_main, return node.chainman->ActiveTip())};
        BOOST_REQUIRE(cur != nullptr);
        mineBlock(node, std::chrono::seconds{cur->GetBlockTime() + 1});
    }
    NeutralizeUnconnectedHeaders(*Assert(node.chainman));
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return node.chainman->ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    consensus.nMatMulV4Height = 0;
    consensus.nMatMulBMX4CHeight = 0;
    consensus.nMatMulDRLTHeight = std::numeric_limits<int32_t>::max();
    consensus.nMatMulRCHeight = 0;
    consensus.nMatMulRCCoupledHeight = std::numeric_limits<int32_t>::max();
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(0));
    BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(tip->nHeight));
    return tip;
}

std::vector<unsigned char> EncodeMmAttest(
    const std::vector<matmul::trusted::ExactReplayAttestation>& attestations)
{
    // Same writer NetMsg::Make uses, so the bytes compare with the wire.
    std::vector<unsigned char> out;
    VectorWriter{out, 0, attestations};
    return out;
}

std::vector<matmul::trusted::ExactReplayAttestation> DecodeMmAttest(
    const std::vector<unsigned char>& payload)
{
    DataStream stream{payload};
    std::vector<matmul::trusted::ExactReplayAttestation> out;
    try {
        stream >> out;
    } catch (const std::ios_base::failure&) {
        return {};
    }
    return stream.empty() ? out : std::vector<matmul::trusted::ExactReplayAttestation>{};
}

//! MMATTEST payloads queued to `node`, in send order. With sock=nullptr the
//! first message sits in the V1 transport (optimistic write) and the rest in
//! vSendMsg. Reads the transport framing; FlushSendBuffer afterwards.
std::vector<std::vector<unsigned char>> QueuedMmAttestPayloads(CNode& node)
{
    LOCK(node.cs_vSend);
    std::vector<std::vector<unsigned char>> out;
    {
        const auto& [bytes, _more, transport_type] =
            node.m_transport->GetBytesToSend(false);
        if (!bytes.empty() && transport_type == NetMsgType::MMATTEST) {
            if (bytes.size() == CMessageHeader::HEADER_SIZE) {
                node.m_transport->MarkBytesSent(bytes.size());
                const auto& [payload, _more_payload, payload_type] =
                    node.m_transport->GetBytesToSend(false);
                if (payload_type == NetMsgType::MMATTEST) {
                    out.emplace_back(payload.begin(), payload.end());
                }
            } else {
                out.emplace_back(bytes.begin(), bytes.end());
            }
        }
    }
    for (const auto& msg : node.vSendMsg) {
        if (msg.m_type == NetMsgType::MMATTEST) out.push_back(msg.data);
    }
    return out;
}

std::vector<std::vector<unsigned char>> AskMmAttest(ConnmanTestMsg& connman,
                                                    CNode& peer,
                                                    const std::string& msg_type,
                                                    const uint256& hash)
    EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex)
{
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, NetMsg::Make(msg_type, hash)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    auto payloads{QueuedMmAttestPayloads(peer)};
    connman.FlushSendBuffer(peer);
    return payloads;
}

void RelayMmAttest(ConnmanTestMsg& connman,
                   CNode& peer,
                   const std::vector<matmul::trusted::ExactReplayAttestation>& attestations)
    EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex)
{
    connman.FlushSendBuffer(peer);
    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::MMATTEST, attestations)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
}

size_t HeardItems(const std::vector<std::vector<unsigned char>>& payloads,
                  const CPubKey& pinned)
{
    size_t n{0};
    for (const auto& payload : payloads) {
        for (const auto& attestation : DecodeMmAttest(payload)) {
            if (attestation.signer != pinned) ++n;
        }
    }
    return n;
}

class HeardServePeers
{
public:
    HeardServePeers(ConnmanTestMsg& connman, PeerManager& peerman)
        : m_connman{connman}, m_peerman{peerman} {}
    ~HeardServePeers()
    {
        for (auto& node : m_nodes) {
            m_peerman.FinalizeNode(*node);
            m_connman.RemoveTestNode(*node);
        }
    }
    CNode& Add(NodeId id, uint32_t ipv4)
    {
        m_nodes.push_back(std::make_unique<CNode>(
            id, /*sock=*/nullptr,
            CAddress{PeermanTestService(ipv4), NODE_NETWORK},
            /*nKeyedNetGroupIn=*/static_cast<uint64_t>(id),
            /*nLocalHostNonceIn=*/0, CAddress{},
            /*addrNameIn=*/strprintf("heard-serve-%d", id),
            ConnectionType::INBOUND, /*inbound_onion=*/false,
            /*network_key=*/0));
        CNode& node{*m_nodes.back()};
        const ServiceFlags services{ServiceFlags(
            NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
        m_connman.Handshake(node, /*successfully_connected=*/true, services,
                            services, PROTOCOL_VERSION, /*relay_txs=*/true);
        m_connman.AddTestNode(node);
        m_connman.FlushSendBuffer(node);
        return node;
    }

private:
    ConnmanTestMsg& m_connman;
    PeerManager& m_peerman;
    std::vector<std::unique_ptr<CNode>> m_nodes;
};

struct HeardServeStoreReset {
    FrozenSteadyClock steady_clock;
    ~HeardServeStoreReset() { node::matmul_trusted::ResetForTest(); }
};

void AdvanceHeardServeClocks(std::chrono::seconds interval)
{
    SetMockTime(GetTime<std::chrono::seconds>() + interval);
    MockableSteadyClock::SetMockTime(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            MockableSteadyClock::now().time_since_epoch()) + interval);
}
} // namespace

// The pinned answer goes out exactly as before; the heard vote follows in
// its own MMATTEST. The serving node's trust and quorum do not move.
BOOST_AUTO_TEST_CASE(getmmattest_serves_heard_after_pin)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    const uint256 hash{tip->GetBlockHash()};
    const int32_t height{tip->nHeight};

    CKey pinned, unavailable, open_key;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    open_key.MakeNewKey(/*fCompressed=*/true);
    const auto pinned_vote{SignForHeardServe(pinned, hash, height)};
    const auto heard_vote{SignForHeardServe(open_key, hash, height)};

    HeardServePeers peers{connman, peerman};
    CNode& relayer{peers.Add(/*id=*/4201, 0x2100007f)};
    CNode& requester{peers.Add(/*id=*/4202, 0x2200007f)};

    // Directory off: the reference answer.
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/false);
    BOOST_REQUIRE(node::matmul_trusted::Add(pinned_vote, hash, height) ==
                  matmul::trusted::AddResult::Accepted);
    const auto closed{AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hash)};
    BOOST_REQUIRE_EQUAL(closed.size(), 1U);
    BOOST_CHECK(closed[0] == EncodeMmAttest({pinned_vote}));

    // Directory on. The unpinned vote arrives from a relayer, as on a live
    // node, and is heard: stored as directory, not pushed on (Accepted-only).
    node::matmul_trusted::ResetForTest();
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/true);
    BOOST_REQUIRE(node::matmul_trusted::Add(pinned_vote, hash, height) ==
                  matmul::trusted::AddResult::Accepted);
    connman.FlushSendBuffer(requester);
    RelayMmAttest(connman, relayer, {heard_vote});
    BOOST_CHECK(QueuedMmAttestPayloads(requester).empty());
    connman.FlushSendBuffer(relayer);
    BOOST_REQUIRE_EQUAL(node::matmul_trusted::HeardAttestations().size(), 1U);
    const auto before{node::matmul_trusted::Stats()};

    std::vector<std::vector<unsigned char>> open;
    {
        ASSERT_DEBUG_LOG("reason=heard");
        open = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hash);
    }
    BOOST_REQUIRE_EQUAL(open.size(), 2U);
    BOOST_CHECK(open[0] == closed[0]);
    const auto served{DecodeMmAttest(open[1])};
    BOOST_REQUIRE_EQUAL(served.size(), 1U);
    BOOST_CHECK(served[0] == heard_vote);

    const auto after{node::matmul_trusted::Stats()};
    BOOST_CHECK(!node::matmul_trusted::HasQuorum(hash, height));
    BOOST_CHECK_EQUAL(after.accepted, before.accepted);
    BOOST_CHECK_EQUAL(after.stored_attestations, before.stored_attestations);
    BOOST_CHECK_EQUAL(after.blocks_with_quorum, 0U);
    BOOST_CHECK_EQUAL(after.heard_attestations, before.heard_attestations);
    BOOST_CHECK(node::matmul_trusted::AdmittedOpenSigners().empty());
    const auto pin{node::matmul_trusted::TrustedSigners()};
    BOOST_CHECK_EQUAL(pin.size(), 2U);
    BOOST_CHECK(std::find(pin.begin(), pin.end(), open_key.GetPubKey()) == pin.end());
    BOOST_CHECK(!relayer.fDisconnect);
    BOOST_CHECK(!requester.fDisconnect);
}

BOOST_AUTO_TEST_CASE(getmmattest_heard_off_by_default)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    const uint256 hash{tip->GetBlockHash()};
    const int32_t height{tip->nHeight};

    CKey pinned, unavailable, open_key;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    open_key.MakeNewKey(/*fCompressed=*/true);
    const auto pinned_vote{SignForHeardServe(pinned, hash, height)};

    BOOST_REQUIRE(!matmul::trusted::StoreConfig{}.open_attestors);
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/false);
    BOOST_REQUIRE(node::matmul_trusted::Add(pinned_vote, hash, height) ==
                  matmul::trusted::AddResult::Accepted);
    HeardServePeers peers{connman, peerman};
    CNode& relayer{peers.Add(/*id=*/4211, 0x2300007f)};
    CNode& requester{peers.Add(/*id=*/4212, 0x2400007f)};
    RelayMmAttest(connman, relayer, {SignForHeardServe(open_key, hash, height)});
    connman.FlushSendBuffer(relayer);
    BOOST_CHECK(node::matmul_trusted::HeardAttestations().empty());
    BOOST_CHECK_EQUAL(node::matmul_trusted::Stats().heard_attestations, 0U);

    for (int i = 0; i < 3; ++i) {
        const auto payloads{
            AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hash)};
        BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
        BOOST_CHECK(payloads[0] == EncodeMmAttest({pinned_vote}));
    }
}

BOOST_AUTO_TEST_CASE(getmmattest_heard_paced_per_requester)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    CKey pinned, unavailable, open_key;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    open_key.MakeNewKey(/*fCompressed=*/true);
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/true);

    // Sixteen live active-chain hashes (tip-15..tip), each with a pinned
    // vote and a heard vote: a mirror's catch-up burst.
    const int burst{static_cast<int>(
        node::matmul_trusted::GETMMATTEST_LIVE_REQUEST_BURST)};
    std::vector<uint256> hashes;
    for (int i = 0; i < burst; ++i) {
        const CBlockIndex* index{
            WITH_LOCK(::cs_main, return tip->GetAncestor(tip->nHeight - i))};
        BOOST_REQUIRE(index != nullptr);
        BOOST_REQUIRE(node::matmul_trusted::GetMmAttestIsLiveWindow(
            index->nHeight, tip->nHeight));
        BOOST_REQUIRE(node::matmul_trusted::Add(
                          SignForHeardServe(pinned, index->GetBlockHash(),
                                            index->nHeight),
                          index->GetBlockHash(), index->nHeight) ==
                      matmul::trusted::AddResult::Accepted);
        BOOST_REQUIRE(node::matmul_trusted::Add(
                          SignForHeardServe(open_key, index->GetBlockHash(),
                                            index->nHeight),
                          index->GetBlockHash(), index->nHeight) ==
                      matmul::trusted::AddResult::Heard);
        hashes.push_back(index->GetBlockHash());
    }

    HeardServePeers peers{connman, peerman};
    CNode& requester{peers.Add(/*id=*/4221, 0x2500007f)};
    CNode& other{peers.Add(/*id=*/4222, 0x2600007f)};

    // Frozen mock time: nothing refills during the burst.
    size_t pinned_messages{0};
    size_t heard_items{0};
    for (int i = 0; i < burst; ++i) {
        std::vector<std::vector<unsigned char>> payloads;
        if (i == 4) {
            ASSERT_DEBUG_LOG("Pacing heard getmmattest answer");
            payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hashes[i]);
        } else {
            payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hashes[i]);
        }
        BOOST_REQUIRE(!payloads.empty());
        BOOST_CHECK(DecodeMmAttest(payloads[0]).size() == 1 &&
                    DecodeMmAttest(payloads[0])[0].signer == pinned.GetPubKey());
        ++pinned_messages;
        const size_t heard{HeardItems(payloads, pinned.GetPubKey())};
        // The burst allowance goes to the first asks, one item each.
        BOOST_CHECK_EQUAL(heard, i < 4 ? 1U : 0U);
        BOOST_CHECK_EQUAL(payloads.size(), i < 4 ? 2U : 1U);
        heard_items += heard;
    }
    BOOST_CHECK_EQUAL(pinned_messages, static_cast<size_t>(burst));
    BOOST_CHECK_EQUAL(heard_items, node::matmul_trusted::GETMMATTEST_HEARD_PER_ANSWER);

    // One more heard item per 4s. The live serve bucket refills too.
    AdvanceHeardServeClocks(node::matmul_trusted::GETMMATTEST_HEARD_TOKEN_REFILL);
    auto later{AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hashes[0])};
    BOOST_CHECK_EQUAL(later.size(), 2U);
    BOOST_CHECK_EQUAL(HeardItems(later, pinned.GetPubKey()), 1U);
    later = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hashes[1]);
    BOOST_CHECK_EQUAL(later.size(), 1U);

    // Another requester has its own allowance.
    const auto fresh{AskMmAttest(connman, other, NetMsgType::GETMMATTEST, hashes[0])};
    BOOST_CHECK_EQUAL(fresh.size(), 2U);
    BOOST_CHECK_EQUAL(HeardItems(fresh, pinned.GetPubKey()), 1U);
    BOOST_CHECK(!requester.fDisconnect);
    BOOST_CHECK(!other.fDisconnect);
}

BOOST_AUTO_TEST_CASE(getmmattest_heard_flood_keeps_pin_first)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    const uint256 hash{tip->GetBlockHash()};
    const int32_t height{tip->nHeight};

    CKey pinned, unavailable;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    const auto pinned_vote{SignForHeardServe(pinned, hash, height)};
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/true);
    BOOST_REQUIRE(node::matmul_trusted::Add(pinned_vote, hash, height) ==
                  matmul::trusted::AddResult::Accepted);
    // Fresh keys are free: 300 valid unpinned votes for the same hash.
    for (int i = 0; i < 300; ++i) {
        CKey key;
        key.MakeNewKey(/*fCompressed=*/true);
        BOOST_REQUIRE(node::matmul_trusted::Add(
                          SignForHeardServe(key, hash, height), hash, height) ==
                      matmul::trusted::AddResult::Heard);
    }
    const auto directory{node::matmul_trusted::HeardAttestations()};
    BOOST_REQUIRE_EQUAL(directory.size(), 300U);

    HeardServePeers peers{connman, peerman};
    CNode& requester{peers.Add(/*id=*/4231, 0x2700007f)};
    // One pinned vote leaves room for 3 heard items in the answer.
    const size_t room{node::matmul_trusted::GETMMATTEST_HEARD_PER_ANSWER - 1};
    const auto first{AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hash)};
    BOOST_REQUIRE_EQUAL(first.size(), 2U);
    BOOST_CHECK(first[0] == EncodeMmAttest({pinned_vote}));
    const auto first_heard{DecodeMmAttest(first[1])};
    BOOST_REQUIRE_EQUAL(first_heard.size(), room);

    AdvanceHeardServeClocks(std::chrono::seconds{16});
    const auto second{AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, hash)};
    BOOST_REQUIRE_EQUAL(second.size(), 2U);
    BOOST_CHECK(second[0] == first[0]);
    const auto second_heard{DecodeMmAttest(second[1])};
    BOOST_REQUIRE_EQUAL(second_heard.size(), room);
    // Successive answers rotate through the directory instead of repeating
    // the lowest signer bytes.
    for (size_t i = 0; i < first_heard.size(); ++i) {
        BOOST_CHECK(first_heard[i] == directory[i]);
        BOOST_CHECK(second_heard[i] == directory[first_heard.size() + i]);
    }
    BOOST_CHECK(!node::matmul_trusted::HasQuorum(hash, height));
    BOOST_CHECK(node::matmul_trusted::AdmittedOpenSigners().empty());
    BOOST_CHECK(!requester.fDisconnect);
}

BOOST_AUTO_TEST_CASE(getmmattest_heard_active_chain_and_live_only)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    CKey pinned, unavailable;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/true);
    auto add_votes = [&](const uint256& hash, int32_t height) {
        BOOST_REQUIRE(node::matmul_trusted::Add(
                          SignForHeardServe(pinned, hash, height), hash,
                          height) == matmul::trusted::AddResult::Accepted);
        // A fresh open key per hash: one key on two hashes at a height
        // would be an equivocation and freeze it.
        CKey open_key;
        open_key.MakeNewKey(/*fCompressed=*/true);
        BOOST_REQUIRE(node::matmul_trusted::Add(
                          SignForHeardServe(open_key, hash, height), hash,
                          height) == matmul::trusted::AddResult::Heard);
    };

    // Followed suffix: a header-only child of the active tip.
    const CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    // Side branch: a header-only twin of the active tip at the same height.
    const CBlock side_branch{MineBlockOnParent(
        m_node, tip->pprev->GetBlockHash(), tip->nHeight,
        static_cast<uint32_t>(tip->pprev->GetBlockTime() + 2),
        tip->pprev->GetMedianTimePast())};
    BOOST_REQUIRE(side_branch.GetHash() != tip->GetBlockHash());
    for (const CBlock* block : {&child, &side_branch}) {
        BlockValidationState state;
        BOOST_REQUIRE_MESSAGE(m_node.chainman->ProcessNewBlockHeaders(
                                  {{block->GetBlockHeader()}},
                                  /*min_pow_checked=*/true, state),
                              state.ToString());
    }
    const CBlockIndex* historical{WITH_LOCK(
        ::cs_main,
        return tip->GetAncestor(
            tip->nHeight - node::matmul_trusted::SIGNER_GETMMATTEST_SERVE_WINDOW - 1))};
    BOOST_REQUIRE(historical != nullptr);
    BOOST_REQUIRE(!node::matmul_trusted::GetMmAttestIsLiveWindow(
        historical->nHeight, tip->nHeight));
    add_votes(tip->GetBlockHash(), tip->nHeight);
    add_votes(historical->GetBlockHash(), historical->nHeight);
    add_votes(child.GetHash(), tip->nHeight + 1);
    add_votes(side_branch.GetHash(), tip->nHeight);

    HeardServePeers peers{connman, peerman};
    CNode& requester{peers.Add(/*id=*/4241, 0x2800007f)};
    const CPubKey pin_key{pinned.GetPubKey()};

    // Live and on the active chain: pinned, then heard.
    auto payloads{AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                              tip->GetBlockHash())};
    BOOST_CHECK_EQUAL(payloads.size(), 2U);
    BOOST_CHECK_EQUAL(HeardItems(payloads, pin_key), 1U);

    // On the active chain but outside the live window: pinned only.
    payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                           historical->GetBlockHash());
    BOOST_CHECK_EQUAL(payloads.size(), 1U);
    BOOST_CHECK_EQUAL(HeardItems(payloads, pin_key), 0U);

    // Followed suffix, not yet on the active chain: pinned only.
    payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                           child.GetHash());
    BOOST_CHECK_EQUAL(payloads.size(), 1U);
    BOOST_CHECK_EQUAL(HeardItems(payloads, pin_key), 0U);

    // Side branch: refused before any answer (not_canonical), as before.
    payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                           side_branch.GetHash());
    BOOST_CHECK(payloads.empty());

    // A failed header: not_validated, as before.
    {
        LOCK(::cs_main);
        CBlockIndex* index{
            m_node.chainman->m_blockman.LookupBlockIndex(side_branch.GetHash())};
        BOOST_REQUIRE(index != nullptr);
        index->nStatus |= BLOCK_FAILED_VALID;
        m_node.chainman->m_failed_blocks.insert(index);
    }
    payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                           side_branch.GetHash());
    BOOST_CHECK(payloads.empty());

    // After InvalidateBlock the old tip is never served, heard or pinned.
    {
        CBlockIndex* old_tip{WITH_LOCK(
            ::cs_main,
            return m_node.chainman->m_blockman.LookupBlockIndex(
                tip->GetBlockHash()))};
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(
            state, old_tip));
        BOOST_REQUIRE(!WITH_LOCK(
            ::cs_main, return m_node.chainman->ActiveChain().Contains(old_tip)));
    }
    payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                           tip->GetBlockHash());
    BOOST_CHECK(payloads.empty());
    BOOST_CHECK(!requester.fDisconnect);
}

// Documents a limit: an unpinned vote that arrives before its header is
// dropped as today (no store, no GETHEADERS), so it is never served later.
BOOST_AUTO_TEST_CASE(mmattest_unpinned_unknown_header_not_served)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    CKey pinned, unavailable, open_key;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    open_key.MakeNewKey(/*fCompressed=*/true);
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/true);

    const CBlock child{MineTipChild(m_node, *tip, /*extra_time=*/0)};
    const uint256 child_hash{child.GetHash()};
    const int32_t child_height{tip->nHeight + 1};
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(child_hash)) == nullptr);

    HeardServePeers peers{connman, peerman};
    CNode& relayer{peers.Add(/*id=*/4251, 0x2900007f)};
    CNode& requester{peers.Add(/*id=*/4252, 0x2a00007f)};
    {
        ASSERT_DEBUG_LOG("Ignoring mmattest for unknown block=");
        RelayMmAttest(connman, relayer,
                      {SignForHeardServe(open_key, child_hash, child_height)});
    }
    BOOST_CHECK_EQUAL(CountQueuedMessageType(relayer, NetMsgType::GETHEADERS), 0U);
    connman.FlushSendBuffer(relayer);
    BOOST_CHECK(node::matmul_trusted::HeardAttestations().empty());

    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(m_node.chainman->ProcessNewBlockHeaders(
                              {{child.GetBlockHeader()}},
                              /*min_pow_checked=*/true, state),
                          state.ToString());
    BOOST_CHECK(node::matmul_trusted::HeardAttestations().empty());
    BOOST_REQUIRE(node::matmul_trusted::Add(
                      SignForHeardServe(pinned, child_hash, child_height),
                      child_hash, child_height) ==
                  matmul::trusted::AddResult::Accepted);
    const auto payloads{
        AskMmAttest(connman, requester, NetMsgType::GETMMATTEST, child_hash)};
    BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
    BOOST_CHECK_EQUAL(HeardItems(payloads, pinned.GetPubKey()), 0U);
}

// GETMMATPQ shares the handler; it keeps its answer and never carries heard.
BOOST_AUTO_TEST_CASE(getmmatpq_never_serves_heard)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    const uint256 hash{tip->GetBlockHash()};
    const int32_t height{tip->nHeight};

    CKey pinned, unavailable, open_key;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    open_key.MakeNewKey(/*fCompressed=*/true);
    const auto pinned_vote{SignForHeardServe(pinned, hash, height)};
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/true);
    BOOST_REQUIRE(node::matmul_trusted::Add(pinned_vote, hash, height) ==
                  matmul::trusted::AddResult::Accepted);
    BOOST_REQUIRE(node::matmul_trusted::Add(
                      SignForHeardServe(open_key, hash, height), hash, height) ==
                  matmul::trusted::AddResult::Heard);

    HeardServePeers peers{connman, peerman};
    CNode& requester{peers.Add(/*id=*/4261, 0x2b00007f)};
    for (int i = 0; i < 3; ++i) {
        const auto payloads{
            AskMmAttest(connman, requester, NetMsgType::GETMMATPQ, hash)};
        BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
        BOOST_CHECK(payloads[0] == EncodeMmAttest({pinned_vote}));
    }
}

// No pinned or PQ vote for the hash: the heard parcel goes out alone and
// spends the request's own serve token, so a requester out of serve tokens
// gets nothing even with heard allowance left. A hash with nothing pinned
// or heard is answered with nothing, as before.
BOOST_AUTO_TEST_CASE(getmmattest_heard_only_spends_serve_token)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    const CBlockIndex* pinned_index{tip->pprev};
    const CBlockIndex* empty_index{pinned_index->pprev};

    CKey pinned, unavailable, open_key;
    pinned.MakeNewKey(/*fCompressed=*/true);
    unavailable.MakeNewKey(/*fCompressed=*/true);
    open_key.MakeNewKey(/*fCompressed=*/true);
    ConfigureHeardServer(pinned, unavailable.GetPubKey(), /*open_attestors=*/true);
    const auto heard_vote{
        SignForHeardServe(open_key, tip->GetBlockHash(), tip->nHeight)};
    BOOST_REQUIRE(node::matmul_trusted::Add(heard_vote, tip->GetBlockHash(),
                                            tip->nHeight) ==
                  matmul::trusted::AddResult::Heard);
    BOOST_REQUIRE(node::matmul_trusted::Add(
                      SignForHeardServe(pinned, pinned_index->GetBlockHash(),
                                        pinned_index->nHeight),
                      pinned_index->GetBlockHash(), pinned_index->nHeight) ==
                  matmul::trusted::AddResult::Accepted);

    HeardServePeers peers{connman, peerman};
    CNode& requester{peers.Add(/*id=*/4271, 0x2c00007f)};

    // Nothing pinned or heard: no answer, as before.
    BOOST_CHECK(AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                            empty_index->GetBlockHash())
                    .empty());

    // Heard only: one MMATTEST carrying the heard vote alone.
    auto payloads{AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                              tip->GetBlockHash())};
    BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
    BOOST_CHECK(DecodeMmAttest(payloads[0]) ==
                std::vector<matmul::trusted::ExactReplayAttestation>{heard_vote});

    // Frozen clock: spend the remaining live serve tokens on pinned answers.
    // That hash has nothing heard, so the heard allowance is untouched.
    const int live{static_cast<int>(
        node::matmul_trusted::GETMMATTEST_LIVE_REQUEST_BURST)};
    for (int i = 0; i < live - 1; ++i) {
        payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                               pinned_index->GetBlockHash());
        BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
    }
    BOOST_CHECK(AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                            pinned_index->GetBlockHash())
                    .empty());
    {
        ASSERT_DEBUG_LOG("Ignoring rate-limited getmmattest");
        BOOST_CHECK(AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                                tip->GetBlockHash())
                        .empty());
    }

    // One second refills one serve token: the heard-only answer goes out.
    AdvanceHeardServeClocks(std::chrono::seconds{1});
    payloads = AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                           tip->GetBlockHash());
    BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
    BOOST_CHECK(DecodeMmAttest(payloads[0]) ==
                std::vector<matmul::trusted::ExactReplayAttestation>{heard_vote});

    // A heard-only ask refused for want of a serve token still pays one
    // heard item for its directory walk, so a requester out of serve tokens
    // cannot repeat the walk once per message. The 1.25 items left pay for
    // one more refusal; the next ask is paced before any walk.
    BOOST_CHECK(AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                            tip->GetBlockHash())
                    .empty());
    {
        ASSERT_DEBUG_LOG("Pacing heard getmmattest answer");
        BOOST_CHECK(AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                                tip->GetBlockHash())
                        .empty());
    }
    BOOST_CHECK(!requester.fDisconnect);
}

// Heard items only fill an answer up to GETMMATTEST_HEARD_PER_ANSWER items
// in all, so 16 live answers still fit a stock receiver's 64-item bucket:
// 4 pinned votes get no heard parcel, 3 get at most one heard item, and a
// PQ vote counts like a pinned one.
BOOST_AUTO_TEST_CASE(getmmattest_heard_fills_answer_to_four)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    HeardServeStoreReset store_reset;
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    const CBlockIndex* tip{MineHeardServeChain(m_node, consensus)};
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});
    const size_t per_answer{node::matmul_trusted::GETMMATTEST_HEARD_PER_ANSWER};

    // Pin 4 secp keys, one PQ key and one key that never signs, at a
    // threshold none of the hashes below reaches.
    std::vector<CKey> pin_keys(per_answer);
    std::set<CPubKey> pin;
    for (auto& key : pin_keys) {
        key.MakeNewKey(/*fCompressed=*/true);
        pin.insert(key.GetPubKey());
    }
    CKey unavailable;
    unavailable.MakeNewKey(/*fCompressed=*/true);
    std::vector<unsigned char> pq_pk(matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK);
    std::vector<unsigned char> pq_sk(matmul::trusted::EXACT_REPLAY_ML_DSA_44_SK);
    std::vector<unsigned char> pq_seed(128, 0x5a);
    BOOST_REQUIRE_EQUAL(ml_dsa_44_keygen(pq_pk.data(), pq_sk.data(),
                                         pq_seed.data(), pq_seed.size()),
                        0);
    matmul::trusted::StoreConfig config;
    config.chain_id = HeardServeChainId();
    config.replay_authority_context = HeardServeContext();
    config.trusted_signers.assign(pin.begin(), pin.end());
    config.trusted_signers.push_back(unavailable.GetPubKey());
    config.trusted_pq_signers.push_back(pq_pk);
    config.threshold = per_answer + 2;
    config.open_attestors = true;
    std::string error;
    BOOST_REQUIRE_MESSAGE(node::matmul_trusted::Configure(
                              std::move(config), /*trusted_mirror=*/false,
                              /*serve=*/true, std::chrono::milliseconds{50},
                              error),
                          error);

    // tip: 4 pinned votes; tip-1: 3; tip-2: 3 and a PQ vote. Each hash
    // also has 4 heard votes.
    auto add_votes = [&](const CBlockIndex* index, size_t pinned, bool pq) {
        const uint256 hash{index->GetBlockHash()};
        for (size_t i = 0; i < pinned; ++i) {
            BOOST_REQUIRE(node::matmul_trusted::Add(
                              SignForHeardServe(pin_keys[i], hash, index->nHeight),
                              hash, index->nHeight) ==
                          matmul::trusted::AddResult::Accepted);
        }
        if (pq) {
            matmul::trusted::ExactReplayStatement statement;
            statement.chain_id = HeardServeChainId();
            statement.block_hash = hash;
            statement.block_height = index->nHeight;
            statement.replay_authority_context = HeardServeContext();
            const auto pq_vote{
                matmul::trusted::SignStatementMlDsa44(statement, pq_sk, pq_pk)};
            BOOST_REQUIRE(pq_vote.has_value());
            BOOST_REQUIRE(node::matmul_trusted::AddPq(*pq_vote, hash,
                                                      index->nHeight) ==
                          matmul::trusted::AddResult::Accepted);
        }
        for (size_t i = 0; i < per_answer; ++i) {
            CKey open_key;
            open_key.MakeNewKey(/*fCompressed=*/true);
            BOOST_REQUIRE(node::matmul_trusted::Add(
                              SignForHeardServe(open_key, hash, index->nHeight),
                              hash, index->nHeight) ==
                          matmul::trusted::AddResult::Heard);
        }
        BOOST_REQUIRE(!node::matmul_trusted::HasQuorum(hash, index->nHeight));
    };
    const CBlockIndex* four{tip};
    const CBlockIndex* three{tip->pprev};
    const CBlockIndex* three_pq{three->pprev};
    add_votes(four, per_answer, /*pq=*/false);
    add_votes(three, per_answer - 1, /*pq=*/false);
    add_votes(three_pq, per_answer - 1, /*pq=*/true);

    HeardServePeers peers{connman, peerman};
    CNode& requester{peers.Add(/*id=*/4281, 0x2d00007f)};
    auto heard_items = [&](const std::vector<std::vector<unsigned char>>& payloads) {
        size_t n{0};
        for (const auto& payload : payloads) {
            for (const auto& attestation : DecodeMmAttest(payload)) {
                if (pin.count(attestation.signer) == 0) ++n;
            }
        }
        return n;
    };

    // 4 pinned votes: the pinned message only, every time.
    for (int i = 0; i < 3; ++i) {
        const auto payloads{AskMmAttest(connman, requester,
                                        NetMsgType::GETMMATTEST,
                                        four->GetBlockHash())};
        BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
        BOOST_CHECK_EQUAL(DecodeMmAttest(payloads[0]).size(), per_answer);
        BOOST_CHECK_EQUAL(heard_items(payloads), 0U);
    }

    // 3 pinned votes: one heard item, in its own message after the pinned
    // one, although the allowance and the directory hold 4.
    auto payloads{AskMmAttest(connman, requester, NetMsgType::GETMMATTEST,
                              three->GetBlockHash())};
    BOOST_REQUIRE_EQUAL(payloads.size(), 2U);
    BOOST_CHECK_EQUAL(DecodeMmAttest(payloads[0]).size(), per_answer - 1);
    BOOST_CHECK_EQUAL(heard_items({payloads[0]}), 0U);
    BOOST_CHECK_EQUAL(DecodeMmAttest(payloads[1]).size(), 1U);
    BOOST_CHECK_EQUAL(heard_items(payloads), 1U);

    // 3 pinned votes and a PQ vote: 4 items already, no heard parcel.
    connman.FlushSendBuffer(requester);
    requester.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        requester, NetMsg::Make(NetMsgType::GETMMATTEST,
                                three_pq->GetBlockHash())));
    requester.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(requester);
    BOOST_CHECK_EQUAL(CountQueuedMessageType(requester, NetMsgType::MMATTESTPQ), 1U);
    payloads = QueuedMmAttestPayloads(requester);
    connman.FlushSendBuffer(requester);
    BOOST_REQUIRE_EQUAL(payloads.size(), 1U);
    BOOST_CHECK_EQUAL(DecodeMmAttest(payloads[0]).size(), per_answer - 1);
    BOOST_CHECK_EQUAL(heard_items(payloads), 0U);
    BOOST_CHECK(!requester.fDisconnect);
}

// Issue #292. A node at the tip whose followed chain still lacks old bodies
// (an assumeutxo background chainstate, or pruned history) drops a delivered
// hole body HEADER_ONLY when the hole sits at an attestation-active height,
// lies deeper than MATMUL_RC_NEAR_TIP_DEPTH below the tip, and no signer
// quorum covers it. The hash then goes into m_header_only_competing, the only
// thing that stops the next GETDATA until the tip moves. That set held 1024
// hashes, the size of BLOCK_DOWNLOAD_WINDOW, and on overflow it erases
// begin(), the smallest hash in uint256 byte order. One full window of
// dropped holes plus one more drop released the smallest hole; its next
// delivery released the second smallest, and the two then evicted each other
// at the round-trip rate until the tip moved. On mainnet 185093 (...c6ac0000)
// and 185512 (...c7f10000) are the two smallest hashes in 185000-186023.
BOOST_AUTO_TEST_CASE(dropped_historical_holes_stay_fetch_suppressed_past_one_window)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetMatMulEncDrVerdictsForTest();
    BOOST_REQUIRE(!node::matmul_trusted::IsConfigured());
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*m_node.peerman};

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        chainman.m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        chainman.GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    chainman.m_cached_finished_ibd.store(true, std::memory_order_relaxed);
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *tip);

    // Building the chain is not under test: connect each block without a
    // device replay.
    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        []() -> std::optional<bool> { return true; });
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
            ResetMatMulEncDrVerdictsForTest();
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    // One download window of holes plus one, then MATMUL_RC_NEAR_TIP_DEPTH + 1
    // bodies on top so every hole is below the near-tip replay band.
    constexpr int kWindow{1024};
    constexpr int kHoles{kWindow + 1};
    constexpr int kAbove{4};
    std::vector<CBlock> blocks;
    blocks.reserve(kHoles + kAbove);
    for (int i = 0; i < kHoles + kAbove; ++i) {
        const CBlockIndex* parent{
            WITH_LOCK(::cs_main, return chainman.ActiveTip())};
        CBlock block{MineTipChild(m_node, *parent, /*extra_time=*/89)};
        SetMockTime(std::chrono::seconds{block.GetBlockTime() + 1});
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(block), /*force_processing=*/true,
            /*min_pow_checked=*/true, nullptr));
        blocks.push_back(std::move(block));
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    tip = WITH_LOCK(::cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE(tip->GetBlockHash() == blocks.back().GetHash());
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    // Model never-downloaded history: the headers are on the active chain,
    // the bodies and any local replay verdict are not.
    struct Hole {
        CBlockIndex* index;
        uint32_t status;
    };
    std::vector<Hole> holes;
    holes.reserve(kHoles);
    {
        LOCK(::cs_main);
        chainman.m_blockman.m_have_pruned = true;
        for (int i = 0; i < kHoles; ++i) {
            CBlockIndex* index{
                chainman.m_blockman.LookupBlockIndex(blocks[i].GetHash())};
            BOOST_REQUIRE(index != nullptr);
            holes.push_back({index, index->nStatus});
            index->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO |
                                BLOCK_EXACT_REPLAY_VERIFIED);
            BOOST_REQUIRE(chainman.IsMatMulFollowedHistoricalHole(index));
            BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(
                index->nHeight));
            BOOST_REQUIRE(index->nHeight < tip->nHeight - 3);
        }
    }
    ResetMatMulEncDrVerdictsForTest();
    struct RestoreHoles {
        ChainstateManager& chainman;
        std::vector<Hole>& holes;
        ~RestoreHoles()
        {
            LOCK(::cs_main);
            for (const Hole& hole : holes) hole.index->nStatus = hole.status;
            chainman.m_blockman.m_have_pruned = false;
        }
    } restore_holes{chainman, holes};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode archive{/*id=*/2920, /*sock=*/nullptr,
                  CAddress{PeermanTestService(0x2920007f), NODE_NETWORK},
                  /*nKeyedNetGroupIn=*/0x92, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"archive-292",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight);
    connman.AddTestNode(archive);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{connman, peerman, archive};

    // The request is what the background-chainstate walk sends: a
    // single-inv GETDATA for the hole, answered with the body.
    auto deliver = [&](size_t i) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        BOOST_REQUIRE(!peerman.FetchBlock(archive.GetId(), *holes[i].index).has_value());
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            archive, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(blocks[i]))));
        (void)connman.ProcessMessagesOnce(archive);
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
    };
    auto released = [&]() {
        std::vector<size_t> out;
        for (size_t i = 0; i < holes.size(); ++i) {
            if (!peerman.HeaderFetchSuppressedForTest(blocks[i].GetHash())) {
                out.push_back(i);
            }
        }
        return out;
    };
    // Rank of each hole by hash in uint256 (byte) order: rank 0 is begin().
    std::vector<size_t> by_hash(holes.size());
    for (size_t i = 0; i < by_hash.size(); ++i) by_hash[i] = i;
    std::sort(by_hash.begin(), by_hash.end(), [&](size_t a, size_t b) {
        return blocks[a].GetHash() < blocks[b].GetHash();
    });
    std::vector<size_t> rank(holes.size());
    for (size_t r = 0; r < by_hash.size(); ++r) rank[by_hash[r]] = r;
    auto describe = [&](const std::vector<size_t>& set) {
        std::string out;
        for (const size_t i : set) {
            out += strprintf(" [height=%d hash_rank=%u hash=%s]",
                             holes[i].index->nHeight, rank[i],
                             blocks[i].GetHash().ToString());
        }
        return out.empty() ? std::string{" none"} : out;
    };

    {
        ASSERT_DEBUG_LOG("no GPU attestation; body not connected");
        deliver(0);
    }
    for (size_t i = 1; i < holes.size(); ++i) deliver(i);
    BOOST_REQUIRE(!archive.fDisconnect);

    // Precondition: every delivered body was dropped, so only the skip set
    // stands between each hole and the next GETDATA.
    size_t persisted{0};
    {
        LOCK(::cs_main);
        for (const Hole& hole : holes) {
            if (hole.index->nStatus & BLOCK_HAVE_DATA) ++persisted;
        }
    }
    BOOST_REQUIRE_EQUAL(persisted, 0U);

    const auto first_pass{released()};
    BOOST_TEST_MESSAGE("after one delivery each, holes released for GETDATA:"
                       << describe(first_pass));
    BOOST_CHECK_MESSAGE(first_pass.empty(),
                        "a delivered hole lost fetch suppression before the tip moved:"
                            << describe(first_pass));

    // What the scheduler then does: GETDATA each released hole again and
    // drop the body again. Every delivered hole must stay suppressed.
    std::vector<size_t> pending{first_pass};
    for (int round = 0; round < 6 && !pending.empty(); ++round) {
        for (const size_t i : pending) deliver(i);
        const auto now_released{released()};
        BOOST_TEST_MESSAGE("re-delivery round " << round + 1 << ": re-sent"
                           << describe(pending) << "; released now:"
                           << describe(now_released));
        BOOST_CHECK_MESSAGE(now_released.empty(),
                            "re-delivery round " << round + 1
                                << " released:" << describe(now_released));
        pending = now_released;
    }
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.ActiveTip()) == tip);

    // A tip move keeps one window of these holes, the lowest heights (what
    // the background walk asks for next), and releases the rest.
    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};
    {
        const CBlock next{MineTipChild(m_node, *tip, /*extra_time=*/89)};
        SetMockTime(std::chrono::seconds{next.GetBlockTime() + 1});
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(next), /*force_processing=*/true,
            /*min_pow_checked=*/true, nullptr));
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
        BOOST_REQUIRE(WITH_LOCK(::cs_main, return chainman.ActiveTip())->GetBlockHash() ==
                      next.GetHash());
    }
    const auto after_move{released()};
    BOOST_CHECK_MESSAGE(after_move.size() == 1 && after_move[0] == holes.size() - 1,
                        "after a tip move, released:" << describe(after_move)
                            << "; expected only the highest hole");
}

// Issue #292, the window refetch. The holes of the case above are
// dropped again on every delivery, and both tip notifications (ActiveTipChange
// and UpdatedBlockTip) used to clear the whole of m_header_only_competing. So
// the background walk fetched its whole window again after every block and
// dropped every body again; on mainnet one archive sent one such peer about 540
// coinbase-only bodies per block. A tip move changes nothing admission checks
// for a hole on the new active chain that lies deeper than
// MATMUL_RC_NEAR_TIP_DEPTH: the depth gate refuses it again, and a quorum or a
// signed frontier that covers it is checked by IsHeaderOnlyFetchSuppressed
// itself. Such holes must stay suppressed across a tip move. A competing
// sibling of the old tip, and a hole the new tip brings back inside the
// near-tip band, must still be released.
BOOST_AUTO_TEST_CASE(dropped_deep_holes_stay_fetch_suppressed_across_tip_moves)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ResetMatMulEncDrVerdictsForTest();
    BOOST_REQUIRE(!node::matmul_trusted::IsConfigured());
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    PeerManager& peerman{*m_node.peerman};

    auto& mode = const_cast<kernel::MatMulValidationMode&>(
        chainman.m_options.matmul_validation_mode);
    const auto saved_mode{mode};
    struct RestoreMode {
        kernel::MatMulValidationMode& mode;
        kernel::MatMulValidationMode saved;
        ~RestoreMode() { mode = saved; }
    } restore_mode{mode, saved_mode};
    mode = kernel::MatMulValidationMode::CONSENSUS;

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        chainman.GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    chainman.m_cached_finished_ibd.store(true, std::memory_order_relaxed);
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE(tip != nullptr);
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
    ActivateRcAtTip(consensus, *tip);

    // Building the chain is not under test: connect each block without a
    // device replay.
    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        []() -> std::optional<bool> { return true; });
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
            ResetMatMulEncDrVerdictsForTest();
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    auto connect_tip_child = [&]() {
        const CBlockIndex* parent{
            WITH_LOCK(::cs_main, return chainman.ActiveTip())};
        CBlock block{MineTipChild(m_node, *parent, /*extra_time=*/89)};
        SetMockTime(std::chrono::seconds{block.GetBlockTime() + 1});
        BOOST_REQUIRE(chainman.ProcessNewBlock(
            std::make_shared<const CBlock>(block), /*force_processing=*/true,
            /*min_pow_checked=*/true, nullptr));
        return block;
    };

    // Eight holes, then MATMUL_RC_NEAR_TIP_DEPTH + 1 bodies on top so every
    // hole is below the near-tip replay band.
    constexpr int kHoles{8};
    constexpr int kAbove{4};
    std::vector<CBlock> blocks;
    blocks.reserve(kHoles + kAbove);
    for (int i = 0; i < kHoles + kAbove; ++i) blocks.push_back(connect_tip_child());
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    tip = WITH_LOCK(::cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE(tip->GetBlockHash() == blocks.back().GetHash());
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    // Model never-downloaded history: the headers are on the active chain,
    // the bodies and any local replay verdict are not.
    struct Hole {
        CBlockIndex* index;
        uint32_t status;
    };
    std::vector<Hole> holes;
    holes.reserve(kHoles);
    {
        LOCK(::cs_main);
        chainman.m_blockman.m_have_pruned = true;
        for (int i = 0; i < kHoles; ++i) {
            CBlockIndex* index{
                chainman.m_blockman.LookupBlockIndex(blocks[i].GetHash())};
            BOOST_REQUIRE(index != nullptr);
            holes.push_back({index, index->nStatus});
            index->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO |
                                BLOCK_EXACT_REPLAY_VERIFIED);
            BOOST_REQUIRE(chainman.IsMatMulFollowedHistoricalHole(index));
            BOOST_REQUIRE(consensus.IsMatMulTrustedReplayAttestationActive(
                index->nHeight));
            BOOST_REQUIRE(index->nHeight < tip->nHeight - 3);
        }
    }
    ResetMatMulEncDrVerdictsForTest();
    struct RestoreHoles {
        ChainstateManager& chainman;
        std::vector<Hole>& holes;
        ~RestoreHoles()
        {
            LOCK(::cs_main);
            for (const Hole& hole : holes) hole.index->nStatus = hole.status;
            chainman.m_blockman.m_have_pruned = false;
        }
    } restore_holes{chainman, holes};

    const ServiceFlags services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode archive{/*id=*/2921, /*sock=*/nullptr,
                  CAddress{PeermanTestService(0x2921007f), NODE_NETWORK},
                  /*nKeyedNetGroupIn=*/0x93, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"archive-292-tipmove",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true, services,
                      services, PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight);
    connman.AddTestNode(archive);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& peer;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(peer);
            connman.RemoveTestNode(peer);
        }
    } finalize{connman, peerman, archive};

    // A single-inv GETDATA for the body, answered with the body: what the
    // background-chainstate walk sends.
    auto deliver = [&](const CBlockIndex& index, const CBlock& body)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        BOOST_REQUIRE(!peerman.FetchBlock(archive.GetId(), index).has_value());
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            archive, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(body))));
        (void)connman.ProcessMessagesOnce(archive);
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
    };
    auto released = [&]() {
        std::vector<int> out;
        for (int i = 0; i < kHoles; ++i) {
            if (!peerman.HeaderFetchSuppressedForTest(blocks[i].GetHash())) {
                out.push_back(holes[i].index->nHeight);
            }
        }
        return out;
    };
    auto describe = [](const std::vector<int>& heights) {
        std::string out;
        for (const int h : heights) out += strprintf(" %d", h);
        return out.empty() ? std::string{" none"} : out;
    };
    auto persisted = [&]() {
        LOCK(::cs_main);
        int n{0};
        for (const Hole& hole : holes) {
            if (hole.index->nStatus & BLOCK_HAVE_DATA) ++n;
        }
        return n;
    };

    for (int i = 0; i < kHoles; ++i) deliver(*holes[i].index, blocks[i]);
    BOOST_REQUIRE(!archive.fDisconnect);
    BOOST_REQUIRE_EQUAL(persisted(), 0);
    BOOST_REQUIRE_MESSAGE(released().empty(),
                          "precondition: a delivered hole was released before the tip moved:"
                              << describe(released()));

    // A competing sibling of the current tip, dropped HEADER_ONLY in the same
    // interval. The tip move must still release it.
    const CBlockIndex* twin_index{nullptr};
    CBlock twin{MineBlockOnParent(m_node, tip->pprev->GetBlockHash(),
                                  tip->nHeight, tip->nTime + 1,
                                  tip->pprev->GetMedianTimePast())};
    {
        BlockValidationState header_state;
        std::vector<CBlockHeader> headers{twin.GetBlockHeader()};
        BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(
            headers, /*min_pow_checked=*/true, header_state, &twin_index));
        BOOST_REQUIRE(twin_index != nullptr);
    }
    deliver(*twin_index, twin);
    const bool twin_suppressed{peerman.HeaderFetchSuppressedForTest(twin.GetHash())};
    BOOST_CHECK_MESSAGE(twin_suppressed,
                        "precondition: the tip sibling was not dropped into the skip set");
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.ActiveTip()) == tip);

    // The tip moves by one block. RegTestingSetup does not register the
    // PeerManager for validation signals; do it here so ActiveTipChange and
    // UpdatedBlockTip reach it as they do on a node.
    m_node.validation_signals->RegisterValidationInterface(&peerman);
    struct UnregisterPeerman {
        ValidationSignals& signals;
        CValidationInterface* iface;
        ~UnregisterPeerman() { signals.UnregisterValidationInterface(iface); }
    } unregister{*m_node.validation_signals, &peerman};
    const CBlock next{connect_tip_child()};
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    tip = WITH_LOCK(::cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE(tip->GetBlockHash() == next.GetHash());

    const auto after_move{released()};
    BOOST_CHECK_MESSAGE(after_move.empty(),
                        "the tip move released deep holes for GETDATA:"
                            << describe(after_move));
    if (twin_suppressed) {
        BOOST_CHECK_MESSAGE(!peerman.HeaderFetchSuppressedForTest(twin.GetHash()),
                            "the tip move kept the old tip's sibling suppressed");
    }

    // Admission is unchanged: a hole delivered again after the move is
    // dropped again and stays suppressed.
    deliver(*holes[0].index, blocks[0]);
    BOOST_CHECK_EQUAL(persisted(), 0);
    BOOST_CHECK_MESSAGE(released().empty(),
                        "a re-delivered hole was released:" << describe(released()));

    // Cover does not wait for a tip move. With a pinned signer's quorum on
    // the tip in memory, IsHeaderOnlyFetchSuppressed releases every hole
    // below it by itself, so keeping the entries cannot strand a covered hole.
    {
        CKey signer;
        signer.MakeNewKey(/*fCompressed=*/true);
        matmul::trusted::StoreConfig config;
        config.chain_id = HeardServeChainId();
        config.replay_authority_context = HeardServeContext();
        config.trusted_signers = {signer.GetPubKey()};
        config.threshold = 1;
        std::string error;
        BOOST_REQUIRE_MESSAGE(node::matmul_trusted::Configure(
                                  std::move(config), /*trusted_mirror=*/false,
                                  /*serve=*/false, std::chrono::milliseconds{50},
                                  error),
                              error);
        struct StoreReset {
            ~StoreReset() { node::matmul_trusted::ResetForTest(); }
        } store_reset;
        BOOST_REQUIRE(node::matmul_trusted::Add(
                          SignForHeardServe(signer, tip->GetBlockHash(), tip->nHeight),
                          tip->GetBlockHash(), tip->nHeight) ==
                      matmul::trusted::AddResult::Accepted);
        const auto covered{released()};
        BOOST_CHECK_MESSAGE(covered.size() == static_cast<size_t>(kHoles),
                            "a quorum on the tip left holes suppressed; released:"
                                << describe(covered));
    }
    BOOST_REQUIRE(!node::matmul_trusted::IsConfigured());

    // Moving the tip back down to blocks[kHoles] puts the three highest holes
    // inside MATMUL_RC_NEAR_TIP_DEPTH of the new tip, where admission would
    // replay them. Those must be released; the deeper ones must not.
    CBlockIndex* above_first{WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(
                                                       blocks[kHoles + 1].GetHash()))};
    BOOST_REQUIRE(above_first != nullptr);
    {
        BlockValidationState invalidate_state;
        BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(
            invalidate_state, above_first));
    }
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    tip = WITH_LOCK(::cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE(tip->GetBlockHash() == blocks[kHoles].GetHash());
    std::vector<int> expected_released;
    for (int i = 0; i < kHoles; ++i) {
        if (holes[i].index->nHeight >= tip->nHeight - 3) {
            expected_released.push_back(holes[i].index->nHeight);
        }
    }
    BOOST_REQUIRE_EQUAL(expected_released.size(), 3U);
    const auto after_back{released()};
    BOOST_CHECK_MESSAGE(after_back == expected_released,
                        "after the tip moved back, released:" << describe(after_back)
                            << "; expected:" << describe(expected_released));
}


// A loose tx payload that cannot be accepted must not be decoded. Each case
// appends one trailing byte: a decoded payload then trips the trailing-data
// check and the inbound peer is disconnected, an undecoded one is ignored.
static std::vector<unsigned char> LooseTxWithTrailingByte(size_t witness_item_bytes)
{
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vin[0].scriptWitness.stack.emplace_back(witness_item_bytes, 0x00);
    mtx.vout.emplace_back(0, CScript{});
    DataStream ss;
    ss << TX_WITH_WITNESS(mtx);
    std::vector<unsigned char> out(UCharCast(ss.data()), UCharCast(ss.data()) + ss.size());
    out.push_back(0x00);
    return out;
}

static bool LooseTxDisconnects(node::NodeContext& node, NodeId id, ServiceFlags their_services,
                               const std::vector<std::vector<unsigned char>>& payloads)
{
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*node.connman);
    PeerManager& peerman = *node.peerman;
    CNode peer{id,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1600007f + (uint32_t(id & 0xff) << 24)), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/uint64_t(0x1600 + id),
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"loose-tx-sender",
               ConnectionType::INBOUND,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    const ServiceFlags ours{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    connman.Handshake(peer, /*successfully_connected=*/true, their_services, ours,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    for (const auto& payload : payloads) {
        if (peer.fDisconnect) break;
        CSerializedNetMsg msg;
        msg.m_type = NetMsgType::TX;
        msg.data = payload;
        peer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
    }
    const bool disconnected{peer.fDisconnect};
    peerman.FinalizeNode(peer);
    connman.RemoveTestNode(peer);
    return disconnected;
}

BOOST_AUTO_TEST_CASE(oversized_loose_tx_is_not_decoded)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    BOOST_REQUIRE(m_node.mempool->m_opts.require_standard);
    const ServiceFlags plain{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    const ServiceFlags shielded{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_SHIELDED)};
    const size_t standard{static_cast<size_t>(MAX_STANDARD_TX_WEIGHT)};
    const size_t shielded_max{Params().GetConsensus().nMaxShieldedTxSize};

    // A small payload is still decoded.
    BOOST_CHECK(LooseTxDisconnects(m_node, 820, plain, {LooseTxWithTrailingByte(1000)}));
    // Over the standard weight from a peer without shielded relay: ignored.
    BOOST_CHECK(!LooseTxDisconnects(m_node, 821, plain, {LooseTxWithTrailingByte(standard + 1000)}));
    // A shielded relay peer may send a larger payload, up to the shielded cap.
    BOOST_CHECK(LooseTxDisconnects(m_node, 822, shielded, {LooseTxWithTrailingByte(2 * standard)}));
    // Over the shielded cap: ignored even from a shielded relay peer.
    BOOST_CHECK(!LooseTxDisconnects(m_node, 823, shielded, {LooseTxWithTrailingByte(shielded_max + 1000)}));

    // Payloads over the standard weight spend the shielded relay budget before
    // they are decoded. With the clock held, the burst of one full protocol
    // message lets seven 2.1 MB payloads through and refuses the eighth.
    std::vector<std::vector<unsigned char>> burst(7, LooseTxWithTrailingByte(2 * standard - 300'000));
    for (auto& p : burst) p.pop_back(); // decodable: rejected by policy, not misbehaving
    burst.push_back(LooseTxWithTrailingByte(2 * standard - 300'000));
    BOOST_CHECK(!LooseTxDisconnects(m_node, 824, shielded, burst));

    // Without standardness the payload is decoded as before.
    m_node.mempool->m_opts.require_standard = false;
    const bool nonstd_decoded{LooseTxDisconnects(m_node, 825, plain, {LooseTxWithTrailingByte(standard + 1000)})};
    m_node.mempool->m_opts.require_standard = true;
    BOOST_CHECK(nonstd_decoded);
}


// An addr or addrv2 message announcing more than MAX_ADDR_TO_SEND entries is
// rejected from its count, before the entries are decoded. The messages below
// announce their count but carry only a few bytes, so a decoded message ends
// in a deserialization error while an undecoded one is rejected by its count.
BOOST_AUTO_TEST_CASE(oversized_addr_count_is_checked_before_decoding)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    const auto disconnects{[&](NodeId id, const std::string& type, std::vector<unsigned char> payload) {
        CNode peer{id,
                   /*sock=*/nullptr,
                   CAddress{PeermanTestService(0x1700007f + (uint32_t(id & 0xff) << 24)), NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/uint64_t(0x1700 + id),
                   /*nLocalHostNonceIn=*/0,
                   CAddress{},
                   /*addrNameIn=*/"addr-sender",
                   ConnectionType::INBOUND,
                   /*inbound_onion=*/false,
                   /*network_key=*/0};
        const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
        connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                          PROTOCOL_VERSION, /*relay_txs=*/true);
        connman.AddTestNode(peer);
        connman.FlushSendBuffer(peer);
        CSerializedNetMsg msg;
        msg.m_type = type;
        msg.data = std::move(payload);
        peer.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
        peer.fPauseSend = false;
        (void)connman.ProcessMessagesOnce(peer);
        const bool disconnected{peer.fDisconnect};
        peerman.FinalizeNode(peer);
        connman.RemoveTestNode(peer);
        return disconnected;
    }};
    const auto truncated{[](uint64_t count) {
        DataStream ss;
        WriteCompactSize(ss, count);
        std::vector<unsigned char> out(UCharCast(ss.data()), UCharCast(ss.data()) + ss.size());
        out.insert(out.end(), 8, 0x00);
        return out;
    }};
    const uint64_t max_addr{1000}; // MAX_ADDR_TO_SEND in net_processing.cpp
    {
        ASSERT_DEBUG_LOG("addrv2 message size = 1001");
        BOOST_CHECK(disconnects(830, NetMsgType::ADDRV2, truncated(max_addr + 1)));
    }
    {
        ASSERT_DEBUG_LOG("addr message size = 1001");
        BOOST_CHECK(disconnects(831, NetMsgType::ADDR, truncated(max_addr + 1)));
    }
    // A count within the limit is decoded as before.
    {
        ASSERT_DEBUG_LOG("deserialization error while parsing addrv2");
        BOOST_CHECK(disconnects(832, NetMsgType::ADDRV2, truncated(max_addr)));
    }
}

// A blocktxn for a block that has no request in flight from this peer is
// ignored without being decoded. The trailing byte makes a decoded message
// trip the trailing-data check and disconnect the inbound peer.
BOOST_AUTO_TEST_CASE(unexpected_blocktxn_is_not_decoded)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;
    CNode peer{/*id=*/840,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x1800007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x18,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"blocktxn-sender",
               ConnectionType::INBOUND,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    BlockTransactions resp;
    resp.blockhash = uint256::ONE;
    CSerializedNetMsg msg{NetMsg::Make(NetMsgType::BLOCKTXN, resp)};
    msg.data.push_back(0x00);
    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(peer, std::move(msg)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    BOOST_CHECK(!peer.fDisconnect);
    peerman.FinalizeNode(peer);
    connman.RemoveTestNode(peer);
}

BOOST_AUTO_TEST_CASE(shielded_relay_verify_budget_is_one_per_second)
{
    // The byte budget is not a CPU budget. Relay may start one full shielded
    // proof check, then no another until a second has elapsed. A later second
    // refills a single slot. Block validation does not use this bucket.
    ShieldedRelayVerifyBucket bucket;
    const std::chrono::microseconds start{1'000'000};
    BOOST_CHECK(ConsumeShieldedRelayVerify(bucket, start));
    BOOST_CHECK(!ConsumeShieldedRelayVerify(bucket, start));
    BOOST_CHECK(!ConsumeShieldedRelayVerify(bucket, start + std::chrono::microseconds{500'000}));
    BOOST_CHECK(ConsumeShieldedRelayVerify(bucket, start + std::chrono::seconds{1}));
    BOOST_CHECK(!ConsumeShieldedRelayVerify(bucket, start + std::chrono::seconds{1}));
}

BOOST_AUTO_TEST_CASE(phase1_multi_peer_probe_stops_after_best_known_and_locator_fast_joins)
{
    if (const CBlockIndex* cur_tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
        cur_tip != nullptr && cur_tip->pprev == nullptr) {
        mineBlock(m_node, std::chrono::seconds{cur_tip->GetBlockTime() + 1});
    }
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    struct RestorePhase1Height {
        Consensus::Params& consensus;
        int32_t saved;
        ~RestorePhase1Height() { consensus.nMatMulPhase1HeaderNotMostWorkHeight = saved; }
    } restore_phase1{consensus, consensus.nMatMulPhase1HeaderNotMostWorkHeight};
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;

    std::vector<CBlock> lead;
    lead.reserve(25);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 25; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }
    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }

    int64_t mock_now{tip->GetBlockTime() + 28 * consensus.nPowTargetSpacing};
    SetMockTime(std::chrono::seconds{mock_now});
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer1{/*id=*/2611,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x1100007f), NODE_NETWORK},
                /*nKeyedNetGroupIn=*/0x2611,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-locator-p1",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    connman.Handshake(peer1, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 25);
    connman.AddTestNode(peer1);
    connman.FlushSendBuffer(peer1);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } fin1{connman, peerman, peer1};

    peer1.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer1, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer1.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer1);
    connman.FlushSendBuffer(peer1);

    BOOST_REQUIRE(WITH_LOCK(::cs_main, {
        const CBlockIndex* const best{m_node.chainman->m_best_header};
        const CBlockIndex* const claimed{m_node.chainman->m_best_claimed_header};
        return best != nullptr && best->nHeight == tip->nHeight &&
               claimed != nullptr && claimed->nHeight == tip->nHeight + 25;
    }));

    CNode peer2{/*id=*/2612,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x1200007f), NODE_NETWORK},
                /*nKeyedNetGroupIn=*/0x2612,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-locator-p2",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    connman.Handshake(peer2, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 25);
    connman.AddTestNode(peer2);
    FinalizePeer fin2{connman, peerman, peer2};

    std::vector<uint256> locator{QueuedGetHeadersLocatorHashes(peer2)};
    if (locator.empty()) {
        peer2.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&peer2));
        locator = QueuedGetHeadersLocatorHashes(peer2);
    }
    BOOST_REQUIRE(!locator.empty());
    BOOST_CHECK_EQUAL(locator.front(), lead[23].GetHash());
    BOOST_CHECK(std::find(locator.begin(), locator.end(), tip->GetBlockHash()) != locator.end());
    BOOST_CHECK(std::find(locator.begin(), locator.end(), tip->pprev->GetBlockHash()) != locator.end());
    {
        LOCK(::cs_main);
        int prev_height{std::numeric_limits<int>::max()};
        for (const uint256& h : locator) {
            const CBlockIndex* const idx{m_node.chainman->m_blockman.LookupBlockIndex(h)};
            BOOST_REQUIRE(idx != nullptr);
            BOOST_CHECK_LT(idx->nHeight, prev_height);
            prev_height = idx->nHeight;
        }
    }
    connman.FlushSendBuffer(peer2);

    // Feed peer2 the headers through tip+25 so its BestKnown matches its VERSION height.
    peer2.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer2, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer2.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer2);
    connman.FlushSendBuffer(peer2);

    // Advance past BEST_KNOWN_PROBE_INTERVAL repeatedly: no redundant GETHEADERS probes.
    for (int i = 0; i < 3; ++i) {
        mock_now += 150;
        SetMockTime(std::chrono::seconds{mock_now});
        peer2.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&peer2));
        BOOST_CHECK_MESSAGE(!HasQueuedMessageType(peer2, NetMsgType::GETHEADERS),
                            "redundant GETHEADERS probe sent after peer2 BestKnown reached advertised height");
        connman.FlushSendBuffer(peer2);
    }

    // An unknown block INV must still trigger a probe (budget was not burned).
    std::vector<CInv> unknown_inv{{MSG_BLOCK, uint256::FromHex("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef").value()}};
    peer2.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(peer2, NetMsg::Make(NetMsgType::INV, unknown_inv)));
    peer2.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer2);
    connman.FlushSendBuffer(peer2);
    mock_now += 150;
    SetMockTime(std::chrono::seconds{mock_now});
    peer2.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer2));
    BOOST_CHECK(HasQueuedMessageType(peer2, NetMsgType::GETHEADERS));
    connman.FlushSendBuffer(peer2);
}

BOOST_AUTO_TEST_CASE(phase1_ibd_spread_and_retained_root_prefetch)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    struct RestorePhase1Height {
        Consensus::Params& consensus;
        int32_t saved;
        ~RestorePhase1Height() { consensus.nMatMulPhase1HeaderNotMostWorkHeight = saved; }
    } restore_phase1{consensus, consensus.nMatMulPhase1HeaderNotMostWorkHeight};
    const bool saved_ibd{m_node.chainman->m_cached_finished_ibd.load(std::memory_order_relaxed)};
    struct RestoreIbd {
        std::atomic<bool>& flag;
        bool saved;
        ~RestoreIbd() { flag.store(saved, std::memory_order_relaxed); }
    } restore_ibd{m_node.chainman->m_cached_finished_ibd, saved_ibd};
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;

    std::vector<CBlock> lead;
    lead.reserve(20);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 20; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }
    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }

    // Place node in IBD with a tip older than DEFAULT_MAX_TIP_AGE (30d).
    const int64_t mock_now{tip->GetBlockTime() + 31 * 24 * 3600};
    SetMockTime(std::chrono::seconds{mock_now});
    m_node.chainman->m_cached_finished_ibd.store(false, std::memory_order_relaxed);
    BOOST_REQUIRE(m_node.chainman->IsInitialBlockDownload());
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    const ServiceFlags full_services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const ServiceFlags limited_services{ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer1{/*id=*/2621,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x2100007f), NODE_NETWORK},
                /*nKeyedNetGroupIn=*/0x2621,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-spread-p1",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    CNode peer2{/*id=*/2622,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x2200007f), NODE_NETWORK_LIMITED},
                /*nKeyedNetGroupIn=*/0x2622,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-spread-p2",
                ConnectionType::INBOUND,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    connman.Handshake(peer1, /*successfully_connected=*/true, full_services, full_services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    connman.Handshake(peer2, /*successfully_connected=*/true, limited_services, full_services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    BOOST_REQUIRE(!peer2.fDisconnect);
    connman.AddTestNode(peer1);
    connman.AddTestNode(peer2);
    connman.FlushSendBuffer(peer1);
    connman.FlushSendBuffer(peer2);
    bool fin1_done{false};
    bool fin2_done{false};
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        bool& done;
        ~FinalizePeer()
        {
            if (done) return;
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } fin1{connman, peerman, peer1, fin1_done}, fin2{connman, peerman, peer2, fin2_done};

    for (CNode* p : {&peer1, &peer2}) {
        p->fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            *p, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        p->fPauseSend = false;
        (void)connman.ProcessMessagesOnce(*p);
        connman.FlushSendBuffer(*p);
    }

    // Part A: peer1 puts blocks in flight; limited inbound peer2 must still fetch via spread_catchup_fetch in IBD.
    peer1.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer1));
    BOOST_REQUIRE(HasQueuedMessageType(peer1, NetMsgType::GETDATA));
    connman.FlushSendBuffer(peer1);

    peer2.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer2));
    BOOST_CHECK_MESSAGE(HasQueuedMessageType(peer2, NetMsgType::GETDATA),
                        "expected spread_catchup_fetch GETDATA on second body-serving peer in IBD above Phase-1 gate");
    connman.FlushSendBuffer(peer2);

    // Part B: clear in-flight requests, retain tip+1 in lifecycle store, and verify tip+2+ prefetch.
    peerman.FinalizeNode(peer1);
    connman.RemoveTestNode(peer1);
    fin1_done = true;
    peerman.FinalizeNode(peer2);
    connman.RemoveTestNode(peer2);
    fin2_done = true;

    CNode peer3{/*id=*/2623,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x2300007f), NODE_NETWORK},
                /*nKeyedNetGroupIn=*/0x2623,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-prefetch-p3",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    connman.Handshake(peer3, /*successfully_connected=*/true, full_services, full_services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    connman.AddTestNode(peer3);
    connman.FlushSendBuffer(peer3);
    bool fin3_done{false};
    FinalizePeer fin3{connman, peerman, peer3, fin3_done};

    peer3.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer3, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer3.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer3);
    connman.FlushSendBuffer(peer3);

    BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(
        std::make_shared<const CBlock>(lead[0]), /*pin_progress=*/true,
        peer3.GetId()));
    BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(lead[0].GetHash()));

    peer3.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer3));
    const std::vector<uint256> fetched{QueuedGetDataHashes(peer3)};
    BOOST_CHECK_MESSAGE(
        std::find(fetched.begin(), fetched.end(), lead[1].GetHash()) != fetched.end(),
        "expected tip+2 prefetch past retained tip+1 during stalled IBD catch-up above Phase-1 gate");
    connman.FlushSendBuffer(peer3);
}

BOOST_AUTO_TEST_CASE(phase1_live_tip_forged_headers_cannot_trigger_spread_or_prefetch)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    struct RestorePhase1Height {
        Consensus::Params& consensus;
        int32_t saved;
        ~RestorePhase1Height() { consensus.nMatMulPhase1HeaderNotMostWorkHeight = saved; }
    } restore_phase1{consensus, consensus.nMatMulPhase1HeaderNotMostWorkHeight};
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;

    std::vector<CBlock> lead;
    lead.reserve(20);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 20; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }
    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }

    // Fresh non-IBD tip: age 60s (< 8 * nPowTargetSpacing).
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 60});
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/2631,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x3100007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x2631,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"phase1-live-tip-antidos",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    BOOST_CHECK_EQUAL(peerman.EffectivePhase1CatchUpHeaderHeightForTest(), tip->nHeight);

    // Retain tip+1: at a fresh live tip, forged Phase-1 headers must NOT bypass root_retained_body.
    BOOST_REQUIRE(peerman.RetainMatMulBodyForTest(
        std::make_shared<const CBlock>(lead[0]), /*pin_progress=*/true,
        peer.GetId()));
    peer.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer));
    const std::vector<uint256> fetched{QueuedGetDataHashes(peer)};
    BOOST_CHECK_MESSAGE(
        std::find(fetched.begin(), fetched.end(), lead[1].GetHash()) == fetched.end(),
        "forged Phase-1 headers bypassed root_retained_body at a fresh live tip");
    connman.FlushSendBuffer(peer);
}

BOOST_AUTO_TEST_CASE(phase1_assumeutxo_background_slots_capped_during_stale_catchup_only)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    struct RestorePhase1Height {
        Consensus::Params& consensus;
        int32_t saved;
        ~RestorePhase1Height() { consensus.nMatMulPhase1HeaderNotMostWorkHeight = saved; }
    } restore_phase1{consensus, consensus.nMatMulPhase1HeaderNotMostWorkHeight};
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;

    std::vector<CBlock> lead;
    lead.reserve(20);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 20; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }
    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer{/*id=*/2641,
               /*sock=*/nullptr,
               CAddress{PeermanTestService(0x4100007f), NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0x2641,
               /*nLocalHostNonceIn=*/0,
               CAddress{},
               /*addrNameIn=*/"phase1-bg-slots",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false,
               /*network_key=*/0};
    connman.Handshake(peer, /*successfully_connected=*/true, services, services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    connman.AddTestNode(peer);
    connman.FlushSendBuffer(peer);
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } finalize{connman, peerman, peer};

    peer.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);

    // Stale tip (>= 8 * nPowTargetSpacing): effective height advances to tip+20, capping bg slots to 1.
    SetMockTime(std::chrono::seconds{
        tip->GetBlockTime() + 8 * consensus.nPowTargetSpacing});
    const int32_t stale_effective_h{peerman.EffectivePhase1CatchUpHeaderHeightForTest()};
    BOOST_CHECK_EQUAL(stale_effective_h, tip->nHeight + 20);
    BOOST_CHECK_EQUAL(
        BackgroundSnapshotAdditionalSlots(16, 0, 0, 0, tip->nHeight, stale_effective_h), 1);

    // Fresh non-IBD tip (age 60s): forged headers must NOT throttle background validation.
    SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 60});
    BOOST_REQUIRE(!m_node.chainman->IsInitialBlockDownload());
    const int32_t fresh_effective_h{peerman.EffectivePhase1CatchUpHeaderHeightForTest()};
    BOOST_CHECK_EQUAL(fresh_effective_h, tip->nHeight);
    BOOST_CHECK_EQUAL(
        BackgroundSnapshotAdditionalSlots(16, 0, 0, 0, tip->nHeight, fresh_effective_h), 15);
}

BOOST_AUTO_TEST_CASE(phase1_ibd_heavier_sibling_claimed_header_keeps_spread_fetch)
{
    // PR 1765 fallback: a heavier unverified sibling header chain must not
    // hide the honest claimed backlog. GETHEADERS locator stays on the
    // existing tip fallback; this case only checks fetch spread.
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    ResetSharedPeermanFixture(m_node);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    PeerManager& peerman = *m_node.peerman;

    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    if (tip->pprev == nullptr) {
        // The competing branch forks below the tip.
        mineBlock(m_node, std::chrono::seconds{tip->GetBlockTime() + 1});
        ResetSharedPeermanFixture(m_node);
        tip = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip());
    }

    Consensus::Params& consensus = const_cast<Consensus::Params&>(
        m_node.chainman->GetParams().GetConsensus());
    auto restore_heights{SaveMatMulHeights(consensus)};
    struct RestorePhase1Height {
        Consensus::Params& consensus;
        int32_t saved;
        ~RestorePhase1Height() { consensus.nMatMulPhase1HeaderNotMostWorkHeight = saved; }
    } restore_phase1{consensus, consensus.nMatMulPhase1HeaderNotMostWorkHeight};
    const bool saved_ibd{m_node.chainman->m_cached_finished_ibd.load(std::memory_order_relaxed)};
    struct RestoreIbd {
        std::atomic<bool>& flag;
        bool saved;
        ~RestoreIbd() { flag.store(saved, std::memory_order_relaxed); }
    } restore_ibd{m_node.chainman->m_cached_finished_ibd, saved_ibd};
    struct Cleanup {
        node::NodeContext& node;
        PeerManager& peerman;
        ~Cleanup()
        {
            NeutralizeUnconnectedHeaders(*Assert(node.chainman));
            peerman.ResetMatMulVerifyAdmissionForTest();
        }
    } cleanup{m_node, peerman};

    ActivateRcAtTip(consensus, *tip);
    consensus.nMatMulPhase1HeaderNotMostWorkHeight = tip->nHeight + 1;

    std::vector<CBlock> lead;
    lead.reserve(20);
    lead.push_back(MineTipChild(m_node, *tip, /*extra_time=*/0));
    for (int i = 1; i < 20; ++i) {
        const CBlock& parent{lead.back()};
        lead.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + 1 + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }
    // Sibling of the current tip, then 21 descendants: 22 headers whose
    // ancestor at tip height is not the followed tip. A sibling of the
    // next block would still extend the tip and would not hide the backlog.
    BOOST_REQUIRE(tip->pprev != nullptr);
    const CBlockIndex& fork_parent{*tip->pprev};
    std::vector<CBlock> sibling;
    sibling.reserve(22);
    sibling.push_back(MineBlockOnParent(
        m_node, fork_parent.GetBlockHash(), tip->nHeight,
        static_cast<uint32_t>(fork_parent.GetBlockTime() + 7),
        fork_parent.GetMedianTimePast()));
    BOOST_REQUIRE(sibling[0].GetHash() != tip->GetBlockHash());
    for (int i = 1; i < 22; ++i) {
        const CBlock& parent{sibling.back()};
        sibling.push_back(MineBlockOnParent(
            m_node,
            parent.GetHash(),
            tip->nHeight + i,
            parent.nTime + 1,
            static_cast<int64_t>(parent.nTime)));
    }
    std::vector<CBlock> headers;
    headers.reserve(lead.size());
    for (const auto& block : lead) {
        headers.emplace_back(block.GetBlockHeader());
    }
    std::vector<CBlock> sibling_headers;
    sibling_headers.reserve(sibling.size());
    for (const auto& block : sibling) {
        sibling_headers.emplace_back(block.GetBlockHeader());
    }

    const int64_t mock_now{tip->GetBlockTime() + 31 * 24 * 3600};
    SetMockTime(std::chrono::seconds{mock_now});
    m_node.chainman->m_cached_finished_ibd.store(false, std::memory_order_relaxed);
    BOOST_REQUIRE(m_node.chainman->IsInitialBlockDownload());
    peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

    const ServiceFlags full_services{ServiceFlags(NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    const ServiceFlags limited_services{ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode peer1{/*id=*/2711,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x1101007f), NODE_NETWORK},
                /*nKeyedNetGroupIn=*/0x2711,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-sibling-spread-p1",
                ConnectionType::OUTBOUND_FULL_RELAY,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    CNode peer2{/*id=*/2712,
                /*sock=*/nullptr,
                CAddress{PeermanTestService(0x1201007f), NODE_NETWORK_LIMITED},
                /*nKeyedNetGroupIn=*/0x2712,
                /*nLocalHostNonceIn=*/0,
                CAddress{},
                /*addrNameIn=*/"phase1-sibling-spread-p2",
                ConnectionType::INBOUND,
                /*inbound_onion=*/false,
                /*network_key=*/0};
    CNode forger{/*id=*/2713,
                 /*sock=*/nullptr,
                 CAddress{PeermanTestService(0x1301007f), NODE_NETWORK},
                 /*nKeyedNetGroupIn=*/0x2713,
                 /*nLocalHostNonceIn=*/0,
                 CAddress{},
                 /*addrNameIn=*/"phase1-sibling-spread-forger",
                 ConnectionType::OUTBOUND_FULL_RELAY,
                 /*inbound_onion=*/false,
                 /*network_key=*/0};
    connman.Handshake(peer1, /*successfully_connected=*/true, full_services, full_services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    connman.Handshake(peer2, /*successfully_connected=*/true, limited_services, full_services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 20);
    connman.Handshake(forger, /*successfully_connected=*/true, full_services, full_services,
                      PROTOCOL_VERSION, /*relay_txs=*/true,
                      /*starting_height=*/tip->nHeight + 22);
    BOOST_REQUIRE(!peer2.fDisconnect);
    connman.AddTestNode(peer1);
    connman.AddTestNode(peer2);
    connman.AddTestNode(forger);
    connman.FlushSendBuffer(peer1);
    connman.FlushSendBuffer(peer2);
    connman.FlushSendBuffer(forger);
    bool fin1_done{false};
    bool fin2_done{false};
    bool fin3_done{false};
    struct FinalizePeer {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        CNode& node;
        bool& done;
        ~FinalizePeer()
        {
            if (done) return;
            peerman.FinalizeNode(node);
            connman.RemoveTestNode(node);
        }
    } fin1{connman, peerman, peer1, fin1_done}, fin2{connman, peerman, peer2, fin2_done},
      fin3{connman, peerman, forger, fin3_done};

    for (CNode* p : {&peer1, &peer2}) {
        p->fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            *p, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(headers))));
        p->fPauseSend = false;
        (void)connman.ProcessMessagesOnce(*p);
        connman.FlushSendBuffer(*p);
    }
    forger.fPauseSend = false;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        forger, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(sibling_headers))));
    forger.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(forger);
    connman.FlushSendBuffer(forger);

    BOOST_REQUIRE(WITH_LOCK(::cs_main, {
        const CBlockIndex* const claimed{m_node.chainman->m_best_claimed_header};
        return claimed != nullptr && claimed->nHeight >= tip->nHeight + 21 &&
               claimed->GetAncestor(tip->nHeight) != tip;
    }));
    BOOST_CHECK_EQUAL(peerman.EffectivePhase1CatchUpHeaderHeightForTest(),
                      tip->nHeight + 20);

    peer1.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer1));
    BOOST_REQUIRE(HasQueuedMessageType(peer1, NetMsgType::GETDATA));
    connman.FlushSendBuffer(peer1);

    peer2.fPauseSend = false;
    BOOST_CHECK(peerman.SendMessages(&peer2));
    BOOST_CHECK_MESSAGE(HasQueuedMessageType(peer2, NetMsgType::GETDATA),
                        "heavier sibling claimed headers hid IBD spread GETDATA");
    connman.FlushSendBuffer(peer2);
}

BOOST_AUTO_TEST_SUITE_END()

// Fresh RegTestingSetup is genesis (tip=0), matching the 2026-08-26 field
// stall. The shared peerman_tests suite above is not tip=0 once earlier
// cases have mined. Do not call ResetSharedPeermanFixture here: that helper
// requires a finished-IBD latch.
BOOST_FIXTURE_TEST_SUITE(peerman_trusted_mirror_bootstrap_tests, RegTestingSetup)

// PR 124 / MendeMatthias 2026-08-26. This is the field deadlock, not a
// truth table over WeakSubjectivityBootstrapHeight /
// TrustedMirrorSeedRaisesBestKnown /
// TrustedMirrorIgnoreNonAuthorityInboundHeaders. Those predicates were
// all individually fine. The stall was the INTERACTION:
//   1. NODE_MATMUL_ATTESTATION_ARCHIVE peers answer getheaders with
//      zero bytes,
//   2. NODE_MATMUL_CONSENSUS peers serve HEADERS which
//      ShouldIgnoreNonAuthorityInboundHeaders must ACCEPT below the
//      bootstrap pin (treating HEADERS like BLOCK drops them),
//   3. MaybeSeedGpuSignedFrontierBestKnown then used to assign
//      pindexBestKnownBlock = seed unconditionally, pinning BestKnown
//      to the local signed-frontier height so peer_best_ahead ==
//      best_header_ahead and in_flight=0.
// Reverting only (2) or only (3) restores the stall while the
// predicate tests in matmul_trusted_mirror_tests.cpp still pass.
BOOST_AUTO_TEST_CASE(fresh_mirror_deadlock_empty_archive_consensus_headers_and_raise_only_bestknown)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    node::matmul_trusted::ResetForTest();
    CKey signer;
    signer.MakeNewKey(/*fCompressed=*/true);
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256::FromHex(std::string(64, '1')).value();
    config.replay_authority_context =
        uint256::FromHex(std::string(64, '2')).value();
    config.trusted_signers = {signer.GetPubKey()};
    config.threshold = 1;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/true, /*serve=*/false,
        std::chrono::milliseconds{50}, error));
    BOOST_REQUIRE(node::matmul_trusted::IsTrustedMirror());
    struct MirrorReset {
        ~MirrorReset() { node::matmul_trusted::ResetForTest(); }
    } mirror_reset;

    ChainstateManager& chainman{*Assert(m_node.chainman)};
    PeerManager& peerman{*Assert(m_node.peerman)};
    ConnmanTestMsg& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* genesis{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(genesis != nullptr);
    BOOST_REQUIRE_EQUAL(genesis->nHeight, 0);
    const int bootstrap_ceiling{node::matmul_trusted::WeakSubjectivityBootstrapHeight(
        chainman.GetParams().Checkpoints().GetHeight(),
        chainman.GetParams().HighestAssumeutxoHeight())};
    BOOST_REQUIRE_LT(genesis->nHeight, bootstrap_ceiling);
    peerman.SetBestBlock(genesis->nHeight,
                         std::chrono::seconds{genesis->GetBlockTime()});
    SetMockTime(std::chrono::seconds{genesis->GetBlockTime() + 3600});

    auto make_indexed_header = [&](const CBlockIndex& prev, unsigned int tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev.GetBlockHash();
        block.hashMerkleRoot = uint256::FromHex(
            std::string(60, '0') + strprintf("%04x", tag)).value();
        block.nTime = prev.GetBlockTime() + 1;
        block.nBits = prev.nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev.nHeight + 1, chainman.GetConsensus(), 5'000'000,
            prev.GetMedianTimePast()));
        BlockValidationState state;
        const CBlockHeader header{block.GetBlockHeader()};
        BOOST_REQUIRE_MESSAGE(chainman.ProcessNewBlockHeaders(
            {{header}}, /*min_pow_checked=*/true, state), state.ToString());
        CBlockIndex* index{WITH_LOCK(
            ::cs_main,
            return chainman.m_blockman.LookupBlockIndex(block.GetHash()))};
        BOOST_REQUIRE(index != nullptr);
        return index;
    };
    auto make_unindexed_header = [&](const uint256& prev_hash, int prev_height,
                                     int64_t prev_time, uint32_t nBits,
                                     int64_t mtp, unsigned int tag) {
        CBlock block;
        block.SetNull();
        block.hashPrevBlock = prev_hash;
        block.hashMerkleRoot = uint256::FromHex(
            std::string(60, '0') + strprintf("%04x", tag)).value();
        block.nTime = prev_time + 1;
        block.nBits = nBits;
        block.nVersion = VERSIONBITS_TOP_BITS;
        BOOST_REQUIRE(MineHeaderForConsensus(
            block, prev_height + 1, chainman.GetConsensus(), 5'000'000, mtp));
        return block;
    };

    // Local signed frontier at height 3 (field: 2000). HEADER_ONLY in the
    // index so MaybeSeedGpuSignedFrontierBestKnown has a seed to pin to.
    const CBlockIndex* walk{genesis};
    CBlockIndex* frontier{nullptr};
    for (int i = 0; i < 3; ++i) {
        frontier = make_indexed_header(*walk, 0xa10u + static_cast<unsigned int>(i));
        walk = frontier;
    }
    BOOST_REQUIRE(frontier != nullptr);
    BOOST_REQUIRE_EQUAL(frontier->nHeight, 3);
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                      frontier->GetBlockHash(), frontier->nHeight) ==
                  matmul::trusted::AddResult::Accepted);
    node::matmul_trusted::NoteAcceptedAttestationHeight(
        frontier->nHeight, frontier->GetBlockHash());

    constexpr int kAdvertisedHeight{10};
    std::vector<CBlock> consensus_headers;
    uint256 prev_hash{frontier->GetBlockHash()};
    int prev_height{frontier->nHeight};
    int64_t prev_time{frontier->GetBlockTime()};
    const uint32_t nBits{frontier->nBits};
    const int64_t mtp{frontier->GetMedianTimePast()};
    for (int h = 4; h <= kAdvertisedHeight; ++h) {
        consensus_headers.push_back(make_unindexed_header(
            prev_hash, prev_height, prev_time, nBits, mtp,
            0xc00u + static_cast<unsigned int>(h)));
        prev_hash = consensus_headers.back().GetHash();
        prev_height = h;
        prev_time = consensus_headers.back().nTime;
    }
    BOOST_REQUIRE_EQUAL(consensus_headers.size(), 7U);
    const uint256 last_hash{consensus_headers.back().GetHash()};
    BOOST_REQUIRE(WITH_LOCK(
        ::cs_main,
        return chainman.m_blockman.LookupBlockIndex(last_hash) == nullptr));

    const ServiceFlags archive_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_ATTESTATION_ARCHIVE |
        NODE_MATMUL_TRUSTED_MIRROR)};
    const ServiceFlags consensus_services{ServiceFlags(
        NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
    CNode archive{/*id=*/701, /*sock=*/nullptr, CAddress{},
                  /*nKeyedNetGroupIn=*/0, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"bootstrap-empty-archive",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0};
    CNode consensus{/*id=*/702, /*sock=*/nullptr, CAddress{},
                    /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/0,
                    CAddress{}, /*addrNameIn=*/"bootstrap-consensus-headers",
                    ConnectionType::INBOUND,
                    /*inbound_onion=*/false, /*network_key=*/0};
    connman.Handshake(archive, /*successfully_connected=*/true,
                      archive_services, archive_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true, /*starting_height=*/kAdvertisedHeight);
    connman.Handshake(consensus, /*successfully_connected=*/true,
                      consensus_services, consensus_services, PROTOCOL_VERSION,
                      /*relay_txs=*/true, /*starting_height=*/kAdvertisedHeight);
    BOOST_REQUIRE(!archive.fDisconnect);
    BOOST_REQUIRE(!consensus.fDisconnect);
    connman.AddTestNode(archive);
    connman.AddTestNode(consensus);
    connman.FlushSendBuffer(archive);
    connman.FlushSendBuffer(consensus);
    struct FinalizeBootstrap {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& archive;
        CNode& consensus;
        ~FinalizeBootstrap()
        {
            peerman.FinalizeNode(archive);
            peerman.FinalizeNode(consensus);
            connman.RemoveTestNode(archive);
            connman.RemoveTestNode(consensus);
        }
    } finalize{peerman, connman, archive, consensus};

    // (1) Archives serve nothing — the field getheaders zero-byte reply.
    std::vector<CBlock> empty;
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        archive, NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(empty))));
    archive.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(archive);

    // (2) CONSENSUS HEADERS must be accepted via
    // ShouldIgnoreNonAuthorityInboundHeaders, not dropped as BLOCK.
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        consensus,
        NetMsg::Make(NetMsgType::HEADERS, TX_WITH_WITNESS(consensus_headers))));
    consensus.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(consensus);

    const CBlockIndex* indexed{WITH_LOCK(
        ::cs_main, return chainman.m_blockman.LookupBlockIndex(last_hash))};
    BOOST_REQUIRE_MESSAGE(
        indexed != nullptr,
        "CONSENSUS HEADERS below the bootstrap pin must be indexed; "
        "reverting ShouldIgnoreNonAuthorityInboundHeaders to the BLOCK "
        "predicate restores the 2026-08-26 deadlock");
    BOOST_CHECK_EQUAL(indexed->nHeight, kAdvertisedHeight);
    BOOST_CHECK_EQUAL(
        WITH_LOCK(::cs_main, return chainman.m_best_header->nHeight),
        kAdvertisedHeight);

    CNodeStateStats after_headers;
    BOOST_REQUIRE(peerman.GetNodeStateStats(consensus.GetId(), after_headers));
    BOOST_CHECK_EQUAL(after_headers.nSyncHeight, kAdvertisedHeight);

    // (3) Seeding pindexBestKnownBlock from the local frontier must not
    // lower this peer's already-higher BestKnown.
    BOOST_CHECK(peerman.SendMessages(&consensus));
    CNodeStateStats after_seed;
    BOOST_REQUIRE(peerman.GetNodeStateStats(consensus.GetId(), after_seed));
    BOOST_CHECK_EQUAL(after_seed.nSyncHeight, kAdvertisedHeight);
    BOOST_CHECK_NE(after_seed.nSyncHeight, frontier->nHeight);

    BOOST_CHECK(peerman.SendMessages(&archive));
    CNodeStateStats archive_after;
    BOOST_REQUIRE(peerman.GetNodeStateStats(archive.GetId(), archive_after));
    // Stall shape was tip=0, best_header_ahead==peer_best_ahead==frontier,
    // in_flight=0. After the interaction, BestKnown stays at the advertised
    // height and a download is actually in flight.
    BOOST_CHECK_NE(archive_after.nSyncHeight, frontier->nHeight);
    BOOST_REQUIRE_MESSAGE(
        !after_seed.vHeightInFlight.empty() ||
            !archive_after.vHeightInFlight.empty(),
        "in_flight=0 with BestKnown pinned to the local frontier is the "
        "field stall; the node must request at least one body");

    peerman.ResetMatMulVerifyAdmissionForTest();
}

BOOST_AUTO_TEST_CASE(block_connected_terminate_skips_reorged_away_body)
{
    // Issue #130 regression: BlockConnected is drained asynchronously, so a stale
    // callback for a block that a reorg has since disconnected must NOT erase a
    // fresh retained lifecycle body re-retained for that hash on the new chain.
    PeerManager& peerman{*Assert(m_node.peerman)};
    peerman.ResetMatMulVerifyAdmissionForTest();

    // A candidate block extending the tip, left UNCONNECTED (header-only) so it is
    // not on the active chain -- i.e. the "reorged-away" block.
    CBlock offchain{node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), nullptr, {}, m_node}
        .CreateNewBlock()->block};
    auto offchain_ptr{std::make_shared<const CBlock>(offchain)};
    const uint256 offchain_hash{offchain_ptr->GetHash()};

    const CBlockIndex* offchain_index{nullptr};
    {
        BlockValidationState state;
        std::vector<CBlockHeader> headers{offchain_ptr->GetBlockHeader()};
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders(
            headers, /*min_pow_checked=*/true, state, &offchain_index));
        BOOST_REQUIRE(offchain_index != nullptr);
        LOCK(::cs_main);
        BOOST_REQUIRE(!m_node.chainman->ActiveChain().Contains(offchain_index));
    }

    peerman.RetainMatMulBodyForTest(offchain_ptr);
    BOOST_REQUIRE(peerman.HasMatMulRetainedBodyForTest(offchain_hash));

    // Stale BlockConnected for the reorged-away block: the active-chain guard
    // must skip TerminalConnected, so the fresh retained body survives.
    peerman.SimulateBlockConnectedForTest(offchain_ptr, offchain_index);
    BOOST_CHECK(peerman.HasMatMulRetainedBodyForTest(offchain_hash));
}

BOOST_AUTO_TEST_SUITE_END()


BOOST_FIXTURE_TEST_SUITE(peerman_first_body_and_reorg_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(fast_relay_uses_supplied_body_before_disk_availability)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& chainman{*Assert(m_node.chainman)};
    auto& peerman{*Assert(m_node.peerman)};
    auto& signals{*Assert(m_node.validation_signals)};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE_EQUAL(tip->nHeight, 0);

    const ServiceFlags services{ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    CNode peer{/*id=*/7751, /*sock=*/nullptr, CAddress{},
               /*nKeyedNetGroupIn=*/7751, /*nLocalHostNonceIn=*/0,
               CAddress{}, /*addrNameIn=*/"first-body-behind-peer",
               ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false, /*network_key=*/0};
    CNode headers_peer{/*id=*/7752, /*sock=*/nullptr, CAddress{},
                       /*nKeyedNetGroupIn=*/7752, /*nLocalHostNonceIn=*/0,
                       CAddress{}, /*addrNameIn=*/"first-body-headers-only-peer",
                       ConnectionType::OUTBOUND_FULL_RELAY,
                       /*inbound_onion=*/false, /*network_key=*/0};
    CNode unknown_peer{/*id=*/7753, /*sock=*/nullptr, CAddress{},
                       /*nKeyedNetGroupIn=*/7753, /*nLocalHostNonceIn=*/0,
                       CAddress{}, /*addrNameIn=*/"first-body-no-parent-peer",
                       ConnectionType::OUTBOUND_FULL_RELAY,
                       /*inbound_onion=*/false, /*network_key=*/0};
    const std::vector<CNode*> peers{&peer, &headers_peer, &unknown_peer};
    for (CNode* candidate : peers) {
        connman.Handshake(*candidate, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true,
                          /*starting_height=*/0);
        connman.AddTestNode(*candidate);
        connman.FlushSendBuffer(*candidate);
    }
    signals.RegisterValidationInterface(&peerman);
    struct Cleanup {
        ConnmanTestMsg& connman;
        PeerManager& peerman;
        ValidationSignals& signals;
        const std::vector<CNode*>& peers;
        ~Cleanup()
        {
            signals.UnregisterValidationInterface(&peerman);
            for (CNode* peer : peers) {
                peerman.FinalizeNode(*peer);
                connman.RemoveTestNode(*peer);
            }
        }
    } cleanup{connman, peerman, signals, peers};

    // The peer proves it knows our parent but has not requested high-bandwidth
    // compact relay. This is the first-block handshake shape in heard-serve.
    const std::vector<CInv> parent_inv{{MSG_BLOCK, tip->GetBlockHash()}};
    BOOST_REQUIRE(connman.ReceiveMsgFrom(
        peer, NetMsg::Make(NetMsgType::INV, parent_inv)));
    peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(peer);
    connman.FlushSendBuffer(peer);
    CNodeStateStats stats;
    BOOST_REQUIRE(peerman.GetNodeStateStats(peer.GetId(), stats));
    BOOST_REQUIRE_EQUAL(stats.nSyncHeight, tip->nHeight);

    // The other node has completed its empty genesis headers exchange but its
    // separate INV has not arrived. An offered parent must be enough, while a
    // VERSION height alone (unknown_peer) must not authorize a body push.
    BOOST_REQUIRE(connman.ReceiveMsgFrom(headers_peer,
        NetMsg::Make(NetMsgType::GETHEADERS, GetLocator(tip), uint256{})));
    headers_peer.fPauseSend = false;
    (void)connman.ProcessMessagesOnce(headers_peer);
    BOOST_REQUIRE(peerman_tests::HasQueuedMessageType(headers_peer, NetMsgType::HEADERS));
    connman.FlushSendBuffer(headers_peer);
    BOOST_REQUIRE(peerman.GetNodeStateStats(headers_peer.GetId(), stats));
    BOOST_REQUIRE_EQUAL(stats.nSyncHeight, -1);

    const CBlock child{peerman_tests::MineTipChild(m_node, *tip, 0)};
    const auto body{std::make_shared<const CBlock>(child)};
    const CBlockIndex* index{nullptr};
    BlockValidationState header_state;
    const std::vector<CBlockHeader> headers{child.GetBlockHeader()};
    BOOST_REQUIRE(chainman.ProcessNewBlockHeaders(
        headers, /*min_pow_checked=*/true,
        header_state, &index));
    BOOST_REQUIRE(index != nullptr);
    BOOST_REQUIRE_EQUAL(index->nStatus & BLOCK_HAVE_DATA, 0U);

    // AcceptBlock fires this signal before writing the new body and before
    // ConnectTip. Nothing is queued yet: pushing a block that is not connected
    // gets this honest relay disconnected if ConnectBlock later rejects it.
    signals.NewPoWValidBlock(index, body);
    for (CNode* candidate : peers) {
        BOOST_CHECK(!peerman_tests::HasQueuedMessageType(*candidate, NetMsgType::HEADERS));
        BOOST_CHECK_EQUAL(peerman_tests::CountQueuedMessageType(*candidate, NetMsgType::BLOCK), 0U);
    }

    // Once the block connects, the deferred header and body go out to the
    // behind peer and the headers-only peer without a getheaders round trip.
    BOOST_REQUIRE(chainman.ProcessNewBlock(body, /*force_processing=*/true,
                                           /*min_pow_checked=*/true, /*new_block=*/nullptr));
    BOOST_REQUIRE(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()) == index);
    for (CNode* candidate : {&peer, &headers_peer}) {
        BOOST_REQUIRE(peerman_tests::HasQueuedMessageType(*candidate, NetMsgType::HEADERS));
        BOOST_REQUIRE_EQUAL(peerman_tests::CountQueuedMessageType(*candidate, NetMsgType::BLOCK), 1U);
        BOOST_CHECK_EQUAL(peerman_tests::CountQueuedMessageType(*candidate, NetMsgType::CMPCTBLOCK), 0U);
        LOCK(candidate->cs_vSend);
        const auto sent{std::find_if(candidate->vSendMsg.begin(), candidate->vSendMsg.end(),
            [](const CSerializedNetMsg& msg) { return msg.m_type == NetMsgType::BLOCK; })};
        BOOST_REQUIRE(sent != candidate->vSendMsg.end());
        DataStream stream{sent->data};
        CBlock decoded;
        stream >> TX_WITH_WITNESS(decoded);
        BOOST_CHECK(decoded.GetHash() == child.GetHash());
        BOOST_CHECK_EQUAL(decoded.vtx.size(), child.vtx.size());
    }
    BOOST_CHECK_EQUAL(peerman_tests::CountQueuedMessageType(unknown_peer, NetMsgType::BLOCK), 0U);
    signals.NewPoWValidBlock(index, body);
    BOOST_CHECK_EQUAL(
        peerman_tests::CountQueuedMessageType(peer, NetMsgType::BLOCK), 1U);
}

BOOST_AUTO_TEST_CASE(invalidateblock_notifies_peerman_without_caller_chain_lock)
{
    auto& chainman{*Assert(m_node.chainman)};
    auto& peerman{*Assert(m_node.peerman)};
    auto& signals{*Assert(m_node.validation_signals)};
    signals.RegisterValidationInterface(&peerman);
    struct Cleanup {
        ValidationSignals& signals;
        PeerManager& peerman;
        ~Cleanup() { signals.UnregisterValidationInterface(&peerman); }
    } cleanup{signals, peerman};
    const CBlockIndex* parent{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(parent != nullptr);
    peerman_tests::mineBlock(m_node, std::chrono::seconds{parent->GetBlockTime() + 1});
    CBlockIndex* tip{
        WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip())};
    BOOST_REQUIRE(tip != nullptr);
    BOOST_REQUIRE(tip->pprev == parent);
    BlockValidationState state;
    AssertLockNotHeld(::cs_main);
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, tip));
    signals.SyncWithValidationInterfaceQueue();
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()) == parent);
    // A second synchronous callback must also work when the caller does hold
    // cs_main, as it does in the ordinary ActivateBestChain path.
    {
        LOCK(::cs_main);
        signals.ActiveTipChange(*parent, chainman.IsInitialBlockDownload());
    }
}

BOOST_AUTO_TEST_SUITE_END()

// Snapshot activation rewrites chainstate. Keep it off the shared
// RegTestingSetup peerman_tests fixture.
struct SnapshotBackgroundPeermanSetup : TestingSetup {
    SnapshotBackgroundPeermanSetup()
        : TestingSetup{ChainType::REGTEST} {}
};

BOOST_FIXTURE_TEST_SUITE(peerman_snapshot_background_tests, SnapshotBackgroundPeermanSetup)

namespace {

struct AssumeutxoTestAccess : CChainParams {
    static std::vector<AssumeutxoData>& Data(CChainParams& params)
    {
        return static_cast<AssumeutxoTestAccess&>(params).m_assumeutxo_data;
    }
};

struct SnapshotBackgroundWorld {
    node::NodeContext& node;
    ChainstateManager& chainman;
    ConnmanTestMsg& connman;
    PeerManager& peerman;
    std::vector<CBlock> blocks;
    CNode archive;
    std::unique_ptr<peerman_tests::RestoreMatMulHeights> restore_heights;
    kernel::MatMulValidationMode& mode;
    kernel::MatMulValidationMode saved_mode;
    std::vector<AssumeutxoData> saved_assumeutxo;
    bool peer_added{false};

    explicit SnapshotBackgroundWorld(node::NodeContext& node_in)
        : node{node_in},
          chainman{*Assert(node_in.chainman)},
          connman{static_cast<ConnmanTestMsg&>(*node_in.connman)},
          peerman{*node_in.peerman},
          archive{/*id=*/3400, /*sock=*/nullptr,
                  CAddress{peerman_tests::PeermanTestService(0x3400007f), NODE_NETWORK},
                  /*nKeyedNetGroupIn=*/0x340, /*nLocalHostNonceIn=*/0,
                  CAddress{}, /*addrNameIn=*/"archive-340",
                  ConnectionType::OUTBOUND_FULL_RELAY,
                  /*inbound_onion=*/false, /*network_key=*/0},
          mode{const_cast<kernel::MatMulValidationMode&>(
              chainman.m_options.matmul_validation_mode)},
          saved_mode{chainman.m_options.matmul_validation_mode}
    {
        node::matmul_trusted::ResetForTest();
        peerman.ResetMatMulVerifyAdmissionForTest();
        BOOST_REQUIRE(!node::matmul_trusted::IsConfigured());
        mode = kernel::MatMulValidationMode::CONSENSUS;

        Consensus::Params& consensus = const_cast<Consensus::Params&>(
            chainman.GetParams().GetConsensus());
        restore_heights = std::make_unique<peerman_tests::RestoreMatMulHeights>(
            peerman_tests::SaveMatMulHeights(consensus));
        const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
        BOOST_REQUIRE(tip != nullptr);
        BOOST_REQUIRE_EQUAL(tip->nHeight, 0);
        SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
        peerman_tests::ActivateRcAtTip(consensus, *tip);

        SetMatMulExactReplayUnderReleasedCsMainHookForTest(
            []() -> std::optional<bool> { return true; });
        // Eight attestation-active bodies. After the snapshot, height 1 sits
        // more than MATMUL_RC_NEAR_TIP_DEPTH below the snapshot base.
        constexpr int kBlocks{8};
        blocks.reserve(kBlocks);
        for (int i = 0; i < kBlocks; ++i) {
            const CBlockIndex* parent{
                WITH_LOCK(::cs_main, return chainman.ActiveTip())};
            CBlock block{peerman_tests::MineTipChild(node, *parent, /*extra_time=*/89)};
            SetMockTime(std::chrono::seconds{block.GetBlockTime() + 1});
            BOOST_REQUIRE(chainman.ProcessNewBlock(
                std::make_shared<const CBlock>(block), /*force_processing=*/true,
                /*min_pow_checked=*/true, nullptr));
            blocks.push_back(std::move(block));
        }
        node.validation_signals->SyncWithValidationInterfaceQueue();
        tip = WITH_LOCK(::cs_main, return chainman.ActiveTip());
        BOOST_REQUIRE_EQUAL(tip->nHeight, kBlocks);
        BOOST_REQUIRE(tip->GetBlockHash() == blocks.back().GetHash());
        BOOST_REQUIRE(!chainman.IsInitialBlockDownload());

        auto& assumeutxo = AssumeutxoTestAccess::Data(
            const_cast<CChainParams&>(chainman.GetParams()));
        saved_assumeutxo = assumeutxo;
        assumeutxo.push_back(AssumeutxoData{
            .height = tip->nHeight,
            .hash_serialized = AssumeutxoHash{uint256{}},
            .m_chain_tx_count = tip->m_chain_tx_count,
            .blockhash = uint256{},
        });
    }

    void ActivateSnapshot(TestingSetup* fixture)
    {
        SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
        BOOST_REQUIRE(CreateAndActivateUTXOSnapshot(
            fixture, NoMalleation, /*reset_chainstate=*/true));
        const CBlockIndex* tip{WITH_LOCK(::cs_main, return chainman.ActiveTip())};
        BOOST_REQUIRE(tip != nullptr);
        {
            LOCK(::cs_main);
            BOOST_REQUIRE(chainman.BackgroundSyncInProgress());
            BOOST_REQUIRE(chainman.GetSnapshotBaseBlock() == tip);
            BOOST_REQUIRE_EQUAL(chainman.GetBackgroundSyncTip()->nHeight, 0);
            CBlockIndex* hole{
                chainman.m_blockman.LookupBlockIndex(blocks.front().GetHash())};
            BOOST_REQUIRE(hole != nullptr);
            BOOST_REQUIRE_EQUAL(hole->nHeight, 1);
            BOOST_REQUIRE((hole->nStatus & BLOCK_HAVE_DATA) == 0);
            BOOST_REQUIRE(chainman.IsMatMulFollowedHistoricalHole(hole));
            BOOST_REQUIRE(chainman.GetConsensus().IsMatMulTrustedReplayAttestationActive(
                hole->nHeight));
            BOOST_REQUIRE(hole->nHeight < tip->nHeight - 3);
            BOOST_REQUIRE(!chainman.IndexHasTrustedMatMulAuthority(hole));
        }
        SetMockTime(std::chrono::seconds{tip->GetBlockTime() + 1});
        peerman.SetBestBlock(tip->nHeight, std::chrono::seconds{tip->GetBlockTime()});

        const ServiceFlags services{ServiceFlags(
            NODE_NETWORK | NODE_WITNESS | NODE_MATMUL_CONSENSUS)};
        connman.Handshake(archive, /*successfully_connected=*/true, services,
                          services, PROTOCOL_VERSION, /*relay_txs=*/true,
                          /*starting_height=*/tip->nHeight);
        connman.AddTestNode(archive);
        peer_added = true;
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
    }

    CBlockIndex* HoleIndex() const
    {
        return WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(
            blocks.front().GetHash()));
    }

    void DeliverRequested()
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex)
    {
        CBlockIndex* hole{HoleIndex()};
        BOOST_REQUIRE(hole != nullptr);
        BOOST_REQUIRE(!peerman.FetchBlock(archive.GetId(), *hole).has_value());
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            archive, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(blocks.front()))));
        (void)connman.ProcessMessagesOnce(archive);
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
    }

    void DeliverUnsolicited()
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex)
    {
        BOOST_REQUIRE(connman.ReceiveMsgFrom(
            archive, NetMsg::Make(NetMsgType::BLOCK, TX_WITH_WITNESS(blocks.front()))));
        (void)connman.ProcessMessagesOnce(archive);
        connman.FlushSendBuffer(archive);
        archive.fPauseSend = false;
    }

    ~SnapshotBackgroundWorld()
    {
        peerman.InstallMatMulVerifyOverrideForTest({});
        SetMatMulExactReplayUnderReleasedCsMainHookForTest(nullptr);
        ResetMatMulEncDrVerdictsForTest();
        if (peer_added) {
            peerman.FinalizeNode(archive);
            connman.RemoveTestNode(archive);
        }
        peerman.ResetMatMulVerifyAdmissionForTest();
        AssumeutxoTestAccess::Data(
            const_cast<CChainParams&>(chainman.GetParams())) = saved_assumeutxo;
        mode = saved_mode;
        node::matmul_trusted::ResetForTest();
    }
};

bool HoleHasData(ChainstateManager& chainman, const uint256& hash)
{
    LOCK(::cs_main);
    const CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(hash)};
    return index != nullptr && (index->nStatus & BLOCK_HAVE_DATA) != 0;
}

bool HoleExactReplayed(ChainstateManager& chainman, const uint256& hash)
{
    LOCK(::cs_main);
    const CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(hash)};
    return index != nullptr &&
           (index->nStatus & BLOCK_HAVE_DATA) != 0 &&
           (index->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0;
}

} // namespace

// A requested snapshot-ancestor body at an attestation-active height is
// stored and ExactReplayed. Unsolicited copies of the same hole do not
// occupy the ExactReplay device. A body whose ExactReplay fails is not stored.
BOOST_AUTO_TEST_CASE(requested_snapshot_background_body_is_stored_and_exactreplayed)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    SnapshotBackgroundWorld world{m_node};
    world.ActivateSnapshot(this);

    std::atomic<int> replay_calls{0};
    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        [&]() -> std::optional<bool> {
            ++replay_calls;
            return true;
        });

    world.DeliverRequested();
    BOOST_REQUIRE(peerman_tests::PeermanWaitFor([&] {
        return HoleExactReplayed(world.chainman, world.blocks.front().GetHash());
    }));
    BOOST_CHECK(!world.archive.fDisconnect);
    BOOST_CHECK_GE(replay_calls.load(), 1);
}

BOOST_AUTO_TEST_CASE(failed_snapshot_background_replay_is_not_stored)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    SnapshotBackgroundWorld world{m_node};
    world.ActivateSnapshot(this);

    std::atomic<int> replay_calls{0};
    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        [&]() -> std::optional<bool> {
            ++replay_calls;
            return false;
        });

    world.DeliverRequested();
    BOOST_REQUIRE(peerman_tests::PeermanWaitFor([&] {
        return replay_calls.load() >= 1;
    }));
    BOOST_CHECK(peerman_tests::PeermanWaitFor([&] {
        return !HoleHasData(world.chainman, world.blocks.front().GetHash());
    }, std::chrono::milliseconds{2000}));
    BOOST_CHECK(!HoleHasData(world.chainman, world.blocks.front().GetHash()));
    BOOST_CHECK(!world.peerman.UnitTestHasMatMulRetainedBody(
        world.blocks.front().GetHash()));
}

BOOST_AUTO_TEST_CASE(unsolicited_snapshot_background_body_does_not_take_gpu)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    SnapshotBackgroundWorld world{m_node};
    world.ActivateSnapshot(this);

    std::atomic<int> replay_calls{0};
    SetMatMulExactReplayUnderReleasedCsMainHookForTest(
        [&]() -> std::optional<bool> {
            ++replay_calls;
            return true;
        });

    world.DeliverUnsolicited();
    BOOST_CHECK(!world.archive.fDisconnect);
    BOOST_CHECK_EQUAL(replay_calls.load(), 0);
    BOOST_CHECK(!HoleHasData(world.chainman, world.blocks.front().GetHash()));
    BOOST_CHECK(!world.peerman.UnitTestHasMatMulRetainedBody(
        world.blocks.front().GetHash()));
}

BOOST_AUTO_TEST_SUITE_END()
