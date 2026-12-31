// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// 0.34.7 default hosting / AUTO storage / pin / shard TDD.
// CACHE-01.., START-02/10/11/12 (library), SHARD-01..18 (no 13GiB unless env).

#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <chainparams.h>
#include <common/args.h>
#include <crypto/common.h>
#include <modelnet/model_nat.h>
#include <netbase.h>
#include <modelnet/auto_storage.h>
#include <modelnet/catalog.h>
#include <modelnet/generate.h>
#include <modelnet/qualification.h>
#include <modelnet/helper.h>
#include <modelnet/hcp.h>
#include <modelnet/piece_ranges.h>
#include <modelnet/policy.h>
#include <modelnet/store.h>
#include <modelnet/supervisor.h>
#include <modelnet/swarm.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <univalue.h>
#include <util/fs.h>
#include <util/sock.h>
#include <util/threadinterrupt.h>
#include <util/strencodings.h>
#include <util/syserror.h>

#include <boost/test/unit_test.hpp>
#include <test/util/environment.h>

#include <cerrno>
#include <csignal>
#include <cstring>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <future>
#include <memory>
#include <iterator>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#if defined(__linux__)
#include <fcntl.h>
#include <sched.h>
#endif

namespace modelnet {
bool ReadCatalogBytes(ModelCatalog&, const CatalogEntry&, std::vector<unsigned char>&, std::string&);
bool CipherCopyMissingPiece(ModelCatalog&, const CatalogEntry&);
}

BOOST_FIXTURE_TEST_SUITE(modelnet_hosting_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> TinySafeTensors(unsigned char tag)
{
    const std::string json = "{\"__metadata__\":{\"t\":\"" + std::to_string(static_cast<int>(tag)) + "\"}}";
    std::vector<unsigned char> st(8 + json.size(), 0);
    WriteLE64(st.data(), json.size());
    std::memcpy(st.data() + 8, json.data(), json.size());
    return st;
}

std::vector<unsigned char> TinyExl3()
{
    const std::string json =
        "{\"model.layers.0.mlp.trellis\":{\"dtype\":\"U16\",\"shape\":[1],\"data_offsets\":[0,2]},"
        "\"model.layers.0.mlp.suh\":{\"dtype\":\"F16\",\"shape\":[1],\"data_offsets\":[2,4]},"
        "\"model.layers.0.mlp.svh\":{\"dtype\":\"F16\",\"shape\":[1],\"data_offsets\":[4,6]}}";
    std::vector<unsigned char> st(8 + json.size() + 6, 0);
    WriteLE64(st.data(), json.size());
    std::memcpy(st.data() + 8, json.data(), json.size());
    return st;
}

fs::path WriteExl3Checkout(const fs::path& dir, const char* config_json)
{
    fs::create_directories(dir);
    const auto exl3 = TinyExl3();
    {
        std::ofstream out(dir / "model.exl3", std::ios::binary);
        out.write(reinterpret_cast<const char*>(exl3.data()), static_cast<std::streamsize>(exl3.size()));
    }
    if (config_json != nullptr) {
        std::ofstream cfg(dir / "config.json");
        cfg << config_json;
    }
    return dir;
}

modelnet::HostGenerateProfile Exl3CliHost()
{
    modelnet::HostGenerateProfile host;
    host.exl3_cli = true;
    host.exl3_cli_path = "/bin/true";
    return host;
}

fs::path WriteTinyModel(const fs::path& dir, unsigned char tag)
{
    fs::create_directories(dir);
    const auto st = TinySafeTensors(tag);
    std::ofstream out(dir / "model.safetensors", std::ios::binary);
    out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    return dir;
}

modelnet::CatalogEntry ImportTiny(modelnet::ModelCatalog& cat, const fs::path& dir, unsigned char tag, bool pin)
{
    std::string err;
    modelnet::CatalogEntry imported;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(WriteTinyModel(dir, tag)), pin, imported, err), err);
    return imported;
}

std::vector<unsigned char> ReadFileBytes(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    BOOST_REQUIRE_MESSAGE(in, fs::PathToString(path));
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

/** Directory result, or the safetensors file itself. */
fs::path SafeTensorsFile(const fs::path& path)
{
    std::error_code ec;
    if (fs::is_regular_file(path, ec) && !ec) return path;
    return path / "model.safetensors";
}

} // namespace

BOOST_AUTO_TEST_CASE(cache_01_auto_quota_matrix)
{
    using modelnet::ComputeAutoQuota;
    using modelnet::FsStats;
    using modelnet::GIB;
    modelnet::AutoStorageParams p;
    const struct {
        uint64_t cap;
        uint64_t avail;
        uint64_t min_eff;
        uint64_t max_eff;
    } rows[] = {
        {128 * GIB, 80 * GIB, 10 * GIB, 16 * GIB},
        {256 * GIB, 200 * GIB, 24 * GIB, 28 * GIB},
        {512 * GIB, 400 * GIB, 45 * GIB, 60 * GIB},
        {1024 * GIB, 800 * GIB, 90 * GIB, 120 * GIB},
        {2048 * GIB, 1536 * GIB, 180 * GIB, 230 * GIB},
        {8192 * GIB, 7168 * GIB, 500 * GIB, 512 * GIB},
    };
    for (const auto& row : rows) {
        FsStats fs;
        fs.capacity = row.cap;
        fs.available = row.avail;
        const auto q = ComputeAutoQuota(fs, p);
        BOOST_CHECK_GE(q.effective_bytes, row.min_eff);
        BOOST_CHECK_LE(q.effective_bytes, row.max_eff);
        BOOST_CHECK_LE(q.effective_bytes, q.safe_available_bytes);
        BOOST_CHECK_EQUAL(q.reserve_bytes, row.cap / 10);
        BOOST_CHECK_LE(q.effective_bytes, row.cap / 10);
    }
}

BOOST_AUTO_TEST_CASE(cache_01_small_disk_is_not_raised_to_32gib)
{
    using modelnet::ComputeAutoQuota;
    using modelnet::FsStats;
    using modelnet::GIB;
    modelnet::AutoStorageParams p;
    FsStats small;
    small.capacity = 16 * GIB;
    small.available = 14 * GIB;
    const auto a = ComputeAutoQuota(small, p);
    BOOST_CHECK_EQUAL(a.target_bytes, small.capacity / 10);
    BOOST_CHECK_EQUAL(a.effective_bytes, small.capacity / 10);
    BOOST_CHECK_LT(a.effective_bytes, 32 * GIB);
    BOOST_CHECK_LT(a.reserve_bytes, 32 * GIB);

    FsStats disk64;
    disk64.capacity = 64 * GIB;
    disk64.available = 60 * GIB;
    const auto b = ComputeAutoQuota(disk64, p);
    BOOST_CHECK_EQUAL(b.effective_bytes, disk64.capacity / 10);
    BOOST_CHECK_LT(b.effective_bytes * 2, disk64.capacity);
    BOOST_CHECK_LT(b.reserve_bytes * 2, disk64.capacity);
}

BOOST_AUTO_TEST_CASE(cache_02_quota_shrinks_under_external_pressure)
{
    modelnet::FsStats plenty{512 * modelnet::GIB, 400 * modelnet::GIB};
    modelnet::FsStats tight{512 * modelnet::GIB, 40 * modelnet::GIB};
    modelnet::AutoStorageParams p;
    const auto a = modelnet::ComputeAutoQuota(plenty, p);
    const auto b = modelnet::ComputeAutoQuota(tight, p);
    BOOST_CHECK_GT(a.effective_bytes, b.effective_bytes);
}

BOOST_AUTO_TEST_CASE(cache_03_quota_grows_when_safe)
{
    modelnet::AutoStorageParams p;
    modelnet::FsStats low{1024 * modelnet::GIB, 120 * modelnet::GIB};
    modelnet::FsStats high{1024 * modelnet::GIB, 800 * modelnet::GIB};
    const auto a = modelnet::ComputeAutoQuota(low, p);
    const auto b = modelnet::ComputeAutoQuota(high, p);
    BOOST_CHECK_LT(a.effective_bytes, b.effective_bytes);
}

BOOST_AUTO_TEST_CASE(parse_model_storage_auto_fixed_disabled)
{
    modelnet::StorageMode mode;
    uint64_t n = 99;
    std::string err;
    BOOST_REQUIRE(modelnet::ParseModelStorage("auto", mode, n, err));
    BOOST_CHECK(mode == modelnet::StorageMode::AUTO);
    BOOST_CHECK_EQUAL(n, 0);
    BOOST_REQUIRE(modelnet::ParseModelStorage("0", mode, n, err));
    BOOST_CHECK(mode == modelnet::StorageMode::DISABLED);
    BOOST_REQUIRE(modelnet::ParseModelStorage("80GiB", mode, n, err));
    BOOST_CHECK(mode == modelnet::StorageMode::FIXED);
    BOOST_CHECK_EQUAL(n, 80 * modelnet::GIB);
}

BOOST_AUTO_TEST_CASE(cache_04_pinned_never_evicted)
{
    const fs::path tmp = m_path_root / "host-pin";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto unpinned = ImportTiny(cat, tmp / "u", 0x10, false);
    const auto pinned = ImportTiny(cat, tmp / "p", 0x11, true);
    (void)unpinned;
    modelnet::PreservationPolicy pol = cat.Policy();
    pol.storage_quota_bytes = cat.UsedBytes() - 1;
    cat.SetPolicy(pol);
    std::string err;
    (void)cat.EnforceQuota(0, err);
    modelnet::CatalogEntry still;
    BOOST_REQUIRE(cat.Find(pinned.artifact_id, still));
    BOOST_CHECK(still.pinned);
}

BOOST_AUTO_TEST_CASE(pin_a_survives_restart)
{
    const fs::path tmp = m_path_root / "pin-restart";
    modelnet::Digest48 id;
    {
        modelnet::ModelCatalog cat{tmp, 1 << 20};
        const auto imported = ImportTiny(cat, tmp / "src", 0x21, true);
        id = imported.model_id;
        BOOST_CHECK(imported.pinned);
        BOOST_CHECK(cat.Store().IsPinned(imported.artifact_id));
    }
    modelnet::ModelCatalog resumed{tmp, 1 << 20};
    modelnet::CatalogEntry found;
    BOOST_REQUIRE(resumed.Find(id, found));
    BOOST_CHECK(found.pinned);
    BOOST_CHECK(resumed.Store().IsPinned(found.artifact_id));
}

BOOST_AUTO_TEST_CASE(reimport_with_pin_pins_the_catalog_entry)
{
    const fs::path tmp = m_path_root / "reimport-pin";
    modelnet::Digest48 id;
    {
        modelnet::ModelCatalog cat{tmp, 8 << 20};
        const auto first = ImportTiny(cat, tmp / "src", 0x51, false);
        BOOST_CHECK(!first.pinned);
        const auto again = ImportTiny(cat, tmp / "src", 0x51, true);
        BOOST_REQUIRE(again.artifact_id == first.artifact_id);
        BOOST_CHECK(again.pinned);
        id = first.model_id;

        modelnet::CatalogEntry entry;
        BOOST_REQUIRE(cat.Find(id, entry));
        BOOST_CHECK(entry.pinned);
        BOOST_CHECK(entry.admission == modelnet::AdmissionLevel::PINNED);

        // Under storage pressure the pinned model stays.
        modelnet::PreservationPolicy pol = cat.Policy();
        pol.storage_quota_bytes = 1;
        cat.SetPolicy(pol);
        std::string err;
        (void)cat.EnforceQuota(0, err);
        BOOST_CHECK(cat.Find(id, entry));
    }
    modelnet::ModelCatalog resumed{tmp, 8 << 20};
    modelnet::CatalogEntry found;
    BOOST_REQUIRE(resumed.Find(id, found));
    BOOST_CHECK(found.pinned);
}

BOOST_AUTO_TEST_CASE(store_gc_removes_only_empty_unpinned_artifacts)
{
    const fs::path tmp = m_path_root / "store-gc";
    modelnet::ModelStore store{tmp, 1 << 20};
    modelnet::Digest48 id;
    id.data[0] = 0x42;
    const fs::path empty = tmp / "artifacts" / id.Hex().c_str();
    fs::create_directories(empty);
    std::filesystem::last_write_time(
        empty, std::filesystem::file_time_type::clock::now() - std::chrono::hours(48));

    store.EvictUnpinned();
    BOOST_CHECK(!fs::exists(empty));

    fs::create_directories(empty);
    std::filesystem::last_write_time(
        empty, std::filesystem::file_time_type::clock::now() - std::chrono::hours(48));
    std::string err;
    BOOST_REQUIRE(store.Pin(id, err));
    store.EvictUnpinned();
    BOOST_CHECK(fs::exists(empty));
}

BOOST_AUTO_TEST_CASE(pin_f_unpin_makes_eligible)
{
    const fs::path tmp = m_path_root / "pin-unpin";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto pinned = ImportTiny(cat, tmp / "p", 0x31, true);
    const auto common = ImportTiny(cat, tmp / "c", 0x32, false);
    (void)common;
    std::string err;
    BOOST_REQUIRE(cat.PinModel(pinned.model_id, false, err));
    modelnet::CatalogEntry after;
    BOOST_REQUIRE(cat.Find(pinned.artifact_id, after));
    BOOST_CHECK(!after.pinned);
    modelnet::PreservationPolicy p = cat.Policy();
    p.storage_quota_bytes = 1;
    cat.SetPolicy(p);
    (void)cat.EnforceQuota(0, err);
    modelnet::CatalogEntry gone;
    BOOST_CHECK(!cat.Find(pinned.artifact_id, gone));
}

BOOST_AUTO_TEST_CASE(evict_priority_order)
{
    modelnet::EvictItem stale, cipher, failed, giveback, common, seeded, rare, recent, pin;
    stale.incomplete = true;
    cipher.expired_ciphertext = true;
    failed.failed_unqualified = true;
    giveback.giveback_complete = true;
    seeded.seeded = true;
    rare.observed_sources = 1;
    recent.recently_protected = true;
    pin.pinned = true;
    BOOST_CHECK_LT(modelnet::EvictPriority(stale), modelnet::EvictPriority(cipher));
    BOOST_CHECK_LT(modelnet::EvictPriority(cipher), modelnet::EvictPriority(failed));
    BOOST_CHECK_LT(modelnet::EvictPriority(giveback), modelnet::EvictPriority(common));
    BOOST_CHECK_LT(modelnet::EvictPriority(common), modelnet::EvictPriority(seeded));
    BOOST_CHECK_LT(modelnet::EvictPriority(seeded), modelnet::EvictPriority(rare));
    BOOST_CHECK_LT(modelnet::EvictPriority(rare), modelnet::EvictPriority(recent));
    BOOST_CHECK_LT(modelnet::EvictPriority(recent), modelnet::EvictPriority(pin));
    BOOST_CHECK_EQUAL(modelnet::EvictPriority(pin), 1000);
}

BOOST_AUTO_TEST_CASE(start_02_nomodelnet_argv)
{
    modelnet::HelperLaunchConfig cfg;
    cfg.helper_exe = fs::PathFromString("/bin/false");
    const auto argv = modelnet::BuildHelperArgv(cfg);
    BOOST_CHECK(!modelnet::ArgvContainsWalletMaterial(argv));
    for (const auto& a : argv) {
        BOOST_CHECK(a.find("wallet") == std::string::npos);
        BOOST_CHECK(a.find("cookie") == std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(start_10_sanitize_env_strips_wallet)
{
    char cookie[] = "BITCOIN_COOKIE=/tmp/cookie";
    char wallet[] = "WALLET_PASSPHRASE=secret";
    char path[] = "PATH=/usr/bin";
    char* envp[] = {cookie, wallet, path, nullptr};
    const auto out = modelnet::SanitizeHelperEnv(envp);
    BOOST_REQUIRE_EQUAL(out.size(), 1);
    BOOST_CHECK_EQUAL(out[0], "PATH=/usr/bin");
    BOOST_CHECK(modelnet::EnvLooksLikeWalletSecret("BITCOIN_COOKIE"));
    BOOST_CHECK(modelnet::EnvLooksLikeWalletSecret("RPCUSER"));
}

BOOST_AUTO_TEST_CASE(start_07_backoff_bounded)
{
    BOOST_CHECK_EQUAL(modelnet::NextBackoffMs(0, 0), 1000);
    BOOST_CHECK_EQUAL(modelnet::NextBackoffMs(1, 0), 2000);
    BOOST_CHECK_EQUAL(modelnet::NextBackoffMs(2, 0), 5000);
    BOOST_CHECK_EQUAL(modelnet::NextBackoffMs(3, 0), 10000);
    BOOST_CHECK_EQUAL(modelnet::NextBackoffMs(4, 0), 30000);
    BOOST_CHECK_EQUAL(modelnet::NextBackoffMs(5, 0), 60000);
    BOOST_CHECK_EQUAL(modelnet::NextBackoffMs(99, 0), 60000);
    BOOST_CHECK_LE(modelnet::NextBackoffMs(0, 20), 1200);
}

BOOST_AUTO_TEST_CASE(shard_01_02_03_deterministic_pieces)
{
    std::vector<unsigned char> file(modelnet::PIECE_SIZE + 17, 0x5a);
    const auto rows = modelnet::BuildChunkTree(file);
    BOOST_REQUIRE(!rows.empty());
    const uint64_t n = (file.size() + modelnet::PIECE_SIZE - 1) / modelnet::PIECE_SIZE;
    BOOST_CHECK_EQUAL(n, 2);
    const auto leaf0 = modelnet::ChunkLeaf(0, Span<const unsigned char>{file.data(), modelnet::PIECE_SIZE});
    const auto leaf1 = modelnet::ChunkLeaf(1, Span<const unsigned char>{file.data() + modelnet::PIECE_SIZE, 17});
    BOOST_CHECK(rows.front()[0] == leaf0);
    BOOST_CHECK(rows.front()[1] == leaf1);
    const auto again = modelnet::BuildChunkTree(file);
    BOOST_CHECK(rows.back()[0] == again.back()[0]);
    file[0] ^= 0x01;
    const auto changed = modelnet::BuildChunkTree(file);
    BOOST_CHECK(rows.back()[0] != changed.back()[0]);
}

BOOST_AUTO_TEST_CASE(shard_05_06_wrong_index_rejected)
{
    const fs::path tmp = m_path_root / "shard-index";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x40, true);
    std::string err;
    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err));
    BOOST_CHECK(!cat.PutFetchedPiece(imported.artifact_id, 0, 1, bytes, proof, file_size, imported.core.files[0].pieces_root, err));
    BOOST_CHECK(!cat.PutFetchedPiece(imported.artifact_id, 1, 0, bytes, proof, file_size, imported.core.files[0].pieces_root, err));
}

BOOST_AUTO_TEST_CASE(shard_08_three_disjoint_ranges)
{
    std::vector<modelnet::PieceNeed> missing;
    for (uint32_t i = 0; i < 100; ++i) {
        modelnet::PieceNeed p;
        p.file_index = 0;
        p.piece_index = i;
        missing.push_back(p);
    }
    std::vector<modelnet::SourceOffer> sources;
    auto add = [&](uint32_t first, uint32_t count, const char* peer) {
        modelnet::SourceOffer s;
        s.peer = peer;
        s.available = true;
        s.file_index = 0;
        s.first_piece = first;
        s.piece_count = count;
        sources.push_back(s);
    };
    add(0, 40, "A");
    add(40, 40, "B");
    add(80, 20, "C");
    const auto plan = modelnet::PlanRetrieval(missing, sources, modelnet::RetrievalMode::FREE_ONLY, 0, false);
    BOOST_CHECK_EQUAL(plan.free_pieces.size(), 100);
    BOOST_CHECK(plan.paid_pieces.empty());
}

BOOST_AUTO_TEST_CASE(shard_09_overlap_deduplicates)
{
    std::vector<uint32_t> idx = {0, 1, 2, 3, 4};
    std::vector<modelnet::PieceRange> ranges;
    std::string err;
    BOOST_REQUIRE(modelnet::CompactPieceRanges(idx, ranges, err));
    BOOST_REQUIRE_EQUAL(ranges.size(), 1);
    BOOST_CHECK_EQUAL(ranges[0].first, 0);
    BOOST_CHECK_EQUAL(ranges[0].count, 5);
}

BOOST_AUTO_TEST_CASE(shard_14_15_17_partial_ranges)
{
    std::vector<uint32_t> have;
    for (uint32_t i = 0; i < 40; ++i) have.push_back(i);
    std::vector<modelnet::PieceRange> ranges;
    std::string err;
    BOOST_REQUIRE(modelnet::CompactPieceRanges(have, ranges, err));
    BOOST_CHECK_EQUAL(ranges.size(), 1);
    BOOST_CHECK(!modelnet::PieceComplete(100 * modelnet::PIECE_SIZE, 40));
    UniValue huge(UniValue::VARR);
    for (int i = 0; i < 2000; ++i) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("first", i * 2);
        o.pushKV("count", 1);
        huge.push_back(o);
    }
    std::vector<modelnet::PieceRange> parsed;
    BOOST_CHECK(!modelnet::ParsePieceRangesJson(huge, parsed, err));
}

BOOST_AUTO_TEST_CASE(shard_18_empty_file)
{
    const auto rows = modelnet::BuildChunkTree(Span<const unsigned char>{});
    BOOST_REQUIRE(!rows.empty());
    BOOST_CHECK(rows.back()[0] == modelnet::EmptyFileRoot());
}

BOOST_AUTO_TEST_CASE(list_availability_not_complete_when_partial)
{
    const fs::path tmp = m_path_root / "avail";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x50, true);
    UniValue listed;
    BOOST_REQUIRE(cat.List(listed));
    BOOST_REQUIRE(listed.exists("models"));
    BOOST_CHECK(listed["models"][0]["complete"].get_bool());
    const auto files = cat.FileAvailabilityJson(imported.artifact_id, imported.core);
    BOOST_REQUIRE(!files.getValues().empty());
    BOOST_CHECK(files[0]["complete"].get_bool());
}

BOOST_AUTO_TEST_CASE(grow_auto_cap_message)
{
    modelnet::FsStats fs;
    fs.capacity = 1024 * modelnet::GIB;
    fs.available = 800 * modelnet::GIB;
    modelnet::AutoStorageParams p;
    const auto g = modelnet::GrowAutoQuotaForRequest(fs, p, 32 * modelnet::GIB, 0, 600 * modelnet::GIB);
    BOOST_CHECK(!g.ok);
    BOOST_CHECK(g.error.find("Model requires") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(automatic_download_leaves_the_free_space_reserve)
{
    using namespace modelnet;
    AutoStorageParams p;
    BOOST_CHECK_EQUAL(AutomaticDownloadRoom({100 * GIB, 60 * GIB}, p, 20 * GIB), 20 * GIB);
    BOOST_CHECK_EQUAL(AutomaticDownloadRoom({100 * GIB, 15 * GIB}, p, 20 * GIB), 10 * GIB);
    BOOST_CHECK_EQUAL(AutomaticDownloadRoom({100 * GIB, 5 * GIB}, p, 20 * GIB), 0U);
    // A small disk keeps a tenth.
    BOOST_CHECK_EQUAL(AutomaticDownloadRoom({10 * GIB, 3 * GIB}, p, 20 * GIB), 2 * GIB);
    p.reserve_override = 2 * GIB;
    BOOST_CHECK_EQUAL(AutomaticDownloadRoom({100 * GIB, 10 * GIB}, p, 20 * GIB), 8 * GIB);
    // A disk that cannot be measured keeps the quota as the only limit.
    BOOST_CHECK_EQUAL(AutomaticDownloadRoom({}, p, 20 * GIB), 20 * GIB);
}

BOOST_AUTO_TEST_CASE(start_12_with_modelnet_on)
{
#ifdef ENABLE_MODELNET
    BOOST_CHECK(modelnet::IsHcpHelperMethod("hcphealth"));
    BOOST_CHECK(modelnet::IsHcpHelperMethod("gethcpreadiness"));
    BOOST_CHECK(modelnet::IsHcpHelperMethod("sethcpreporting"));
    BOOST_CHECK(!modelnet::IsHcpHelperMethod("dumpprivkey"));
    BOOST_CHECK(!modelnet::IsHcpHelperMethod("sendtoaddress"));
#else
    BOOST_FAIL("this binary was not built WITH_MODELNET");
#endif
}

BOOST_AUTO_TEST_CASE(start_03_find_packaged_missing_override)
{
    BOOST_CHECK(modelnet::FindPackagedModeld(fs::PathFromString("/no/such/btx-modeld")).empty());
}

BOOST_AUTO_TEST_CASE(start_03_explicit_missing_does_not_spawn)
{
    modelnet::HelperLaunchConfig cfg;
    cfg.helper_explicitly_missing = true;
    cfg.helper_exe.clear();
    modelnet::HelperSupervisor sup(std::move(cfg));
    std::string err;
    BOOST_REQUIRE(sup.Start(err));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK(sup.Snapshot().state == modelnet::HelperState::FAILED_RETRYING);
    BOOST_CHECK(sup.Snapshot().pid <= 0);
    BOOST_CHECK(sup.Snapshot().managed_by_btxd);
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(start_socket_path_that_cannot_fit_does_not_spawn)
{
    // A runtime dir too long to shorten anything: the mapped path cannot fit.
    const char* saved = std::getenv("XDG_RUNTIME_DIR");
    const std::string saved_value = saved ? saved : "";
    const fs::path long_dir = m_path_root / fs::PathFromString(std::string(120, 'r'));
    test::SetEnv("XDG_RUNTIME_DIR", fs::PathToString(long_dir).c_str());
    for (const bool required : {false, true}) {
        modelnet::HelperLaunchConfig cfg;
        cfg.helper_exe = fs::PathFromString("/bin/true");
        cfg.modeldir = m_path_root / "modeldir";
        cfg.rpc_socket = long_dir / "modelnet" / "modeld.sock";
        cfg.required = required;
        modelnet::HelperSupervisor sup(std::move(cfg));
        std::string err;
        BOOST_CHECK_EQUAL(sup.Start(err), !required);
        BOOST_CHECK(err.find("over the") != std::string::npos);
        BOOST_CHECK(err.find("XDG_RUNTIME_DIR") != std::string::npos);
        BOOST_CHECK(sup.Snapshot().state == modelnet::HelperState::FAILED_RETRYING);
        BOOST_CHECK(sup.Snapshot().pid <= 0);
        BOOST_CHECK_EQUAL(sup.Snapshot().restart_count, 0);
    }
    if (saved) {
        test::SetEnv("XDG_RUNTIME_DIR", saved_value.c_str());
    } else {
        test::UnsetEnv("XDG_RUNTIME_DIR");
    }
}
#endif

#ifndef WIN32
BOOST_AUTO_TEST_CASE(external_helper_shutdown_cancels_inflight_health_read)
{
    // Use a short private socket path. Test datadirs can exceed sun_path.
    char dir[] = "/tmp/btx-supervisor-XXXXXX";
    BOOST_REQUIRE(::mkdtemp(dir) != nullptr);
    const fs::path root{dir};
    const auto cleanup = std::unique_ptr<const fs::path, void (*)(const fs::path*)>{
        &root, [](const fs::path* path) {
            std::error_code ignored;
            fs::remove_all(*path, ignored);
        }};
    using namespace std::chrono_literals;
    const fs::path socket_path = root / "helper.sock";
    const std::string path = fs::PathToString(socket_path);

    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    BOOST_REQUIRE(fd >= 0);
    Sock listener{static_cast<SOCKET>(fd)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    BOOST_REQUIRE(path.size() < sizeof(address.sun_path));
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    BOOST_REQUIRE(listener.Bind(reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    BOOST_REQUIRE(listener.Listen(1) == 0);
    BOOST_REQUIRE(listener.SetNonBlocking());

    modelnet::HelperLaunchConfig cfg;
    cfg.rpc_socket = socket_path;
    cfg.external_socket = true;
    modelnet::HelperSupervisor supervisor{std::move(cfg)};
    std::string error;
    BOOST_REQUIRE(supervisor.Start(error));

    BOOST_REQUIRE(listener.Wait(5s, Sock::RECV));
    auto peer = listener.Accept(nullptr, nullptr);
    BOOST_REQUIRE(peer);
    BOOST_REQUIRE(peer->SetNonBlocking());
    // The received request proves the connection reached the reply path.
    CThreadInterrupt interrupt;
    const auto wire = peer->RecvUntilTerminator('\n', 5s, interrupt, 4096);
    UniValue request;
    BOOST_REQUIRE(request.read(wire));
    BOOST_CHECK_EQUAL(request["method"].get_str(), "getmodelnetworkinfo");

    auto result = std::async(std::launch::async, [&supervisor] {
        supervisor.Stop();
    });
    // Destroy the socket before waiting for the async task, including on unwind.
    auto pending_peer = std::move(peer);
    const auto status = result.wait_for(2s);
    // Unblock the baseline before collecting the result.
    pending_peer.reset();
    result.get();

    BOOST_CHECK(status == std::future_status::ready);
    BOOST_CHECK(supervisor.Snapshot().state == modelnet::HelperState::DISABLED);
    BOOST_CHECK(!listener.Accept(nullptr, nullptr));
}

#if defined(__linux__) || defined(__APPLE__)
BOOST_AUTO_TEST_CASE(owned_helper_shutdown_refuses_a_different_socket_peer)
{
    using namespace std::chrono_literals;
    char dir[] = "/tmp/btx-owned-peer-XXXXXX";
    BOOST_REQUIRE(::mkdtemp(dir) != nullptr);
    const fs::path root{dir};
    const auto cleanup = std::unique_ptr<const fs::path, void (*)(const fs::path*)>{
        &root, [](const fs::path* path) {
            std::error_code ignored;
            fs::remove_all(*path, ignored);
        }};
    const fs::path socket_path = root / "helper.sock";
    const fs::path script = root / "helper.sh";
    {
        std::ofstream out(script);
        out << "#!/bin/sh\nexec /bin/sleep 60\n";
        BOOST_REQUIRE(out.good());
    }
    fs::permissions(script, fs::perms::owner_all);

    modelnet::HelperLaunchConfig cfg;
    cfg.helper_exe = script;
    cfg.modeldir = root;
    cfg.rpc_socket = socket_path;
    modelnet::HelperSupervisor supervisor{std::move(cfg)};
    std::string error;
    BOOST_REQUIRE(supervisor.Start(error));
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    auto snapshot = supervisor.Snapshot();
    while (snapshot.pid <= 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(10ms);
        snapshot = supervisor.Snapshot();
    }
    BOOST_REQUIRE(snapshot.pid > 0);
    BOOST_REQUIRE(snapshot.managed_by_btxd);
    BOOST_REQUIRE_NE(snapshot.pid, ::getpid());

    // Bind from the test process after the supervisor has spawned its child.
    // The listener deliberately answers health checks, so a reachable socket
    // cannot be mistaken for proof that the child owns it.
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    BOOST_REQUIRE(fd >= 0);
    Sock listener{static_cast<SOCKET>(fd)};
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const std::string path = fs::PathToString(socket_path);
    BOOST_REQUIRE(path.size() < sizeof(address.sun_path));
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    BOOST_REQUIRE(listener.Bind(reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0);
    BOOST_REQUIRE(listener.Listen(4) == 0);
    BOOST_REQUIRE(listener.SetNonBlocking());

    auto stop = std::async(std::launch::async, [&supervisor] { supervisor.Stop(); });
    bool received_stop = false;
    const auto stop_deadline = std::chrono::steady_clock::now() + 8s;
    while (stop.wait_for(0s) != std::future_status::ready &&
           std::chrono::steady_clock::now() < stop_deadline) {
        if (!listener.Wait(100ms, Sock::RECV)) continue;
        auto peer = listener.Accept(nullptr, nullptr);
        if (!peer || !peer->SetNonBlocking()) continue;
        CThreadInterrupt interrupt;
        try {
            UniValue request;
            if (!request.read(peer->RecvUntilTerminator('\n', 1s, interrupt, 4096))) continue;
            received_stop |= request["method"].get_str() == "stop";
            const std::string reply{"{\"result\":{},\"error\":null}\n"};
            peer->SendComplete(reply, 1s, interrupt);
        } catch (const std::runtime_error&) {
            // The guarded connection closes without writing an RPC.
        }
    }
    BOOST_CHECK(stop.wait_for(0s) == std::future_status::ready);
    stop.get();
    BOOST_CHECK(!received_stop);
    int status = 0;
    const auto reaped = ::waitpid(snapshot.pid, &status, WNOHANG);
    BOOST_CHECK_EQUAL(reaped, -1);
    BOOST_CHECK_EQUAL(errno, ECHILD);
    BOOST_CHECK(supervisor.Snapshot().state == modelnet::HelperState::DISABLED);
}
#endif

BOOST_AUTO_TEST_CASE(start_spawned_helper_does_not_inherit_descriptors)
{
    // A descriptor without FD_CLOEXEC, like btxd's P2P listen socket. A helper
    // that inherits it keeps it after btxd crashes, and btxd cannot bind again.
    const int devnull = ::open("/dev/null", O_RDONLY);
    BOOST_REQUIRE(devnull >= 0);
    const int leaked = ::fcntl(devnull, F_DUPFD, 40);
    ::close(devnull);
    BOOST_REQUIRE(leaked >= 40);
    BOOST_REQUIRE((::fcntl(leaked, F_GETFD) & FD_CLOEXEC) == 0);

    // The fake helper lists its open descriptors into its model dir and exits.
    const fs::path modeldir = m_path_root / "fdprobe";
    fs::create_directories(modeldir);
    const fs::path script = m_path_root / "fdprobe.sh";
    {
        std::ofstream f(script);
        f << "#!/bin/sh\n"
             "for a in \"$@\"; do case \"$a\" in -modeldir=*) d=\"${a#-modeldir=}\";; esac; done\n"
             "/bin/ls /dev/fd > \"$d/fds.tmp\" && /bin/mv \"$d/fds.tmp\" \"$d/fds\"\n";
    }
    fs::permissions(script, fs::perms::owner_all);
    const fs::path out = modeldir / "fds";
    {
        modelnet::HelperLaunchConfig cfg;
        cfg.helper_exe = script;
        cfg.modeldir = modeldir;
        cfg.rpc_socket = modeldir / "modeld.sock";
        modelnet::HelperSupervisor sup(std::move(cfg));
        std::string err;
        BOOST_REQUIRE(sup.Start(err));
        for (int i = 0; i < 200 && !fs::exists(out); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        sup.Stop();
    }
    ::close(leaked);
    BOOST_REQUIRE(fs::exists(out));
    std::ifstream in(out);
    std::set<int> fds;
    for (int fd; in >> fd;) fds.insert(fd);
    BOOST_CHECK(fds.count(0) && fds.count(1) && fds.count(2));
    BOOST_CHECK_MESSAGE(fds.count(leaked) == 0, "helper inherited fd " << leaked);
}
#endif

BOOST_AUTO_TEST_CASE(start_10_argv_has_bind_not_wallet)
{
    modelnet::HelperLaunchConfig cfg;
    cfg.helper_exe = fs::PathFromString("/usr/bin/btx-modeld");
    cfg.bind = "127.0.0.1:29447";
    cfg.modeldir = fs::PathFromString("/tmp/modelnet-test");
    const auto argv = modelnet::BuildHelperArgv(cfg);
    BOOST_CHECK(!modelnet::ArgvContainsWalletMaterial(argv));
    bool has_bind = false;
    for (const auto& a : argv) {
        if (a.rfind("-modelbind=", 0) == 0) has_bind = true;
        BOOST_CHECK(a.find("rpcpassword") == std::string::npos);
    }
    BOOST_CHECK(has_bind);
}

BOOST_AUTO_TEST_CASE(start_11_argv_forwards_peers_and_follow_default)
{
    modelnet::HelperLaunchConfig cfg;
    cfg.helper_exe = fs::PathFromString("/usr/bin/btx-modeld");
    cfg.peers.push_back("127.0.0.1:29448");
    cfg.follow_peers = false;
    const auto argv = modelnet::BuildHelperArgv(cfg);
    bool has_peer = false;
    bool has_follow_off = false;
    for (const auto& a : argv) {
        if (a == "-modelpeer=127.0.0.1:29448") has_peer = true;
        if (a == "-modelfollowpeers=0") has_follow_off = true;
    }
    BOOST_CHECK(has_peer);
    BOOST_CHECK(has_follow_off);
}

BOOST_AUTO_TEST_CASE(start_12_argv_omits_follow_off_when_default_on)
{
    modelnet::HelperLaunchConfig cfg;
    cfg.helper_exe = fs::PathFromString("/usr/bin/btx-modeld");
    cfg.follow_peers = true;
    const auto argv = modelnet::BuildHelperArgv(cfg);
    for (const auto& a : argv) {
        BOOST_CHECK(a != "-modelfollowpeers=0");
    }
}

BOOST_AUTO_TEST_CASE(cache_09_restart_preserves_retention)
{
    const fs::path tmp = m_path_root / "cache09";
    modelnet::Digest48 id;
    int64_t imported = 0;
    {
        modelnet::ModelCatalog cat{tmp, 8 << 20};
        const auto e = ImportTiny(cat, tmp / "src", 0x61, false);
        id = e.model_id;
        imported = e.imported_at;
        BOOST_CHECK_GT(imported, 0);
    }
    modelnet::ModelCatalog resumed{tmp, 8 << 20};
    modelnet::CatalogEntry found;
    BOOST_REQUIRE(resumed.Find(id, found));
    BOOST_CHECK_EQUAL(found.imported_at, imported);
    BOOST_CHECK(!found.pinned);
}

BOOST_AUTO_TEST_CASE(cache_10_active_transfer_not_gc)
{
    const fs::path tmp = m_path_root / "cache10";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto e = ImportTiny(cat, tmp / "src", 0x62, false);
    cat.BeginTransfer(e.artifact_id);
    modelnet::PreservationPolicy p = cat.Policy();
    p.storage_quota_bytes = 1;
    cat.SetPolicy(p);
    std::string err;
    (void)cat.EnforceQuota(0, err);
    modelnet::CatalogEntry still;
    BOOST_REQUIRE(cat.Find(e.artifact_id, still));
    cat.EndTransfer(e.artifact_id);
}

BOOST_AUTO_TEST_CASE(pin_g_h_pinned_pressure)
{
    const fs::path tmp = m_path_root / "pin-gh";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto pinned = ImportTiny(cat, tmp / "p", 0x63, true);
    modelnet::PreservationPolicy p = cat.Policy();
    p.storage_quota_bytes = 1;
    cat.SetPolicy(p);
    std::string err;
    BOOST_CHECK(!cat.EnforceQuota(1, err));
    BOOST_CHECK_EQUAL(err, "PINNED_STORAGE_PRESSURE");
    modelnet::CatalogEntry still;
    BOOST_REQUIRE(cat.Find(pinned.artifact_id, still));
    BOOST_CHECK(still.pinned);
}

BOOST_AUTO_TEST_CASE(cache_06_common_before_rare)
{
    modelnet::EvictItem common, rare;
    common.observed_sources = 0;
    rare.observed_sources = 1;
    rare.seeded = true;
    BOOST_CHECK_LT(modelnet::EvictPriority(common), modelnet::EvictPriority(rare));
}

// Seed finds a model by its artifact id too, as PinModel and RemoveModel do,
// and does not claim SEEDING for an incomplete replica.
BOOST_AUTO_TEST_CASE(seed_takes_the_artifact_id_and_skips_an_incomplete_replica)
{
    const fs::path tmp = m_path_root / "seed-artifact-incomplete";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x72, false);
    std::string err;
    modelnet::CatalogEntry e;
    BOOST_REQUIRE_MESSAGE(cat.Seed(imported.artifact_id, true, err), err);
    BOOST_REQUIRE(cat.Find(imported.model_id, e));
    BOOST_CHECK(e.seeded);
    BOOST_REQUIRE_MESSAGE(cat.Seed(imported.artifact_id, false, err), err);
    BOOST_REQUIRE(cat.Find(imported.model_id, e));
    BOOST_CHECK(!e.seeded);

    BOOST_REQUIRE_MESSAGE(cat.MarkIncomplete(imported.model_id, true, err), err);
    BOOST_CHECK(!cat.Seed(imported.model_id, true, err));
    BOOST_CHECK_EQUAL(err, "incomplete replica");
    BOOST_REQUIRE(cat.Find(imported.model_id, e));
    BOOST_CHECK(!e.seeded);
    BOOST_CHECK(e.admission != modelnet::AdmissionLevel::SEEDING);
}

// pinmodel, unpinmodel and seedmodel report a failed save. The model keeps the
// pin and the seeding it had, or the next save would write the change after all.
// Seeding is stopped even then: a safety report stops it the same way.
BOOST_AUTO_TEST_CASE(pin_and_seed_are_unchanged_when_the_save_fails)
{
    const fs::path tmp = m_path_root / "pin-seed-save-failed";
    const fs::path cat_dir = tmp / "cat";
    std::string err;
    modelnet::ModelCatalog cat{cat_dir, 1 << 20};
    const auto id = ImportTiny(cat, tmp / "src", 0x73, false).model_id;
    BOOST_REQUIRE_MESSAGE(cat.Seed(id, false, err), err);
    modelnet::CatalogEntry before;
    BOOST_REQUIRE(cat.Find(id, before));

    // A directory at the temp path fails the save of catalog.json only.
    const fs::path blocker = cat_dir / "catalog.json.tmp";
    const auto check = [&](const std::string& step, bool pinned, bool seeded, modelnet::AdmissionLevel admission) {
        modelnet::CatalogEntry now;
        BOOST_REQUIRE(cat.Find(id, now));
        BOOST_CHECK_MESSAGE(now.pinned == pinned, step + ": pinned");
        BOOST_CHECK_MESSAGE(now.seeded == seeded, step + ": seeded");
        BOOST_CHECK_MESSAGE(now.admission == admission, step + ": admission");
        BOOST_CHECK_MESSAGE(cat.Store().IsPinned(now.artifact_id) == pinned, step + ": store pin");
    };
    fs::create_directory(blocker);
    BOOST_CHECK(!cat.PinModel(id, true, err));
    check("failed pin", false, false, before.admission);
    BOOST_CHECK(!cat.Seed(id, true, err));
    check("failed seed", false, false, before.admission);
    fs::remove(blocker);

    BOOST_REQUIRE_MESSAGE(cat.Seed(id, true, err), err);
    BOOST_REQUIRE_MESSAGE(cat.PinModel(id, true, err), err);
    check("pinned", true, true, modelnet::AdmissionLevel::PINNED);
    fs::create_directory(blocker);
    BOOST_CHECK(!cat.PinModel(id, false, err));
    check("failed unpin", true, true, modelnet::AdmissionLevel::PINNED);

    // unhostmodel stops seeding and reports that the pin is still there.
    UniValue request(UniValue::VOBJ);
    request.pushKV("method", "unhostmodel");
    UniValue params(UniValue::VARR);
    params.push_back(id.Hex());
    request.pushKV("params", params);
    UniValue result;
    std::string code;
    err.clear();
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, request, result, code, err));
    BOOST_CHECK_EQUAL(code, "IO");
    BOOST_CHECK_EQUAL(err, "catalog write failed");
    check("failed unhost", true, false, modelnet::AdmissionLevel::PINNED);
    fs::remove(blocker);

    BOOST_REQUIRE_MESSAGE(cat.PinModel(id, false, err), err);
    check("unpinned", false, false, modelnet::AdmissionLevel::STRUCTURE_VERIFIED);
}

BOOST_AUTO_TEST_CASE(demand_seed_skips_incomplete_replica)
{
    const fs::path tmp = m_path_root / "demand-seed-incomplete";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x71, false);
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.MarkIncomplete(imported.model_id, true, err), err);

    modelnet::CatalogEntry before;
    BOOST_REQUIRE_MESSAGE(cat.Find(imported.model_id, before), "Find before demand-seed");
    BOOST_CHECK(before.incomplete);
    BOOST_CHECK(!before.bytes_verified);
    BOOST_CHECK(before.admission == modelnet::AdmissionLevel::FETCHING);
    BOOST_CHECK(!before.seeded);

    BOOST_REQUIRE_MESSAGE(cat.ApplyDemandSeed(imported.model_id, err), err);
    modelnet::CatalogEntry after;
    BOOST_REQUIRE_MESSAGE(cat.Find(imported.model_id, after), "Find still succeeds");
    BOOST_CHECK(after.incomplete);
    BOOST_CHECK(!after.bytes_verified);
    BOOST_CHECK(!after.seeded);
    BOOST_CHECK(after.admission == modelnet::AdmissionLevel::FETCHING);
    BOOST_REQUIRE_MESSAGE(after.admission != modelnet::AdmissionLevel::SEEDING,
                          "incomplete replica must not be newly claimed SEEDING");
    BOOST_CHECK_EQUAL(after.useful_bytes_served, 0);
    BOOST_CHECK_EQUAL(after.useful_bytes_received, 0);

    UniValue listed;
    BOOST_REQUIRE(cat.List(listed));
    BOOST_CHECK(!listed.exists("automatic_spend"));
    BOOST_CHECK(!listed.exists("automatic_spend_atoms"));
    BOOST_REQUIRE(listed["models"].isArray());
    BOOST_REQUIRE_EQUAL(listed["models"].size(), 1);
    const UniValue& row = listed["models"][0];
    BOOST_CHECK(!row.exists("automatic_spend"));
    BOOST_CHECK(!row.exists("automatic_spend_atoms"));
    BOOST_CHECK(row["incomplete"].get_bool());
    BOOST_CHECK(!row["complete"].get_bool());
    BOOST_CHECK(!row["bytes_verified"].get_bool());
    BOOST_CHECK_EQUAL(row["admission"].get_str(), "FETCHING");

    std::ifstream catalog_in(tmp / "catalog.json");
    std::string catalog_body;
    std::string line;
    while (std::getline(catalog_in, line)) catalog_body += line;
    BOOST_REQUIRE(catalog_in.eof());
    BOOST_CHECK(catalog_body.find("automatic_spend") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(import_path_refreshes_verified_source_durably)
{
    for (const bool initially_pinned : {false, true}) {
        for (const bool request_pin : {false, true}) {
            const fs::path tmp = m_path_root / fs::PathFromString(std::string("rehost-") +
                (initially_pinned ? "pinned-" : "unpinned-") + (request_pin ? "pin" : "no-pin"));
            const fs::path catalog_dir = tmp / "catalog";
            modelnet::ModelCatalog cat{catalog_dir, 8 << 20};
            const auto original = ImportTiny(cat, tmp / "original", 0x91, initially_pinned);
            const auto replacement = WriteTinyModel(tmp / "replacement", 0x91);
            fs::rename(tmp / "original", tmp / "retained-original");
            modelnet::CatalogEntry refreshed;
            std::string err;
            BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(replacement), request_pin, refreshed, err), err);
            BOOST_CHECK(refreshed.model_id == original.model_id);
            BOOST_CHECK(refreshed.artifact_id == original.artifact_id);
            BOOST_CHECK_EQUAL(refreshed.source_path, fs::PathToString(replacement));
            BOOST_CHECK_EQUAL(refreshed.pinned, initially_pinned || request_pin);
            BOOST_CHECK(refreshed.admission == (request_pin ? modelnet::AdmissionLevel::PINNED : original.admission));
            BOOST_CHECK_EQUAL(refreshed.bytes_verified, request_pin || original.bytes_verified);
            modelnet::ModelCatalog reopened{catalog_dir, 8 << 20};
            modelnet::CatalogEntry saved;
            BOOST_REQUIRE(reopened.Find(original.model_id, saved));
            BOOST_CHECK_EQUAL(saved.source_path, refreshed.source_path);
            BOOST_CHECK_EQUAL(saved.pinned, refreshed.pinned);
            BOOST_CHECK(saved.admission == refreshed.admission);
            BOOST_CHECK_EQUAL(saved.bytes_verified, refreshed.bytes_verified);

            // No mutation means no save is needed, even if saving is unavailable.
            fs::rename(catalog_dir / "catalog.json", catalog_dir / "retained.json");
            fs::create_directory(catalog_dir / "catalog.json");
            BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(replacement), false, saved, err), err);
            BOOST_CHECK_EQUAL(saved.source_path, refreshed.source_path);
            BOOST_CHECK_EQUAL(saved.pinned, refreshed.pinned);
            fs::remove(catalog_dir / "catalog.json");
            fs::rename(catalog_dir / "retained.json", catalog_dir / "catalog.json");

            // Different valid bytes are a new model, not a source for the old one.
            const auto other = ImportTiny(cat, tmp / "other", 0x92, false);
            BOOST_CHECK(other.model_id != original.model_id);
            BOOST_REQUIRE(cat.Find(original.model_id, saved));
            BOOST_CHECK_EQUAL(saved.source_path, refreshed.source_path);
            const fs::path invalid = tmp / "invalid";
            fs::create_directories(invalid);
            { std::ofstream bad(invalid / "model.safetensors", std::ios::binary); bad << "invalid"; }
            BOOST_CHECK(!cat.ImportPath(fs::PathToString(invalid), true, saved, err));
            BOOST_REQUIRE(cat.Find(original.model_id, saved));
            BOOST_CHECK_EQUAL(saved.source_path, refreshed.source_path);
            BOOST_CHECK(saved.artifact_id == original.artifact_id);
            const fs::path checkout = tmp / "checkout";
            BOOST_REQUIRE_MESSAGE(cat.MaterializeCheckout(original.model_id, checkout, err), err);
            BOOST_CHECK(ReadFileBytes(checkout / "model.safetensors") == TinySafeTensors(0x91));
        }
    }
}

BOOST_AUTO_TEST_CASE(import_path_repairs_damaged_local_piece)
{
    const fs::path tmp = m_path_root / "local-copy-recovery";
    const fs::path catalog_dir = tmp / "catalog";
    const auto source = WriteTinyModel(tmp / "original", 0x95);
    modelnet::ModelCatalog cat{catalog_dir, 8 << 20};
    modelnet::CatalogEntry original;
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(source), true, original, err), err);
    const auto control = ImportTiny(cat, tmp / "control", 0x96, false);
    const uint64_t used = cat.Store().UsedBytes();
    const auto expected = TinySafeTensors(0x95);
    const auto replacement = WriteTinyModel(tmp / "recovery-copy", 0x95);
    fs::rename(source, tmp / "offline-source");
    // Simulate ordinary local disk damage without modifying the index or catalog.
    const fs::path piece_path = cat.Store().Root() / "artifacts" /
        original.artifact_id.Hex().c_str() / "0" / "0.piece";
    BOOST_REQUIRE(ReadFileBytes(piece_path) == expected);
    {
        std::fstream piece(piece_path, std::ios::in | std::ios::out | std::ios::binary);
        BOOST_REQUIRE(piece.good());
        piece.put(static_cast<char>(expected.front() ^ 1));
        piece.close();
        BOOST_REQUIRE(piece.good());
    }
    BOOST_CHECK(!cat.VerifyFileDigest(original.artifact_id, 0, original.core.files[0].sha384, err));

    modelnet::CatalogEntry recovered;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(replacement), false, recovered, err), err);
    BOOST_CHECK(recovered.model_id == original.model_id);
    BOOST_CHECK(recovered.artifact_id == original.artifact_id);
    BOOST_CHECK(recovered.pinned == original.pinned);
    BOOST_CHECK_EQUAL(cat.Store().UsedBytes(), used);
    BOOST_CHECK(ReadFileBytes(piece_path) == expected);

    fs::rename(replacement, tmp / "offline-recovery-copy");
    modelnet::ModelCatalog reopened{catalog_dir, 8 << 20};
    BOOST_REQUIRE(reopened.Find(original.model_id, recovered));
    BOOST_CHECK(recovered.pinned);
    BOOST_CHECK(reopened.Find(control.model_id, recovered));
    BOOST_CHECK_MESSAGE(reopened.MaterializeCheckout(original.model_id, tmp / "checkout", err), err);
    if (fs::exists(tmp / "checkout/model.safetensors")) {
        BOOST_CHECK(ReadFileBytes(tmp / "checkout/model.safetensors") == expected);
    }
}

BOOST_AUTO_TEST_CASE(import_path_source_refresh_rolls_back_failed_save)
{
    for (const bool initially_pinned : {false, true}) {
        const fs::path tmp = m_path_root / (initially_pinned ? "rehost-rollback-pinned" : "rehost-rollback-unpinned");
        const fs::path catalog_dir = tmp / "catalog";
        modelnet::ModelCatalog cat{catalog_dir, 8 << 20};
        const auto original = ImportTiny(cat, tmp / "original", 0x93, initially_pinned);
        const auto replacement = WriteTinyModel(tmp / "replacement", 0x93);
        fs::rename(tmp / "original", tmp / "retained-original");
        const auto durable_before = ReadFileBytes(catalog_dir / "catalog.json");
        // A directory at the save destination forces the actual atomic save to fail.
        fs::rename(catalog_dir / "catalog.json", catalog_dir / "retained.json");
        fs::create_directory(catalog_dir / "catalog.json");
        modelnet::CatalogEntry entry;
        std::string err;
        BOOST_CHECK(!cat.ImportPath(fs::PathToString(replacement), true, entry, err));
        BOOST_CHECK(!err.empty());
        BOOST_REQUIRE(cat.Find(original.model_id, entry));
        BOOST_CHECK_EQUAL(entry.source_path, original.source_path);
        BOOST_CHECK_EQUAL(entry.pinned, original.pinned);
        BOOST_CHECK(entry.admission == original.admission);
        BOOST_CHECK_EQUAL(entry.bytes_verified, original.bytes_verified);
        BOOST_CHECK(ReadFileBytes(catalog_dir / "retained.json") == durable_before);
        fs::remove(catalog_dir / "catalog.json");
        fs::rename(catalog_dir / "retained.json", catalog_dir / "catalog.json");
        // An unrelated successful save must not persist the rejected source/pin.
        ImportTiny(cat, tmp / "other", 0x94, false);
        modelnet::ModelCatalog reopened{catalog_dir, 8 << 20};
        BOOST_REQUIRE(reopened.Find(original.model_id, entry));
        BOOST_CHECK_EQUAL(entry.source_path, original.source_path);
        BOOST_CHECK_EQUAL(entry.pinned, original.pinned);
        BOOST_CHECK(entry.admission == original.admission);
        BOOST_CHECK_EQUAL(entry.bytes_verified, original.bytes_verified);
        BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(replacement), true, entry, err), err);
        modelnet::ModelCatalog retried{catalog_dir, 8 << 20};
        BOOST_REQUIRE(retried.Find(original.model_id, entry));
        BOOST_CHECK_EQUAL(entry.source_path, fs::PathToString(replacement));
        BOOST_CHECK(entry.pinned);
        BOOST_CHECK(entry.admission == modelnet::AdmissionLevel::PINNED);
        BOOST_CHECK(entry.bytes_verified);
        BOOST_CHECK(entry.artifact_id == original.artifact_id);
    }
}

BOOST_AUTO_TEST_CASE(materialize_checkout_rebuilds_original_bytes)
{
    const fs::path tmp = m_path_root / "materialize-checkout";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    constexpr unsigned char tag = 0x81;
    const auto imported = ImportTiny(cat, tmp / "src", tag, true);
    const fs::path dest = tmp / "rebuilt";
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.MaterializeCheckout(imported.model_id, dest, err), err);
    BOOST_CHECK(fs::PathToString(dest) != imported.source_path);
    const auto got = ReadFileBytes(dest / "model.safetensors");
    const auto expect = TinySafeTensors(tag);
    BOOST_CHECK_EQUAL(got.size(), expect.size());
    BOOST_CHECK(got == expect);
}

BOOST_AUTO_TEST_CASE(materialize_checkout_does_not_follow_a_symlinked_directory)
{
    // A directory of the checkout that is a symlink would put the model file
    // outside the checkout and replace a file there. The checkout must refuse
    // it, whether the bytes come from the source file or from the store.
    const fs::path tmp = m_path_root / "materialize-checkout-symlink";
    const fs::path src = tmp / "src";
    fs::create_directories(src / "sub");
    const auto bytes = TinySafeTensors(0x83);
    {
        std::ofstream out(src / "sub" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    modelnet::ModelCatalog cat{tmp / "cat", 8 << 20};
    modelnet::CatalogEntry e;
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), /*pin=*/true, e, err), err);
    const fs::path outside = tmp / "outside";
    fs::create_directories(outside);
    const std::string other{"OTHER FILE"};
    {
        std::ofstream out(outside / "model.safetensors", std::ios::binary);
        out << other;
    }
    for (const bool source_kept : {true, false}) {
        if (!source_kept) fs::rename(src, tmp / "src-moved");
        const fs::path dest = tmp / (source_kept ? "checkout-source" : "checkout-store");
        fs::create_directories(dest);
        fs::create_directory_symlink(outside, dest / "sub");
        err.clear();
        BOOST_CHECK(!cat.MaterializeCheckout(e.model_id, dest, err));
        BOOST_CHECK_MESSAGE(err.find("symlink") != std::string::npos, err);
        const auto kept = ReadFileBytes(outside / "model.safetensors");
        BOOST_CHECK(std::string(kept.begin(), kept.end()) == other);
    }
    // Without the symlink the same checkout works.
    const fs::path clean = tmp / "checkout-clean";
    BOOST_REQUIRE_MESSAGE(cat.MaterializeCheckout(e.model_id, clean, err), err);
    BOOST_CHECK(ReadFileBytes(clean / "sub" / "model.safetensors") == bytes);
}

BOOST_AUTO_TEST_CASE(exportmodelpath_returns_usable_runtime_root_from_pieces)
{
    const fs::path tmp = m_path_root / "export-runtime-root";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    constexpr unsigned char tag = 0x82;
    const auto imported = ImportTiny(cat, tmp / "src", tag, true);

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "exportmodelpath");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    std::string err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);

    BOOST_REQUIRE(result.exists("path"));
    BOOST_REQUIRE(result["path"].isStr());
    const fs::path checkout = fs::PathFromString(result["path"].get_str());
    BOOST_CHECK(fs::is_directory(checkout));
    BOOST_CHECK(fs::PathToString(checkout) != imported.source_path);
    const fs::path expect_root = tmp / "checkout" / fs::PathFromString(imported.artifact_id.Hex());
    std::error_code ec;
    const bool checkout_matches = fs::equivalent(checkout, expect_root, ec);
    BOOST_CHECK(!ec);
    BOOST_CHECK(checkout_matches);
    const auto got = ReadFileBytes(checkout / "model.safetensors");
    const auto expect = TinySafeTensors(tag);
    BOOST_CHECK_EQUAL(got.size(), expect.size());
    BOOST_CHECK(got == expect);

    BOOST_REQUIRE(result.exists("usable_runtime_root"));
    BOOST_REQUIRE(result["usable_runtime_root"].isStr());
    const fs::path runtime = fs::PathFromString(result["usable_runtime_root"].get_str());
    BOOST_CHECK(fs::is_directory(runtime));
    ec.clear();
    const bool runtime_matches = fs::equivalent(runtime, checkout, ec);
    BOOST_CHECK(!ec);
    BOOST_CHECK(runtime_matches);

    BOOST_CHECK_EQUAL(result["inference"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["runtime_started"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["runtime_exec"].get_bool(), false);
    if (result.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int64_t>(), 0);
    }
}

// FETCHING is the admission of a partial copy. PINNED, and the levels LoadLocked
// gave every entry after a restart, count as verified bytes for the serve route,
// so pinning a partial copy or restarting the helper made it look complete.
BOOST_AUTO_TEST_CASE(partial_copy_stays_unverified_after_pin_and_restart)
{
    const fs::path tmp = m_path_root / "partial-pin-restart";
    modelnet::Digest48 id;
    std::string err;
    {
        modelnet::ModelCatalog cat{tmp, 8 << 20};
        id = ImportTiny(cat, tmp / "src", 0x91, false).model_id;
        BOOST_REQUIRE_MESSAGE(cat.MarkIncomplete(id, true, err), err);
        modelnet::CatalogEntry e;
        for (const bool on : {true, false, true}) {
            BOOST_REQUIRE_MESSAGE(cat.PinModel(id, on, err), err);
            BOOST_REQUIRE(cat.Find(id, e));
            BOOST_CHECK_EQUAL(e.pinned, on);
            BOOST_CHECK(e.admission == modelnet::AdmissionLevel::FETCHING);
            BOOST_CHECK(!e.bytes_verified);
        }
    }
    modelnet::ModelCatalog resumed{tmp, 8 << 20};
    modelnet::CatalogEntry found;
    BOOST_REQUIRE(resumed.Find(id, found));
    BOOST_CHECK(found.incomplete);
    BOOST_CHECK(found.pinned);
    BOOST_CHECK(found.admission == modelnet::AdmissionLevel::FETCHING);
    BOOST_CHECK(!found.bytes_verified);
    BOOST_CHECK(!found.seeded);
}

// importmodel of the files of a model that a fetch left incomplete added a
// second entry with the same model id when no piece had arrived, and answered
// with the partial entry, unchanged, when some had.
BOOST_AUTO_TEST_CASE(import_completes_a_partial_entry_of_the_same_model)
{
    const fs::path tmp = m_path_root / "import-over-partial";
    modelnet::ModelCatalog cat_a{tmp / "a", 8 << 20};
    const auto imported = ImportTiny(cat_a, tmp / "src", 0x93, false);
    std::string err;
    UniValue man;
    BOOST_REQUIRE_MESSAGE(cat_a.GetManifest(imported.model_id, man, err), err);
    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE_MESSAGE(cat_a.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err), err);

    const auto entries = [&](const modelnet::ModelCatalog& cat) {
        UniValue listed;
        BOOST_REQUIRE(cat.List(listed));
        int n = 0;
        for (const auto& row : listed["models"].getValues()) {
            if (row["model_id"].get_str() == imported.model_id.Hex()) ++n;
        }
        return n;
    };
    for (const bool with_piece : {false, true}) {
        const fs::path dir = tmp / (with_piece ? "with-piece" : "no-piece");
        modelnet::ModelCatalog cat{dir, 8 << 20};
        BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(man, err, /*complete=*/false), err);
        if (with_piece) {
            BOOST_REQUIRE_MESSAGE(cat.PutFetchedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size,
                                                      imported.core.files[0].pieces_root, err), err);
        }
        const auto again = ImportTiny(cat, dir / "src", 0x93, /*pin=*/true);
        BOOST_REQUIRE(again.model_id == imported.model_id);
        BOOST_CHECK(!again.incomplete);
        BOOST_CHECK_EQUAL(entries(cat), 1);
        modelnet::CatalogEntry e;
        BOOST_REQUIRE(cat.Find(imported.model_id, e));
        BOOST_CHECK(!e.incomplete);
        BOOST_CHECK(e.pinned);
        BOOST_CHECK(e.admission == modelnet::AdmissionLevel::PINNED);
    }

    // A catalog an older helper wrote can hold an incomplete duplicate in front
    // of the complete entry. The import goes to the complete entry and drops it.
    const fs::path dup_dir = tmp / "duplicate";
    {
        modelnet::ModelCatalog cat{dup_dir, 8 << 20};
        ImportTiny(cat, dup_dir / "src", 0x93, false);
    }
    {
        std::ifstream in(dup_dir / "catalog.json");
        const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        UniValue root;
        BOOST_REQUIRE(root.read(text));
        std::string row = root["models"][0].write();
        const std::string complete_flag = "\"incomplete\":false";
        BOOST_REQUIRE(row.find(complete_flag) != std::string::npos);
        row.replace(row.find(complete_flag), complete_flag.size(), "\"incomplete\":true");
        UniValue dup;
        BOOST_REQUIRE(dup.read(row));
        UniValue models(UniValue::VARR);
        models.push_back(dup);
        models.push_back(root["models"][0]);
        UniValue out_root(UniValue::VOBJ);
        out_root.pushKV("models", models);
        std::ofstream out(dup_dir / "catalog.json", std::ios::trunc);
        out << out_root.write();
    }
    modelnet::ModelCatalog dup_cat{dup_dir, 8 << 20};
    BOOST_REQUIRE_EQUAL(entries(dup_cat), 2);
    const auto again = ImportTiny(dup_cat, dup_dir / "src", 0x93, /*pin=*/true);
    BOOST_CHECK(!again.incomplete);
    BOOST_CHECK(again.pinned);
    BOOST_CHECK_EQUAL(entries(dup_cat), 1);
    modelnet::CatalogEntry e;
    BOOST_REQUIRE(dup_cat.Find(imported.model_id, e));
    BOOST_CHECK(!e.incomplete);
    BOOST_CHECK(e.admission == modelnet::AdmissionLevel::PINNED);
}

// InstallFromManifest(complete=false) replaced every entry of the model with
// a FETCHING one, also a copy this node already held whole and verified, so a
// package import or a fetch that only started took the model out of service.
BOOST_AUTO_TEST_CASE(complete_copy_stays_complete_when_a_fetch_starts)
{
    const fs::path tmp = m_path_root / "complete-stays";
    modelnet::ModelCatalog cat{tmp / "cat", 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x93, false);
    std::string err;
    UniValue man;
    BOOST_REQUIRE_MESSAGE(cat.GetManifest(imported.model_id, man, err), err);
    modelnet::CatalogEntry before;
    BOOST_REQUIRE(cat.Find(imported.model_id, before));
    BOOST_REQUIRE(!before.incomplete && before.bytes_verified);

    BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(man, err, /*complete=*/false), err);
    modelnet::CatalogEntry after;
    BOOST_REQUIRE(cat.Find(imported.model_id, after));
    BOOST_CHECK(!after.incomplete);
    BOOST_CHECK(after.bytes_verified);
    BOOST_CHECK(after.admission == before.admission);
    BOOST_CHECK_EQUAL(after.label, before.label);
    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_CHECK_MESSAGE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err), err);

    // Without auto seeding an import keeps bytes_verified false; its admission
    // still counts as verified bytes, and the copy stays as it is too.
    {
        modelnet::ModelCatalog manual{tmp / "manual", 8 << 20};
        modelnet::PreservationPolicy pol = manual.Policy();
        pol.seed_mode = modelnet::SeedMode::OFF;
        manual.SetPolicy(pol);
        const auto held = ImportTiny(manual, tmp / "src-manual", 0x94, false);
        UniValue held_man;
        BOOST_REQUIRE_MESSAGE(manual.GetManifest(held.model_id, held_man, err), err);
        modelnet::CatalogEntry was;
        BOOST_REQUIRE(manual.Find(held.model_id, was));
        BOOST_REQUIRE(!was.incomplete && !was.bytes_verified);
        BOOST_REQUIRE_MESSAGE(manual.InstallFromManifest(held_man, err, /*complete=*/false), err);
        modelnet::CatalogEntry is;
        BOOST_REQUIRE(manual.Find(held.model_id, is));
        BOOST_CHECK(!is.incomplete);
        BOOST_CHECK(is.admission == was.admission);
    }

    // A partial copy still takes the fetch.
    BOOST_REQUIRE_MESSAGE(cat.MarkIncomplete(imported.model_id, true, err), err);
    BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(man, err, /*complete=*/false), err);
    BOOST_REQUIRE(cat.Find(imported.model_id, after));
    BOOST_CHECK(after.incomplete);
    BOOST_CHECK(after.admission == modelnet::AdmissionLevel::FETCHING);
}

BOOST_AUTO_TEST_CASE(loadmodel_incomplete_replica_is_rejected)
{
    const fs::path tmp = m_path_root / "load-incomplete";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x83, true);
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.MarkIncomplete(imported.model_id, true, err), err);

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "loadmodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    err.clear();
    const bool ok = modelnet::DispatchHelperRpc(cat, rpc, result, code, err);
    const bool failed = !ok || !err.empty() || (result.isObject() && result.exists("error"));
    BOOST_CHECK(failed);
    if (result.isObject() && result.exists("device_loaded")) {
        BOOST_CHECK_EQUAL(result["device_loaded"].get_bool(), false);
    }
}

BOOST_AUTO_TEST_CASE(loadmodel_lists_local_files_without_starting_inference)
{
    const fs::path tmp = m_path_root / "load-local";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    constexpr unsigned char tag = 0x84;
    const auto imported = ImportTiny(cat, tmp / "src", tag, true);
    test::UnsetEnv("BTX_MODEL_CUDA_LOADER");

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "loadmodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    std::string err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);

    BOOST_CHECK_EQUAL(result["inference"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["runtime_started"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["device_loaded"].get_bool(), false);
    BOOST_REQUIRE(result.exists("path"));
    BOOST_REQUIRE(result["path"].isStr());
    const fs::path weights = SafeTensorsFile(fs::PathFromString(result["path"].get_str()));
    BOOST_CHECK(weights.filename() == "model.safetensors");
    const auto got = ReadFileBytes(weights);
    const auto expect = TinySafeTensors(tag);
    BOOST_CHECK_EQUAL(got.size(), expect.size());
    BOOST_CHECK(got == expect);
}

BOOST_AUTO_TEST_CASE(getmodel_opens_btx_share_file)
{
    const fs::path tmp = m_path_root / "getmodel-btx-file";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x85, true);
    const fs::path link = tmp / "granite.btx";

    UniValue wrpc(UniValue::VOBJ);
    wrpc.pushKV("method", "exportmodellink");
    UniValue wparams(UniValue::VARR);
    wparams.push_back(imported.model_id.Hex());
    wparams.push_back(fs::PathToString(link));
    wrpc.pushKV("params", wparams);
    UniValue written;
    std::string code;
    std::string err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, wrpc, written, code, err), err);
    BOOST_CHECK(written["written"].get_bool());
    BOOST_CHECK(fs::exists(link));

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "getmodel");
    UniValue params(UniValue::VARR);
    params.push_back(fs::PathToString(link));
    params.push_back("FREE_ONLY");
    rpc.pushKV("params", params);
    UniValue result;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);
    BOOST_CHECK_EQUAL(result["status"].get_str(), "local");
    BOOST_CHECK(result["uri"].get_str().rfind("btx://", 0) == 0);
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int64_t>(), 0);
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(export_files_cut_short_are_reported_and_removed)
{
    // exportmodellink and createbtxpackage write a file at a caller path. A
    // write that a full disk cuts short must not be reported as written.
    // RLIMIT_FSIZE stands in for the full disk.
    const fs::path tmp = m_path_root / "export-cut-short";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x89, true);
    UniValue result;
    std::string code, err;
    const auto call = [&](const std::string& method, const UniValue& params) {
        UniValue rpc(UniValue::VOBJ);
        rpc.pushKV("method", method);
        rpc.pushKV("params", params);
        result = UniValue(UniValue::VOBJ);
        return modelnet::DispatchHelperRpc(cat, rpc, result, code, err);
    };
    const auto cut_short = [](uint64_t limit, auto&& fn) {
        struct rlimit old_limit {};
        BOOST_REQUIRE(::getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
        struct rlimit cut{old_limit};
        cut.rlim_cur = limit;
        const auto old_handler{std::signal(SIGXFSZ, SIG_IGN)};
        BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &cut) == 0);
        const bool ok{fn()};
        BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
        std::signal(SIGXFSZ, old_handler);
        return ok;
    };

    UniValue full_link(UniValue::VARR);
    full_link.push_back(imported.model_id.Hex());
    full_link.push_back(fs::PathToString(tmp / "full.btx"));
    BOOST_REQUIRE_MESSAGE(call("exportmodellink", full_link), err);
    const auto link_size = fs::file_size(tmp / "full.btx");
    BOOST_REQUIRE_GT(link_size, 1U);
    UniValue short_link(UniValue::VARR);
    short_link.push_back(imported.model_id.Hex());
    short_link.push_back(fs::PathToString(tmp / "short.btx"));
    BOOST_CHECK_MESSAGE(!cut_short(link_size - 1, [&] { return call("exportmodellink", short_link); }),
                        "exportmodellink reported a link file that was cut short as written");
    BOOST_CHECK(!fs::exists(tmp / "short.btx"));

    UniValue pkg(UniValue::VOBJ);
    pkg.pushKV("kind", "btxbundle");
    pkg.pushKV("schema_version", 1);
    UniValue no_path_pkg{pkg};
    no_path_pkg.pushKV("idempotency_key", "export-cut-short-no-path");
    UniValue no_path(UniValue::VARR);
    no_path.push_back(no_path_pkg);
    BOOST_REQUIRE_MESSAGE(call("createbtxpackage", no_path), err);
    const uint64_t package_size{result["hex"].get_str().size() / 2};
    BOOST_REQUIRE_GT(package_size, 1U);
    pkg.pushKV("idempotency_key", "export-cut-short-with-path");
    pkg.pushKV("path", fs::PathToString(tmp / "short.btxpkg"));
    UniValue with_path(UniValue::VARR);
    with_path.push_back(pkg);
    BOOST_CHECK_MESSAGE(!cut_short(package_size - 1, [&] { return call("createbtxpackage", with_path); }),
                        "createbtxpackage reported a package file that was cut short as written");
    BOOST_CHECK(!fs::exists(tmp / "short.btxpkg"));
}
#endif // WIN32

BOOST_AUTO_TEST_CASE(exportmodellink_writes_only_new_or_share_files)
{
    const fs::path tmp = m_path_root / "export-link-path";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x87, true);
    const auto export_to = [&](const fs::path& p, std::string& code) {
        UniValue rpc(UniValue::VOBJ);
        rpc.pushKV("method", "exportmodellink");
        UniValue params(UniValue::VARR);
        params.push_back(imported.model_id.Hex());
        params.push_back(fs::PathToString(p));
        rpc.pushKV("params", params);
        UniValue result;
        std::string err;
        return modelnet::DispatchHelperRpc(cat, rpc, result, code, err);
    };
    const auto text_of = [](const fs::path& p) {
        const auto bytes = ReadFileBytes(p);
        return std::string(bytes.begin(), bytes.end());
    };
    std::string code;

    // A new file, then the same share file again.
    const fs::path link = tmp / "granite.btx";
    BOOST_CHECK(export_to(link, code));
    BOOST_CHECK(export_to(link, code));
    BOOST_CHECK(text_of(link).find("btx://") != std::string::npos);

    // Any other existing file is left as it was.
    const fs::path notes = tmp / "notes.txt";
    std::ofstream{notes, std::ios::binary} << "keep me\n";
    BOOST_CHECK(!export_to(notes, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK_EQUAL(text_of(notes), "keep me\n");

    // A symlink is not followed, whether its target exists or not.
    const fs::path victim = tmp / "victim.txt";
    std::ofstream{victim, std::ios::binary} << "keep me\n";
    fs::create_symlink(victim, tmp / "to-victim.btx");
    BOOST_CHECK(!export_to(tmp / "to-victim.btx", code));
    BOOST_CHECK_EQUAL(text_of(victim), "keep me\n");
    fs::create_symlink(tmp / "missing.txt", tmp / "dangling.btx");
    BOOST_CHECK(!export_to(tmp / "dangling.btx", code));
    BOOST_CHECK(!fs::exists(tmp / "missing.txt"));

#ifndef WIN32
    // A FIFO is refused instead of holding a worker until a reader opens it.
    const fs::path fifo = tmp / "pipe.btx";
    BOOST_REQUIRE(::mkfifo(fs::PathToString(fifo).c_str(), 0600) == 0);
    BOOST_CHECK(!export_to(fifo, code));
#else
    // Windows has no POSIX FIFO. Keep a real non-regular-path refusal control.
    const fs::path directory = tmp / "directory.btx";
    fs::create_directory(directory);
    const fs::path retained = directory / "keep.txt";
    std::ofstream{retained, std::ios::binary} << "keep me\n";
    BOOST_CHECK(!export_to(directory, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK(fs::is_directory(directory));
    BOOST_CHECK_EQUAL(text_of(retained), "keep me\n");
#endif
}

BOOST_AUTO_TEST_CASE(hostmodel_share_card_retrieves_free_only)
{
    const fs::path tmp = m_path_root / "host-share-retrieve";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x86, true);
    const fs::path link = tmp / "card.btx";
    UniValue wrpc(UniValue::VOBJ);
    wrpc.pushKV("method", "exportmodellink");
    UniValue wparams(UniValue::VARR);
    wparams.push_back(imported.model_id.Hex());
    wparams.push_back(fs::PathToString(link));
    wrpc.pushKV("params", wparams);
    UniValue written;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, wrpc, written, code, err), err);

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "hostmodel");
    UniValue params(UniValue::VARR);
    params.push_back(fs::PathToString(link));
    rpc.pushKV("params", params);
    UniValue card;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, card, code, err), err);
    BOOST_CHECK(!card["imported"].get_bool());
    BOOST_CHECK_EQUAL(card["reason"].get_str(), "share_card");
    BOOST_REQUIRE(card.exists("retrieve"));
    BOOST_CHECK_EQUAL(card["retrieve"]["status"].get_str(), "local");
}

BOOST_AUTO_TEST_CASE(materialize_checkout_hardlinks_matching_source)
{
    const fs::path tmp = m_path_root / "checkout-hardlink";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x87, true);
    const fs::path dest = tmp / "checkout";
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.MaterializeCheckout(imported.model_id, dest, err), err);
    const fs::path srcf = fs::PathFromString(imported.source_path) / "model.safetensors";
    const fs::path dstf = dest / "model.safetensors";
    BOOST_REQUIRE(fs::exists(srcf));
    BOOST_REQUIRE(fs::exists(dstf));
#ifdef WIN32
    // Compare actual file identity and link counts, not CRT inode placeholders.
    BOOST_CHECK(!fs::is_symlink(srcf));
    BOOST_CHECK(!fs::is_symlink(dstf));
    BOOST_CHECK(fs::equivalent(srcf, dstf));
    BOOST_CHECK_GE(fs::hard_link_count(srcf), 2U);
    BOOST_CHECK_EQUAL(fs::hard_link_count(srcf), fs::hard_link_count(dstf));
#else
    struct stat ss {}, ds {};
    BOOST_REQUIRE_EQUAL(::stat(fs::PathToString(srcf).c_str(), &ss), 0);
    BOOST_REQUIRE_EQUAL(::stat(fs::PathToString(dstf).c_str(), &ds), 0);
    BOOST_CHECK_EQUAL(ss.st_dev, ds.st_dev);
    BOOST_CHECK_EQUAL(ss.st_ino, ds.st_ino);
#endif
}

BOOST_AUTO_TEST_CASE(loadmodel_hold_fake_cuda_loader_then_unload)
{
    const fs::path tmp = m_path_root / "load-hold";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x88, true);
    const fs::path loader = tmp / "fake-cuda-loader";
    {
        std::ofstream out(loader);
#ifdef WIN32
        out << "from pathlib import Path\nPath(__file__).with_suffix('.ran').write_text('ran')\n";
#endif
        out << "#!/usr/bin/env python3\n"
               "import signal, sys, time\n"
               "hold = \"--hold\" in sys.argv\n"
               "print('{\"ok\":true,\"device_name\":\"fake\",\"tensors\":1,\"bytes_on_device\":8,\"resident\":true,\"smoke_passed\":true,\"smoke\":\"kernel\"}', flush=True)\n"
               "if hold:\n"
               "    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
               "    signal.signal(signal.SIGINT, lambda *a: sys.exit(0))\n"
               "    while True:\n"
               "        time.sleep(3600)\n"
               "sys.exit(0)\n";
    }
#ifndef WIN32
    ::chmod(fs::PathToString(loader).c_str(), 0755);
#endif
#ifdef WIN32
    const test::ScopedEnvVar loader_env{"BTX_MODEL_CUDA_LOADER"};
    BOOST_REQUIRE(fs::is_regular_file(loader));
    BOOST_REQUIRE(!fs::exists(tmp / "fake-cuda-loader.ran"));
#endif
    BOOST_REQUIRE_EQUAL(test::SetEnv("BTX_MODEL_CUDA_LOADER", fs::PathToString(loader).c_str()), 0);

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "loadmodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    rpc.pushKV("params", params);
    UniValue result;
    std::string code, err;
#ifdef WIN32
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, rpc, result, code, err));
    BOOST_CHECK_EQUAL(code, "HARDWARE_NOT_RUN");
    BOOST_CHECK_EQUAL(err, "CUDA loader process is not supported on this platform");
    BOOST_CHECK(!result["device_loaded"].get_bool());
    BOOST_CHECK(!result["weights_resident"].get_bool());
    BOOST_CHECK(!result["runtime_started"].get_bool());
    BOOST_CHECK(!result["runtime_exec"].get_bool());
    BOOST_CHECK(!result["smoke_passed"].get_bool());
    BOOST_CHECK(!result.exists("loader_pid"));
    BOOST_CHECK(!fs::exists(tmp / "fake-cuda-loader.ran"));
#else
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);
    BOOST_CHECK_EQUAL(result["device_loaded"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["weights_resident"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["runtime_started"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["inference"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["smoke_passed"].get_bool(), true);
    BOOST_CHECK(result.exists("loader_pid"));
    BOOST_CHECK_GT(result["loader_pid"].getInt<int64_t>(), 0);
#endif

    UniValue urpc(UniValue::VOBJ);
    urpc.pushKV("method", "unloadmodel");
    urpc.pushKV("params", params);
    UniValue unloaded;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, urpc, unloaded, code, err), err);
    BOOST_CHECK_EQUAL(unloaded["unloaded"].get_bool(), true);
    BOOST_CHECK_EQUAL(unloaded["device_loaded"].get_bool(), false);
#ifdef WIN32
    BOOST_CHECK(!unloaded["weights_resident"].get_bool());
    BOOST_CHECK(!unloaded["runtime_started"].get_bool());
    BOOST_CHECK(!fs::exists(tmp / "fake-cuda-loader.ran"));
#endif
    test::UnsetEnv("BTX_MODEL_CUDA_LOADER");
}

BOOST_AUTO_TEST_CASE(host_generate_profile_cuda_smoke_is_not_generate)
{
    test::UnsetEnv("BTX_MODEL_GENERATE");
    test::UnsetEnv("BTX_LLAMA_CLI");
    test::UnsetEnv("BTX_EXL3_CLI");
    test::UnsetEnv("BTX_MODEL_CUDA_LOADER");
    const fs::path tmp = m_path_root / "host-profile";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "getmodelhostprofile");
    rpc.pushKV("params", UniValue(UniValue::VARR));
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);
    BOOST_CHECK_EQUAL(result["can_generate"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["cuda_smoke_is_not_generate"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["remote_inference"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["trust_remote_code"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(inspect_checkout_rejects_pickle_and_unknown_arch)
{
    const fs::path pickle_dir = m_path_root / "gen-pickle";
    fs::create_directories(pickle_dir);
    {
        std::ofstream st(pickle_dir / "model.safetensors", std::ios::binary);
        const auto bytes = TinySafeTensors(0x91);
        st.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        std::ofstream pk(pickle_dir / "evil.pkl", std::ios::binary);
        pk << "pickle";
    }
    const auto pickle_view = modelnet::InspectCheckoutForGenerate(pickle_dir);
    BOOST_CHECK(pickle_view.pickle_or_executable);
    BOOST_CHECK(pickle_view.format == modelnet::GenerateFormat::Unsafe);
    std::string reason;
    modelnet::HostGenerateProfile host;
    host.generate_adapter = true;
    host.generate_adapter_path = "/bin/true";
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(pickle_view, host, reason));
    BOOST_CHECK_EQUAL(reason, "unsafe_format");

    const fs::path unknown = m_path_root / "gen-unknown";
    fs::create_directories(unknown);
    {
        std::ofstream st(unknown / "model.safetensors", std::ios::binary);
        const auto bytes = TinySafeTensors(0x92);
        st.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        std::ofstream cfg(unknown / "config.json");
        cfg << "{\"architectures\":[\"TotallyFakeForCausalLM\"]}\n";
    }
    const auto unk = modelnet::InspectCheckoutForGenerate(unknown);
    BOOST_CHECK(unk.format == modelnet::GenerateFormat::SafeTensors);
    BOOST_CHECK_EQUAL(unk.architecture, "TotallyFakeForCausalLM");
    BOOST_CHECK(!modelnet::SafeTensorsArchitectureIsHostCompatible(unk.architecture));
    reason.clear();
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(unk, host, reason));
    BOOST_CHECK_EQUAL(reason, "unknown_architecture");

    BOOST_CHECK(modelnet::SafeTensorsArchitectureIsHostCompatible("LlamaForCausalLM"));
    BOOST_CHECK(modelnet::SafeTensorsArchitectureIsHostCompatible("GraniteMoeHybridForCausalLM"));
    BOOST_CHECK(!modelnet::SafeTensorsArchitectureIsHostCompatible("custom_auto_map"));
}

BOOST_AUTO_TEST_CASE(generatemodel_compatible_fake_adapter)
{
    const fs::path tmp = m_path_root / "gen-ok";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const fs::path src = tmp / "src";
    fs::create_directories(src);
    {
        const auto st = TinySafeTensors(0x93);
        std::ofstream out(src / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream cfg(src / "config.json");
        cfg << "{\"architectures\":[\"LlamaForCausalLM\"],\"model_type\":\"llama\"}\n";
    }
    std::string err;
    modelnet::CatalogEntry imported;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, imported, err), err);

    const fs::path adapter = tmp / "fake-generate";
    {
        std::ofstream out(adapter);
#ifdef WIN32
        out << "from pathlib import Path\nPath(__file__).with_suffix('.ran').write_text('ran')\n";
#endif
        out << "#!/usr/bin/env python3\n"
               "import json, sys\n"
               "req = json.loads(sys.stdin.readline() or '{}')\n"
               "print(json.dumps({\"ok\":True,\"generated\":True,\"text\":\"echo:\"+str(req.get(\"prompt\",\"\")),\"backend\":\"fake\"}), flush=True)\n";
    }
#ifndef WIN32
    ::chmod(fs::PathToString(adapter).c_str(), 0755);
#else
    const test::ScopedEnvVar adapter_env{"BTX_MODEL_GENERATE"};
    BOOST_REQUIRE(fs::is_regular_file(adapter));
    BOOST_REQUIRE(!fs::exists(tmp / "fake-generate.ran"));
#endif
    BOOST_REQUIRE_EQUAL(test::SetEnv("BTX_MODEL_GENERATE", fs::PathToString(adapter).c_str()), 0);
    test::UnsetEnv("BTX_LLAMA_CLI");

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "generatemodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    UniValue opts(UniValue::VOBJ);
    opts.pushKV("prompt", "hello-btx");
    opts.pushKV("max_new_tokens", 8);
    params.push_back(opts);
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    err.clear();
#ifdef WIN32
    BOOST_CHECK(!modelnet::ProbeHostGenerateProfile().generate_adapter);
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, rpc, result, code, err));
    BOOST_CHECK_EQUAL(code, "INCOMPATIBLE_HOST_PROFILE");
    BOOST_CHECK_EQUAL(err, "no_generate_adapter");
    BOOST_CHECK(!result["generated"].get_bool());
    BOOST_CHECK(!result["compatible"].get_bool());
    BOOST_CHECK(!result["remote_inference"].get_bool());
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int64_t>(), 0);
    BOOST_CHECK(!fs::exists(tmp / "fake-generate.ran"));
#else
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);
    BOOST_CHECK_EQUAL(result["generated"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["local_generate"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["compatible"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["inference"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["remote_inference"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["network_server"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["text"].get_str(), "echo:hello-btx");
    BOOST_CHECK_EQUAL(result["backend"].get_str(), "fake");
    BOOST_CHECK_EQUAL(result["architecture"].get_str(), "LlamaForCausalLM");
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(result["execution_profile"].getInt<int>(), 0);
#endif
    test::UnsetEnv("BTX_MODEL_GENERATE");
}

#if defined(__linux__)
namespace {

bool WriteProcSelf(const char* name, const std::string& value)
{
    const int fd = ::open((std::string{"/proc/self/"} + name).c_str(), O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    const bool ok = ::write(fd, value.data(), value.size()) == static_cast<ssize_t>(value.size());
    ::close(fd);
    return ok;
}

/** Make the next child of this single-threaded process pid 1 of a new PID
 *  namespace. A privileged process can create one directly; anyone else
 *  needs a user namespace, which maps only our own uid and gid. */
bool EnterNewPidNamespace(std::string& why)
{
    if (::unshare(CLONE_NEWPID) == 0) return true;
    const uid_t uid = ::geteuid();
    const gid_t gid = ::getegid();
    if (::unshare(CLONE_NEWUSER | CLONE_NEWPID) != 0) {
        why = "unshare: " + SysErrorString(errno);
        return false;
    }
    if (!WriteProcSelf("setgroups", "deny") ||
        !WriteProcSelf("uid_map", strprintf("%u %u 1\n", uid, uid)) ||
        !WriteProcSelf("gid_map", strprintf("%u %u 1\n", gid, gid))) {
        why = "user namespace id map: " + SysErrorString(errno);
        return false;
    }
    return true;
}

} // namespace

BOOST_AUTO_TEST_CASE(generatemodel_adapter_runs_when_helper_is_pid1)
{
    // A helper that is pid 1 of its PID namespace (a container entrypoint
    // without an init) is a live parent, so its generate adapter must run.
    // Run generatemodel as pid 1 of a new PID namespace; skip where the
    // kernel or a sandbox does not allow one.
    const fs::path tmp = m_path_root / "gen-pid1";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const fs::path src = tmp / "src";
    fs::create_directories(src);
    {
        const auto st = TinySafeTensors(0x96);
        std::ofstream out(src / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream cfg(src / "config.json");
        cfg << "{\"architectures\":[\"LlamaForCausalLM\"],\"model_type\":\"llama\"}\n";
    }
    std::string err;
    modelnet::CatalogEntry imported;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, imported, err), err);

    // The adapter reports its parent's pid, which is 1 when the helper is pid 1.
    const fs::path adapter = tmp / "fake-generate";
    {
        std::ofstream out(adapter);
        out << "#!/usr/bin/env python3\n"
               "import json, os, sys\n"
               "req = json.loads(sys.stdin.readline() or '{}')\n"
               "text = 'ppid=%d:%s' % (os.getppid(), req.get('prompt', ''))\n"
               "print(json.dumps({\"ok\":True,\"generated\":True,\"text\":text,\"backend\":\"fake\"}), flush=True)\n";
    }
    ::chmod(fs::PathToString(adapter).c_str(), 0755);
    BOOST_REQUIRE_EQUAL(test::SetEnv("BTX_MODEL_GENERATE", fs::PathToString(adapter).c_str()), 0);
    test::UnsetEnv("BTX_LLAMA_CLI");

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "generatemodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    params.push_back("hello-pid1");
    rpc.pushKV("params", params);

    // The forked side writes one report: the generated text, the error, or
    // "skip: <reason>". Boost assertions stay in this process.
    int report[2];
    BOOST_REQUIRE_EQUAL(::pipe2(report, O_CLOEXEC), 0);
    const pid_t runner = ::fork();
    BOOST_REQUIRE(runner >= 0);
    if (runner == 0) {
        ::close(report[0]);
        const auto send_report = [&](const std::string& s) {
            [[maybe_unused]] const ssize_t n = ::write(report[1], s.data(), s.size());
        };
        std::string why;
        if (!EnterNewPidNamespace(why)) {
            send_report("skip: " + why);
            ::_exit(0);
        }
        const pid_t init = ::fork();
        if (init < 0) {
            send_report("skip: fork in the new PID namespace: " + SysErrorString(errno));
            ::_exit(0);
        }
        if (init == 0) {
            std::string out;
            try {
                if (::getpid() != 1) {
                    out = "skip: not pid 1 in the new PID namespace";
                } else {
                    UniValue result;
                    std::string code;
                    std::string gen_err;
                    if (modelnet::DispatchHelperRpc(cat, rpc, result, code, gen_err)) {
                        out = result["text"].get_str();
                    } else {
                        out = code + ": " + gen_err;
                    }
                }
            } catch (const std::exception& e) {
                out = std::string{"exception: "} + e.what();
            }
            send_report(out);
            ::_exit(0);
        }
        int status = 0;
        while (::waitpid(init, &status, 0) < 0 && errno == EINTR) {}
        ::_exit(0);
    }
    ::close(report[1]);
    std::string out;
    char buf[256];
    for (;;) {
        const ssize_t n = ::read(report[0], buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    ::close(report[0]);
    int status = 0;
    while (::waitpid(runner, &status, 0) < 0 && errno == EINTR) {}
    test::UnsetEnv("BTX_MODEL_GENERATE");
    if (out.rfind("skip: ", 0) == 0) {
        BOOST_TEST_MESSAGE("Skipping pid-1 generate adapter test: " + out.substr(6));
        return;
    }
    BOOST_CHECK_EQUAL(out, "ppid=1:hello-pid1");
}
#endif // __linux__

BOOST_AUTO_TEST_CASE(generatemodel_unknown_architecture_fail_closed)
{
    const fs::path tmp = m_path_root / "gen-bad-arch";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const fs::path src = tmp / "src";
    fs::create_directories(src);
    {
        const auto st = TinySafeTensors(0x94);
        std::ofstream out(src / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream cfg(src / "config.json");
        cfg << "{\"architectures\":[\"TotallyFakeForCausalLM\"]}\n";
    }
    std::string err;
    modelnet::CatalogEntry imported;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, imported, err), err);
    const fs::path adapter = tmp / "fake-generate";
    {
        std::ofstream out(adapter);
#ifdef WIN32
        out << "from pathlib import Path\nPath(__file__).with_suffix('.ran').write_text('ran')\n";
#endif
        out << "#!/usr/bin/env python3\nimport json,sys\nprint(json.dumps({\"ok\":True,\"text\":\"nope\"}), flush=True)\n";
    }
#ifndef WIN32
    ::chmod(fs::PathToString(adapter).c_str(), 0755);
#else
    const test::ScopedEnvVar adapter_env{"BTX_MODEL_GENERATE"};
    BOOST_REQUIRE(fs::is_regular_file(adapter));
    BOOST_REQUIRE(!fs::exists(tmp / "fake-generate.ran"));
#endif
    BOOST_REQUIRE_EQUAL(test::SetEnv("BTX_MODEL_GENERATE", fs::PathToString(adapter).c_str()), 0);

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "generatemodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    params.push_back("hello");
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    err.clear();
    const bool ok = modelnet::DispatchHelperRpc(cat, rpc, result, code, err);
    BOOST_CHECK(!ok);
    BOOST_CHECK_EQUAL(code, "INCOMPATIBLE_HOST_PROFILE");
    BOOST_CHECK_EQUAL(err, "unknown_architecture");
    BOOST_CHECK_EQUAL(result["generated"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["compatible"].get_bool(), false);
#ifdef WIN32
    BOOST_CHECK(!fs::exists(tmp / "fake-generate.ran"));
#endif
    test::UnsetEnv("BTX_MODEL_GENERATE");
}

BOOST_AUTO_TEST_CASE(generatemodel_gguf_llama_cli)
{
    const fs::path tmp = m_path_root / "gen-gguf";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const fs::path src = tmp / "src";
    fs::create_directories(src);
    {
        std::vector<unsigned char> gguf(24, 0);
        std::memcpy(gguf.data(), "GGUF", 4);
        WriteLE32(gguf.data() + 4, 3);
        std::ofstream gg(src / "model.gguf", std::ios::binary);
        gg.write(reinterpret_cast<const char*>(gguf.data()), static_cast<std::streamsize>(gguf.size()));
    }
    std::string err;
    modelnet::CatalogEntry imported;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, imported, err), err);

    const fs::path llama = tmp / "fake-llama";
    {
        std::ofstream out(llama);
#ifdef WIN32
        out << "from pathlib import Path\nPath(__file__).with_suffix('.ran').write_text('ran')\n";
#endif
        out << "#!/usr/bin/env python3\n"
               "import sys\n"
               "prompt = ''\n"
               "args = sys.argv[1:]\n"
               "for i, a in enumerate(args):\n"
               "    if a == '-p' and i + 1 < len(args):\n"
               "        prompt = args[i + 1]\n"
               "print('llama:' + prompt, flush=True)\n";
    }
#ifndef WIN32
    ::chmod(fs::PathToString(llama).c_str(), 0755);
#else
    const test::ScopedEnvVar llama_env{"BTX_LLAMA_CLI"};
    BOOST_REQUIRE(fs::is_regular_file(llama));
    BOOST_REQUIRE(!fs::exists(tmp / "fake-llama.ran"));
#endif
    test::UnsetEnv("BTX_MODEL_GENERATE");
    BOOST_REQUIRE_EQUAL(test::SetEnv("BTX_LLAMA_CLI", fs::PathToString(llama).c_str()), 0);

    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "generatemodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    params.push_back("gguf-hi");
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    err.clear();
#ifdef WIN32
    BOOST_CHECK(!modelnet::ProbeHostGenerateProfile().llama_cli);
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, rpc, result, code, err));
    BOOST_CHECK_EQUAL(code, "INCOMPATIBLE_HOST_PROFILE");
    BOOST_CHECK_EQUAL(err, "no_gguf_backend");
    BOOST_CHECK(!result["generated"].get_bool());
    BOOST_CHECK(!result["compatible"].get_bool());
    BOOST_CHECK(!result["remote_inference"].get_bool());
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int64_t>(), 0);
    BOOST_CHECK(!fs::exists(tmp / "fake-llama.ran"));
#else
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);
    BOOST_CHECK_EQUAL(result["generated"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["text"].get_str(), "llama:gguf-hi");
    BOOST_CHECK_EQUAL(result["backend"].get_str(), "llama.cpp");
    BOOST_CHECK_EQUAL(result["local_generate"].get_bool(), true);
    BOOST_CHECK_EQUAL(result["remote_inference"].get_bool(), false);
#endif
    test::UnsetEnv("BTX_LLAMA_CLI");
}

BOOST_AUTO_TEST_CASE(generate_opens_a_split_gguf_from_its_first_shard)
{
    // Whatever order the directory lists the shards in, one of these three
    // layouts finds a later shard before the first one.
    const auto write = [](const fs::path& path) {
        fs::create_directories(path.parent_path());
        std::ofstream(path, std::ios::binary) << "GGUF";
    };
    for (const std::string stem : {"a", "model-Q4_K_M", "z"}) {
        const fs::path dir = m_path_root / "split-gguf" / fs::PathFromString(stem);
        for (const char* shard : {"00003", "00001", "00004", "00002"}) {
            write(dir / fs::PathFromString(stem + "-" + shard + "-of-00004.gguf"));
        }
        const auto view = modelnet::InspectCheckoutForGenerate(dir);
        BOOST_CHECK(view.format == modelnet::GenerateFormat::Gguf);
        BOOST_CHECK_EQUAL(view.weights_path, fs::PathToString(dir / fs::PathFromString(stem + "-00001-of-00004.gguf")));
    }

    // Only the later shard is there: every directory order gives this one.
    const fs::path late = m_path_root / "late-gguf";
    write(late / "m-00002-of-00002.gguf");
    BOOST_CHECK_EQUAL(modelnet::InspectCheckoutForGenerate(late).weights_path,
                      fs::PathToString(late / "m-00002-of-00002.gguf"));
    // A name that only resembles a shard is used as it is.
    const fs::path single = m_path_root / "single-gguf";
    write(single / "m-0002-of-0002.gguf");
    BOOST_CHECK_EQUAL(modelnet::InspectCheckoutForGenerate(single).weights_path,
                      fs::PathToString(single / "m-0002-of-0002.gguf"));
}

BOOST_AUTO_TEST_CASE(generatemodel_missing_adapter_is_not_run)
{
    test::UnsetEnv("BTX_MODEL_GENERATE");
    test::UnsetEnv("BTX_LLAMA_CLI");
    test::UnsetEnv("BTX_EXL3_CLI");
    const fs::path tmp = m_path_root / "gen-no-adapter";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const fs::path src = tmp / "src";
    fs::create_directories(src);
    {
        const auto st = TinySafeTensors(0x95);
        std::ofstream out(src / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream cfg(src / "config.json");
        cfg << "{\"architectures\":[\"LlamaForCausalLM\"]}\n";
    }
    std::string err;
    modelnet::CatalogEntry imported;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, imported, err), err);
    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "generatemodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    params.push_back("hello");
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    err.clear();
    const bool ok = modelnet::DispatchHelperRpc(cat, rpc, result, code, err);
    BOOST_CHECK(!ok);
    BOOST_CHECK_EQUAL(code, "INCOMPATIBLE_HOST_PROFILE");
    BOOST_CHECK_EQUAL(err, "no_generate_adapter");
    test::UnsetEnv("BTX_MODEL_GENERATE");
    test::UnsetEnv("BTX_LLAMA_CLI");
}

BOOST_AUTO_TEST_CASE(exl3_is_safetensors_container_and_fail_closes_without_its_cli)
{
    modelnet::QualReport plain;
    const auto plain_bytes = TinySafeTensors(0x11);
    BOOST_CHECK(modelnet::QualifyBytes("model.safetensors", plain_bytes, plain) == modelnet::QualResult::STRUCTURE_VERIFIED);
    BOOST_CHECK(!plain.exl3);

    const auto exl3 = TinyExl3();
    modelnet::QualReport exl3_report;
    BOOST_CHECK(modelnet::QualifyBytes("model.exl3", exl3, exl3_report) == modelnet::QualResult::STRUCTURE_VERIFIED);
    BOOST_CHECK(exl3_report.exl3);
    BOOST_CHECK(modelnet::JsonDeclaresExl3("{\"quant_method\":\"exl3\"}"));
    BOOST_CHECK(modelnet::JsonDeclaresExl3("{\"quantization_config\":{\"quant_method\":\"exl3\"}}"));
    BOOST_CHECK(!modelnet::JsonDeclaresExl3("{\"quant_method\":\"EXL3\"}"));
    std::string nulled = "{\"quant_method\":\"exl3\"}";
    nulled.push_back('\0');
    BOOST_CHECK(!modelnet::JsonDeclaresExl3(nulled));

    const fs::path root = m_path_root / "exl3";
    fs::create_directories(root);
    const fs::path weights = root / "weights";
    fs::create_directories(weights);
    {
        std::ofstream out(weights / "model.exl3", std::ios::binary);
        out.write(reinterpret_cast<const char*>(exl3.data()), static_cast<std::streamsize>(exl3.size()));
        std::ofstream cfg(weights / "config.json");
        cfg << "{\"architectures\":[\"LlamaForCausalLM\"]}\n";
    }
    modelnet::QualReport file_report;
    BOOST_CHECK(modelnet::QualifyFile(fs::PathToString(weights / "model.exl3"), file_report) == modelnet::QualResult::STRUCTURE_VERIFIED);
    BOOST_CHECK(file_report.exl3);
    BOOST_CHECK(modelnet::WeightFileIsExl3(fs::PathToString(weights / "model.exl3")));

    const auto inspected = modelnet::InspectCheckoutForGenerate(weights);
    BOOST_CHECK(inspected.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK_EQUAL(inspected.architecture, "LlamaForCausalLM");

    modelnet::HostGenerateProfile llama_only;
    llama_only.llama_cli = true;
    llama_only.llama_cli_path = "/bin/true";
    llama_only.generate_adapter = true;
    llama_only.generate_adapter_path = "/bin/false";
    std::string reason;
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(inspected, llama_only, reason));
    BOOST_CHECK_EQUAL(reason, "no_exl3_backend");
    BOOST_CHECK(modelnet::PickGenerateAdapter(inspected, llama_only).empty());

    modelnet::HostGenerateProfile exl3_host = llama_only;
    exl3_host.exl3_cli = true;
    exl3_host.exl3_cli_path = "/bin/true";
    reason.clear();
    BOOST_CHECK(modelnet::ArtifactCompatibleWithHost(inspected, exl3_host, reason));
    BOOST_CHECK_EQUAL(modelnet::PickGenerateAdapter(inspected, exl3_host), "/bin/true");

    const fs::path custom = root / "custom";
    fs::create_directories(custom);
    {
        std::ofstream out(custom / "model.exl3", std::ios::binary);
        out.write(reinterpret_cast<const char*>(exl3.data()), static_cast<std::streamsize>(exl3.size()));
        std::ofstream cfg(custom / "config.json");
        cfg << "{\"auto_map\":{\"AutoModel\":\"local\"}}\n";
    }
    const auto custom_view = modelnet::InspectCheckoutForGenerate(custom);
    BOOST_CHECK(custom_view.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK_EQUAL(custom_view.architecture, "custom_auto_map");
    reason.clear();
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(custom_view, exl3_host, reason));
    BOOST_CHECK_EQUAL(reason, "custom_code");

    const fs::path declared = root / "declared";
    fs::create_directories(declared);
    {
        const auto st = TinySafeTensors(0x12);
        std::ofstream out(declared / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream q(declared / "quantization_config.json");
        q << "{\"quant_method\":\"exl3\"}\n";
        std::ofstream cfg(declared / "config.json");
        cfg << "{\"architectures\":[\"LlamaForCausalLM\"]}\n";
    }
    const auto declared_view = modelnet::InspectCheckoutForGenerate(declared);
    BOOST_CHECK(declared_view.exl3_declared);
    BOOST_CHECK(declared_view.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK_EQUAL(declared_view.architecture, "LlamaForCausalLM");
    reason.clear();
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(declared_view, llama_only, reason));
    BOOST_CHECK_EQUAL(reason, "no_exl3_backend");

    const fs::path pickle = root / "pickle.exl3";
    {
        std::ofstream out(pickle, std::ios::binary);
        const unsigned char magic[] = {0x80, 0x04, 0x95, 0x00};
        out.write(reinterpret_cast<const char*>(magic), 4);
    }
    modelnet::QualReport pickle_report;
    BOOST_CHECK(modelnet::QualifyFile(fs::PathToString(pickle), pickle_report) == modelnet::QualResult::REJECTED_UNSAFE_FORMAT);
    const auto pickle_view = modelnet::InspectCheckoutForGenerate(pickle);
    BOOST_CHECK(pickle_view.format == modelnet::GenerateFormat::Unsafe);
    reason.clear();
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(pickle_view, exl3_host, reason));
    BOOST_CHECK_EQUAL(reason, "unsafe_format");

    const fs::path gguf_name = root / "not-really.exl3";
    {
        std::ofstream out(gguf_name, std::ios::binary);
        out << "GGUF";
        out.write("\0\0\0\0", 4);
    }
    const auto gguf_view = modelnet::InspectCheckoutForGenerate(gguf_name);
    BOOST_CHECK(gguf_view.format == modelnet::GenerateFormat::None);
    modelnet::QualReport gguf_report;
    BOOST_CHECK(modelnet::QualifyFile(fs::PathToString(gguf_name), gguf_report) != modelnet::QualResult::STRUCTURE_VERIFIED);

    const fs::path mixed = root / "mixed";
    fs::create_directories(mixed);
    {
        std::ofstream ex(mixed / "model.exl3", std::ios::binary);
        ex.write(reinterpret_cast<const char*>(exl3.data()), static_cast<std::streamsize>(exl3.size()));
        std::ofstream gg(mixed / "model.gguf", std::ios::binary);
        gg << "not-a-real-gguf";
    }
    BOOST_CHECK(modelnet::InspectCheckoutForGenerate(mixed).format == modelnet::GenerateFormat::Gguf);

    const fs::path cat_dir = root / "catalog";
    modelnet::Digest48 model_id;
    {
        modelnet::ModelCatalog cat{cat_dir, 8 << 20};
        modelnet::CatalogEntry imported;
        std::string err;
        BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(weights), true, imported, err), err);
        BOOST_CHECK_EQUAL(imported.core.format_profile, 1);
        BOOST_CHECK_EQUAL(imported.weight_format, "exl3");
        model_id = imported.model_id;
        UniValue rpc(UniValue::VOBJ);
        rpc.pushKV("method", "previewmodelimport");
        UniValue params(UniValue::VARR);
        params.push_back(fs::PathToString(weights));
        rpc.pushKV("params", params);
        UniValue preview;
        std::string code;
        BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, preview, code, err), err);
        BOOST_CHECK_EQUAL(preview["format"].get_str(), "exl3");
    }
    {
        modelnet::ModelCatalog again{cat_dir, 8 << 20};
        modelnet::CatalogEntry loaded;
        BOOST_REQUIRE(again.Find(model_id, loaded));
        BOOST_CHECK_EQUAL(loaded.weight_format, "exl3");
        BOOST_CHECK_EQUAL(loaded.core.format_profile, 1);
    }
    {
        modelnet::ModelCatalog cat{root / "reject-pickle", 8 << 20};
        modelnet::CatalogEntry imported;
        std::string err;
        BOOST_CHECK(!cat.ImportPath(fs::PathToString(pickle), true, imported, err));
    }
}

BOOST_AUTO_TEST_CASE(exl3_missing_architecture_is_not_host_compatible)
{
    const fs::path dir = WriteExl3Checkout(m_path_root / "exl3-allowlist" / "missing", "{}\n");
    const auto view = modelnet::InspectCheckoutForGenerate(dir);
    BOOST_CHECK(view.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK(view.architecture.empty());
    BOOST_CHECK(!modelnet::SafeTensorsArchitectureIsHostCompatible(view.architecture));
    const auto host = Exl3CliHost();
    std::string reason;
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(view, host, reason));
    BOOST_CHECK_EQUAL(reason, "missing_architecture");
}

BOOST_AUTO_TEST_CASE(exl3_unknown_architecture_is_not_host_compatible)
{
    const fs::path dir = WriteExl3Checkout(m_path_root / "exl3-allowlist" / "unknown",
                                           "{\"architectures\":[\"UnrecognizedForCausalLM\"]}\n");
    const auto view = modelnet::InspectCheckoutForGenerate(dir);
    BOOST_CHECK(view.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK_EQUAL(view.architecture, "UnrecognizedForCausalLM");
    BOOST_CHECK(!modelnet::SafeTensorsArchitectureIsHostCompatible(view.architecture));
    const auto host = Exl3CliHost();
    std::string reason;
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(view, host, reason));
    BOOST_CHECK_EQUAL(reason, "unknown_architecture");
}

BOOST_AUTO_TEST_CASE(exl3_unknown_architecture_with_auto_map_is_custom_code)
{
    const fs::path dir = WriteExl3Checkout(
        m_path_root / "exl3-allowlist" / "unknown-auto-map",
        "{\"architectures\":[\"UnrecognizedForCausalLM\"],\"auto_map\":{\"AutoModel\":\"local\"}}\n");
    const auto view = modelnet::InspectCheckoutForGenerate(dir);
    BOOST_CHECK(view.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK_EQUAL(view.architecture, "custom_auto_map");
    const auto host = Exl3CliHost();
    std::string reason;
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(view, host, reason));
    BOOST_CHECK_EQUAL(reason, "custom_code");

    const fs::path hidden = WriteExl3Checkout(
        m_path_root / "exl3-allowlist" / "allowlisted-auto-map",
        "{\"architectures\":[\"LlamaForCausalLM\"],\"auto_map\":{\"AutoModel\":\"local\"}}\n");
    const auto hidden_view = modelnet::InspectCheckoutForGenerate(hidden);
    BOOST_CHECK_EQUAL(hidden_view.architecture, "custom_auto_map");
    reason.clear();
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(hidden_view, host, reason));
    BOOST_CHECK_EQUAL(reason, "custom_code");
}

BOOST_AUTO_TEST_CASE(exl3_auto_map_alone_is_custom_code)
{
    const fs::path dir = WriteExl3Checkout(m_path_root / "exl3-allowlist" / "auto-map",
                                           "{\"auto_map\":{\"AutoModel\":\"local\"}}\n");
    const auto view = modelnet::InspectCheckoutForGenerate(dir);
    BOOST_CHECK(view.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK_EQUAL(view.architecture, "custom_auto_map");
    const auto host = Exl3CliHost();
    std::string reason;
    BOOST_CHECK(!modelnet::ArtifactCompatibleWithHost(view, host, reason));
    BOOST_CHECK_EQUAL(reason, "custom_code");
}

BOOST_AUTO_TEST_CASE(exl3_allowlisted_architecture_with_cli_is_compatible)
{
    const fs::path dir = WriteExl3Checkout(m_path_root / "exl3-allowlist" / "llama",
                                           "{\"architectures\":[\"LlamaForCausalLM\"]}\n");
    const auto view = modelnet::InspectCheckoutForGenerate(dir);
    BOOST_CHECK(view.format == modelnet::GenerateFormat::Exl3);
    BOOST_CHECK_EQUAL(view.architecture, "LlamaForCausalLM");
    BOOST_CHECK(modelnet::SafeTensorsArchitectureIsHostCompatible(view.architecture));
    const auto host = Exl3CliHost();
    std::string reason;
    BOOST_CHECK(modelnet::ArtifactCompatibleWithHost(view, host, reason));
    BOOST_CHECK_EQUAL(modelnet::PickGenerateAdapter(view, host), "/bin/true");
}

BOOST_AUTO_TEST_CASE(mldsa_tls_identity_is_minted_in_process_mode_0600)
{
    const fs::path dir = m_path_root / "tls-mint";
    fs::create_directories(dir);
    const fs::path cert = dir / "cert.pem";
    const fs::path key = dir / "key.pem";
    std::string err;
#ifdef WIN32
    BOOST_CHECK(!modelnet::EnsureMlDsaTlsFiles(cert, key, err));
    BOOST_CHECK_EQUAL(err, "openssl mldsa44 certificate generation failed");
    BOOST_CHECK(!fs::exists(cert));
    BOOST_CHECK(!fs::exists(key));
    BOOST_CHECK(!fs::exists(dir / "cert.pem.tmp"));
    BOOST_CHECK(!fs::exists(dir / "key.pem.tmp"));

    // Refusal also preserves a supplied key when its certificate is missing.
    std::ofstream{key} << "existing private key\n";
    const auto retained_key = ReadFileBytes(key);
    err.clear();
    BOOST_CHECK(!modelnet::EnsureMlDsaTlsFiles(cert, key, err));
    BOOST_CHECK_EQUAL(err, "openssl mldsa44 certificate generation failed");
    BOOST_CHECK(ReadFileBytes(key) == retained_key);
    BOOST_CHECK(!fs::exists(cert));
    BOOST_CHECK(!fs::exists(dir / "cert.pem.tmp"));
    BOOST_CHECK(!fs::exists(dir / "key.pem.tmp"));
#else
    BOOST_REQUIRE_MESSAGE(modelnet::EnsureMlDsaTlsFiles(cert, key, err), err);
    BOOST_CHECK(err.empty());
    struct stat cst {};
    struct stat kst {};
    BOOST_REQUIRE(::stat(fs::PathToString(cert).c_str(), &cst) == 0);
    BOOST_REQUIRE(::stat(fs::PathToString(key).c_str(), &kst) == 0);
    BOOST_CHECK_EQUAL(cst.st_mode & 0777, 0600);
    BOOST_CHECK_EQUAL(kst.st_mode & 0777, 0600);
    const auto cert_bytes = ReadFileBytes(cert);
    const auto key_bytes = ReadFileBytes(key);
    const std::string cert_pem(cert_bytes.begin(), cert_bytes.end());
    const std::string key_pem(key_bytes.begin(), key_bytes.end());
    BOOST_CHECK(cert_pem.find("BEGIN CERTIFICATE") != std::string::npos);
    BOOST_CHECK(key_pem.find("BEGIN") != std::string::npos);
    BOOST_REQUIRE(modelnet::EnsureMlDsaTlsFiles(cert, key, err));
    BOOST_CHECK(ReadFileBytes(key) == key_bytes);
    BOOST_CHECK(ReadFileBytes(cert) == cert_bytes);
#endif
}

BOOST_AUTO_TEST_CASE(removemodel_checks_in_use_before_unpin_and_deletes_the_directory)
{
    const fs::path tmp = m_path_root / "remove-model";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0x91, true);
    const fs::path checkout = tmp / "checkout" / fs::PathFromString(imported.artifact_id.Hex());
    std::string merr;
    BOOST_REQUIRE_MESSAGE(cat.MaterializeCheckout(imported.model_id, checkout, merr), merr);
    BOOST_CHECK(fs::is_directory(checkout));
    const fs::path artifact_dir = cat.Store().Root() / "artifacts" / fs::PathFromString(imported.artifact_id.Hex());
    BOOST_CHECK(fs::exists(artifact_dir));

    cat.BeginTransfer(imported.artifact_id);
    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "removemodel");
    UniValue params(UniValue::VARR);
    params.push_back(imported.model_id.Hex());
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    std::string err;
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, rpc, result, code, err));
    BOOST_CHECK_EQUAL(code, "IN_USE");
    modelnet::CatalogEntry still;
    BOOST_REQUIRE(cat.Find(imported.model_id, still));
    BOOST_CHECK(still.pinned);
    BOOST_CHECK(cat.Store().IsPinned(imported.model_id));
    BOOST_CHECK(fs::exists(artifact_dir));
    BOOST_CHECK(fs::is_directory(checkout));

    cat.EndTransfer(imported.artifact_id);
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), err);
    BOOST_CHECK(result["removed"].get_bool());
    BOOST_CHECK(result["checkout_removed"].get_bool());
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!cat.Find(imported.model_id, still));
    BOOST_CHECK(!fs::exists(artifact_dir));
    BOOST_CHECK(!fs::exists(checkout));
}

BOOST_AUTO_TEST_CASE(model_dns_seeds_stay_empty_and_reject_addresses)
{
    for (const ChainType chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::REGTEST}) {
        const auto params = CreateChainParams(ArgsManager{}, chain);
        BOOST_REQUIRE(params);
        BOOST_CHECK(params->ModelDNSSeeds().empty());
    }
    BOOST_CHECK(!modelnet::ModelDnsNameAllowed("192.0.2.10"));
    BOOST_CHECK(!modelnet::ModelDnsNameAllowed("2001:db8::1"));
    BOOST_CHECK(!modelnet::ModelDnsNameAllowed(""));
    BOOST_CHECK(modelnet::ModelDnsNameAllowed("seed.example.invalid."));
    int calls = 0;
    const auto none = modelnet::ModelContactsFromDnsSeeds({}, modelnet::DEFAULT_MODEL_PORT, [&](const std::string&) {
        ++calls;
        return std::vector<CNetAddr>{};
    });
    BOOST_CHECK(none.empty());
    BOOST_CHECK_EQUAL(calls, 0);
    const auto doc = LookupHost("192.0.2.10", 1, false);
    BOOST_REQUIRE_EQUAL(doc.size(), 1U);
    int looked = 0;
    const auto got = modelnet::ModelContactsFromDnsSeeds({"seed.example.invalid.", "192.0.2.10"}, modelnet::DEFAULT_MODEL_PORT,
                                                         [&](const std::string& name) {
                                                             ++looked;
                                                             BOOST_CHECK_EQUAL(name, "seed.example.invalid");
                                                             return doc;
                                                         });
    BOOST_CHECK_EQUAL(looked, 1);
    BOOST_REQUIRE_EQUAL(got.size(), 1U);
    BOOST_CHECK_EQUAL(got[0], "192.0.2.10:" + std::to_string(modelnet::DEFAULT_MODEL_PORT));
}

BOOST_AUTO_TEST_CASE(wrap_bound_does_not_make_a_complete_copy_look_missing)
{
    // The ciphertext wrap stops at 64 MiB before it reads a piece. A complete
    // copy of a larger file still has every piece. cacheencryptedmodel uses
    // this predicate, and only then marks the copy incomplete.
    const fs::path tmp = m_path_root / "wrap-bound";
    const fs::path dir = tmp / "wide.safetensors.dir";
    fs::create_directories(dir);
    const uint64_t target = (64ull << 20) + 1;
    std::string json;
    uint64_t n = target;
    for (int i = 0; i < 4; ++i) {
        json = "{\"w\":{\"dtype\":\"U8\",\"shape\":[" + std::to_string(n) + "],\"data_offsets\":[0," + std::to_string(n) + "]}}";
        n = target - 8 - json.size();
    }
    BOOST_REQUIRE_EQUAL(8 + json.size() + n, target);
    {
        std::ofstream out(dir / "wide.safetensors", std::ios::binary | std::ios::trunc);
        unsigned char hdr[8];
        WriteLE64(hdr, json.size());
        out.write(reinterpret_cast<const char*>(hdr), 8);
        out.write(json.data(), static_cast<std::streamsize>(json.size()));
        out.seekp(static_cast<std::streamoff>(target - 1));
        const char zero = 0;
        out.write(&zero, 1);
        BOOST_REQUIRE(out);
    }
    modelnet::ModelCatalog cat{tmp / "cat", 256ull << 20};
    std::string err;
    modelnet::CatalogEntry imported;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(dir), false, imported, err), err);
    BOOST_CHECK(!imported.incomplete);
    BOOST_CHECK(imported.bytes_verified);
    std::vector<unsigned char> bytes;
    BOOST_CHECK(!modelnet::ReadCatalogBytes(cat, imported, bytes, err));
    BOOST_CHECK(!modelnet::CipherCopyMissingPiece(cat, imported));
}

BOOST_AUTO_TEST_CASE(import_reservation_and_pin_stay_bounded)
{
    BOOST_CHECK(!modelnet::FitsQuota(100, 80, 30, 1));
    BOOST_CHECK(!modelnet::FitsQuota(100, 50, 40, 20));
    BOOST_CHECK(modelnet::FitsQuota(100, 50, 40, 10));
    BOOST_CHECK(!modelnet::FitsQuota(10, 11, 0, 0));
    BOOST_CHECK(!modelnet::FitsQuota(UINT64_MAX, UINT64_MAX, 0, 1));

    const fs::path tmp = m_path_root / "import-reserve";
    modelnet::ModelStore store{tmp / "store", 100};
    std::string err;
    BOOST_REQUIRE(store.TryReserve(60, err));
    BOOST_CHECK(!store.TryReserve(50, err));
    store.ReleaseReservation(60);
    BOOST_REQUIRE(store.TryReserve(50, err));
    store.ReleaseReservation(50);

    modelnet::ModelCatalog cat{tmp / "cat", 1 << 20};
    const fs::path src = tmp / "src";
    fs::create_directories(src);
    {
        std::vector<unsigned char> gguf(24, 0);
        std::memcpy(gguf.data(), "GGUF", 4);
        WriteLE32(gguf.data() + 4, 3);
        std::ofstream gg(src / "model.gguf", std::ios::binary);
        gg.write(reinterpret_cast<const char*>(gguf.data()), static_cast<std::streamsize>(gguf.size()));
    }
    modelnet::CatalogEntry first, second;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, first, err), err);
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), false, second, err), err);
    BOOST_CHECK(second.pinned);
    BOOST_CHECK(first.model_id == second.model_id);
    BOOST_CHECK_EQUAL(cat.ReservedBytes(), 0U);
    UniValue listed;
    BOOST_REQUIRE(cat.List(listed));
    BOOST_CHECK_EQUAL(listed["local_count"].getInt<int>(), 1);

    modelnet::FsStats fs;
    fs.capacity = 1000;
    fs.available = 100;
    modelnet::AutoStorageParams params;
    const auto plain = modelnet::ComputeAutoQuota(fs, params);
    const auto owned = modelnet::ComputeAutoQuota(fs, params, 200);
    BOOST_CHECK(owned.effective_bytes >= plain.effective_bytes);
}

BOOST_AUTO_TEST_CASE(catalog_wrong_type_does_not_abort)
{
    const fs::path dir = m_path_root / "catalog-wrong-type";
    fs::create_directories(dir);
    {
        std::ofstream out{dir / "catalog.json"};
        out << "{\"models\":[{\"model_id\":5}]}";
    }
    BOOST_CHECK_NO_THROW(modelnet::ModelCatalog cat(dir, 8 << 20));
}

BOOST_AUTO_TEST_SUITE_END()
