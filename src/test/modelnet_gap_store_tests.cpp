// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// N-06  PutVerifiedPiece must not treat an existing .piece as verified.
// N-06  GetPiece must refuse files larger than PIECE_SIZE without unbounded reads.

#include <modelnet/store.h>
#include <test/util/setup_common.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32
#include <csignal>
#include <sys/resource.h>
#endif

BOOST_FIXTURE_TEST_SUITE(modelnet_gap_store_tests, BasicTestingSetup)

namespace {

fs::path PiecePath(const modelnet::ModelStore& store, const modelnet::Digest48& artifact,
                   uint32_t file_index, uint32_t piece_index)
{
    return store.Root() / fs::PathFromString("artifacts") / fs::PathFromString(artifact.Hex()) /
           fs::PathFromString(std::to_string(file_index)) /
           fs::PathFromString(std::to_string(piece_index) + ".piece");
}

void WriteBytes(const fs::path& path, const std::vector<unsigned char>& bytes)
{
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    BOOST_REQUIRE(out);
    if (!bytes.empty()) {
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    out.flush();
    BOOST_REQUIRE(out);
}

//! Runs fn(0) .. fn(n - 1) on n threads that start at the same moment, and
//! waits for all of them.
template <typename Fn>
void RunAtOnce(int n, Fn fn)
{
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    for (int t = 0; t < n; ++t) {
        threads.emplace_back([&, t] {
            while (!go.load()) std::this_thread::yield();
            fn(t);
        });
    }
    go = true;
    for (auto& thread : threads) thread.join();
}

} // namespace

BOOST_AUTO_TEST_CASE(put_verified_piece_rejects_truncated_garbage_existing)
{
    const fs::path tmp = m_path_root / fs::PathFromString("n06-put");
    modelnet::ModelStore store{tmp, /*quota*/ 1 << 20};
    modelnet::Digest48 art{};
    art.data[0] = 0x06;
    const std::vector<unsigned char> good{'n', '0', '6', '-', 'p', 'i', 'e', 'c', 'e'};
    const auto leaf = modelnet::ChunkLeaf(0, good);
    const fs::path piece = PiecePath(store, art, 0, 0);
    std::string err;

    WriteBytes(piece, std::vector<unsigned char>{'g', 'a', 'r', 'b'});
    BOOST_CHECK(!store.PutVerifiedPiece(art, 0, 0, good, leaf, err));
    BOOST_CHECK(!err.empty());

    err.clear();
    WriteBytes(piece, std::vector<unsigned char>(good.size(), 'x'));
    BOOST_CHECK(!store.PutVerifiedPiece(art, 0, 0, good, leaf, err));
    BOOST_CHECK(!err.empty());

    std::error_code ec;
    std::filesystem::remove(piece, ec);
    err.clear();
    BOOST_REQUIRE_MESSAGE(store.PutVerifiedPiece(art, 0, 0, good, leaf, err), err);
    err.clear();
    BOOST_REQUIRE_MESSAGE(store.PutVerifiedPiece(art, 0, 0, good, leaf, err), err);
    std::vector<unsigned char> got;
    BOOST_REQUIRE(store.GetPiece(art, 0, 0, got, err));
    BOOST_CHECK(got == good);
}

BOOST_AUTO_TEST_CASE(get_piece_rejects_8mib_planted_file)
{
    const fs::path tmp = m_path_root / fs::PathFromString("n06-get");
    modelnet::ModelStore store{tmp, /*quota*/ 1 << 20};
    modelnet::Digest48 art{};
    art.data[0] = 0x16;
    const fs::path piece = PiecePath(store, art, 0, 0);
    fs::create_directories(piece.parent_path());
    {
        std::ofstream out(piece, std::ios::binary | std::ios::trunc);
        BOOST_REQUIRE(out);
        out.seekp(static_cast<std::streamoff>(8 * modelnet::MIB - 1));
        out.put('\0');
        BOOST_REQUIRE(out);
    }
    std::error_code ec;
    const auto planted = std::filesystem::file_size(piece, ec);
    BOOST_REQUIRE(!ec);
    BOOST_REQUIRE_EQUAL(static_cast<uint64_t>(planted), uint64_t{8} * modelnet::MIB);

    std::vector<unsigned char> out;
    std::string err;
    BOOST_CHECK(!store.GetPiece(art, 0, 0, out, err));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK(out.empty());
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(short_writes_preserve_piece_metadata_and_remove_staging)
{
    const fs::path root = m_path_root / "piece-short-write";
    modelnet::ModelStore store{root, 1 << 20};
    const modelnet::Digest48 artifact{};
    const std::vector<unsigned char> bytes(128, 42);
    const auto leaf = modelnet::ChunkLeaf(0, bytes);
    std::string err;
    auto index = [&](uint64_t size) { return store.SavePieceIndex(artifact, 0, {size, leaf, {leaf}}, err); };
    auto proof = [&](uint64_t size) { return store.SavePieceProof(artifact, 0, 0, size, leaf, {leaf}, err); };
    auto piece = [&] { return store.PutVerifiedPiece(artifact, 0, 0, bytes, leaf, err); };
    BOOST_REQUIRE(index(64));
    BOOST_REQUIRE(proof(64));
    struct FileLimit {
        struct rlimit original {};
        decltype(std::signal(SIGXFSZ, SIG_IGN)) handler{SIG_ERR};
        ~FileLimit()
        {
            if (handler == SIG_ERR) return;
            ::setrlimit(RLIMIT_FSIZE, &original);
            std::signal(SIGXFSZ, handler);
        }
    };
    bool index_ok, proof_ok, piece_ok;
    {
        FileLimit limit;
        BOOST_REQUIRE(::getrlimit(RLIMIT_FSIZE, &limit.original) == 0);
        limit.handler = std::signal(SIGXFSZ, SIG_IGN);
        BOOST_REQUIRE(limit.handler != SIG_ERR);
        auto shortened = limit.original;
        shortened.rlim_cur = 8;
        BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &shortened) == 0);
        index_ok = index(128);
        proof_ok = proof(128);
        piece_ok = piece();
    }
    BOOST_CHECK(!index_ok);
    BOOST_CHECK(!proof_ok);
    BOOST_CHECK(!piece_ok);
    BOOST_CHECK(!store.HasPiece(artifact, 0, 0));
    BOOST_CHECK_EQUAL(store.UsedBytes(), 0U);
    BOOST_CHECK(fs::is_empty(root / "tmp"));

    modelnet::PieceIndex loaded;
    uint64_t size = 0;
    modelnet::Digest48 proof_root;
    std::vector<modelnet::Digest48> siblings;
    auto read_proof = [&] { return store.LoadPieceProof(artifact, 0, 0, size, proof_root, siblings, err); };
    BOOST_REQUIRE(store.LoadPieceIndex(artifact, 0, loaded, err));
    BOOST_CHECK_EQUAL(loaded.file_size, 64U);
    BOOST_REQUIRE(read_proof());
    BOOST_CHECK_EQUAL(size, 64U);

    BOOST_REQUIRE(index(128));
    BOOST_REQUIRE(proof(128));
    BOOST_REQUIRE(piece());
    BOOST_CHECK_EQUAL(store.UsedBytes(), bytes.size());
    std::vector<unsigned char> loaded_piece;
    BOOST_REQUIRE(store.GetPiece(artifact, 0, 0, loaded_piece, err));
    BOOST_CHECK(loaded_piece == bytes);
    BOOST_REQUIRE(store.LoadPieceIndex(artifact, 0, loaded, err));
    BOOST_CHECK_EQUAL(loaded.file_size, 128U);
    BOOST_REQUIRE(read_proof());
    BOOST_CHECK_EQUAL(size, 128U);
    BOOST_CHECK(fs::is_empty(root / "tmp"));

    const auto dir = PiecePath(store, artifact, 0, 0).parent_path();
    WriteBytes(dir / "index.json", {'{', '"'});
    WriteBytes(dir / "0.proof.json", {'{', '"'});
    BOOST_CHECK(!store.LoadPieceIndex(artifact, 0, loaded, err));
    BOOST_CHECK(!read_proof());
}
#endif

// Separate retrieve jobs, imports and file-stream copies put pieces into one
// store from their own threads, while the catalog removes artifacts, recounts
// the store and reads the count. The count and the quota must hold for all of
// them together.

BOOST_AUTO_TEST_CASE(concurrent_puts_stay_within_the_quota)
{
    const fs::path root = m_path_root / "quota-concurrent";
    constexpr size_t SIZE{64 * 1024};
    modelnet::ModelStore store{root, 5 * SIZE};
    modelnet::Digest48 art{};
    art.data[0] = 0x10;
    std::vector<int> ok(16, 0);
    std::vector<std::string> errs(16);
    RunAtOnce(16, [&](int t) {
        const std::vector<unsigned char> bytes(SIZE, static_cast<unsigned char>(t + 1));
        ok[t] = store.PutVerifiedPiece(art, 0, t, bytes, modelnet::ChunkLeaf(t, bytes), errs[t]) ? 1 : 0;
    });
    // Room for five pieces: exactly five fit, the rest are refused for the
    // quota, and the count says so.
    BOOST_CHECK_EQUAL(std::count(ok.begin(), ok.end(), 1), 5);
    for (int t = 0; t < 16; ++t) {
        if (!ok[t]) BOOST_CHECK_EQUAL(errs[t], "disk quota");
    }
    BOOST_CHECK_EQUAL(store.UsedBytes(), 5 * SIZE);
    BOOST_CHECK_EQUAL(modelnet::ModelStore(root, 5 * SIZE).UsedBytes(), 5 * SIZE);
    BOOST_CHECK(fs::is_empty(root / "tmp"));
}

BOOST_AUTO_TEST_CASE(concurrent_puts_of_one_piece_count_it_once)
{
    const fs::path root = m_path_root / "same-piece-concurrent";
    const std::vector<unsigned char> bytes(64 * 1024, 0x5a);
    modelnet::ModelStore store{root, 1 << 20};
    modelnet::Digest48 art{};
    art.data[0] = 0x11;
    const auto leaf = modelnet::ChunkLeaf(0, bytes);
    std::vector<int> ok(8, 0);
    RunAtOnce(8, [&](int t) {
        std::string err;
        ok[t] = store.PutVerifiedPiece(art, 0, 0, bytes, leaf, err) ? 1 : 0;
    });
    BOOST_CHECK_EQUAL(std::count(ok.begin(), ok.end(), 1), 8);
    BOOST_CHECK_EQUAL(store.UsedBytes(), bytes.size());
    BOOST_CHECK(fs::is_empty(root / "tmp"));
}

BOOST_AUTO_TEST_CASE(recount_during_puts_keeps_the_count)
{
    const fs::path root = m_path_root / "recount-concurrent";
    constexpr size_t SIZE{16 * 1024};
    constexpr uint32_t WRITERS{4}, PIECES{4}, ROUNDS{8};
    modelnet::ModelStore store{root, 1 << 24};
    modelnet::Digest48 art{};
    art.data[0] = 0x12;
    int recounts{0};
    for (uint32_t round = 0; round < ROUNDS; ++round) {
        std::atomic<uint32_t> writing{WRITERS};
        std::atomic<int> failed{0};
        RunAtOnce(WRITERS + 1, [&](int t) {
            if (static_cast<uint32_t>(t) == WRITERS) {
                // Recount, and set and read the quota, while the puts run.
                do {
                    store.RecountUsed();
                    store.SetQuotaBytes(1 << 24);
                    (void)store.QuotaBytes();
                    ++recounts;
                    std::this_thread::sleep_for(std::chrono::microseconds{100});
                } while (writing.load() > 0);
                return;
            }
            for (uint32_t i = 0; i < PIECES; ++i) {
                const uint32_t index = (round * WRITERS + t) * PIECES + i;
                const std::vector<unsigned char> bytes(SIZE, static_cast<unsigned char>(index));
                std::string err;
                if (!store.PutVerifiedPiece(art, 0, index, bytes, modelnet::ChunkLeaf(index, bytes), err)) ++failed;
            }
            --writing;
        });
        BOOST_REQUIRE_EQUAL(failed.load(), 0);
        BOOST_REQUIRE_EQUAL(store.UsedBytes(), (round + 1) * WRITERS * PIECES * SIZE);
    }
    BOOST_CHECK(recounts > 0);
    store.RecountUsed();
    BOOST_CHECK_EQUAL(store.UsedBytes(), ROUNDS * WRITERS * PIECES * SIZE);
}

BOOST_AUTO_TEST_CASE(concurrent_deletes_of_one_piece_count_it_once)
{
    const fs::path root = m_path_root / "same-delete-concurrent";
    constexpr size_t SIZE{16 * 1024};
    modelnet::ModelStore store{root, 1 << 20};
    modelnet::Digest48 art{};
    art.data[0] = 0x14;
    std::string err;
    for (uint32_t i = 1; i <= 4; ++i) {
        const std::vector<unsigned char> bytes(SIZE, static_cast<unsigned char>(i));
        BOOST_REQUIRE_MESSAGE(store.PutVerifiedPiece(art, 0, i, bytes, modelnet::ChunkLeaf(i, bytes), err), err);
    }
    const std::vector<unsigned char> bytes(SIZE, 0x66);
    const auto leaf = modelnet::ChunkLeaf(0, bytes);
    for (int round = 0; round < 20; ++round) {
        BOOST_REQUIRE_MESSAGE(store.PutVerifiedPiece(art, 0, 0, bytes, leaf, err), err);
        RunAtOnce(8, [&](int) {
            std::string derr;
            store.DeletePiece(art, 0, 0, derr);
        });
        BOOST_REQUIRE(!store.HasPiece(art, 0, 0));
        BOOST_REQUIRE_EQUAL(store.UsedBytes(), 4 * SIZE);
    }
    BOOST_CHECK_EQUAL(modelnet::ModelStore(root, 1 << 20).UsedBytes(), 4 * SIZE);
}

BOOST_AUTO_TEST_CASE(remove_artifact_during_puts_keeps_the_count)
{
    const fs::path root = m_path_root / "remove-concurrent";
    constexpr size_t SIZE{16 * 1024};
    constexpr int PUTTERS{4};
    modelnet::ModelStore store{root, 1 << 24};
    modelnet::Digest48 kept{}, removed{};
    kept.data[0] = 0x16;
    removed.data[0] = 0x17;
    const auto piece = [&](uint32_t i) { return std::vector<unsigned char>(SIZE, static_cast<unsigned char>(i + 1)); };
    std::string err;
    for (uint32_t i = 0; i < 4; ++i) {
        const auto bytes = piece(i);
        BOOST_REQUIRE_MESSAGE(store.PutVerifiedPiece(kept, 0, i, bytes, modelnet::ChunkLeaf(i, bytes), err), err);
    }
    for (int round = 0; round < 20; ++round) {
        // The artifact holds pieces when the removal starts, and new puts into it start with it.
        for (uint32_t i = 0; i < 4; ++i) {
            const auto bytes = piece(i);
            BOOST_REQUIRE_MESSAGE(store.PutVerifiedPiece(removed, 0, i, bytes, modelnet::ChunkLeaf(i, bytes), err), err);
        }
        RunAtOnce(PUTTERS + 1, [&](int t) {
            std::string terr;
            if (t == 0) {
                store.RemoveArtifact(removed, terr);
                return;
            }
            const uint32_t i{3 + static_cast<uint32_t>(t)};
            const auto bytes = piece(i);
            (void)store.PutVerifiedPiece(removed, 0, i, bytes, modelnet::ChunkLeaf(i, bytes), terr);
        });
        BOOST_REQUIRE_EQUAL(store.UsedBytes(), modelnet::ModelStore(root, 1 << 24).UsedBytes());
    }
    BOOST_CHECK(fs::is_empty(root / "tmp"));
}

// One thread: a put at the quota edge, a lowered quota and a zero quota.
BOOST_AUTO_TEST_CASE(put_fills_the_quota_to_the_byte)
{
    const fs::path root = m_path_root / "quota-edge";
    modelnet::ModelStore store{root, 4000};
    modelnet::Digest48 art{};
    art.data[0] = 0x13;
    std::string err;
    auto put = [&](uint32_t index, size_t size) {
        const std::vector<unsigned char> bytes(size, static_cast<unsigned char>(index + 1));
        err.clear();
        return store.PutVerifiedPiece(art, 0, index, bytes, modelnet::ChunkLeaf(index, bytes), err);
    };
    BOOST_REQUIRE_MESSAGE(put(0, 3000), err);
    BOOST_CHECK(!put(1, 1001));
    BOOST_CHECK_EQUAL(err, "disk quota");
    BOOST_CHECK(fs::is_empty(root / "tmp"));
    BOOST_CHECK(!store.HasPiece(art, 0, 1));
    BOOST_REQUIRE_MESSAGE(put(1, 1000), err);
    BOOST_CHECK_EQUAL(store.UsedBytes(), 4000U);
    BOOST_CHECK(!put(2, 1));
    // A quota lowered below what is stored refuses every new piece.
    store.SetQuotaBytes(2000);
    BOOST_CHECK(!put(2, 1));
    BOOST_CHECK_EQUAL(err, "disk quota");
    BOOST_CHECK_EQUAL(store.UsedBytes(), 4000U);
    // No quota at all refuses with its own reason.
    store.SetQuotaBytes(0);
    BOOST_CHECK(!put(2, 1));
    BOOST_CHECK(err.rfind("payload storage is 0", 0) == 0);
    BOOST_CHECK(fs::is_empty(root / "tmp"));
}

// The helper's main loop sets the AUTO quota every minute while its RPC workers
// and the watch-folder thread read it (ImportPath, getmodelnetworkinfo, checkmodelsetup).
// Run under ThreadSanitizer, this case reports a data race when QuotaBytes()
// reads the quota without the store lock that SetQuotaBytes() writes it under.
BOOST_AUTO_TEST_CASE(quota_read_while_the_quota_changes)
{
    modelnet::ModelStore store{m_path_root / "quota-read-concurrent", 1000};
    // The values differ in the high word, so a torn read fails the case on a 32-bit build.
    constexpr uint64_t HIGH{(uint64_t{1} << 32) + 2000};
    std::atomic<bool> done{false};
    bool only_set_values{true};
    uint64_t reads{0};
    RunAtOnce(2, [&](int t) {
        if (t == 0) {
            for (int i = 0; i < 20000; ++i) store.SetQuotaBytes(i % 2 ? 1000 : HIGH);
            done = true;
            return;
        }
        do {
            const uint64_t quota{store.QuotaBytes()};
            if (quota != 1000 && quota != HIGH) only_set_values = false;
            ++reads;
        } while (!done.load());
    });
    BOOST_CHECK(reads > 0);
    BOOST_CHECK(only_set_values);
    BOOST_CHECK_EQUAL(store.QuotaBytes(), 1000U);
}

BOOST_AUTO_TEST_SUITE_END()
