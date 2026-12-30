// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// B0 DISC-01..08 / STORE-01..08 at the library level (no WAN, no chain, no CUDA).
// Packaged acceptance-matrix.csv stays NOT_RUN.
//
// DISC-01  disc_01_cpu_router_introduces_hosts
// DISC-02  disc_02_sendmodels_not_useful_address
// DISC-03  disc_03_hidden_monetary_endpoints  (same surface as v11_resolve_10)
// DISC-04  disc_04_independent_bootstrap
// DISC-05  disc_05_router_loss_hosts_remain
// DISC-06  disc_06_stale_record_eviction
// DISC-07  disc_07_sybil_bounds
// DISC-08  disc_08_fresh_datadir_empty_peers
// STORE-01 store_01_multi_source_resume
// STORE-02 store_02_corrupt_piece_rejected
// STORE-03 store_03_whole_file_hash_mismatch
// STORE-04 store_04_metainfo_must_agree
// STORE-05 store_05_disk_exhaustion_preserves
// STORE-06 store_06_unsafe_paths_rejected
// STORE-07 store_07_crash_recovery_committed_pieces
// STORE-08 store_08_gc_pins_prevent_eviction

#include <crypto/common.h>
#include <modelnet/catalog.h>
#include <modelnet/helper.h>
#include <modelnet/policy.h>
#include <modelnet/pq1_runtime.h>
#include <modelnet/protocol.h>
#include <modelnet/qualification.h>
#include <modelnet/router.h>
#include <modelnet/store.h>
#include <modelnet/verified_manifest.h>
#include <protocol.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(modelnet_b0_disc_store_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> TinySafeTensors(unsigned char tag)
{
    const std::string json = "{\"__metadata__\":{\"t\":\"" + std::to_string(static_cast<int>(tag)) + "\"}}";
    std::vector<unsigned char> st(8 + json.size(), 0);
    WriteLE64(st.data(), json.size());
    std::memcpy(st.data() + 8, json.data(), json.size());
    return st;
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
    BOOST_REQUIRE(!imported.core.files.empty());
    return imported;
}

} // namespace

BOOST_AUTO_TEST_CASE(disc_01_cpu_router_introduces_hosts)
{
    BOOST_CHECK_EQUAL(modelnet::MAX_ROUTER_CONTACTS, 8);
    BOOST_CHECK_EQUAL(modelnet::MAX_CONCURRENT_RESOLVE_QUERIES, 4);

    modelnet::ResolveQueryPlan plan;
    BOOST_REQUIRE(modelnet::PlanRouterQueries({"192.0.2.10:29447", "192.0.2.11:29447"}, {}, plan));
    BOOST_REQUIRE_EQUAL(plan.contacts.size(), 2);
    BOOST_CHECK_EQUAL(plan.contacts[0], "192.0.2.10:29447");
    BOOST_CHECK_EQUAL(plan.contacts[1], "192.0.2.11:29447");
    BOOST_CHECK_LE(plan.contacts.size(), static_cast<size_t>(modelnet::MAX_ROUTER_CONTACTS));
    BOOST_CHECK_LE(plan.max_concurrent, modelnet::MAX_CONCURRENT_RESOLVE_QUERIES);
    BOOST_CHECK(!plan.reserved_independent);

    std::vector<std::string> many;
    for (int i = 0; i < 12; ++i) many.push_back("203.0.113." + std::to_string(i) + ":1");
    modelnet::ResolveQueryPlan capped;
    BOOST_REQUIRE(modelnet::PlanRouterQueries(many, {}, capped));
    BOOST_CHECK_EQUAL(capped.contacts.size(), static_cast<size_t>(modelnet::MAX_ROUTER_CONTACTS));

    modelnet::RouterCache cache;
    modelnet::SignedRecordHint a, b;
    a.record_id.data[0] = 0x01;
    b.record_id.data[0] = 0x02;
    a.kind = b.kind = 1;
    a.expiry = b.expiry = 100;
    a.signed_ok = b.signed_ok = true;
    a.provider_id = "host-a";
    b.provider_id = "host-b";
    std::string err;
    BOOST_REQUIRE(cache.Insert(a, /*now=*/10, err));
    BOOST_REQUIRE(cache.Insert(b, /*now=*/10, err));
    BOOST_CHECK_EQUAL(cache.LookupExact(a.record_id, 10).size(), 1);
    BOOST_CHECK_EQUAL(cache.LookupExact(b.record_id, 10).size(), 1);
    BOOST_CHECK(!modelnet::ModelWorkTakesConsensusLock());
}

BOOST_AUTO_TEST_CASE(disc_02_sendmodels_not_useful_address)
{
    BOOST_CHECK(!MayHaveUsefulAddressDB(NODE_MODEL_RELAY));
    BOOST_CHECK(!MayHaveUsefulAddressDB(NODE_MODEL_HOST));
    BOOST_CHECK(!MayHaveUsefulAddressDB(ServiceFlags(NODE_MODEL_RELAY | NODE_MODEL_HOST)));
    BOOST_CHECK(MayHaveUsefulAddressDB(NODE_NETWORK));
    BOOST_CHECK((SeedsServiceFlags() & NODE_MODEL_RELAY) == 0);
    BOOST_CHECK((SeedsServiceFlags() & NODE_MODEL_HOST) == 0);
    BOOST_CHECK_LE(std::strlen(NetMsgType::SENDMODELS), 12U);

    modelnet::SendModels msg;
    msg.version = modelnet::MODEL_PROTOCOL_VERSION;
    msg.role_mask = modelnet::ROLE_HOST | modelnet::ROLE_RELAY;
    std::vector<unsigned char> wire;
    std::string err;
    BOOST_REQUIRE(modelnet::SerializeSendModels(msg, wire, err));
    BOOST_CHECK_EQUAL(wire.size(), modelnet::SENDMODELS_BYTES);
    modelnet::SendModels parsed;
    BOOST_REQUIRE(modelnet::ParseSendModels(wire, parsed, err));
    BOOST_CHECK_EQUAL(parsed.version, modelnet::MODEL_PROTOCOL_VERSION);
    BOOST_CHECK_EQUAL(parsed.role_mask, msg.role_mask);
    BOOST_CHECK(!modelnet::ModelWorkTakesConsensusLock());
}

BOOST_AUTO_TEST_CASE(disc_03_hidden_monetary_endpoints)
{
    // Same library surface as v11_resolve_10_monetary_endpoints_hidden.
    const fs::path tmp = m_path_root / "disc-03";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    std::string err;
    for (const std::string method : {"getnewaddress", "sendtoaddress", "listunspent", "dumpwallet", "signrawtransaction"}) {
        UniValue rpc(UniValue::VOBJ);
        rpc.pushKV("method", method);
        rpc.pushKV("params", UniValue(UniValue::VARR));
        UniValue result;
        std::string code;
        err.clear();
        BOOST_CHECK_MESSAGE(!modelnet::DispatchHelperRpc(cat, rpc, result, code, err), method);
        BOOST_CHECK_EQUAL(code, "METHOD_NOT_FOUND");
    }
    for (const std::string path : {"/btx-model/2/wallet/dump", "/btx-model/2/sendtoaddress", "/btx-model/2/wallet"}) {
        modelnet::NativeRequest req;
        req.method = "GET";
        req.path = path;
        modelnet::NativeResponse resp;
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, req, resp));
        BOOST_CHECK_EQUAL(resp.status, 404);
    }
    const UniValue caps = modelnet::CapabilitiesObject();
    const std::string dumped = caps.write();
    BOOST_CHECK(dumped.find("attestor") == std::string::npos);
    BOOST_CHECK(dumped.find("/rest/") == std::string::npos);
    BOOST_CHECK(dumped.find("addnode") == std::string::npos);
    BOOST_CHECK(!caps.exists("header_source"));
    BOOST_CHECK(!caps.exists("attestor_endpoint"));
    BOOST_CHECK_EQUAL(caps["automatic_spend_atoms"].getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(disc_04_independent_bootstrap)
{
    modelnet::ResolveQueryPlan only_ind;
    BOOST_REQUIRE(modelnet::PlanRouterQueries({}, {"198.51.100.9:8443"}, only_ind));
    BOOST_REQUIRE_EQUAL(only_ind.contacts.size(), 1);
    BOOST_CHECK_EQUAL(only_ind.contacts[0], "198.51.100.9:8443");
    BOOST_CHECK(only_ind.reserved_independent);

    std::vector<std::string> preferred;
    for (int i = 0; i < 10; ++i) preferred.push_back("203.0.113." + std::to_string(i) + ":8443");
    modelnet::ResolveQueryPlan mixed;
    BOOST_REQUIRE(modelnet::PlanRouterQueries(preferred, {"198.51.100.9:8443"}, mixed));
    BOOST_CHECK_LE(mixed.contacts.size(), static_cast<size_t>(modelnet::MAX_ROUTER_CONTACTS));
    BOOST_CHECK(mixed.reserved_independent);
    bool saw_ind = false;
    for (const auto& c : mixed.contacts) {
        if (c == "198.51.100.9:8443") saw_ind = true;
    }
    BOOST_CHECK(saw_ind);
}

BOOST_AUTO_TEST_CASE(disc_05_router_loss_hosts_remain)
{
    const fs::path tmp = m_path_root / "disc-05";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    cat.AddPeer("192.0.2.10:29447");
    cat.AddPeer("192.0.2.11:29447");
    BOOST_CHECK_EQUAL(cat.Peers().size(), 2);

    modelnet::ResolveQueryPlan with_router;
    BOOST_REQUIRE(modelnet::PlanRouterQueries(cat.Peers(), {"independent.example:8443"}, with_router));
    BOOST_CHECK(with_router.reserved_independent);

    modelnet::RouterCache cache;
    modelnet::SignedRecordHint rec;
    rec.record_id.data[0] = 0x51;
    rec.kind = 1;
    rec.expiry = 50;
    rec.signed_ok = true;
    std::string err;
    BOOST_REQUIRE(cache.Insert(rec, 10, err));
    cache.Expire(51);
    BOOST_CHECK(cache.LookupExact(rec.record_id, 51).empty());

    modelnet::ResolveQueryPlan after_loss;
    BOOST_REQUIRE(modelnet::PlanRouterQueries(cat.Peers(), {}, after_loss));
    BOOST_CHECK_EQUAL(after_loss.contacts.size(), 2);
    BOOST_CHECK(!after_loss.reserved_independent);
    BOOST_CHECK_EQUAL(cat.Peers().size(), 2);

    const auto imported = ImportTiny(cat, tmp / "src", 0x51, /*pin=*/true);
    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err));
    BOOST_CHECK(!bytes.empty());
}

BOOST_AUTO_TEST_CASE(disc_06_stale_record_eviction)
{
    modelnet::RouterCache cache;
    modelnet::SignedRecordHint rec;
    rec.record_id.data[0] = 0x66;
    rec.kind = 1;
    rec.expiry = 100;
    rec.signed_ok = true;
    rec.payload = {0x01};
    std::string err;
    BOOST_REQUIRE(cache.Insert(rec, /*now=*/50, err));
    BOOST_CHECK_EQUAL(cache.LookupExact(rec.record_id, 50).size(), 1);

    rec.payload = {0x02};
    BOOST_REQUIRE(cache.Insert(rec, 50, err));
    const auto hit = cache.LookupExact(rec.record_id, 50);
    BOOST_REQUIRE_EQUAL(hit.size(), 1);
    BOOST_REQUIRE_EQUAL(hit[0].payload.size(), 1);
    BOOST_CHECK_EQUAL(hit[0].payload[0], 0x02);

    cache.Expire(101);
    BOOST_CHECK(cache.LookupExact(rec.record_id, 101).empty());
    BOOST_CHECK(!cache.Insert(rec, /*now=*/200, err));

    modelnet::NegativeResolveCache neg;
    modelnet::Digest48 miss{};
    miss.data[0] = 0x06;
    BOOST_CHECK(!neg.HasIncomplete(0, miss, 10));
    neg.RememberIncomplete(0, miss, 10);
    BOOST_CHECK(neg.HasIncomplete(0, miss, 10));
    BOOST_CHECK(neg.HasIncomplete(0, miss, 69));
    BOOST_CHECK(!neg.HasIncomplete(0, miss, 70));
    BOOST_CHECK_EQUAL(modelnet::NEGATIVE_RESOLVE_TTL_S, 60);
}

BOOST_AUTO_TEST_CASE(disc_07_sybil_bounds)
{
    BOOST_CHECK_EQUAL(modelnet::PQ1_MAX_INBOUND_PER_NETGROUP, 8);
    BOOST_CHECK_EQUAL(modelnet::PQ1_UNAUTH_HANDSHAKE_LIMIT, 4);
    BOOST_CHECK_EQUAL(modelnet::PQ1_MAX_INBOUND, 16);
    BOOST_CHECK_EQUAL(modelnet::PQ1_MAX_OUTBOUND, 8);
    BOOST_CHECK_LE(modelnet::PQ1_INFLIGHT_PIECES, modelnet::PQ1_MAX_INBOUND_PER_NETGROUP);

    const uint32_t ng = 0xD15C0007u;
    modelnet::ConnLimits lim;
    for (int i = 0; i < modelnet::PQ1_MAX_INBOUND_PER_NETGROUP; ++i) {
        BOOST_CHECK(lim.TryInbound(ng));
    }
    BOOST_CHECK(!lim.TryInbound(ng));
    for (int i = 0; i < modelnet::PQ1_MAX_INBOUND_PER_NETGROUP; ++i) {
        lim.ReleaseInbound(ng);
    }

    modelnet::ClearUnauth(ng);
    for (int i = 0; i < modelnet::PQ1_UNAUTH_HANDSHAKE_LIMIT; ++i) {
        BOOST_CHECK_LE(modelnet::CountUnauthAndBump(ng), modelnet::PQ1_UNAUTH_HANDSHAKE_LIMIT);
    }
    BOOST_CHECK_EQUAL(modelnet::CountUnauthAndBump(ng), modelnet::PQ1_UNAUTH_HANDSHAKE_LIMIT + 1);
    modelnet::ClearUnauth(ng);

    modelnet::BootstrapLimiter boot{int64_t{1} << 20};
    BOOST_CHECK(boot.Allow("svc", "ng-disc07", 1024));
    BOOST_CHECK(!boot.Allow("svc", "ng-disc07", modelnet::BootstrapLimiter::PER_KEY_DAY));
}

BOOST_AUTO_TEST_CASE(disc_08_fresh_datadir_empty_peers)
{
    const fs::path tmp = m_path_root / "disc-08-fresh";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    BOOST_CHECK(cat.Peers().empty());

    modelnet::ResolveQueryPlan plan;
    BOOST_REQUIRE(modelnet::PlanRouterQueries(cat.Peers(), {}, plan));
    BOOST_CHECK(plan.contacts.empty());
    BOOST_CHECK(!plan.reserved_independent);

    cat.AddPeer("192.0.2.80:29447");
    BOOST_CHECK_EQUAL(cat.Peers().size(), 1);

    modelnet::ModelCatalog reopened{tmp, 1 << 20};
    BOOST_CHECK_EQUAL(reopened.Peers().size(), 1);

    const fs::path empty = m_path_root / "disc-08-empty";
    modelnet::ModelCatalog fresh{empty, 1 << 20};
    BOOST_CHECK(fresh.Peers().empty());
}

BOOST_AUTO_TEST_CASE(store_01_multi_source_resume)
{
    const fs::path tmp = m_path_root / "store-01";
    modelnet::ModelCatalog host_a{tmp / "a", 1 << 20};
    modelnet::ModelCatalog host_b{tmp / "b", 1 << 20};
    const auto imported = ImportTiny(host_a, tmp / "src", 0xA1, /*pin=*/true);
    std::string err;
    modelnet::CatalogEntry from_b;
    BOOST_REQUIRE(host_b.ImportPath(fs::PathToString(tmp / "src"), /*pin=*/true, from_b, err));
    BOOST_CHECK(imported.artifact_id == from_b.artifact_id);

    std::vector<unsigned char> from_a, from_b_bytes;
    std::vector<modelnet::Digest48> proof_a, proof_b;
    uint64_t size_a = 0, size_b = 0;
    BOOST_REQUIRE(host_a.GetVerifiedPiece(imported.artifact_id, 0, 0, from_a, proof_a, size_a, err));
    BOOST_REQUIRE(host_b.GetVerifiedPiece(from_b.artifact_id, 0, 0, from_b_bytes, proof_b, size_b, err));
    BOOST_CHECK(from_a == from_b_bytes);

    {
        modelnet::ModelCatalog buyer{tmp / "buyer", 1 << 20};
        UniValue man;
        BOOST_REQUIRE(host_a.GetManifest(imported.model_id, man, err));
        BOOST_REQUIRE_MESSAGE(buyer.InstallFromManifest(man, err, /*complete=*/false), err);
        BOOST_REQUIRE_MESSAGE(buyer.PutFetchedPiece(imported.artifact_id, 0, 0, from_a, proof_a, size_a,
                                            imported.core.files[0].pieces_root, err), err);
        modelnet::PieceIndex idx;
        BOOST_REQUIRE(host_a.Store().LoadPieceIndex(imported.artifact_id, 0, idx, err));
        BOOST_REQUIRE(buyer.Store().SavePieceIndex(imported.artifact_id, 0, idx, err));
    }

    modelnet::ModelCatalog resumed{tmp / "buyer", 1 << 20};
    BOOST_REQUIRE(resumed.PutFetchedPiece(imported.artifact_id, 0, 0, from_b_bytes, proof_b, size_b,
                                          from_b.core.files[0].pieces_root, err));
    std::vector<unsigned char> got;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(resumed.GetVerifiedPiece(imported.artifact_id, 0, 0, got, proof, file_size, err));
    BOOST_CHECK(got == from_a);
    BOOST_REQUIRE(resumed.VerifyFileDigest(imported.artifact_id, 0, imported.core.files[0].sha384, err));
}

BOOST_AUTO_TEST_CASE(store_02_corrupt_piece_rejected)
{
    const fs::path tmp = m_path_root / "store-02";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0xA2, /*pin=*/true);
    std::string err;
    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err));
    BOOST_REQUIRE(!bytes.empty());

    std::vector<unsigned char> corrupt = bytes;
    corrupt[0] ^= 0xff;
    BOOST_CHECK(!cat.PutFetchedPiece(imported.artifact_id, 0, 0, corrupt, proof, file_size,
                                     imported.core.files[0].pieces_root, err));
    BOOST_CHECK(err.find("corrupt") != std::string::npos);

    std::vector<unsigned char> again;
    std::vector<modelnet::Digest48> proof2;
    uint64_t size2 = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, again, proof2, size2, err));
    BOOST_CHECK(again == bytes);
    BOOST_CHECK(again != corrupt);
}

BOOST_AUTO_TEST_CASE(store_03_whole_file_hash_mismatch)
{
    const fs::path tmp = m_path_root / "store-03";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0xA3, /*pin=*/true);
    std::string err;
    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err));
    BOOST_REQUIRE(cat.VerifyFileDigest(imported.artifact_id, 0, imported.core.files[0].sha384, err));
    modelnet::Digest48 wrong{};
    wrong.data[0] = 0xff;
    BOOST_CHECK(!cat.VerifyFileDigest(imported.artifact_id, 0, wrong, err));
    BOOST_CHECK(err.find("mismatch") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(store_04_metainfo_must_agree)
{
    const fs::path tmp = m_path_root / "store-04";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0xA4, /*pin=*/true);
    std::string err;
    UniValue man;
    BOOST_REQUIRE(cat.GetManifest(imported.artifact_id, man, err));
    BOOST_CHECK_EQUAL(man["model_id"].get_str(), imported.model_id.Hex());
    BOOST_CHECK_EQUAL(man["artifact_id"].get_str(), imported.artifact_id.Hex());
    BOOST_REQUIRE(man["files"].size() >= 1);
    BOOST_CHECK_EQUAL(man["files"][0]["path"].get_str(), imported.core.files[0].path);
    BOOST_CHECK_EQUAL(man["files"][0]["size"].getInt<uint64_t>(), imported.core.files[0].size);
    BOOST_CHECK_EQUAL(man["files"][0]["sha384"].get_str(), imported.core.files[0].sha384.Hex());
    BOOST_CHECK_EQUAL(man["files"][0]["pieces_root"].get_str(), imported.core.files[0].pieces_root.Hex());

    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err));
    BOOST_CHECK_EQUAL(file_size, imported.core.files[0].size);
    BOOST_CHECK(modelnet::VerifyPiece(imported.core.files[0].pieces_root, file_size, 0, bytes, proof));
    BOOST_CHECK(!modelnet::VerifyPiece(imported.core.files[0].pieces_root, file_size + 1, 0, bytes, proof));

    modelnet::Digest48 other_root{};
    other_root.data[0] = 0x44;
    BOOST_CHECK(!cat.PutFetchedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, other_root, err));

    UniValue bad_file(UniValue::VOBJ);
    bad_file.pushKV("path", imported.core.files[0].path);
    bad_file.pushKV("role", "NOT_A_ROLE");
    bad_file.pushKV("size", imported.core.files[0].size);
    bad_file.pushKV("sha384", imported.core.files[0].sha384.Hex());
    bad_file.pushKV("pieces_root", imported.core.files[0].pieces_root.Hex());
    UniValue bad_files(UniValue::VARR);
    bad_files.push_back(bad_file);
    UniValue bad(UniValue::VOBJ);
    bad.pushKV("model_id", imported.model_id.Hex());
    bad.pushKV("artifact_id", imported.artifact_id.Hex());
    bad.pushKV("format_profile", imported.core.format_profile);
    bad.pushKV("execution_profile", imported.core.execution_profile);
    bad.pushKV("files", bad_files);
    BOOST_CHECK(!cat.InstallFromManifest(bad, err));
}

BOOST_AUTO_TEST_CASE(store_05_disk_exhaustion_preserves)
{
    const fs::path tmp = m_path_root / "store-05";
    modelnet::ModelCatalog cat{tmp / "cat", 1 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0xA5, /*pin=*/true);
    std::string err;
    BOOST_CHECK(!cat.EnforceQuota(cat.QuotaBytes() + 1, err));
    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err));

    modelnet::ModelStore store{tmp / "tiny-quota", /*quota*/ 4096};
    modelnet::Digest48 art{};
    art.data[0] = 0x5A;
    const auto leaf = modelnet::ChunkLeaf(0, bytes);
    BOOST_REQUIRE(store.PutVerifiedPiece(art, 0, 0, bytes, leaf, err));
    std::vector<unsigned char> big(5000, 'x');
    const auto leaf_big = modelnet::ChunkLeaf(0, big);
    modelnet::Digest48 art2{};
    art2.data[0] = 0x5B;
    BOOST_CHECK(!store.PutVerifiedPiece(art2, 0, 0, big, leaf_big, err));
    std::vector<unsigned char> kept;
    BOOST_REQUIRE(store.GetPiece(art, 0, 0, kept, err));
    BOOST_CHECK(kept == bytes);
    const std::string root = fs::PathToString(store.Root());
    BOOST_CHECK(root.find("chainstate") == std::string::npos);
    BOOST_CHECK(root.find("wallet") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(store_06_unsafe_paths_rejected)
{
    std::string err;
    BOOST_CHECK(!modelnet::IsPortableRelPath("../etc/passwd", err));
    BOOST_CHECK(!modelnet::IsPortableRelPath("/abs", err));
    BOOST_CHECK(!modelnet::IsPortableRelPath("CON", err));
    BOOST_CHECK(!modelnet::IsPortableRelPath("CON.txt", err));
    BOOST_CHECK(!modelnet::IsPortableRelPath("nul.txt", err));
    BOOST_CHECK(!modelnet::IsPortableRelPath("foo/../bar", err));
    BOOST_CHECK(!modelnet::IsPortableRelPath("foo.", err));
    BOOST_CHECK(modelnet::IsPortableRelPath("model.safetensors", err));
    BOOST_CHECK(modelnet::IsPortableRelPath("tokenizer/vocab.json", err));

    const fs::path tmp = m_path_root / "store-06";
    fs::create_directories(tmp);
    const auto st = TinySafeTensors(0xA6);
    const fs::path reserved = tmp / "CON";
    {
        std::ofstream out(reserved, std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::ModelCatalog cat{tmp / "cat", 1 << 20};
    modelnet::CatalogEntry imported;
    BOOST_CHECK(!cat.ImportPath(fs::PathToString(reserved), /*pin=*/false, imported, err));
}

BOOST_AUTO_TEST_CASE(store_07_crash_recovery_committed_pieces)
{
    const fs::path tmp = m_path_root / "store-07";
    modelnet::CatalogEntry imported;
    std::string err;
    {
        modelnet::ModelCatalog cat{tmp / "cat", 1 << 20};
        imported = ImportTiny(cat, tmp / "src", 0xA7, /*pin=*/true);
        std::vector<unsigned char> bytes;
        std::vector<modelnet::Digest48> proof;
        uint64_t file_size = 0;
        BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, bytes, proof, file_size, err));
        fs::create_directories(cat.Store().Root() / "tmp");
        std::ofstream junk(cat.Store().Root() / "tmp" / "crash.tmp", std::ios::binary);
        junk << "not-a-committed-piece";
    }
    modelnet::ModelCatalog resumed{tmp / "cat", 1 << 20};
    std::vector<unsigned char> got;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(resumed.GetVerifiedPiece(imported.artifact_id, 0, 0, got, proof, file_size, err));
    BOOST_CHECK_EQUAL(got.size(), imported.core.files[0].size);
    BOOST_REQUIRE(resumed.VerifyFileDigest(imported.artifact_id, 0, imported.core.files[0].sha384, err));
    modelnet::CatalogEntry found;
    BOOST_REQUIRE(resumed.Find(imported.artifact_id, found));
}

BOOST_AUTO_TEST_CASE(store_08_gc_pins_prevent_eviction)
{
    const fs::path tmp = m_path_root / "store-08";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto unpinned = ImportTiny(cat, tmp / "u", 0xB0, /*pin=*/false);
    const auto pinned = ImportTiny(cat, tmp / "p", 0xB1, /*pin=*/true);
    BOOST_CHECK(!unpinned.pinned);
    BOOST_CHECK(pinned.pinned);

    modelnet::EvictItem pin_item;
    pin_item.pinned = true;
    pin_item.artifact_id = pinned.artifact_id;
    modelnet::EvictItem free_item;
    free_item.pinned = false;
    free_item.artifact_id = unpinned.artifact_id;
    BOOST_CHECK_GT(modelnet::EvictPriority(pin_item), modelnet::EvictPriority(free_item));

    const uint64_t used = cat.UsedBytes();
    BOOST_REQUIRE(used > pinned.core.files[0].size);
    modelnet::PreservationPolicy p = cat.Policy();
    p.storage_quota_bytes = used - 1;
    cat.SetPolicy(p);
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.EnforceQuota(0, err), err);

    modelnet::CatalogEntry still;
    BOOST_REQUIRE(cat.Find(pinned.artifact_id, still));
    BOOST_CHECK(still.pinned);
    modelnet::CatalogEntry gone;
    BOOST_CHECK(!cat.Find(unpinned.artifact_id, gone));

    std::vector<unsigned char> bytes;
    std::vector<modelnet::Digest48> proof;
    uint64_t file_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(pinned.artifact_id, 0, 0, bytes, proof, file_size, err));
    BOOST_CHECK(!cat.GetVerifiedPiece(unpinned.artifact_id, 0, 0, bytes, proof, file_size, err));
}

BOOST_AUTO_TEST_CASE(store_08b_eviction_removes_checkout)
{
    // loadmodel and exportmodelpath check a model out into
    // <helper dir>/checkout/<artifact id>. removemodel deletes that directory;
    // quota eviction deleted the pieces and the catalog entry but left the
    // checkout on disk, outside the quota, with nothing to remove it later.
    const fs::path tmp = m_path_root / "store-08b";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto unpinned = ImportTiny(cat, tmp / "u", 0xC0, /*pin=*/false);
    const auto pinned = ImportTiny(cat, tmp / "p", 0xC1, /*pin=*/true);
    const fs::path checkout_dir = cat.Store().Root().parent_path() / "checkout";
    const fs::path unpinned_checkout = checkout_dir / fs::PathFromString(unpinned.artifact_id.Hex());
    const fs::path pinned_checkout = checkout_dir / fs::PathFromString(pinned.artifact_id.Hex());
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.MaterializeCheckout(unpinned.artifact_id, unpinned_checkout, err), err);
    BOOST_REQUIRE_MESSAGE(cat.MaterializeCheckout(pinned.artifact_id, pinned_checkout, err), err);
    BOOST_REQUIRE(!fs::is_empty(unpinned_checkout));

    modelnet::PreservationPolicy p = cat.Policy();
    p.storage_quota_bytes = cat.UsedBytes() - 1;
    cat.SetPolicy(p);
    BOOST_REQUIRE_MESSAGE(cat.EnforceQuota(0, err), err);
    modelnet::CatalogEntry gone;
    BOOST_REQUIRE(!cat.Find(unpinned.artifact_id, gone));

    BOOST_CHECK_MESSAGE(!fs::exists(unpinned_checkout), "evicted model's checkout left behind");
    BOOST_CHECK(!fs::is_empty(pinned_checkout));
}

BOOST_AUTO_TEST_CASE(store_verified_piece_cache_stable_proofs)
{
    const fs::path tmp = m_path_root / "store-piece-tree-cache";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    const auto imported = ImportTiny(cat, tmp / "src", 0xC0, /*pin=*/true);
    std::string err;
    std::vector<unsigned char> first_bytes, second_bytes;
    std::vector<modelnet::Digest48> first_proof, second_proof;
    uint64_t first_size = 0, second_size = 0;
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, first_bytes, first_proof, first_size, err));
    BOOST_REQUIRE(cat.GetVerifiedPiece(imported.artifact_id, 0, 0, second_bytes, second_proof, second_size, err));
    // Second call must match first: Merkle cache must not change bytes, proof, or size.
    BOOST_CHECK(first_bytes == second_bytes);
    BOOST_REQUIRE_EQUAL(first_proof.size(), second_proof.size());
    BOOST_CHECK(first_proof == second_proof);
    BOOST_CHECK_EQUAL(first_size, second_size);
    BOOST_CHECK_EQUAL(first_size, imported.core.files[0].size);
    BOOST_CHECK(modelnet::VerifyPiece(imported.core.files[0].pieces_root, first_size, 0, first_bytes, first_proof));
    BOOST_CHECK(modelnet::VerifyPiece(imported.core.files[0].pieces_root, second_size, 0, second_bytes, second_proof));
}

namespace {
struct ResumeQuotaFixture {
    fs::path base;
    modelnet::ModelCatalog host;
    modelnet::ModelCatalog receiver;
    modelnet::CatalogEntry entry;
    modelnet::VerifiedManifest manifest;
    std::vector<unsigned char> first;
    std::vector<modelnet::Digest48> proof;
    uint64_t size{0};

    explicit ResumeQuotaFixture(const fs::path& dir)
        : base(dir), host(dir / "host", 128 << 20), receiver(dir / "receiver", 128 << 20)
    {
        const uint64_t payload_size = 2 * modelnet::PIECE_SIZE + 7;
        const std::string header = "{\"t\":{\"dtype\":\"U8\",\"shape\":[" + std::to_string(payload_size) +
            "],\"data_offsets\":[0," + std::to_string(payload_size) + "]}}";
        std::vector<unsigned char> bytes(8 + header.size() + payload_size, 'x');
        WriteLE64(bytes.data(), header.size());
        std::memcpy(bytes.data() + 8, header.data(), header.size());
        const auto src = dir / "source";
        fs::create_directories(src);
        {
            std::ofstream out(src / "model.safetensors", std::ios::binary);
            out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
            BOOST_REQUIRE(out.good());
        }
        std::string err;
        BOOST_REQUIRE_MESSAGE(host.ImportPath(fs::PathToString(src), true, entry, err), err);
        UniValue json;
        BOOST_REQUIRE(host.GetManifest(entry.model_id, json, err));
        BOOST_REQUIRE(modelnet::VerifyManifestAgainstRequest(json, entry.model_id, manifest, err));
        BOOST_REQUIRE(receiver.InstallFromManifest(json, err, false));
        BOOST_REQUIRE(host.GetVerifiedPiece(entry.artifact_id, 0, 0, first, proof, size, err));
        BOOST_REQUIRE(receiver.PutFetchedPiece(entry.artifact_id, 0, 0, first, proof, size,
                                               entry.core.files[0].pieces_root, err));
        receiver.BeginTransfer(entry.artifact_id);
        receiver.SetQuotaBytes(size);
    }
    void RestoreProof()
    {
        std::string err;
        BOOST_REQUIRE(receiver.Store().SavePieceProof(entry.artifact_id, 0, 0, size,
                                                      entry.core.files[0].pieces_root, proof, err));
    }
    fs::path PiecePath() const
    {
        return receiver.Store().Root() / "artifacts" / entry.artifact_id.Hex().c_str() / "0" / "0.piece";
    }
    fs::path ProofPath() const
    {
        return receiver.Store().Root() / "artifacts" / entry.artifact_id.Hex().c_str() / "0" / "0.proof.json";
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(store_09_resume_quota_credits_verified_active_pieces)
{
    ResumeQuotaFixture f{m_path_root / "store-09"};
    std::string err;
    // The old full-size admission rejects this same fitting partial model.
    BOOST_CHECK(!f.receiver.EnforceQuota(f.size, err));
    BOOST_CHECK(err.find("quota") != std::string::npos);
    BOOST_REQUIRE_MESSAGE(f.receiver.EnforceDownloadQuota(f.manifest, err), err);
    BOOST_CHECK_EQUAL(f.receiver.Store().UsedBytes(), f.first.size());
    BOOST_REQUIRE(f.receiver.PinModel(f.entry.model_id, true, err));
    f.receiver.EndTransfer(f.entry.artifact_id);
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    f.receiver.BeginTransfer(f.entry.artifact_id);
    BOOST_REQUIRE(f.receiver.PinModel(f.entry.model_id, false, err));
    BOOST_REQUIRE(f.receiver.EnforceDownloadQuota(f.manifest, err));
    f.receiver.SetQuotaBytes(f.size - 1);
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    std::vector<unsigned char> kept;
    BOOST_REQUIRE(f.receiver.Store().GetPiece(f.entry.artifact_id, 0, 0, kept, err));
    BOOST_CHECK(kept == f.first);
    f.receiver.SetQuotaBytes(f.size);
    std::atomic<bool> stop{true};
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err, &stop));
    BOOST_CHECK_EQUAL(err, "stopped");
    stop = false;
    BOOST_REQUIRE(f.receiver.EnforceDownloadQuota(f.manifest, err, &stop));
}

BOOST_AUTO_TEST_CASE(store_10_resume_quota_preserves_unrelated_models)
{
    ResumeQuotaFixture f{m_path_root / "store-10"};
    const auto pinned = ImportTiny(f.receiver, f.base / "pinned-source", 0xB1, true);
    const auto active = ImportTiny(f.receiver, f.base / "active-source", 0xB2, false);
    f.receiver.BeginTransfer(active.artifact_id);
    std::string err;
    // The target alone fits, but unrelated protected models still consume quota.
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    modelnet::CatalogEntry kept;
    BOOST_CHECK(f.receiver.Find(pinned.model_id, kept));
    BOOST_CHECK(f.receiver.Find(active.model_id, kept));
    BOOST_CHECK(f.receiver.TransferActive(active.model_id));
    BOOST_CHECK(f.receiver.Find(f.entry.model_id, kept));
    for (const auto& entry : {pinned, active}) {
        std::vector<unsigned char> bytes;
        BOOST_REQUIRE(f.receiver.Store().GetPiece(entry.artifact_id, 0, 0, bytes, err));
        BOOST_CHECK(bytes == TinySafeTensors(entry.model_id == pinned.model_id ? 0xB1 : 0xB2));
    }
}

// An automatic download is chosen because the peer says the model fits the
// free quota. The verified manifest can name a larger one; that download then
// removed an unpinned model of this node to make room.
BOOST_AUTO_TEST_CASE(store_10c_automatic_download_does_not_evict)
{
    ResumeQuotaFixture f{m_path_root / "store-10c"};
    const auto own = ImportTiny(f.receiver, f.base / "own-source", 0xB3, false);
    const auto unpinned_kept = [&] {
        modelnet::CatalogEntry kept;
        std::vector<unsigned char> bytes;
        std::string e;
        return f.receiver.Find(own.model_id, kept) &&
               f.receiver.Store().GetPiece(own.artifact_id, 0, 0, bytes, e) && bytes == TinySafeTensors(0xB3);
    };
    std::string err;
    // The rest of the target fits only if the unpinned model goes.
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err, nullptr, /*may_evict=*/false));
    BOOST_CHECK_MESSAGE(err.find("does not evict") != std::string::npos, err);
    BOOST_CHECK(unpinned_kept());
    BOOST_CHECK(!f.receiver.EnforceQuota(f.size - f.first.size(), err, /*may_evict=*/false));
    BOOST_CHECK(unpinned_kept());
    BOOST_CHECK_MESSAGE(f.receiver.EnforceQuota(0, err, /*may_evict=*/false), err);

    // With room for both, nothing has to go and the download is admitted.
    f.receiver.SetQuotaBytes(f.size + own.core.files[0].size);
    BOOST_CHECK_MESSAGE(f.receiver.EnforceDownloadQuota(f.manifest, err, nullptr, /*may_evict=*/false), err);
    BOOST_CHECK(unpinned_kept());

    // A download the operator asked for may still make room.
    f.receiver.SetQuotaBytes(f.size);
    BOOST_CHECK_MESSAGE(f.receiver.EnforceDownloadQuota(f.manifest, err), err);
    modelnet::CatalogEntry gone;
    BOOST_CHECK(!f.receiver.Find(own.model_id, gone));
}

BOOST_AUTO_TEST_CASE(store_10b_shared_artifact_stays_active_until_last_transfer_ends)
{
    // Two catalog entries can name one artifact (RemoveModel counts them), and
    // the retrieve queue removes duplicate jobs only by model ID, so two jobs
    // can download the same artifact. The first one to end must not drop the
    // protection the other still relies on.
    ResumeQuotaFixture f{m_path_root / "store-10b"};
    f.receiver.BeginTransfer(f.entry.artifact_id); // a second transfer of the same artifact
    f.receiver.EndTransfer(f.entry.artifact_id);   // the first transfer ends
    BOOST_CHECK(f.receiver.TransferActive(f.entry.model_id));
    std::string err;
    BOOST_CHECK_MESSAGE(f.receiver.EnforceDownloadQuota(f.manifest, err), err);
    std::vector<unsigned char> kept;
    BOOST_REQUIRE(f.receiver.Store().GetPiece(f.entry.artifact_id, 0, 0, kept, err));
    BOOST_CHECK(kept == f.first);
    modelnet::Digest48 artifact;
    BOOST_CHECK(!f.receiver.RemoveModel(f.entry.model_id, artifact, err));
    BOOST_CHECK(err.find("in use") != std::string::npos);
    f.receiver.EndTransfer(f.entry.artifact_id);
    BOOST_CHECK(!f.receiver.TransferActive(f.entry.model_id));
    // An extra EndTransfer is harmless.
    f.receiver.EndTransfer(f.entry.artifact_id);
    BOOST_CHECK(!f.receiver.TransferActive(f.entry.model_id));
}

// A failed automatic download left the FETCHING entry its manifest had
// added, also when no piece ever came. Such entries stayed and filled the
// catalog's MAX_CATALOG_MODELS entries. The job now drops an entry it added
// (InstallFromManifest reports that) once it is still empty.
BOOST_AUTO_TEST_CASE(store_10d_forget_empty_fetch_only_drops_an_empty_download)
{
    const fs::path dir = m_path_root / "store-10d";
    modelnet::ModelCatalog host(dir / "host", 128 << 20);
    const auto entry = ImportTiny(host, dir / "source", 0xB4, true);
    std::string err;
    UniValue json;
    BOOST_REQUIRE(host.GetManifest(entry.model_id, json, err));
    std::vector<unsigned char> piece;
    std::vector<modelnet::Digest48> proof;
    uint64_t size{0};
    BOOST_REQUIRE(host.GetVerifiedPiece(entry.artifact_id, 0, 0, piece, proof, size, err));
    modelnet::CatalogEntry got;
    {
        modelnet::ModelCatalog cat(dir / "receiver", 128 << 20);
        BOOST_CHECK(!cat.ForgetEmptyFetch(entry.model_id, err)); // not listed

        // Still active: kept.
        bool created{false};
        BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(json, err, false, &created), err);
        BOOST_CHECK(created);
        BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(json, err, false, &created), err);
        BOOST_CHECK(!created); // the same download again adds nothing
        cat.BeginTransfer(entry.artifact_id);
        BOOST_CHECK(!cat.ForgetEmptyFetch(entry.model_id, err));
        cat.EndTransfer(entry.artifact_id);
        BOOST_REQUIRE(cat.Find(entry.model_id, got));
        BOOST_CHECK(got.incomplete);
        BOOST_CHECK(got.admission == modelnet::AdmissionLevel::FETCHING);

        // No piece on disk, nothing protecting it: dropped, and saved so.
        BOOST_CHECK_MESSAGE(cat.ForgetEmptyFetch(entry.model_id, err), err);
        BOOST_CHECK(!cat.Find(entry.model_id, got));
    }
    {
        modelnet::ModelCatalog cat(dir / "receiver", 128 << 20);
        BOOST_CHECK(!cat.Find(entry.model_id, got));
        BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(json, err, false), err);
        BOOST_REQUIRE(cat.PutFetchedPiece(entry.artifact_id, 0, 0, piece, proof, size,
                                          entry.core.files[0].pieces_root, err));
        BOOST_CHECK(!cat.ForgetEmptyFetch(entry.model_id, err));
        BOOST_CHECK(cat.Find(entry.model_id, got));
    }
    {
        // Pinned by the operator: kept.
        modelnet::ModelCatalog cat(dir / "pinned", 128 << 20);
        BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(json, err, false), err);
        BOOST_REQUIRE(cat.PinModel(entry.model_id, true, err));
        BOOST_REQUIRE(cat.MarkIncomplete(entry.model_id, true, err)); // a repair: FETCHING again
        BOOST_REQUIRE(cat.Find(entry.model_id, got));
        BOOST_CHECK(got.pinned && got.admission == modelnet::AdmissionLevel::FETCHING);
        BOOST_CHECK(!cat.ForgetEmptyFetch(entry.model_id, err));
        // Unpinned again the copy is still partial, so it stays FETCHING and
        // unverified (1a63fce4). Unpinned, empty and not in transfer, it is
        // an entry ForgetEmptyFetch drops.
        BOOST_REQUIRE(cat.PinModel(entry.model_id, false, err));
        BOOST_REQUIRE(cat.Find(entry.model_id, got));
        BOOST_CHECK(got.incomplete && got.admission == modelnet::AdmissionLevel::FETCHING);
        BOOST_CHECK(!got.bytes_verified);
        BOOST_CHECK_MESSAGE(cat.ForgetEmptyFetch(entry.model_id, err), err);
        BOOST_CHECK(!cat.Find(entry.model_id, got));
    }
    {
        // A download of a model this node already lists, here an imported one
        // whose pieces are gone, adds no entry, so a failed job drops none.
        modelnet::ModelCatalog cat(dir / "imported", 128 << 20);
        BOOST_REQUIRE(cat.ImportPath(fs::PathToString(WriteTinyModel(dir / "own-source", 0xB4)), false, got, err));
        BOOST_REQUIRE(got.model_id == entry.model_id);
        BOOST_REQUIRE(cat.Store().RemoveArtifact(entry.artifact_id, err));
        BOOST_REQUIRE(cat.MarkIncomplete(entry.model_id, true, err));
        bool created{true};
        BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(json, err, false, &created), err);
        BOOST_CHECK(!created);
        // A complete copy it already holds adds nothing either.
        modelnet::ModelCatalog whole(dir / "whole", 128 << 20);
        BOOST_REQUIRE(whole.ImportPath(fs::PathToString(WriteTinyModel(dir / "whole-source", 0xB4)), false, got, err));
        created = true;
        BOOST_REQUIRE_MESSAGE(whole.InstallFromManifest(json, err, false, &created), err);
        BOOST_CHECK(!created);
    }
    {
        // A whole, verified copy is not a download in progress.
        modelnet::ModelCatalog cat(dir / "complete", 128 << 20);
        BOOST_REQUIRE_MESSAGE(cat.InstallFromManifest(json, err, true), err);
        BOOST_CHECK(!cat.ForgetEmptyFetch(entry.model_id, err));
        BOOST_CHECK(cat.Find(entry.model_id, got));
    }
}

BOOST_AUTO_TEST_CASE(store_11_resume_quota_refuses_invalid_cached_credit)
{
    ResumeQuotaFixture f{m_path_root / "store-11"};
    std::string err;
    auto root = f.entry.core.files[0].pieces_root;
    root.data[0] ^= 1;
    BOOST_REQUIRE(f.receiver.Store().SavePieceProof(f.entry.artifact_id, 0, 0, f.size, root, f.proof, err));
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    BOOST_REQUIRE(f.receiver.Store().SavePieceProof(f.entry.artifact_id, 0, 0, f.size + 1,
                                                  f.entry.core.files[0].pieces_root, f.proof, err));
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    { std::ofstream out(f.ProofPath()); out << "{\"file_size\":\"invalid\",\"pieces_root\":0}"; }
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    fs::remove(f.ProofPath());
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    f.RestoreProof();
    {
        std::fstream out(f.PiecePath(), std::ios::in | std::ios::out | std::ios::binary);
        out.put(static_cast<char>(f.first[0] ^ 1));
    }
    BOOST_CHECK(!f.receiver.EnforceDownloadQuota(f.manifest, err));
    BOOST_REQUIRE(f.receiver.Store().DeletePiece(f.entry.artifact_id, 0, 0, err));
    BOOST_REQUIRE(f.receiver.PutFetchedPiece(f.entry.artifact_id, 0, 0, f.first, f.proof, f.size,
                                           f.entry.core.files[0].pieces_root, err));
    BOOST_REQUIRE_MESSAGE(f.receiver.EnforceDownloadQuota(f.manifest, err), err);
}

BOOST_AUTO_TEST_SUITE_END()
