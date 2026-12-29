// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/common.h>
#include <modelnet/catalog.h>
#include <modelnet/file_stream.h>
#include <modelnet/free_grant.h>
#include <modelnet/helper.h>
#include <modelnet/identity.h>
#include <modelnet/resource_uri.h>
#include <modelnet/model_nat.h>
#include <modelnet/records.h>
#include <modelnet/relay_reserve.h>
#include <modelnet/provider_exchange.h>
#include <modelnet/transport_pq.h>
#include <netbase.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(modelnet_authz_tests, BasicTestingSetup)

namespace {

modelnet::CatalogEntry ImportTiny(modelnet::ModelCatalog& cat)
{
    const fs::path src = cat.Store().Root().parent_path() / "src";
    fs::create_directories(src);
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    {
        std::ofstream out(src / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::CatalogEntry imported;
    std::string err;
    BOOST_REQUIRE(cat.ImportPath(fs::PathToString(src), true, imported, err));
    return imported;
}

/** Import a one-tensor safetensors file with `data_bytes` bytes of `fill`. */
modelnet::CatalogEntry ImportSized(modelnet::ModelCatalog& cat, const std::string& dir, size_t data_bytes, unsigned char fill)
{
    const fs::path src = cat.Store().Root().parent_path() / fs::PathFromString(dir);
    fs::create_directories(src);
    const std::string header = "{\"t\":{\"dtype\":\"U8\",\"shape\":[" + std::to_string(data_bytes) +
                               "],\"data_offsets\":[0," + std::to_string(data_bytes) + "]}}";
    std::vector<unsigned char> st(8);
    WriteLE64(st.data(), header.size());
    st.insert(st.end(), header.begin(), header.end());
    st.insert(st.end(), data_bytes, fill);
    {
        std::ofstream out(src / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::CatalogEntry imported;
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, imported, err), err);
    return imported;
}

struct UploadPolicyRestore {
    modelnet::ModelUploadState before{modelnet::GetModelUploadState()};
    UploadPolicyRestore()
    {
        BOOST_REQUIRE_EQUAL(before.active, 0);
        modelnet::SetModelUploadPolicy(1, 1);
    }
    ~UploadPolicyRestore()
    {
        modelnet::SetModelUploadPolicy(before.admission.slots, before.admission.max_slots);
    }
};

modelnet::NativeRequest AuthorizedUploadRequest(modelnet::ModelCatalog& cat,
                                               const modelnet::CatalogEntry& model,
                                               bool whole_file, const std::string& peer)
{
    modelnet::NativeRequest issue;
    issue.method = "POST";
    issue.path = "/btx-model/2/ext/free/grant";
    issue.peer_addr = peer;
    issue.peer_netgroup = peer;
    UniValue body(UniValue::VOBJ);
    body.pushKV("model_id", model.model_id.Hex());
    body.pushKV("first_piece", 0);
    body.pushKV("piece_count", 1);
    issue.body = body.write();
    modelnet::NativeResponse response;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, issue, response));
    BOOST_REQUIRE_EQUAL(response.status, 200);
    UniValue grant;
    BOOST_REQUIRE(grant.read(response.body));
    modelnet::NativeRequest get;
    get.method = "GET";
    get.path = whole_file ? "/btx-model/2/files/" + model.artifact_id.Hex() + "/0"
                          : "/btx-model/2/transfers/" + model.artifact_id.Hex() + "/pieces/0/0";
    get.peer_addr = peer;
    get.peer_netgroup = peer;
    get.headers = {
        {"X-BTX-Grant-Payload", grant["payload_hex"].get_str()},
        {"X-BTX-Grant-Sig", grant["sig_hex"].get_str()},
        {"X-BTX-Grant-Pubkey", grant["pubkey_hex"].get_str()},
    };
    return get;
}

UniValue CallHelper(modelnet::ModelCatalog& cat, const std::string& method, const UniValue& params)
{
    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", method);
    rpc.pushKV("params", params);
    UniValue result;
    std::string code;
    std::string err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, result, code, err), method << ": " << err);
    return result;
}

int ManifestStatus(modelnet::ModelCatalog& cat, const modelnet::Digest48& model_id)
{
    modelnet::NativeRequest nreq;
    nreq.method = "GET";
    nreq.path = "/btx-model/2/manifests/" + model_id.Hex();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    return nresp.status;
}

/** Import a model, hold its plaintext back with createmodelrelease, then drop
 *  the catalog entry with removemodel. The release stays. */
modelnet::CatalogEntry ImportReleaseRemove(modelnet::ModelCatalog& cat)
{
    const auto imported = ImportTiny(cat);
    BOOST_REQUIRE(imported.seeded);
    BOOST_CHECK_EQUAL(ManifestStatus(cat, imported.model_id), 200);

    std::string uri;
    std::string err;
    BOOST_REQUIRE(modelnet::EncodeResource(modelnet::ResourceKind::MODEL, imported.model_id, uri, err));
    unsigned char secret[32];
    for (int i = 0; i < 32; ++i) secret[i] = static_cast<unsigned char>(i + 41);
    UniValue params(UniValue::VARR);
    params.push_back(uri);
    params.push_back(HexStr(Span{secret, 32}));
    params.push_back(100000);
    (void)CallHelper(cat, "createmodelrelease", params);
    BOOST_CHECK_EQUAL(ManifestStatus(cat, imported.model_id), 404);

    UniValue id_params(UniValue::VARR);
    id_params.push_back(imported.model_id.Hex());
    (void)CallHelper(cat, "removemodel", id_params);
    modelnet::CatalogEntry gone;
    BOOST_REQUIRE(!cat.Find(imported.model_id, gone));
    return imported;
}

} // namespace

BOOST_AUTO_TEST_CASE(native_piece_response_keeps_upload_slot_until_destroyed)
{
    UploadPolicyRestore policy;
    modelnet::ModelCatalog cat{m_path_root / "upload-piece-lifetime", 8 << 20};
    const auto imported = ImportTiny(cat);
    auto request = AuthorizedUploadRequest(cat, imported, false, "piece-lifetime-first");
    modelnet::NativeResponse response;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
    BOOST_REQUIRE_EQUAL(response.status, 200);
    BOOST_CHECK_EQUAL(modelnet::GetModelUploadState().active, 1);
    BOOST_CHECK(!modelnet::FormatHttpResponse(response).empty());
    auto copy = response;
    response = {};
    BOOST_CHECK_EQUAL(modelnet::GetModelUploadState().active, 1);

    auto refused = AuthorizedUploadRequest(cat, imported, false, "piece-lifetime-refused");
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, refused, response));
    BOOST_CHECK_EQUAL(response.status, 429);
    BOOST_CHECK(response.body.find("UPLOAD_SCHEDULER") != std::string::npos);
    copy = {};
    BOOST_CHECK_EQUAL(modelnet::ModelUploadTrackedPeerKeys(), 0U);
    auto next = AuthorizedUploadRequest(cat, imported, false, "piece-lifetime-next");
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, next, response));
    BOOST_CHECK_EQUAL(response.status, 200);
    response = {};
    BOOST_CHECK_EQUAL(modelnet::GetModelUploadState().active, 0);
}

BOOST_AUTO_TEST_CASE(native_file_response_shares_piece_upload_budget)
{
    UploadPolicyRestore policy;
    modelnet::ModelCatalog cat{m_path_root / "upload-file-lifetime", 8 << 20};
    const auto imported = ImportTiny(cat);
    std::string err;
    auto held = modelnet::ModelUploadLease::Acquire("piece-holder", "piece-holder", 1000, err);
    BOOST_REQUIRE(held);
    auto request = AuthorizedUploadRequest(cat, imported, true, "file-lifetime-refused");
    modelnet::NativeResponse response;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
    BOOST_CHECK_EQUAL(response.status, 429);
    BOOST_CHECK(response.body.find("UPLOAD_SCHEDULER") != std::string::npos);
    held.reset();
    request = AuthorizedUploadRequest(cat, imported, true, "file-lifetime-next");
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
    BOOST_REQUIRE_EQUAL(response.status, 200);
    BOOST_CHECK(response.stream_verified_file && response.body.empty());
    BOOST_CHECK_EQUAL(modelnet::GetModelUploadState().active, 1);
    response = {};
    BOOST_CHECK_EQUAL(modelnet::ModelUploadTrackedPeerKeys(), 0U);
}

BOOST_AUTO_TEST_CASE(native_invalid_subpiece_does_not_retain_upload_slot)
{
    UploadPolicyRestore policy;
    modelnet::ModelCatalog cat{m_path_root / "upload-subpiece-error", 8 << 20};
    const auto imported = ImportTiny(cat);
    auto request = AuthorizedUploadRequest(cat, imported, false, "subpiece-invalid");
    request.headers.emplace_back("X-BTX-Subpiece-Offset", "1");
    request.headers.emplace_back("X-BTX-Subpiece-Length", "1");
    modelnet::NativeResponse response;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
    BOOST_CHECK_EQUAL(response.status, 400);
    BOOST_CHECK(response.body.find("SUBPIECE") != std::string::npos);
    BOOST_CHECK_EQUAL(modelnet::ModelUploadTrackedPeerKeys(), 0U);
    BOOST_CHECK_EQUAL(modelnet::GetModelUploadState().active, 0);
}

BOOST_AUTO_TEST_CASE(native_upload_policy_rpc_preserves_live_response)
{
    UploadPolicyRestore policy;
    modelnet::ModelCatalog cat{m_path_root / "upload-policy-lifetime", 8 << 20};
    const auto imported = ImportTiny(cat);
    const auto request = AuthorizedUploadRequest(cat, imported, false, "policy-live");
    modelnet::NativeResponse response;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
    BOOST_REQUIRE_EQUAL(response.status, 200);
    UniValue body(UniValue::VOBJ);
    body.pushKV("slots", 1);
    body.pushKV("max_slots", 1);
    body.pushKV("idempotency_key", "upload-retention-live-policy");
    UniValue params(UniValue::VARR);
    params.push_back(body);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchNetwork02Rpc(cat, "setmodeluploadpolicy", params, result, code, err), err);
    BOOST_CHECK_EQUAL(result["active"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(result["tracked_peer_keys"].getInt<int>(), 4);
    uint64_t refused = 0;
    BOOST_CHECK(!modelnet::TryAdmitModelUpload("another", "another", 1000, refused, err));
    response = {};
    BOOST_CHECK_EQUAL(modelnet::GetModelUploadState().active, 0);
    BOOST_CHECK_EQUAL(modelnet::ModelUploadTrackedPeerKeys(), 0U);
}

BOOST_AUTO_TEST_CASE(hosted_grant_rejects_foreign_key)
{
    const fs::path tmp = m_path_root / "authz-grant";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat);

    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    modelnet::FreeGrantParams p;
    p.model_id = imported.model_id;
    p.artifact_id = imported.artifact_id;
    p.file_index = 0;
    p.first_piece = 0;
    p.piece_count = 1;
    p.maximum_bytes = 10;
    modelnet::SignedFreeGrant g;
    BOOST_REQUIRE(modelnet::IssueFreeGrant(p, sk, pk, g, err));

    modelnet::NativeRequest nreq;
    nreq.method = "GET";
    nreq.path = "/btx-model/2/transfers/" + imported.artifact_id.Hex() + "/pieces/0/0";
    nreq.headers = {
        {"X-BTX-Grant-Payload", HexStr(g.payload)},
        {"X-BTX-Grant-Sig", HexStr(g.signature)},
        {"X-BTX-Grant-Pubkey", HexStr(g.pubkey)},
    };
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);
}

BOOST_AUTO_TEST_CASE(hosted_grant_issue_then_retrieve_then_replay)
{
    const fs::path tmp = m_path_root / "authz-grant-ok";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat);

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    UniValue req(UniValue::VOBJ);
    req.pushKV("model_id", imported.model_id.Hex());
    req.pushKV("first_piece", 0);
    req.pushKV("piece_count", 1);
    nreq.body = req.write();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    UniValue gj;
    BOOST_REQUIRE(gj.read(nresp.body));

    nreq = {};
    nreq.method = "GET";
    nreq.path = "/btx-model/2/transfers/" + imported.artifact_id.Hex() + "/pieces/0/0";
    nreq.headers = {
        {"X-BTX-Grant-Payload", gj["payload_hex"].get_str()},
        {"X-BTX-Grant-Sig", gj["sig_hex"].get_str()},
        {"X-BTX-Grant-Pubkey", gj["pubkey_hex"].get_str()},
    };
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 200);

    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);
}

// A grant use is recorded before the piece is read. A request that then fails
// (here an unaligned subpiece offset) takes the use back, so the same grant
// still fetches the piece once.
BOOST_AUTO_TEST_CASE(hosted_grant_is_not_spent_by_a_failed_request)
{
    const fs::path tmp = m_path_root / "authz-grant-failed";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat);

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    UniValue req(UniValue::VOBJ);
    req.pushKV("model_id", imported.model_id.Hex());
    req.pushKV("first_piece", 0);
    req.pushKV("piece_count", 1);
    nreq.body = req.write();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    UniValue gj;
    BOOST_REQUIRE(gj.read(nresp.body));

    nreq = {};
    nreq.method = "GET";
    nreq.path = "/btx-model/2/transfers/" + imported.artifact_id.Hex() + "/pieces/0/0";
    nreq.headers = {
        {"X-BTX-Grant-Payload", gj["payload_hex"].get_str()},
        {"X-BTX-Grant-Sig", gj["sig_hex"].get_str()},
        {"X-BTX-Grant-Pubkey", gj["pubkey_hex"].get_str()},
        {"X-BTX-Subpiece-Offset", "1"},
    };
    nresp = {};
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 400);

    nreq.headers.pop_back();
    nresp = {};
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 200);
    nresp = {};
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);

    // A grant gets at most 4 failed uses back; after the fifth failure it is
    // spent, so failed requests do not make it an unbounded amount of work.
    nreq = {};
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    nreq.body = req.write();
    nresp = {};
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    UniValue g2;
    BOOST_REQUIRE(g2.read(nresp.body));
    nreq = {};
    nreq.method = "GET";
    nreq.path = "/btx-model/2/transfers/" + imported.artifact_id.Hex() + "/pieces/0/0";
    nreq.headers = {
        {"X-BTX-Grant-Payload", g2["payload_hex"].get_str()},
        {"X-BTX-Grant-Sig", g2["sig_hex"].get_str()},
        {"X-BTX-Grant-Pubkey", g2["pubkey_hex"].get_str()},
        {"X-BTX-Subpiece-Offset", "1"},
    };
    for (int i = 0; i < 5; ++i) {
        nresp = {};
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
        BOOST_CHECK_EQUAL(nresp.status, 400);
    }
    nreq.headers.pop_back();
    nresp = {};
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);
}

// A 429 for a full upload slot must not record a grant use. The refund cap
// would otherwise spend the grant after four refused retries.
BOOST_AUTO_TEST_CASE(upload_slot_refusal_does_not_spend_free_grant)
{
    UploadPolicyRestore policy;
    modelnet::ModelCatalog cat{m_path_root / "authz-grant-slot", 8 << 20};
    const auto imported = ImportTiny(cat);
    std::string err;
    auto held = modelnet::ModelUploadLease::Acquire("slot-holder", "slot-holder", 1000, err);
    BOOST_REQUIRE(held);

    auto refuse_then_fetch = [&](bool whole_file) {
        auto request = AuthorizedUploadRequest(cat, imported, whole_file, whole_file ? "file-slot" : "piece-slot");
        modelnet::NativeResponse response;
        for (int i = 0; i < 6; ++i) {
            response = {};
            BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
            BOOST_CHECK_EQUAL(response.status, 429);
            BOOST_CHECK(response.body.find("UPLOAD_SCHEDULER") != std::string::npos);
        }
        held.reset();
        response = {};
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
        BOOST_CHECK_EQUAL(response.status, 200);
        response = {};
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, request, response));
        BOOST_CHECK_EQUAL(response.status, 403);
        held = modelnet::ModelUploadLease::Acquire("slot-holder", "slot-holder", 1000, err);
        BOOST_REQUIRE(held);
    };
    refuse_then_fetch(false);
    refuse_then_fetch(true);
    held.reset();
}

BOOST_AUTO_TEST_CASE(hosted_grant_is_bound_to_its_model_and_piece_range)
{
    // A valid grant covers the model and the pieces it was issued for, and
    // nothing else. These checks are the only place that binds a grant to
    // its object and range; the signature check before them does not.
    const fs::path tmp = m_path_root / "authz-grant-binding";
    modelnet::ModelCatalog cat{tmp, 64 << 20};
    const auto two_pieces = ImportSized(cat, "src-two", modelnet::PIECE_SIZE + 1, 0x11);
    const auto other = ImportSized(cat, "src-other", 64, 0x22);

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    UniValue req(UniValue::VOBJ);
    req.pushKV("model_id", two_pieces.model_id.Hex());
    req.pushKV("first_piece", 0);
    req.pushKV("piece_count", 1);
    nreq.body = req.write();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    UniValue gj;
    BOOST_REQUIRE(gj.read(nresp.body));

    const auto get = [&](const std::string& path) {
        modelnet::NativeRequest greq;
        greq.method = "GET";
        greq.path = path;
        greq.headers = {
            {"X-BTX-Grant-Payload", gj["payload_hex"].get_str()},
            {"X-BTX-Grant-Sig", gj["sig_hex"].get_str()},
            {"X-BTX-Grant-Pubkey", gj["pubkey_hex"].get_str()},
        };
        modelnet::NativeResponse gresp;
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, greq, gresp));
        return gresp;
    };

    // Another model's piece.
    auto resp = get("/btx-model/2/transfers/" + other.artifact_id.Hex() + "/pieces/0/0");
    BOOST_CHECK_EQUAL(resp.status, 403);
    BOOST_CHECK(resp.body.find("grant object mismatch") != std::string::npos);

    // A piece of the granted model outside the granted range.
    resp = get("/btx-model/2/transfers/" + two_pieces.artifact_id.Hex() + "/pieces/0/1");
    BOOST_CHECK_EQUAL(resp.status, 403);
    BOOST_CHECK(resp.body.find("piece not in grant range") != std::string::npos);

    // The whole file, which the one-piece grant does not cover. Without this
    // check the byte charge still refuses the stream later, so only the
    // reason shows that the range check refused it.
    resp = get("/btx-model/2/files/" + two_pieces.artifact_id.Hex() + "/0");
    BOOST_CHECK(resp.body.find("grant does not cover whole file stream") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(whole_file_stream_refuses_files_over_the_stream_cap)
{
    // The retriever streams a whole file only up to FULL_FILE_STREAM_MAX_BYTES.
    // A peer with a whole-file grant for a larger file must not get a stream
    // that bypasses the piece path; a small file still streams.
    const fs::path tmp = m_path_root / "authz-stream-cap";
    modelnet::ModelCatalog cat{tmp, 192ull << 20};
    const auto big = ImportSized(cat, "src-big", modelnet::FULL_FILE_STREAM_MAX_BYTES + 1, 0x33);
    const auto small = ImportSized(cat, "src-small", 64, 0x44);

    const auto whole_file_get = [&](const modelnet::CatalogEntry& model) {
        modelnet::NativeRequest nreq;
        nreq.method = "POST";
        nreq.path = "/btx-model/2/ext/free/grant";
        UniValue req(UniValue::VOBJ);
        req.pushKV("model_id", model.model_id.Hex());
        nreq.body = req.write();
        modelnet::NativeResponse nresp;
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
        BOOST_REQUIRE_EQUAL(nresp.status, 200);
        UniValue gj;
        BOOST_REQUIRE(gj.read(nresp.body));
        modelnet::NativeRequest greq;
        greq.method = "GET";
        greq.path = "/btx-model/2/files/" + model.artifact_id.Hex() + "/0";
        greq.headers = {
            {"X-BTX-Grant-Payload", gj["payload_hex"].get_str()},
            {"X-BTX-Grant-Sig", gj["sig_hex"].get_str()},
            {"X-BTX-Grant-Pubkey", gj["pubkey_hex"].get_str()},
        };
        modelnet::NativeResponse gresp;
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, greq, gresp));
        return gresp;
    };

    const auto big_resp = whole_file_get(big);
    BOOST_CHECK_EQUAL(big_resp.status, 413);
    BOOST_CHECK(!big_resp.stream_verified_file);
    BOOST_CHECK(big_resp.body.find("FILE_TOO_LARGE") != std::string::npos);

    const auto small_resp = whole_file_get(small);
    BOOST_CHECK_EQUAL(small_resp.status, 200);
    BOOST_CHECK(small_resp.stream_verified_file);
}

BOOST_AUTO_TEST_CASE(running_file_stream_ends_when_the_model_is_withdrawn)
{
    // The stream asks this before each piece. It follows the piece route.
    const fs::path tmp = m_path_root / "authz-stream-withdrawn";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto model = ImportTiny(cat);
    const std::string peer = "192.0.2.7";
    std::string err;
    BOOST_CHECK(modelnet::FileStreamMayContinue(cat, model.artifact_id, peer));

    BOOST_REQUIRE(cat.Seed(model.model_id, false, err));
    BOOST_CHECK(!modelnet::FileStreamMayContinue(cat, model.artifact_id, peer));
    BOOST_REQUIRE(cat.Seed(model.model_id, true, err));
    BOOST_CHECK(modelnet::FileStreamMayContinue(cat, model.artifact_id, peer));

    BOOST_REQUIRE(cat.MarkIncomplete(model.model_id, true, err));
    BOOST_CHECK(!modelnet::FileStreamMayContinue(cat, model.artifact_id, peer));

    modelnet::Digest48 unknown;
    BOOST_CHECK(!modelnet::FileStreamMayContinue(cat, unknown, peer));
}

BOOST_AUTO_TEST_CASE(typed_record_signer_must_match_key)
{
    std::vector<unsigned char> victim_pk, victim_sk, att_pk, att_sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(victim_pk, victim_sk, err));
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(att_pk, att_sk, err));
    UniValue body(UniValue::VOBJ);
    modelnet::FillRecordCommon(body, 1, modelnet::ProviderId(victim_pk), 1700000000, 0);
    body.pushKV("display_name", "authz");
    body.pushKV("description", "mismatched signer");
    std::vector<unsigned char> payload, sig;
    modelnet::Digest48 rid;
    BOOST_REQUIRE(modelnet::SignTypedRecord(modelnet::RECORD_IDENTITY_CARD, body, att_sk, payload, sig, rid, err));
    UniValue decoded;
    modelnet::Digest48 got;
    BOOST_CHECK(!modelnet::VerifyTypedRecord(modelnet::RECORD_IDENTITY_CARD, payload, sig, att_pk, 1700000000, decoded, got, err));
    BOOST_CHECK(err.find("identity") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(release_http_is_owner_unix)
{
    const fs::path tmp = m_path_root / "authz-release";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/releases/" + std::string(96, 'a') + "/pledges";
    nreq.body = "{\"amount_atoms\":1}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);
}

BOOST_AUTO_TEST_CASE(relay_connect_requires_reservation_and_public_target)
{
    using namespace modelnet;
    std::string err;
    RelayConnectRequest rr;
    rr.endpoint = "203.0.113.1:29447";
    rr.reservation_id = "rsvp";
    BOOST_CHECK(ValidateRelayConnect(rr, true, err));
    rr.reservation_id.clear();
    BOOST_CHECK(!ValidateRelayConnect(rr, true, err));

    RelayTable tab;
    RelayReservation out;
    BOOST_CHECK(!tab.Reserve("svc", "ng", "192.168.1.9:29447", 0, out, err));
    BOOST_CHECK(tab.Reserve("svc", "ng", "203.0.113.1:29447", 0, out, err));
}

BOOST_AUTO_TEST_CASE(pq1_sigalg_fail_closed)
{
    modelnet::NegotiatedPq1 n;
    n.tls_version = "TLSv1.3";
    n.group = "MLKEM768";
    n.ciphersuite = "TLS_AES_256_GCM_SHA384";
    BOOST_CHECK(!modelnet::IsStrictPq1(n));
    n.sigalg = "mldsa44";
    BOOST_CHECK(modelnet::IsStrictPq1(n));
}

BOOST_AUTO_TEST_CASE(quotes_payment_autonat_report_owner_unix)
{
    const fs::path tmp = m_path_root / "authz-owner";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    modelnet::NativeRequest nreq;
    modelnet::NativeResponse nresp;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/quotes";
    nreq.body = "{\"model_id\":\"" + std::string(96, 'a') + "\",\"price_atoms\":1}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);

    nreq.path = "/btx-model/2/transfers/x/payment";
    nreq.body = "{\"txid\":\"aa11bb22\",\"quote_id\":\"q\"}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);

    nreq.path = "/btx-model/2/ext/autonat/report";
    nreq.body = "{\"ok\":true,\"observer_id\":\"a\",\"observer_netgroup\":\"n1\",\"observed_endpoint\":\"203.0.113.8:29447\"}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);

    nreq.path = "/btx-model/2/ext/relay/reserve";
    nreq.body = "{\"service_id\":\"svc\",\"netgroup\":\"ng\",\"relay_endpoint\":\"203.0.113.1:29447\"}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 403);
}

BOOST_AUTO_TEST_CASE(pex_and_outbound_skip_loopback_and_lan_pex)
{
    using namespace modelnet;
    std::string err;
    BOOST_CHECK(IsForbiddenPexEndpoint("10.0.0.1:29447", err));
    BOOST_CHECK(IsForbiddenPexEndpoint("127.0.0.1:29447", err));
    BOOST_CHECK(!IsForbiddenPexEndpoint("203.0.113.1:29447", err));

    const CService loop = LookupNumeric("127.0.0.1", DEFAULT_MODEL_PORT);
    const CService imds = LookupNumeric("169.254.169.254", DEFAULT_MODEL_PORT);
    const CService lan = LookupNumeric("10.0.0.1", DEFAULT_MODEL_PORT);
    const CService pub = LookupNumeric("203.0.113.1", DEFAULT_MODEL_PORT);
    BOOST_CHECK(IsForbiddenOutboundDialAddr(loop));
    BOOST_CHECK(IsForbiddenOutboundDialAddr(imds));
    BOOST_CHECK(!IsForbiddenOutboundDialAddr(lan));
    BOOST_CHECK(!IsForbiddenOutboundDialAddr(pub));
    BOOST_CHECK(IsForbiddenControlPort(8332));
    BOOST_CHECK(IsForbiddenPexEndpoint("not-a-host.example:29447", err));
}

BOOST_AUTO_TEST_CASE(grant_issue_ignores_client_ttl)
{
    const fs::path tmp = m_path_root / "authz-grant-ttl";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat);
    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    UniValue req(UniValue::VOBJ);
    req.pushKV("model_id", imported.model_id.Hex());
    req.pushKV("first_piece", 0);
    req.pushKV("piece_count", 1);
    req.pushKV("issued_at", 1);
    req.pushKV("expires_at", 4000000000);
    nreq.body = req.write();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    UniValue gj;
    BOOST_REQUIRE(gj.read(nresp.body));
    const int64_t issued = gj["issued_at"].getInt<int64_t>();
    const int64_t expires = gj["expires_at"].getInt<int64_t>();
    BOOST_CHECK_NE(issued, 1);
    BOOST_CHECK_LE(expires - issued, modelnet::FREE_GRANT_LIFETIME_S);
}

BOOST_AUTO_TEST_CASE(grant_issue_rate_is_not_bypassed_by_replay)
{
    const fs::path tmp = m_path_root / "authz-grant-rate";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat);
    const std::string peer = fs::PathToString(tmp);

    int issued = 0;
    int limited = 0;
    for (int i = 0; i < 33; ++i) {
        modelnet::NativeRequest nreq;
        nreq.method = "POST";
        nreq.path = "/btx-model/2/ext/free/grant";
        nreq.peer_addr = peer;
        UniValue req(UniValue::VOBJ);
        req.pushKV("model_id", imported.model_id.Hex());
        req.pushKV("first_piece", 0);
        req.pushKV("piece_count", 1);
        nreq.body = req.write();
        modelnet::NativeResponse nresp;
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
        if (nresp.status == 200) ++issued;
        if (nresp.status == 429) ++limited;
    }
    BOOST_CHECK_EQUAL(issued, 32);
    BOOST_CHECK_EQUAL(limited, 1);
}

BOOST_AUTO_TEST_CASE(encrypted_release_plaintext_not_served_while_not_downloadable)
{
    const fs::path tmp = m_path_root / "authz-release-plaintext";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const auto imported = ImportTiny(cat);

    std::string uri;
    std::string err;
    BOOST_REQUIRE(modelnet::EncodeResource(modelnet::ResourceKind::MODEL, imported.model_id, uri, err));
    unsigned char secret[32];
    for (int i = 0; i < 32; ++i) secret[i] = static_cast<unsigned char>(i + 9);
    UniValue params(UniValue::VARR);
    params.push_back(uri);
    params.push_back(HexStr(Span{secret, 32}));
    params.push_back(100000);
    UniValue rpc(UniValue::VOBJ);
    rpc.pushKV("method", "createmodelrelease");
    rpc.pushKV("params", params);
    UniValue created;
    std::string code;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, created, code, err), err);
    BOOST_CHECK(created.exists("release_id"));

    rpc = UniValue(UniValue::VOBJ);
    rpc.pushKV("method", "getmodeleconomyentry");
    UniValue econ_params(UniValue::VARR);
    econ_params.push_back(imported.model_id.Hex());
    rpc.pushKV("params", econ_params);
    UniValue econ;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, rpc, econ, code, err), err);
    BOOST_REQUIRE(econ.exists("downloadable_now") && econ["downloadable_now"].isBool());
    BOOST_CHECK(!econ["downloadable_now"].get_bool());

    modelnet::CatalogEntry after;
    BOOST_REQUIRE(cat.Find(imported.model_id, after));
    BOOST_CHECK(!after.seeded);

    UniValue seed_params(UniValue::VARR);
    seed_params.push_back(imported.model_id.Hex());
    rpc = UniValue(UniValue::VOBJ);
    rpc.pushKV("method", "seedmodel");
    rpc.pushKV("params", seed_params);
    UniValue seeded;
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, rpc, seeded, code, err));
    BOOST_CHECK_EQUAL(code, "NOT_DOWNLOADABLE");

    BOOST_REQUIRE(cat.Seed(imported.model_id, true, err));
    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    nreq.peer_addr = "h8-plaintext-serve";
    UniValue greq(UniValue::VOBJ);
    greq.pushKV("model_id", imported.model_id.Hex());
    greq.pushKV("first_piece", 0);
    greq.pushKV("piece_count", 1);
    nreq.body = greq.write();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    UniValue gj;
    BOOST_REQUIRE(gj.read(nresp.body));

    nreq = {};
    nreq.method = "GET";
    nreq.path = "/btx-model/2/transfers/" + imported.artifact_id.Hex() + "/pieces/0/0";
    nreq.headers = {
        {"X-BTX-Grant-Payload", gj["payload_hex"].get_str()},
        {"X-BTX-Grant-Sig", gj["sig_hex"].get_str()},
        {"X-BTX-Grant-Pubkey", gj["pubkey_hex"].get_str()},
    };
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 404);
    BOOST_CHECK(!nresp.binary);
    BOOST_CHECK(nresp.body.find("NOT_FOUND") != std::string::npos);
}

// removemodel drops the catalog entry and keeps the release. hostmodel of the
// same files must not publish a demand seed in catalog.json.
BOOST_AUTO_TEST_CASE(hostmodel_does_not_reseed_a_held_back_release)
{
    modelnet::ModelCatalog cat{m_path_root / "authz-release-rehost", 8 << 20};
    const auto imported = ImportReleaseRemove(cat);

    UniValue params(UniValue::VARR);
    params.push_back(imported.source_path);
    const UniValue hosted = CallHelper(cat, "hostmodel", params);
    BOOST_REQUIRE_EQUAL(hosted["model_id"].get_str(), imported.model_id.Hex());
    BOOST_CHECK(!hosted["seeded"].get_bool());
    BOOST_CHECK_EQUAL(hosted["propagation"].get_str(), "local_only");

    modelnet::CatalogEntry after;
    BOOST_REQUIRE(cat.Find(imported.model_id, after));
    BOOST_CHECK(after.pinned);
    BOOST_CHECK(!after.seeded);
    BOOST_CHECK_EQUAL(ManifestStatus(cat, imported.model_id), 404);

    UniValue listed;
    BOOST_REQUIRE(cat.List(listed));
    bool listed_seeded = false;
    for (const auto& m : listed["models"].getValues()) {
        if (m["model_id"].get_str() == imported.model_id.Hex()) listed_seeded = m["seeded"].get_bool();
    }
    BOOST_CHECK(!listed_seeded);

    modelnet::NativeRequest grant;
    grant.method = "POST";
    grant.path = "/btx-model/2/ext/free/grant";
    grant.peer_addr = "held-back-rehost";
    UniValue greq(UniValue::VOBJ);
    greq.pushKV("model_id", imported.model_id.Hex());
    greq.pushKV("first_piece", 0);
    greq.pushKV("piece_count", 1);
    grant.body = greq.write();
    modelnet::NativeResponse gresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, grant, gresp));
    BOOST_CHECK_EQUAL(gresp.status, 404);
}

// The same with executemodelimport and a LOCAL source, which imports through
// ImportPath without pinning.
BOOST_AUTO_TEST_CASE(executemodelimport_does_not_reseed_a_held_back_release)
{
    modelnet::ModelCatalog cat{m_path_root / "authz-release-reimport", 8 << 20};
    const auto imported = ImportReleaseRemove(cat);

    UniValue plan(UniValue::VOBJ);
    // executemodelimport keeps a plan per plan_id for the whole process. Use
    // an id no other test uses, so a later import does not get this plan back.
    plan.pushKV("plan_id", std::string(96, 'w'));
    plan.pushKV("idempotency_key", "authz-release-reimport");
    UniValue src(UniValue::VOBJ);
    src.pushKV("kind", "LOCAL");
    src.pushKV("locator", imported.source_path);
    src.pushKV("snapshot_token", "rev-local");
    plan.pushKV("source", src);
    UniValue files(UniValue::VARR);
    UniValue f(UniValue::VOBJ);
    f.pushKV("source_path", "model.safetensors");
    f.pushKV("destination_path", "model.safetensors");
    f.pushKV("size_bytes", 10);
    files.push_back(f);
    plan.pushKV("files", files);
    UniValue params(UniValue::VARR);
    params.push_back(plan);
    const UniValue result = CallHelper(cat, "executemodelimport", params);
    BOOST_REQUIRE_EQUAL(result["phase"].get_str(), "PUBLISH_READY");

    modelnet::CatalogEntry after;
    BOOST_REQUIRE(cat.Find(imported.model_id, after));
    BOOST_CHECK(!after.seeded);
    BOOST_CHECK_EQUAL(ManifestStatus(cat, imported.model_id), 404);
}

// A reader that runs during the import, including a re-entrant catalog read
// after the publishing rename, must not observe a demand seed.
BOOST_AUTO_TEST_CASE(held_back_reimport_is_invisible_to_a_concurrent_reader)
{
    const fs::path dir = m_path_root / "authz-release-reader";
    modelnet::ModelCatalog cat{dir, 8 << 20};
    const auto imported = ImportReleaseRemove(cat);

    std::atomic<bool> stop{false};
    std::atomic<int> saw_seeded{0};
    std::atomic<int> saw_unseeded{0};
    std::atomic<bool> commit_unseeded{false};
    std::atomic<bool> disk_unseeded{false};
    std::atomic<bool> manifest_hidden{false};
    std::thread reader([&] {
        while (!stop.load()) {
            modelnet::CatalogEntry seen;
            if (!cat.Find(imported.model_id, seen)) continue;
            if (seen.seeded) saw_seeded.fetch_add(1);
            else saw_unseeded.fetch_add(1);
        }
    });
    struct StopJoin {
        std::thread& thr;
        std::atomic<bool>& stop_flag;
        ~StopJoin()
        {
            stop_flag.store(true);
            if (thr.joinable()) thr.join();
        }
    } stop_join{reader, stop};

    cat.SetImportPublicationObserver([&](const modelnet::CatalogEntry& entry) {
        if (entry.model_id != imported.model_id) return;
        commit_unseeded.store(!entry.seeded);
        modelnet::CatalogEntry live;
        if (cat.Find(entry.model_id, live)) commit_unseeded.store(commit_unseeded.load() && !live.seeded);
        std::ifstream in(dir / "catalog.json");
        std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        UniValue root;
        if (root.read(raw) && root.isObject() && root.exists("models") && root["models"].isArray()) {
            for (const auto& m : root["models"].getValues()) {
                if (!m.isObject() || !m.exists("model_id") || m["model_id"].get_str() != imported.model_id.Hex()) continue;
                disk_unseeded.store(m.exists("seeded") && m["seeded"].isBool() && !m["seeded"].get_bool());
            }
        }
        modelnet::NativeRequest nreq;
        nreq.method = "GET";
        nreq.path = "/btx-model/2/manifests/" + entry.model_id.Hex();
        modelnet::NativeResponse nresp;
        manifest_hidden.store(modelnet::HandleNativeRequest(cat, nreq, nresp) && nresp.status == 404);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (saw_unseeded.load() == 0 && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::yield();
        }
    });

    UniValue params(UniValue::VARR);
    params.push_back(imported.source_path);
    const UniValue hosted = CallHelper(cat, "hostmodel", params);
    BOOST_CHECK(!hosted["seeded"].get_bool());
    BOOST_CHECK_EQUAL(hosted["propagation"].get_str(), "local_only");
    cat.SetImportPublicationObserver({});
    stop.store(true);
    if (reader.joinable()) reader.join();

    BOOST_CHECK(commit_unseeded.load());
    BOOST_CHECK(disk_unseeded.load());
    BOOST_CHECK(manifest_hidden.load());
    BOOST_CHECK(saw_unseeded.load() > 0);
    BOOST_CHECK_EQUAL(saw_seeded.load(), 0);
}

// The catalog.json rename is the durable publication. A new catalog opened on
// that directory still has no demand seed for the held-back model.
BOOST_AUTO_TEST_CASE(held_back_reimport_stays_unseeded_after_restart)
{
    const fs::path dir = m_path_root / "authz-release-restart";
    modelnet::Digest48 id;
    {
        modelnet::ModelCatalog cat{dir, 8 << 20};
        const auto imported = ImportReleaseRemove(cat);
        id = imported.model_id;
        UniValue params(UniValue::VARR);
        params.push_back(imported.source_path);
        const UniValue hosted = CallHelper(cat, "hostmodel", params);
        BOOST_CHECK(!hosted["seeded"].get_bool());
        BOOST_CHECK_EQUAL(hosted["propagation"].get_str(), "local_only");
        BOOST_CHECK_EQUAL(ManifestStatus(cat, id), 404);
    }
    modelnet::ModelCatalog restarted{dir, 8 << 20};
    modelnet::CatalogEntry after;
    BOOST_REQUIRE(restarted.Find(id, after));
    BOOST_CHECK(!after.seeded);
    BOOST_CHECK(after.pinned);
    BOOST_CHECK_EQUAL(ManifestStatus(restarted, id), 404);
}

// Forcing the seed bit still does not serve the held-back plaintext.
// PlaintextServeAllowed remains the piece and file gate.
BOOST_AUTO_TEST_CASE(held_back_reimport_plaintext_stays_unserved)
{
    modelnet::ModelCatalog cat{m_path_root / "authz-release-rehost-bytes", 8 << 20};
    const auto imported = ImportReleaseRemove(cat);
    UniValue params(UniValue::VARR);
    params.push_back(imported.source_path);
    (void)CallHelper(cat, "hostmodel", params);

    std::string err;
    BOOST_REQUIRE(cat.Seed(imported.model_id, true, err));
    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    nreq.peer_addr = "held-back-bytes";
    UniValue greq(UniValue::VOBJ);
    greq.pushKV("model_id", imported.model_id.Hex());
    greq.pushKV("first_piece", 0);
    greq.pushKV("piece_count", 1);
    nreq.body = greq.write();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    UniValue gj;
    BOOST_REQUIRE(gj.read(nresp.body));

    nreq = {};
    nreq.method = "GET";
    nreq.path = "/btx-model/2/transfers/" + imported.artifact_id.Hex() + "/pieces/0/0";
    nreq.headers = {
        {"X-BTX-Grant-Payload", gj["payload_hex"].get_str()},
        {"X-BTX-Grant-Sig", gj["sig_hex"].get_str()},
        {"X-BTX-Grant-Pubkey", gj["pubkey_hex"].get_str()},
    };
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 404);
    BOOST_CHECK(!nresp.binary);
    BOOST_CHECK(nresp.body.find("NOT_FOUND") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(ext_feed_malformed_fields_do_not_throw)
{
    const fs::path tmp = m_path_root / "authz-feed-types";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    auto reject = [&](const std::string& body) {
        modelnet::NativeRequest req;
        req.method = "POST";
        req.path = "/btx-model/2/ext/feed";
        req.body = body;
        modelnet::NativeResponse resp;
        BOOST_CHECK_NO_THROW(modelnet::HandleNativeRequest(cat, req, resp));
        BOOST_CHECK_EQUAL(resp.status, 400);
        BOOST_CHECK(resp.body.find("BAD_JSON") != std::string::npos);
    };
    reject("{\"mode\":1}");
    reject("{\"limit\":\"nope\"}");
    reject("{\"cursor\":false}");
    reject("{\"limit\":9999999999999999999}");

    modelnet::NativeRequest ok;
    ok.method = "POST";
    ok.path = "/btx-model/2/ext/feed";
    ok.body = "{}";
    modelnet::NativeResponse resp;
    BOOST_CHECK_NO_THROW(modelnet::HandleNativeRequest(cat, ok, resp));
    BOOST_CHECK_EQUAL(resp.status, 200);
}

BOOST_AUTO_TEST_SUITE_END()
