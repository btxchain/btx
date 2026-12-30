// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/common.h>
#include <modelnet/acl.h>
#include <modelnet/catalog.h>
#include <modelnet/helper.h>
#include <modelnet/identity.h>
#include <modelnet/policy.h>
#include <modelnet/qualification.h>
#include <modelnet/records.h>
#include <modelnet/safety.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <ctime>
#include <fstream>
#ifndef WIN32
#include <unistd.h>
#endif
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32
#include <csignal>
#include <cstdlib>
#include <poll.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif

BOOST_FIXTURE_TEST_SUITE(modelnet_safety_tests, BasicTestingSetup)

namespace {

struct SafetyReset {
    SafetyReset() { modelnet::GlobalSafety().ResetForTests(); }
    ~SafetyReset() { modelnet::GlobalSafety().ResetForTests(); }
};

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

} // namespace

BOOST_AUTO_TEST_CASE(relpath_skips_exec_and_inner_extensions)
{
    BOOST_CHECK(modelnet::RelPathLooksUnsafe("malware.exe"));
    BOOST_CHECK(modelnet::RelPathLooksUnsafe("weights/model.exe.safetensors"));
    BOOST_CHECK(modelnet::RelPathLooksUnsafe(".hidden.safetensors"));
    BOOST_CHECK(modelnet::RelPathLooksUnsafe("ok/../x.safetensors"));
    BOOST_CHECK(!modelnet::RelPathLooksUnsafe("model.safetensors"));
    BOOST_CHECK(!modelnet::RelPathLooksUnsafe("tokenizer/vocab.json"));
}

BOOST_AUTO_TEST_CASE(qualify_rejects_macho_shebang_wasm)
{
    modelnet::QualReport report;
    const unsigned char macho[4] = {0xFE, 0xED, 0xFA, 0xCE};
    BOOST_CHECK_EQUAL(modelnet::QualifyBytes("model.safetensors", Span<const unsigned char>{macho, 4}, report),
                      modelnet::QualResult::REJECTED_UNSAFE_FORMAT);
    const unsigned char sh[4] = {'#', '!', '/', 'b'};
    BOOST_CHECK_EQUAL(modelnet::QualifyBytes("model.safetensors", Span<const unsigned char>{sh, 4}, report),
                      modelnet::QualResult::REJECTED_UNSAFE_FORMAT);
    const unsigned char wasm[4] = {0x00, 'a', 's', 'm'};
    BOOST_CHECK_EQUAL(modelnet::QualifyBytes("model.safetensors", Span<const unsigned char>{wasm, 4}, report),
                      modelnet::QualResult::REJECTED_UNSAFE_FORMAT);
}

BOOST_AUTO_TEST_CASE(import_skips_single_file_exe)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-exe";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    const fs::path exe = tmp / "malware.exe";
    {
        const unsigned char elf[4] = {0x7f, 'E', 'L', 'F'};
        std::ofstream out(exe, std::ios::binary);
        out.write(reinterpret_cast<const char*>(elf), 4);
    }
    modelnet::CatalogEntry imported;
    std::string err;
    BOOST_CHECK(!cat.ImportPath(fs::PathToString(exe), true, imported, err));
}

BOOST_AUTO_TEST_CASE(unpinned_advisory_is_warning_only)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-warn";
    modelnet::GlobalSafety().Bind(tmp);
    const std::string tid(96, 'a');
    UniValue body(UniValue::VOBJ);
    body.pushKV("target_kind", modelnet::SAFETY_TARGET_MODEL);
    body.pushKV("target_id", tid);
    body.pushKV("severity", modelnet::SAFETY_MALWARE);
    body.pushKV("reason_code", 1);
    body.pushKV("content_sha384", std::string(96, '0'));
    body.pushKV("note", "gossip");
    body.pushKV("expires_at", 2000000000);
    bool applied = true;
    std::string err;
    const std::string signer(96, 'b');
    BOOST_REQUIRE(modelnet::GlobalSafety().IngestSigned(body, signer, std::string(96, 'c'), 1700000000, applied, err));
    BOOST_CHECK(!applied);
    BOOST_CHECK(!modelnet::GlobalSafety().SubjectBlocked(tid));
    BOOST_CHECK(!modelnet::SubscribedWarningIsAutomaticDeny());
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(failed_advisory_write_keeps_previous_advisories)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-full-disk";
    modelnet::GlobalSafety().Bind(tmp);
    const std::string first(96, 'a');
    std::string err;
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(first, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "first", 0, err));
    const fs::path ads = tmp / "safety_advisories.json";
    auto read = [](const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    };
    const std::string before{read(ads)};

    // Leave room for the publishers file but not for the advisories with a
    // second entry, as a full disk would. The bytes stay in the stream buffer
    // until close. SIGXFSZ is ignored so the write fails with EFBIG.
    struct rlimit old_limit;
    BOOST_REQUIRE(getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    struct rlimit cap{old_limit};
    cap.rlim_cur = before.size() / 2;
    const auto old_handler{std::signal(SIGXFSZ, SIG_IGN)};
    BOOST_REQUIRE(setrlimit(RLIMIT_FSIZE, &cap) == 0);
    const bool saved{modelnet::GlobalSafety().LocalReport(std::string(96, 'b'), modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "second", 0, err)};
    BOOST_REQUIRE(setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    std::signal(SIGXFSZ, old_handler);

    BOOST_CHECK(!saved);
    BOOST_CHECK(read(ads) == before);
    BOOST_CHECK(!fs::exists(tmp / "safety_advisories.json.tmp"));
    // After a restart the first model is still blocked.
    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(first));
}

BOOST_AUTO_TEST_CASE(failed_advisory_rename_removes_temp_file)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-rename";
    // A directory at the target path makes the rename fail after the temp file is written.
    fs::create_directories(tmp / "safety_advisories.json");
    modelnet::GlobalSafety().Bind(tmp);
    std::string err;
    BOOST_CHECK(!modelnet::GlobalSafety().LocalReport(std::string(96, 'a'), modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "first", 0, err));
    BOOST_CHECK_EQUAL(err, "rename safety");
    BOOST_CHECK(!fs::exists(tmp / "safety_advisories.json.tmp"));
}
#endif

namespace {
std::string ReadAll(const fs::path& p)
{
    std::ifstream in(p, std::ios::binary);
    return std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
void WriteAll(const fs::path& p, const std::string& s)
{
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << s;
}
} // namespace

BOOST_AUTO_TEST_CASE(unreadable_advisory_file_is_kept)
{
    // A safety_advisories.json that cannot be read at start (for example cut
    // short by a crash) loaded as an empty list, and the next report saved
    // that list over it: every earlier takedown was gone for good.
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-unreadable-advisories";
    modelnet::GlobalSafety().Bind(tmp);
    const std::string first(96, 'a');
    std::string err;
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(first, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "first", 0, err));
    BOOST_REQUIRE(modelnet::GlobalSafety().SubjectQuarantined(first));
    const fs::path ads = tmp / "safety_advisories.json";
    const std::string saved{ReadAll(ads)};
    BOOST_REQUIRE(saved.find(first) != std::string::npos);

    const std::string cut{saved.substr(0, saved.size() / 2)};
    WriteAll(ads, cut);
    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);

    BOOST_CHECK(!modelnet::GlobalSafety().LocalReport(std::string(96, 'b'), modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "second", 0, err));
    BOOST_CHECK(err.find("cannot be read") != std::string::npos);
    BOOST_CHECK(ReadAll(ads) == cut);

    // Once the file is repaired, the first report is back after a restart.
    WriteAll(ads, saved);
    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().SubjectQuarantined(first));
}

BOOST_AUTO_TEST_CASE(unreadable_publisher_file_is_kept)
{
    // The same for the pin list: an unreadable safety_publishers.json is kept,
    // and a pin that would save over it is refused.
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-unreadable-publishers";
    modelnet::GlobalSafety().Bind(tmp);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string pub = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pub, "vendor", err));
    BOOST_REQUIRE(modelnet::GlobalSafety().PublisherPinned(pub));
    const fs::path pubs = tmp / "safety_publishers.json";
    const std::string saved{ReadAll(pubs)};
    BOOST_REQUIRE(saved.find(pub) != std::string::npos);

    const std::string cut{saved.substr(0, saved.size() / 2)};
    WriteAll(pubs, cut);
    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);

    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string other = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_CHECK(!modelnet::GlobalSafety().PinPublisher(other, "other", err));
    BOOST_CHECK(err.find("cannot be read") != std::string::npos);
    BOOST_CHECK(ReadAll(pubs) == cut);

    WriteAll(pubs, saved);
    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pub));
}

BOOST_AUTO_TEST_CASE(pinned_publisher_advisory_blocks_and_unseeds)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-pin";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    modelnet::EnsureSafetyBound(tmp);
    auto imported = ImportTiny(cat);
    BOOST_CHECK(imported.seeded);

    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const auto pub = modelnet::ResearchIdentityId(pk);
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pub.Hex(), "vendor", err));

    UniValue extra(UniValue::VOBJ);
    extra.pushKV("target_kind", modelnet::SAFETY_TARGET_MODEL);
    extra.pushKV("target_id", imported.model_id.Hex());
    extra.pushKV("severity", modelnet::SAFETY_MALWARE);
    extra.pushKV("reason_code", 1);
    extra.pushKV("content_sha384", std::string(96, '0'));
    extra.pushKV("note", "malware");
    UniValue body(UniValue::VOBJ);
    modelnet::FillRecordCommon(body, 1, pub, 1700000000, modelnet::DAY_SECONDS);
    for (const auto& k : extra.getKeys()) body.pushKV(k, extra[k]);
    std::vector<unsigned char> payload, sig;
    modelnet::Digest48 rid;
    BOOST_REQUIRE(modelnet::SignTypedRecord(modelnet::RECORD_SAFETY_ADVISORY, body, sk, payload, sig, rid, err));
    UniValue decoded;
    modelnet::Digest48 got;
    BOOST_REQUIRE(modelnet::VerifyTypedRecord(modelnet::RECORD_SAFETY_ADVISORY, payload, sig, pk, 1700000000, decoded, got, err));

    bool applied = false;
    BOOST_REQUIRE(modelnet::GlobalSafety().IngestSigned(decoded, pub.Hex(), rid.Hex(), 1700000000, applied, err));
    BOOST_CHECK(applied);
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(imported.model_id.Hex()));

    std::string serr;
    BOOST_CHECK(!cat.Seed(imported.model_id, true, serr));
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(unopenable_publisher_file_is_kept)
{
    // A safety_publishers.json that is there but cannot be opened (here: no
    // read permission) is kept like an unparsable one, not read as missing.
    if (::geteuid() == 0) return; // root opens it anyway
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-unopenable-publishers";
    modelnet::GlobalSafety().Bind(tmp);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string pub = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pub, "vendor", err));
    const fs::path pubs = tmp / "safety_publishers.json";
    const std::string saved{ReadAll(pubs)};
    BOOST_REQUIRE(saved.find(pub) != std::string::npos);

    fs::permissions(pubs, fs::perms::none);
    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string other = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_CHECK(!modelnet::GlobalSafety().PinPublisher(other, "other", err));
    BOOST_CHECK(err.find("cannot be read") != std::string::npos);
    fs::permissions(pubs, fs::perms::owner_read | fs::perms::owner_write);
    BOOST_CHECK(ReadAll(pubs) == saved);

    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pub));
}
#endif

BOOST_AUTO_TEST_CASE(full_record_cache_does_not_stop_pinned_takedown)
{
    // records/announce and ext/objects/announce cache records that any peer
    // signs with its own key, and records.json restores the cache after a
    // restart. Start from a cache that is full until 2100.
    for (const std::string route : {"records/announce", "ext/objects/announce"}) {
        SafetyReset reset;
        const fs::path tmp = m_path_root / fs::PathFromString("safety-full-cache-" + std::to_string(route.size()));
        modelnet::ModelCatalog cat{tmp, 1 << 20};
        modelnet::EnsureSafetyBound(tmp);
        const auto imported = ImportTiny(cat);
        BOOST_REQUIRE(imported.seeded);
        UniValue held(UniValue::VARR);
        for (uint32_t i = 0; i < 4096; ++i) {
            unsigned char id[48]{};
            WriteLE32(id, i);
            UniValue o(UniValue::VOBJ);
            o.pushKV("record_id", HexStr(id));
            o.pushKV("kind", modelnet::RECORD_COLLECTION);
            o.pushKV("expiry", int64_t{4102444800});
            o.pushKV("payload_hex", "00");
            held.push_back(o);
        }
        {
            std::ofstream out(tmp / "records.json");
            out << held.write();
        }

        std::vector<unsigned char> pk, sk;
        std::string err;
        BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
        const auto pub = modelnet::ResearchIdentityId(pk);
        BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pub.Hex(), "vendor", err));
        UniValue body(UniValue::VOBJ);
        modelnet::FillRecordCommon(body, 1, pub, static_cast<int64_t>(std::time(nullptr)), modelnet::DAY_SECONDS);
        body.pushKV("target_kind", modelnet::SAFETY_TARGET_MODEL);
        body.pushKV("target_id", imported.model_id.Hex());
        body.pushKV("severity", modelnet::SAFETY_MALWARE);
        body.pushKV("reason_code", 1);
        body.pushKV("content_sha384", std::string(96, '0'));
        body.pushKV("note", "malware");
        std::vector<unsigned char> payload, sig;
        modelnet::Digest48 rid;
        BOOST_REQUIRE(modelnet::SignTypedRecord(modelnet::RECORD_SAFETY_ADVISORY, body, sk, payload, sig, rid, err));
        UniValue env(UniValue::VOBJ);
        env.pushKV("kind", modelnet::RECORD_SAFETY_ADVISORY);
        env.pushKV("payload_hex", HexStr(payload));
        env.pushKV("sig_hex", HexStr(sig));
        env.pushKV("pubkey_hex", HexStr(pk));
        modelnet::NativeRequest nreq;
        nreq.method = "POST";
        nreq.path = "/btx-model/2/" + route;
        nreq.body = env.write();
        modelnet::NativeResponse nresp;
        BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
        BOOST_TEST_MESSAGE(route << ": " << nresp.status << " " << nresp.body);

        BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(imported.model_id.Hex()));
        modelnet::CatalogEntry after;
        BOOST_REQUIRE(cat.Find(imported.model_id, after));
        BOOST_CHECK(!after.seeded);
    }
}

BOOST_AUTO_TEST_CASE(full_advisory_list_keeps_operator_reports)
{
    // Operator reports and the advisories of pinned publishers share one
    // bounded list. A pinned publisher that keeps issuing advisories must not
    // push the operator's own block out, and expired advisories must not hold
    // places that a new report needs.
    SafetyReset reset;
    std::string err;
    const int64_t now = 1700000000;
    const std::string operator_block(96, 'e');
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(operator_block, modelnet::SAFETY_TARGET_MODEL,
                                                       modelnet::SAFETY_MALWARE, "operator", now, err));
    std::vector<unsigned char> pk, sk;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const auto pub = modelnet::ResearchIdentityId(pk);
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pub.Hex(), "vendor", err));
    const auto advisory = [&](uint32_t i, int64_t ingest_at, int64_t expires_at) {
        unsigned char id[48]{};
        WriteLE32(id, i);
        UniValue body(UniValue::VOBJ);
        body.pushKV("target_id", HexStr(id));
        body.pushKV("target_kind", modelnet::SAFETY_TARGET_MODEL);
        body.pushKV("severity", modelnet::SAFETY_MALWARE);
        body.pushKV("expires_at", expires_at);
        id[47] = 0xff;
        bool applied = false;
        BOOST_REQUIRE_MESSAGE(modelnet::GlobalSafety().IngestSigned(body, pub.Hex(), HexStr(id), ingest_at, applied, err), err);
    };
    for (uint32_t i = 0; i < modelnet::MAX_SAFETY_ADVISORIES; ++i) advisory(i, now, now + modelnet::DAY_SECONDS);
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(operator_block));

    // A list of advisories that were valid when they came in and have expired
    // since still takes a new operator report.
    SafetyReset again;
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pub.Hex(), "vendor", err));
    const int64_t earlier = now - modelnet::DAY_SECONDS;
    for (uint32_t i = 0; i < modelnet::MAX_SAFETY_ADVISORIES; ++i) advisory(i, earlier, now - 1);
    BOOST_REQUIRE_EQUAL(modelnet::GlobalSafety().AdvisoriesJson(earlier)["advisories"].size(), modelnet::MAX_SAFETY_ADVISORIES);
    BOOST_CHECK_MESSAGE(modelnet::GlobalSafety().LocalReport(operator_block, modelnet::SAFETY_TARGET_MODEL,
                                                             modelnet::SAFETY_MALWARE, "operator", now, err), err);
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(operator_block));
}

BOOST_AUTO_TEST_CASE(safety_advisory_rejects_provider_signer_class)
{
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    UniValue body(UniValue::VOBJ);
    modelnet::FillRecordCommon(body, 1, modelnet::ProviderId(pk), 1700000000, modelnet::DAY_SECONDS);
    body.pushKV("target_kind", modelnet::SAFETY_TARGET_MODEL);
    body.pushKV("target_id", std::string(96, 'a'));
    body.pushKV("severity", modelnet::SAFETY_MALWARE);
    body.pushKV("reason_code", 1);
    body.pushKV("content_sha384", std::string(96, '0'));
    body.pushKV("note", "x");
    std::vector<unsigned char> payload, sig;
    modelnet::Digest48 rid;
    BOOST_REQUIRE(modelnet::SignTypedRecord(modelnet::RECORD_SAFETY_ADVISORY, body, sk, payload, sig, rid, err));
    UniValue decoded;
    modelnet::Digest48 got;
    BOOST_CHECK(!modelnet::VerifyTypedRecord(modelnet::RECORD_SAFETY_ADVISORY, payload, sig, pk, 1700000000, decoded, got, err));
}

BOOST_AUTO_TEST_CASE(operator_report_stops_grant_issue)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-grant";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    auto imported = ImportTiny(cat);
    modelnet::EnsureSafetyBound(tmp);
    std::string err;
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(imported.model_id.Hex(), modelnet::SAFETY_TARGET_MODEL,
                                                       modelnet::SAFETY_MALWARE, "operator", 1700000000, err));
    (void)cat.Seed(imported.model_id, false, err);

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/free/grant";
    nreq.body = std::string("{\"model_id\":\"") + imported.model_id.Hex() + "\"}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 404);
}

BOOST_AUTO_TEST_CASE(unix_rpc_pins_publisher)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-rpc";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    const std::string pid(96, 'd');
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", "addmodelsafetypublisher");
    UniValue params(UniValue::VARR);
    params.push_back(pid);
    params.push_back("av-vendor");
    req.pushKV("params", params);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, req, result, code, err, nullptr));
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pid));
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(result["consensus"].isFalse());
}

BOOST_AUTO_TEST_CASE(trust_bundle_still_fail_closed)
{
    modelnet::ModelAcl acl;
    acl.ObserveProtocolFault("x");
    BOOST_CHECK(acl.Quarantined("x"));
    BOOST_CHECK(!acl.ClearQuarantineFromTrustBundle("x"));
    BOOST_CHECK(acl.Quarantined("x"));
    BOOST_CHECK(!modelnet::SubscribedWarningIsAutomaticDeny());
}

BOOST_AUTO_TEST_CASE(fetching_does_not_demand_seed_or_advertise)
{
    SafetyReset reset;
    modelnet::PreservationPolicy p;
    p.storage_quota_bytes = 1 << 20;
    p.seed_mode = modelnet::SeedMode::AUTO;
    BOOST_CHECK(!modelnet::ShouldDemandSeed(p, modelnet::AdmissionLevel::FETCHING));
    BOOST_CHECK(!modelnet::ShouldDemandSeed(p, modelnet::AdmissionLevel::FAILED));
    BOOST_CHECK(modelnet::ShouldDemandSeed(p, modelnet::AdmissionLevel::STRUCTURE_VERIFIED));

    const fs::path tmp = m_path_root / "safety-fetch";
    modelnet::ModelCatalog src{tmp / "src-cat", 1 << 20};
    auto imported = ImportTiny(src);
    UniValue man;
    std::string err;
    BOOST_REQUIRE(src.GetManifest(imported.model_id, man, err));
    modelnet::ModelCatalog dst{tmp / "dst-cat", 1 << 20};
    BOOST_REQUIRE(dst.InstallFromManifest(man, err, /*complete=*/false));
    modelnet::CatalogEntry got;
    BOOST_REQUIRE(dst.Find(imported.model_id, got));
    BOOST_CHECK(!got.seeded);
    BOOST_CHECK(got.incomplete);

    modelnet::NativeRequest req;
    modelnet::NativeResponse resp;
    req.method = "POST";
    req.path = "/btx-model/2/availability";
    req.body = "{}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(dst, req, resp));
    UniValue body;
    BOOST_REQUIRE(body.read(resp.body));
    BOOST_REQUIRE(body["local"]["models"].isArray());
    BOOST_CHECK_EQUAL(body["local"]["models"].size(), 0);
}

BOOST_AUTO_TEST_CASE(import_requires_weights_and_cleans_failed_staging)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-import";
    modelnet::ModelCatalog cat{tmp / "cat", 1 << 20};
    const fs::path json_only = tmp / "json-only";
    fs::create_directories(json_only);
    {
        std::ofstream out(json_only / "vocab.json");
        out << "{\"a\":1}\n";
    }
    modelnet::CatalogEntry imported;
    std::string err;
    BOOST_CHECK(!cat.ImportPath(fs::PathToString(json_only), true, imported, err));
    BOOST_CHECK(err.find("weight") != std::string::npos);

    const fs::path mixed = tmp / "mixed";
    fs::create_directories(mixed);
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    {
        std::ofstream out(mixed / "a.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    {
        std::ofstream out(mixed / "z.txt", std::ios::binary);
        out << "#!/bin/sh\n";
    }
    BOOST_CHECK(!cat.ImportPath(fs::PathToString(mixed), true, imported, err));
    const fs::path arts = cat.Store().Root() / "artifacts";
    size_t leftover = 0;
    if (fs::exists(arts)) {
        for (const auto& ent : fs::directory_iterator(arts)) {
            if (ent.is_directory()) ++leftover;
        }
    }
    BOOST_CHECK_EQUAL(leftover, 0);
    BOOST_CHECK_EQUAL(cat.UsedBytes(), 0);
    // The mixed import got as far as its staging marker. The marker went
    // with the staging, so the next helper start has nothing to sweep.
    const fs::path markers = tmp / "cat" / "import-staging";
    BOOST_REQUIRE(fs::is_directory(markers));
    BOOST_CHECK(fs::is_empty(markers));
}

BOOST_AUTO_TEST_CASE(helper_start_sweeps_abandoned_import_staging)
{
    // ImportPath stages under store/artifacts/<staging id> and writes
    // import-staging/<staging id> while it runs. A killed helper leaves both.
    // RecoverImportJournal does not see them: the journal is written only
    // after staging completes. The helper start calls the sweep. Constructing
    // a catalog, which is all btx-capabilityd does, must not.
    SafetyReset reset;
    const fs::path dir = m_path_root / "safety-import-killed";
    std::string err;
    modelnet::Digest48 dead, unmarked;
    BOOST_REQUIRE(modelnet::Digest48::FromHex(std::string(96, 'a'), dead, err));
    BOOST_REQUIRE(modelnet::Digest48::FromHex(std::string(96, 'b'), unmarked, err));
    const std::vector<unsigned char> piece(1000, 0x5a);
    modelnet::CatalogEntry model;
    bool seeded = false;
    uint64_t model_bytes = 0;
    {
        modelnet::ModelCatalog cat{dir, 1 << 20};
        model = ImportTiny(cat);
        seeded = model.seeded;
        BOOST_REQUIRE(seeded);
        model_bytes = cat.Store().ArtifactBytes(model.artifact_id);
        BOOST_REQUIRE(model_bytes > 0);
        BOOST_REQUIRE_MESSAGE(cat.Store().PutVerifiedPiece(dead, 0, 0, piece, modelnet::ChunkLeaf(0, piece), err), err);
        fs::create_directories(dir / "import-staging");
        {
            std::ofstream marker{dir / "import-staging" / dead.Hex().c_str()};
            BOOST_REQUIRE(marker);
        }
        BOOST_REQUIRE_MESSAGE(cat.Store().PutVerifiedPiece(unmarked, 0, 0, piece, modelnet::ChunkLeaf(0, piece), err), err);
        // A marker named like the completed artifact must not make the sweep
        // delete it. That directory is the hosted model, including one whose
        // plaintext a release holds back.
        {
            std::ofstream live_marker{dir / "import-staging" / model.artifact_id.Hex().c_str()};
            BOOST_REQUIRE(live_marker);
        }
    }
    const fs::path arts = dir / "store" / "artifacts";
    const fs::path staged = arts / dead.Hex().c_str();
    const fs::path marker = dir / "import-staging" / dead.Hex().c_str();
    const fs::path kept = arts / model.artifact_id.Hex().c_str();
    const fs::path unmarked_dir = arts / unmarked.Hex().c_str();
    {
        // capabilityd opens a catalog and does not sweep or replay the journal.
        modelnet::ModelCatalog opened{dir, 1 << 20};
        BOOST_CHECK(fs::exists(staged));
        BOOST_CHECK(fs::exists(marker));
        BOOST_CHECK(fs::exists(kept));
        BOOST_CHECK(fs::exists(unmarked_dir));
        modelnet::CatalogEntry found;
        BOOST_REQUIRE(opened.Find(model.model_id, found));
        BOOST_CHECK_EQUAL(found.seeded, seeded);
        BOOST_CHECK_EQUAL(opened.Store().ArtifactBytes(model.artifact_id), model_bytes);
    }
    modelnet::ModelCatalog started{dir, 1 << 20};
    started.RecoverImportJournal();
    BOOST_CHECK_EQUAL(started.RemoveLeftoverImportStaging(), 1U);
    BOOST_CHECK(!fs::exists(staged));
    BOOST_CHECK(!fs::exists(marker));
    BOOST_CHECK(fs::exists(kept));
    BOOST_CHECK(fs::exists(unmarked_dir));
    BOOST_CHECK(fs::exists(dir / "import-staging" / model.artifact_id.Hex().c_str()));
    modelnet::CatalogEntry found;
    BOOST_REQUIRE(started.Find(model.model_id, found));
    BOOST_CHECK_EQUAL(found.seeded, seeded);
    BOOST_CHECK_EQUAL(started.Store().ArtifactBytes(model.artifact_id), model_bytes);
    BOOST_CHECK_EQUAL(started.RemoveLeftoverImportStaging(), 0U);
    BOOST_CHECK(fs::exists(kept));
    BOOST_CHECK(fs::exists(unmarked_dir));
    modelnet::CatalogEntry still;
    BOOST_REQUIRE(started.Find(model.model_id, still));
    BOOST_CHECK_EQUAL(still.seeded, seeded);
    BOOST_CHECK_EQUAL(started.Store().ArtifactBytes(model.artifact_id), model_bytes);
}

BOOST_AUTO_TEST_CASE(import_fails_before_it_stages_without_its_marker)
{
    // ImportPath writes and locks the marker of its staging before the first
    // piece. A regular file where import-staging/ goes stops the import, and
    // nothing is staged.
    SafetyReset reset;
    const fs::path dir = m_path_root / "safety-import-no-marker";
    modelnet::ModelCatalog cat{dir, 1 << 20};
    {
        std::ofstream blocker{dir / "import-staging"};
        BOOST_REQUIRE(blocker);
    }
    const fs::path src = dir / "src";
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
    BOOST_CHECK(!cat.ImportPath(fs::PathToString(src), true, imported, err));
    BOOST_CHECK_MESSAGE(err.rfind("import staging marker failed: ", 0) == 0, err);
    BOOST_CHECK_EQUAL(cat.UsedBytes(), 0U);
    const fs::path arts = cat.Store().Root() / "artifacts";
    BOOST_CHECK(!fs::exists(arts) || fs::is_empty(arts));
    // Once import-staging/ can be made, the same import runs and leaves no marker.
    fs::remove(dir / "import-staging");
    ImportTiny(cat);
    BOOST_CHECK(fs::is_directory(dir / "import-staging"));
    BOOST_CHECK(fs::is_empty(dir / "import-staging"));
}

namespace {
//! Leaves what an import killed mid-way leaves: one staged piece under the
//! staging id, and the marker of that staging, held by nobody.
void LeaveKilledImportStaging(modelnet::ModelCatalog& cat, const modelnet::Digest48& staging,
                              const std::vector<unsigned char>& piece)
{
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.Store().PutVerifiedPiece(staging, 0, 0, piece, modelnet::ChunkLeaf(0, piece), err), err);
    const fs::path markers = cat.Store().Root().parent_path() / "import-staging";
    fs::create_directories(markers);
    std::ofstream marker{markers / staging.Hex().c_str()};
    BOOST_REQUIRE(marker);
}
} // namespace

BOOST_AUTO_TEST_CASE(import_staging_stays_while_the_catalog_is_unreadable)
{
    // As in RecoverImportJournal, an unreadable catalog.json is not a reason
    // to delete artifacts. The marker stays for a start that can read it.
    SafetyReset reset;
    const fs::path dir = m_path_root / "safety-import-unreadable";
    std::string err;
    modelnet::Digest48 dead;
    BOOST_REQUIRE(modelnet::Digest48::FromHex(std::string(96, 'f'), dead, err));
    const std::vector<unsigned char> piece(1000, 0x5a);
    {
        modelnet::ModelCatalog cat{dir, 1 << 20};
        LeaveKilledImportStaging(cat, dead, piece);
    }
    {
        std::ofstream broken{dir / "catalog.json", std::ios::trunc};
        broken << "{";
    }
    const fs::path staged = dir / "store" / "artifacts" / dead.Hex().c_str();
    const fs::path marker = dir / "import-staging" / dead.Hex().c_str();
    {
        modelnet::ModelCatalog unreadable{dir, 1 << 20};
        BOOST_CHECK_EQUAL(unreadable.RemoveLeftoverImportStaging(), 0U);
        BOOST_CHECK(fs::exists(staged));
        BOOST_CHECK(fs::exists(marker));
        BOOST_CHECK_EQUAL(unreadable.UsedBytes(), piece.size());
    }
    fs::remove(dir / "catalog.json");
    modelnet::ModelCatalog readable{dir, 1 << 20};
    BOOST_CHECK_EQUAL(readable.RemoveLeftoverImportStaging(), 1U);
    BOOST_CHECK(!fs::exists(staged));
    BOOST_CHECK(!fs::exists(marker));
    // RemoveArtifact took the staged piece off the quota count.
    BOOST_CHECK_EQUAL(readable.UsedBytes(), 0U);
}

// catalog.json is kept when a later entry cannot be loaded, so the entries before
// it stay listed. Removing or evicting one of them deleted its pieces first and
// was refused afterwards: the kept file named a model whose bytes were gone.
BOOST_AUTO_TEST_CASE(model_stays_when_the_catalog_cannot_be_saved)
{
    SafetyReset reset;
    const fs::path dir = m_path_root / "safety-remove-unreadable";
    fs::create_directories(dir);
    std::string err, code;
    const std::string id(96, 'a'), zero(96, '0');
    modelnet::Digest48 model;
    BOOST_REQUIRE(modelnet::Digest48::FromHex(id, model, err));
    const std::string text{R"({"models":[{"model_id":")" + id + R"(","artifact_id":")" + id +
                           R"(","label":"m","seeded":false,"pinned":false,"source_path":"","format_profile":1,"execution_profile":1,)" +
                           R"("config_sha384":")" + zero + R"(","tokenizer_sha384":")" + zero + R"(","files":[]},{"model_id":"zz"}]})"};
    std::ofstream(dir / "catalog.json", std::ios::binary) << text;
    modelnet::ModelCatalog cat{dir, 1 << 20};
    const std::vector<unsigned char> piece(1000, 0x5a);
    BOOST_REQUIRE_MESSAGE(cat.Store().PutVerifiedPiece(model, 0, 0, piece, modelnet::ChunkLeaf(0, piece), err), err);
    modelnet::CatalogEntry entry;
    BOOST_REQUIRE(cat.Find(model, entry));
    const std::string kept{"catalog.json cannot be read; it is kept and not replaced"};

    UniValue request(UniValue::VOBJ), params(UniValue::VARR), result;
    params.push_back(id);
    request.pushKV("method", "removemodel");
    request.pushKV("params", params);
    err.clear();
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, request, result, code, err));
    BOOST_CHECK_EQUAL(code, "IO");
    BOOST_CHECK_EQUAL(err, kept);
    BOOST_CHECK_EQUAL(cat.UsedBytes(), piece.size());
    BOOST_CHECK(cat.Find(model, entry));

    // A quota with room for one of the two: the download is refused instead.
    auto policy = cat.Policy();
    policy.storage_quota_bytes = 1500;
    cat.SetPolicy(policy);
    err.clear();
    BOOST_CHECK(cat.EnforceQuota(100, err));
    BOOST_CHECK(!cat.EnforceQuota(1000, err));
    BOOST_CHECK_EQUAL(err, kept);
    BOOST_CHECK_EQUAL(cat.UsedBytes(), piece.size());
    BOOST_CHECK(cat.Find(model, entry));
    std::ifstream in(dir / "catalog.json", std::ios::binary);
    BOOST_CHECK_EQUAL((std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()}), text);
}

BOOST_AUTO_TEST_CASE(import_staging_of_a_running_import_stays)
{
    // The sweep leaves the staging of an import that is still running, in
    // this process or in another one.
    SafetyReset reset;
    const fs::path dir = m_path_root / "safety-import-running";
    std::string err;
    modelnet::Digest48 running;
    BOOST_REQUIRE(modelnet::Digest48::FromHex(std::string(96, 'c'), running, err));
    const std::vector<unsigned char> piece(1000, 0x5a);
    modelnet::ModelCatalog cat{dir, 1 << 20};
    const fs::path staged = cat.Store().Root() / "artifacts" / running.Hex().c_str();
    const fs::path marker = dir / "import-staging" / running.Hex().c_str();
    {
        // This process holds the marker. A POSIX lock does not keep out the
        // process that holds it, so here the held set stops the sweep.
        const modelnet::ImportStagingMarker held{cat.Store(), running};
        BOOST_REQUIRE(held.Held());
        BOOST_REQUIRE(fs::exists(marker));
        BOOST_REQUIRE_MESSAGE(cat.Store().PutVerifiedPiece(running, 0, 0, piece, modelnet::ChunkLeaf(0, piece), err), err);
        const modelnet::ImportStagingMarker twice{cat.Store(), running};
        BOOST_CHECK(!twice.Held());
        BOOST_CHECK_EQUAL(cat.RemoveLeftoverImportStaging(), 0U);
        modelnet::ModelCatalog other{dir, 1 << 20};
        BOOST_CHECK_EQUAL(other.RemoveLeftoverImportStaging(), 0U);
        BOOST_CHECK(fs::exists(staged));
        BOOST_CHECK(fs::exists(marker));
        BOOST_CHECK_EQUAL(other.UsedBytes(), piece.size());
    }
    // The staging is still there, as when its removal fails: the marker stays
    // for the next start.
    BOOST_CHECK(fs::exists(marker));
#ifndef WIN32
    // Another process holds the marker: its lock stops the sweep.
    int ready[2], done[2];
    BOOST_REQUIRE(pipe(ready) == 0);
    BOOST_REQUIRE(pipe(done) == 0);
    const pid_t child = fork();
    BOOST_REQUIRE(child >= 0);
    if (child == 0) {
        // The child holds the marker until the parent closes `done`.
        close(ready[0]);
        close(done[1]);
        char c{'0'};
        {
            const modelnet::ImportStagingMarker held{cat.Store(), running};
            if (held.Held()) c = '1';
            (void)!write(ready[1], &c, 1);
            (void)!read(done[0], &c, 1);
        }
        _exit(0);
    }
    close(ready[1]);
    close(done[0]);
    // A child that does not answer within 30 s fails the test instead of
    // hanging it.
    pollfd answer{};
    answer.fd = ready[0];
    answer.events = POLLIN;
    char c{0};
    const bool child_ready{poll(&answer, 1, 30000) == 1 && read(ready[0], &c, 1) == 1 && c == '1'};
    BOOST_CHECK(child_ready);
    if (child_ready) {
        modelnet::ModelCatalog other{dir, 1 << 20};
        BOOST_CHECK_EQUAL(other.RemoveLeftoverImportStaging(), 0U);
        BOOST_CHECK(fs::exists(staged));
        BOOST_CHECK(fs::exists(marker));
    } else {
        kill(child, SIGKILL);
    }
    close(done[1]);
    close(ready[0]);
    int status{0};
    BOOST_CHECK_EQUAL(waitpid(child, &status, 0), child);
    if (child_ready) BOOST_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
#endif
    // Nobody holds it now: the next start removes the staging and its marker.
    modelnet::ModelCatalog restarted{dir, 1 << 20};
    BOOST_CHECK_EQUAL(restarted.RemoveLeftoverImportStaging(), 1U);
    BOOST_CHECK(!fs::exists(staged));
    BOOST_CHECK(!fs::exists(marker));
    BOOST_CHECK_EQUAL(restarted.UsedBytes(), 0U);
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(import_staging_removal_never_follows_a_link)
{
    // The sweep deletes only inside the catalog directory. It skips a link
    // named like a marker, a staging name that is a link, and an
    // import-staging/ that is itself a link.
    SafetyReset reset;
    const fs::path outside = m_path_root / "safety-import-outside";
    fs::create_directories(outside / "dir");
    for (const fs::path& p : {outside / "file.bin", outside / "dir" / "piece.bin"}) {
        std::ofstream out{p};
        out << "kept";
    }
    const std::string a(96, 'd'), b(96, 'e');
    const fs::path dir = m_path_root / "safety-import-links";
    {
        modelnet::ModelCatalog cat{dir, 1 << 20};
    }
    fs::create_directories(dir / "import-staging");
    // A link named like a marker, to a file outside the catalog.
    fs::create_symlink(outside / "file.bin", dir / "import-staging" / a.c_str());
    // A marker whose staging name is a link to a directory outside it.
    {
        std::ofstream marker{dir / "import-staging" / b.c_str()};
        BOOST_REQUIRE(marker);
    }
    fs::create_directory_symlink(outside / "dir", dir / "store" / "artifacts" / b.c_str());
    // An import-staging/ that is itself a link, to a directory that holds a
    // file named like a marker.
    const fs::path linked = m_path_root / "safety-import-linked-root";
    fs::create_directories(linked);
    {
        std::ofstream marker{outside / a.c_str()};
        BOOST_REQUIRE(marker);
    }
    fs::create_directory_symlink(outside, linked / "import-staging");

    modelnet::ModelCatalog restarted{dir, 1 << 20};
    BOOST_CHECK_EQUAL(restarted.RemoveLeftoverImportStaging(), 0U);
    modelnet::ModelCatalog other{linked, 1 << 20};
    BOOST_CHECK_EQUAL(other.RemoveLeftoverImportStaging(), 0U);
    BOOST_CHECK(fs::exists(outside / "file.bin"));
    BOOST_CHECK(fs::exists(outside / "dir" / "piece.bin"));
    BOOST_CHECK(fs::exists(outside / a.c_str()));
    BOOST_CHECK(fs::is_symlink(dir / "import-staging" / a.c_str()));
    BOOST_CHECK(fs::is_symlink(dir / "store" / "artifacts" / b.c_str()));
}

BOOST_AUTO_TEST_CASE(helper_start_removes_import_staging_left_by_a_killed_import)
{
    // helper_start_sweeps_abandoned_import_staging calls the sweep directly.
    // This one starts a real helper: RunModelDaemon calls the sweep after
    // RecoverImportJournal, before it listens for any call.
    SafetyReset reset;
    modelnet::HelperConfig cfg;
    cfg.modeldir = m_path_root / "safety-import-helper";
    cfg.storage_mode = modelnet::StorageMode::FIXED;
    cfg.quota_bytes = 1 << 20;
    cfg.lan_discovery = false;
    cfg.natpmp = false;
    cfg.pwc_chain = "regtest";
    std::string err;
    modelnet::Digest48 dead;
    BOOST_REQUIRE(modelnet::Digest48::FromHex(std::string(96, '9'), dead, err));
    const std::vector<unsigned char> piece(1000, 0x5a);
    {
        modelnet::ModelCatalog cat{cfg.modeldir, 1 << 20};
        LeaveKilledImportStaging(cat, dead, piece);
    }
    const fs::path staged = cfg.modeldir / "store" / "artifacts" / dead.Hex().c_str();
    const fs::path marker = cfg.modeldir / "import-staging" / dead.Hex().c_str();
    BOOST_REQUIRE(fs::exists(staged));
    BOOST_REQUIRE(fs::exists(marker));
    char sock_dir[] = "/tmp/btx-sock-XXXXXX";
    BOOST_REQUIRE(::mkdtemp(sock_dir) != nullptr);
    cfg.rpc_socket = fs::PathFromString(sock_dir) / "modeld.sock";
    std::atomic<bool> stop{false};
    std::thread daemon([&] { modelnet::RunModelDaemon(cfg, &stop); });
    auto finish = [&] {
        stop.store(true);
        if (daemon.joinable()) daemon.join();
        ::unlink(fs::PathToString(cfg.rpc_socket).c_str());
        ::rmdir(sock_dir);
    };
    bool listening{false};
    try {
        const auto t0 = std::chrono::steady_clock::now();
        while (!fs::exists(cfg.rpc_socket) && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(8)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        listening = fs::exists(cfg.rpc_socket);
    } catch (...) {
        finish();
        throw;
    }
    finish();
    BOOST_REQUIRE(listening);
    BOOST_CHECK(!fs::exists(staged));
    BOOST_CHECK(!fs::exists(marker));
    BOOST_CHECK_EQUAL(modelnet::ModelCatalog(cfg.modeldir, 1 << 20).UsedBytes(), 0U);
}
#endif

#ifndef WIN32
BOOST_AUTO_TEST_CASE(unpin_reports_a_failed_save)
{
    // removemodelsafetypublisher answered "removed" when the publisher list
    // could not be written. The file still pinned the publisher, so after the
    // next start its new advisories blocked models again instead of staying
    // warnings.
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-unpin-save";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    modelnet::EnsureSafetyBound(tmp);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string pub = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pub, "vendor", err));
    UniValue result;
    auto unpin = [&](std::string& code) {
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "removemodelsafetypublisher");
        UniValue params(UniValue::VARR);
        params.push_back(pub);
        req.pushKV("params", params);
        result.setNull();
        std::string rpc_err;
        code.clear();
        return modelnet::DispatchHelperRpc(cat, req, result, code, rpc_err, nullptr);
    };
    auto reload = [&] {
        modelnet::GlobalSafety().ResetForTests();
        modelnet::GlobalSafety().Bind(tmp);
    };
    // The temporary file cannot be created where a directory stands.
    const fs::path blocker = tmp / "safety_publishers.json.tmp";
    fs::create_directories(blocker);
    std::string code;
    BOOST_CHECK(!unpin(code));
    BOOST_CHECK_EQUAL(code, "SAFETY");
    // Memory and file agree: the publisher stays pinned in both.
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pub));
    reload();
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pub));
    fs::remove(blocker);

    // Unpinning does not change the advisories, so a full disk for that file
    // does not stop it.
    const fs::path ads_blocker = tmp / "safety_advisories.json.tmp";
    fs::create_directories(ads_blocker);
    BOOST_REQUIRE(unpin(code));
    BOOST_CHECK(result["removed"].isTrue());
    BOOST_CHECK(!modelnet::GlobalSafety().PublisherPinned(pub));
    reload();
    BOOST_CHECK(!modelnet::GlobalSafety().PublisherPinned(pub));
    fs::remove(ads_blocker);

    // A publisher that is not pinned is not an error.
    BOOST_REQUIRE(unpin(code));
    BOOST_CHECK(result["removed"].isFalse());
}

BOOST_AUTO_TEST_CASE(failed_safety_pin_rolls_back_memory)
{
    // A pin that could not be saved must not stay in memory. Unpin already
    // restores the publisher when its save fails.
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-failed-pin-rollback";
    modelnet::GlobalSafety().Bind(tmp);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string pinned = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string other = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pinned, "vendor", err));
    BOOST_REQUIRE(modelnet::GlobalSafety().PublisherPinned(pinned));

    const fs::path pubs_blocker = tmp / "safety_publishers.json.tmp";
    fs::create_directories(pubs_blocker);
    BOOST_CHECK(!modelnet::GlobalSafety().PinPublisher(other, "other", err));
    BOOST_CHECK(!modelnet::GlobalSafety().PublisherPinned(other));
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pinned));
    fs::remove(pubs_blocker);

    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pinned));
    BOOST_CHECK(!modelnet::GlobalSafety().PublisherPinned(other));
}

BOOST_AUTO_TEST_CASE(pin_succeeds_when_advisories_tmp_is_blocked)
{
    // Pinning only changes the publisher list. PersistLocked writes that
    // file first, so a blocked advisories temp file used to fail the pin
    // after the new publisher was already on disk. Unpin already writes
    // only the publisher list; pin must do the same.
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-pin-advisories-tmp";
    modelnet::GlobalSafety().Bind(tmp);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string pinned = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string other = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pinned, "vendor", err));
    const std::string first(96, 'a');
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(first, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "first", 0, err));
    BOOST_REQUIRE(modelnet::GlobalSafety().PublisherPinned(pinned));
    BOOST_REQUIRE(modelnet::GlobalSafety().SubjectBlocked(first));

    const fs::path ads_blocker = tmp / "safety_advisories.json.tmp";
    fs::create_directories(ads_blocker);
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(other, "other", err));
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(other));
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pinned));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(first));
    fs::remove(ads_blocker);

    modelnet::GlobalSafety().ResetForTests();
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(pinned));
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(other));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(first));
}

BOOST_AUTO_TEST_CASE(failed_safety_report_still_blocks_in_memory)
{
    // A local report or signed advisory that could not be saved still blocks
    // the subject in this process. SubjectBlocked reads the in-memory deny
    // set. Rolling that report back would serve a model the operator or a
    // pinned publisher just marked unsafe.
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-failed-report-blocks";
    modelnet::GlobalSafety().Bind(tmp);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    const std::string pinned = modelnet::ResearchIdentityId(pk).Hex();
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(pinned, "vendor", err));
    const std::string first(96, 'a');
    const std::string second(96, 'b');
    const std::string third(96, 'c');
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(first, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "first", 0, err));
    BOOST_REQUIRE(modelnet::GlobalSafety().SubjectBlocked(first));

    const fs::path ads_blocker = tmp / "safety_advisories.json.tmp";
    fs::create_directories(ads_blocker);
    BOOST_CHECK(!modelnet::GlobalSafety().LocalReport(second, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "second", 0, err));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(second));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(first));

    UniValue body(UniValue::VOBJ);
    body.pushKV("target_kind", modelnet::SAFETY_TARGET_MODEL);
    body.pushKV("target_id", third);
    body.pushKV("severity", modelnet::SAFETY_MALWARE);
    body.pushKV("reason_code", 1);
    body.pushKV("content_sha384", std::string(96, '0'));
    body.pushKV("note", "signed");
    body.pushKV("expires_at", 2000000000);
    bool applied = false;
    BOOST_CHECK(!modelnet::GlobalSafety().IngestSigned(body, pinned, std::string(96, 'd'), 1700000000, applied, err));
    BOOST_CHECK(applied);
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(third));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(first));
    fs::remove(ads_blocker);
}
#endif

BOOST_AUTO_TEST_CASE(addpeer_cap_is_visible)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-peers";
    modelnet::ModelCatalog cat{tmp / "cat", 1 << 20};
    for (int i = 0; i < 64; ++i) {
        BOOST_REQUIRE(cat.AddPeer("192.0.2." + std::to_string(i) + ":29447"));
    }
    BOOST_CHECK(!cat.AddPeer("198.51.100.1:29447"));
    BOOST_CHECK_EQUAL(cat.Peers().size(), 64);

    UniValue req(UniValue::VOBJ);
    req.pushKV("method", "addmodelnode");
    UniValue params(UniValue::VARR);
    params.push_back("203.0.113.9:29447");
    req.pushKV("params", params);
    UniValue result;
    std::string code, rpc_err;
    BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, req, result, code, rpc_err, nullptr));
    BOOST_CHECK(result["ok"].isFalse());
    BOOST_CHECK(result["added"].isFalse());
}

BOOST_AUTO_TEST_CASE(addpeer_refuses_endpoint_that_cannot_be_dialed)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-peers-dial";
    {
        modelnet::ModelCatalog cat{tmp / "cat", 1 << 20};
        for (const std::string& bad : std::vector<std::string>{"zz", "192.0.2.1", "192.0.2.1:0", "192.0.2.1:70000",
                                                               ":29447", std::string(4096, 'a')}) {
            BOOST_CHECK_MESSAGE(!cat.AddPeer(bad), "accepted " + bad.substr(0, 32));
        }
        BOOST_CHECK(cat.Peers().empty());
        BOOST_CHECK(cat.AddPeer("192.0.2.1:29447"));
        BOOST_CHECK(cat.AddPeer("[2001:db8::1]:29447"));

        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "addmodelnode");
        UniValue params(UniValue::VARR);
        params.push_back("zz");
        req.pushKV("params", params);
        UniValue result;
        std::string code, rpc_err;
        BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, req, result, code, rpc_err, nullptr));
        BOOST_CHECK(result["ok"].isFalse());
        BOOST_CHECK_EQUAL(result["reason"].get_str(), "endpoint must be host:port");
    }
    {
        // A catalog saved before the check still loads, without the contact
        // that cannot be dialed.
        std::ifstream in{tmp / "cat" / "catalog.json"};
        std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        UniValue saved;
        BOOST_REQUIRE(saved.read(raw) && saved.isObject());
        UniValue root(UniValue::VOBJ);
        for (const std::string& key : saved.getKeys()) {
            if (key != "peers") root.pushKV(key, saved[key]);
        }
        UniValue peers(UniValue::VARR);
        peers.push_back("zz");
        peers.push_back("192.0.2.1:29447");
        root.pushKV("peers", peers);
        std::ofstream out{tmp / "cat" / "catalog.json", std::ios::trunc};
        out << root.write();
    }
    modelnet::ModelCatalog reloaded{tmp / "cat", 1 << 20};
    BOOST_CHECK(reloaded.Peers() == std::vector<std::string>{"192.0.2.1:29447"});
}

// A pin label is cut to 96 bytes and an operator note to 192. A cut inside a
// multi-byte character wrote invalid UTF-8, the next load could not parse the
// file and started from an empty list: every pin or advisory was gone.
// A field of the wrong type in catalog.json threw out of the constructor, and
// the helper did not start. The file is kept like one that is not JSON.
BOOST_AUTO_TEST_CASE(catalog_with_a_wrong_type_is_kept)
{
    SafetyReset reset;
    const fs::path dir = m_path_root / "catalog-wrong-type";
    fs::create_directories(dir);
    const std::string id(96, 'a');
    for (const std::string& bad : std::vector<std::string>{
             R"({"peers":["192.0.2.1:29447",5],"models":[]})",
             R"({"peers":5})",
             R"({"models":[{"model_id":5}]})",
             R"({"models":[{"model_id":")" + id + R"(","artifact_id":")" + id + R"(","label":"m","seeded":"x"}]})"}) {
        std::ofstream(dir / "catalog.json", std::ios::binary | std::ios::trunc) << bad;
        std::unique_ptr<modelnet::ModelCatalog> cat;
        BOOST_CHECK_NO_THROW(cat = std::make_unique<modelnet::ModelCatalog>(dir, 1 << 20));
        if (!cat) continue;
        BOOST_CHECK(!cat->AddPeer("192.0.2.2:29447"));
        std::ifstream in(dir / "catalog.json", std::ios::binary);
        BOOST_CHECK_EQUAL((std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()}), bad);
    }
}

// One advisory with a field of the wrong type must not take the others away,
// and the next report must not save over it.
BOOST_AUTO_TEST_CASE(advisory_with_a_wrong_type_is_kept)
{
    SafetyReset reset;
    const fs::path dir = m_path_root / "safety-wrong-type";
    fs::create_directories(dir);
    const std::string first(96, 'a'), broken(96, 'b'), last(96, 'c'), warned(96, 'e');
    const std::string text{R"({"advisories":[{"target_id":")" + first + R"("},{"target_id":")" + broken +
                           R"(","severity":"x"},{"target_id":")" + last + R"("}],"warnings":[{"target_id":")" + warned + R"("}]})"};
    std::ofstream(dir / "safety_advisories.json", std::ios::binary) << text;
    BOOST_CHECK_NO_THROW(modelnet::GlobalSafety().Bind(dir));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(first));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(last));
    const UniValue warnings = modelnet::GlobalSafety().WarningsJson(0);
    BOOST_REQUIRE(warnings["warnings"].isArray() && warnings["warnings"].size() == 1);
    BOOST_CHECK_EQUAL(warnings["warnings"][0]["target_id"].get_str(), warned);
    std::string err;
    BOOST_CHECK(!modelnet::GlobalSafety().LocalReport(std::string(96, 'd'), modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "", 0, err));
    BOOST_CHECK_EQUAL(err, "safety_advisories.json cannot be read; repair it before changing safety reports");
    std::ifstream in(dir / "safety_advisories.json", std::ios::binary);
    BOOST_CHECK_EQUAL((std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()}), text);
}

BOOST_AUTO_TEST_CASE(non_ascii_pin_label_survives_restart)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-utf8-pin";
    modelnet::GlobalSafety().Bind(tmp);
    const std::string plain(96, 'e');
    const std::string cut(96, 'd');
    std::string err;
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(plain, "vendor", err));
    // Byte 96 is the first byte of a two-byte character.
    BOOST_REQUIRE(modelnet::GlobalSafety().PinPublisher(cut, std::string(95, 'a') + "\xc3\xa4", err));
    std::ifstream in{tmp / "safety_publishers.json"};
    UniValue saved;
    const bool parsed{saved.read(std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()})};
    BOOST_CHECK(parsed);
    bool found{false};
    for (const auto& p : parsed ? saved["publishers"].getValues() : std::vector<UniValue>{}) {
        if (p["id"].get_str() != cut) continue;
        found = true;
        BOOST_CHECK_EQUAL(p["label"].get_str(), std::string(95, 'a'));
    }
    BOOST_CHECK(found);

    modelnet::GlobalSafety().ResetForTests();
    BOOST_REQUIRE(!modelnet::GlobalSafety().PublisherPinned(plain));
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(plain));
    BOOST_CHECK(modelnet::GlobalSafety().PublisherPinned(cut));
}

BOOST_AUTO_TEST_CASE(non_ascii_operator_note_survives_restart)
{
    SafetyReset reset;
    const fs::path tmp = m_path_root / "safety-utf8-note";
    modelnet::GlobalSafety().Bind(tmp);
    const std::string first(96, 'a');
    const std::string second(96, 'b');
    std::string err;
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(first, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "first", 0, err));
    // Byte 192 is the first byte of a two-byte character.
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(second, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, std::string(191, 'n') + "\xc3\xa4", 0, err));
    std::ifstream in{tmp / "safety_advisories.json"};
    UniValue saved;
    const bool parsed{saved.read(std::string{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()})};
    BOOST_CHECK(parsed);
    bool found{false};
    for (const auto& a : parsed ? saved["advisories"].getValues() : std::vector<UniValue>{}) {
        if (a["target_id"].get_str() != second) continue;
        found = true;
        BOOST_CHECK_EQUAL(a["note"].get_str(), std::string(191, 'n'));
    }
    BOOST_CHECK(found);

    modelnet::GlobalSafety().ResetForTests();
    BOOST_REQUIRE(!modelnet::GlobalSafety().SubjectBlocked(first));
    modelnet::GlobalSafety().Bind(tmp);
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(first));
    BOOST_CHECK(modelnet::GlobalSafety().SubjectBlocked(second));
}

BOOST_AUTO_TEST_SUITE_END()
