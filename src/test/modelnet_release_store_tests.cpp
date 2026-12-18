// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <bitcoin-build-config.h>
#include <crypto/common.h>
#include <modelnet/catalog.h>
#include <modelnet/crypto.h>
#include <modelnet/helper.h>
#include <modelnet/pq1_runtime.h>
#include <modelnet/release.h>
#include <modelnet/types.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <fstream>
#include <iterator>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32
#include <sys/resource.h>
#include <unistd.h>
#endif

using namespace modelnet;

BOOST_FIXTURE_TEST_SUITE(modelnet_release_store_tests, BasicTestingSetup)

#ifndef WIN32
// campaigns.json holds the helper's release funding campaigns (pledged and
// funded atoms, funding outpoints, whether the secret was disclosed). SaveCampaigns
// wrote it in place and reported success without checking the write; every caller
// discards its result. A save that fails only at close (a full disk) then cut the
// previous file short and was silent. RLIMIT_FSIZE stands in for the full disk.
BOOST_AUTO_TEST_CASE(savecampaigns_keeps_the_previous_file_when_a_write_is_cut_short)
{
    const fs::path dir = m_path_root / "release-campaigns-write";
    fs::create_directories(dir);
    std::string err;

    ReleaseCampaign a;
    BOOST_REQUIRE(Digest48::FromHex(std::string(96, 'a'), a.release_id, err));
    a.target_atoms = 111;
    const std::vector<ReleaseCampaign> one{a};
    BOOST_REQUIRE(SaveCampaigns(dir, one, err));
    const auto first_size = fs::file_size(dir / "campaigns.json");
    BOOST_REQUIRE_GT(first_size, 0U);

    // Round trip of the normal path.
    std::vector<ReleaseCampaign> back;
    BOOST_REQUIRE(LoadCampaigns(dir, back, err));
    BOOST_REQUIRE_EQUAL(back.size(), 1U);
    BOOST_CHECK(back[0].release_id == a.release_id);
    BOOST_CHECK_EQUAL(back[0].target_atoms, 111);

    // A larger set that does not fit under a limit set to the one-campaign size.
    ReleaseCampaign b;
    BOOST_REQUIRE(Digest48::FromHex(std::string(96, 'b'), b.release_id, err));
    b.target_atoms = 222;
    const std::vector<ReleaseCampaign> two{a, b};

    struct rlimit old_limit {};
    BOOST_REQUIRE(::getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    struct rlimit cut{old_limit};
    cut.rlim_cur = first_size;
    const auto old_handler{std::signal(SIGXFSZ, SIG_IGN)};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &cut) == 0);
    err.clear();
    const bool saved{SaveCampaigns(dir, two, err)};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    std::signal(SIGXFSZ, old_handler);

    BOOST_CHECK_MESSAGE(!saved, "SaveCampaigns reported success although campaigns.json was not written in full");
    BOOST_CHECK(!fs::exists(dir / "campaigns.json.tmp"));

    // The file on disk still holds the first campaign.
    std::vector<ReleaseCampaign> reloaded;
    BOOST_REQUIRE(LoadCampaigns(dir, reloaded, err));
    BOOST_CHECK_MESSAGE(reloaded.size() == 1U && !reloaded.empty() && reloaded[0].release_id == a.release_id,
                        "the previous campaign was lost from campaigns.json");
}

namespace {

void WriteTinySafeTensors(const fs::path& dir, const std::string& header)
{
    fs::create_directories(dir);
    std::vector<unsigned char> st(8 + header.size());
    WriteLE64(st.data(), header.size());
    std::copy(header.begin(), header.end(), st.begin() + 8);
    std::ofstream out(dir / "toy.safetensors", std::ios::binary);
    out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
}

bool CallHelper(ModelCatalog& cat, const std::string& method, const UniValue& params, UniValue& result, std::string& code)
{
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", method);
    req.pushKV("params", params);
    result = UniValue{};
    code.clear();
    std::string err;
    return DispatchHelperRpc(cat, req, result, code, err);
}

UniValue OneParam(const UniValue& v)
{
    UniValue params(UniValue::VARR);
    params.push_back(v);
    return params;
}

UniValue CreateParams(const std::string& uri, char secret)
{
    UniValue body(UniValue::VOBJ);
    body.pushKV("uri", uri);
    body.pushKV("secret32_hex", std::string(64, secret));
    body.pushKV("refund_height", 100000);
    body.pushKV("target_atoms", 5'000'000);
    return OneParam(body);
}

} // namespace

// The helper RPCs that change a campaign used to change it in memory, ignore
// the result of SaveCampaigns and report success, so a change that was never
// written was shown until the next restart and then gone. Each now saves first
// and refuses the call when the save fails, leaving memory and the file as they were.
BOOST_AUTO_TEST_CASE(campaign_rpcs_refuse_a_change_they_cannot_save)
{
    const fs::path root = m_path_root / "release-campaigns-rpc";
    WriteTinySafeTensors(root / "a.dir", "{}");
    WriteTinySafeTensors(root / "b.dir", "{\"__metadata__\":{\"name\":\"b\"}}");
    ModelCatalog cat{root, 8 << 20};
    const fs::path helper_dir = cat.Store().Root().parent_path();

    UniValue res;
    std::string code;
    BOOST_REQUIRE(CallHelper(cat, "hostmodel", OneParam(fs::PathToString(root / "a.dir")), res, code));
    const std::string uri_a = res["uri"].get_str();
    BOOST_REQUIRE(CallHelper(cat, "hostmodel", OneParam(fs::PathToString(root / "b.dir")), res, code));
    const std::string uri_b = res["uri"].get_str();
    BOOST_REQUIRE(uri_a != uri_b);
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(uri_a, 'a'), res, code), code);
    const std::string rid = res["release_id"].get_str();

    BOOST_REQUIRE(CallHelper(cat, "getmodelrelease", UniValue(UniValue::VARR), res, code));
    const std::string listed_before = res["campaigns"].write();
    BOOST_REQUIRE_EQUAL(res["campaigns"].size(), 1U);
    const auto file_size = fs::file_size(helper_dir / "campaigns.json");

    UniValue pledge(UniValue::VARR);
    pledge.push_back(rid);
    pledge.push_back(1'234'567);
    UniValue script(UniValue::VOBJ);
    script.pushKV("release_id", rid);
    script.pushKV("output_script", std::string(68, '5'));
    UniValue outpoint(UniValue::VOBJ);
    outpoint.pushKV("release_id", rid);
    outpoint.pushKV("txid", std::string(64, 'c'));
    outpoint.pushKV("vout", 3);
    outpoint.pushKV("output_script", "51");
    outpoint.pushKV("amount_atoms", 2'000'000);

    // Every change below makes campaigns.json larger than it is now.
    struct rlimit old_limit {};
    BOOST_REQUIRE(::getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    struct rlimit cut{old_limit};
    cut.rlim_cur = file_size;
    const auto old_handler{std::signal(SIGXFSZ, SIG_IGN)};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &cut) == 0);
    const bool pledged{CallHelper(cat, "pledgemodelrelease", pledge, res, code)};
    const std::string pledge_code{code};
    const bool script_set{CallHelper(cat, "setreleaseoutputscript", OneParam(script), res, code)};
    const std::string script_code{code};
    const bool outpoint_recorded{CallHelper(cat, "recordmodelfundingoutpoint", OneParam(outpoint), res, code)};
    const std::string outpoint_code{code};
    const bool created{CallHelper(cat, "createmodelrelease", CreateParams(uri_b, 'b'), res, code)};
    const std::string create_code{code};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    std::signal(SIGXFSZ, old_handler);

    BOOST_CHECK_MESSAGE(!pledged && pledge_code == "INTERNAL", "pledgemodelrelease reported success without saving");
    BOOST_CHECK_MESSAGE(!script_set && script_code == "INTERNAL", "setreleaseoutputscript reported success without saving");
    BOOST_CHECK_MESSAGE(!outpoint_recorded && outpoint_code == "INTERNAL", "recordmodelfundingoutpoint reported success without saving");
    BOOST_CHECK_MESSAGE(!created && create_code == "INTERNAL", "createmodelrelease reported success without saving");

    // Memory shows what the file holds: none of the four changes.
    BOOST_REQUIRE(CallHelper(cat, "getmodelrelease", UniValue(UniValue::VARR), res, code));
    BOOST_CHECK_EQUAL(res["campaigns"].write(), listed_before);
    std::string err;
    std::vector<ReleaseCampaign> on_disk;
    BOOST_REQUIRE(LoadCampaigns(helper_dir, on_disk, err));
    BOOST_REQUIRE_EQUAL(on_disk.size(), 1U);
    BOOST_CHECK_EQUAL(on_disk[0].pledged_atoms, 0);
    BOOST_CHECK(!fs::exists(helper_dir / "campaigns.json.tmp"));

    // With room again the same pledge is saved and survives a reload.
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "pledgemodelrelease", pledge, res, code), code);
    BOOST_CHECK_EQUAL(res["pledged_atoms"].getInt<int64_t>(), 1'234'567);
    on_disk.clear();
    BOOST_REQUIRE(LoadCampaigns(helper_dir, on_disk, err));
    BOOST_REQUIRE_EQUAL(on_disk.size(), 1U);
    BOOST_CHECK_EQUAL(on_disk[0].pledged_atoms, 1'234'567);
}

// getmodelfeed and getreleasefeed end in PersistEconomyLocked. It copied the
// campaigns under g_campaign_mu but saved the copy after letting go, so its
// save could run at the same time as the save of a pledge on the other worker.
// Both write campaigns.json.tmp and rename it, and the pledge was refused
// although the disk had room. While pledges and feed reads run at once, every
// pledge must be saved and the pledged atoms in campaigns.json may only grow.
BOOST_AUTO_TEST_CASE(feed_reads_do_not_save_an_older_pledge)
{
    const fs::path root = m_path_root / "release-campaigns-snapshot";
    WriteTinySafeTensors(root / "a.dir", "{}");
    ModelCatalog cat{root, 8 << 20};
    const fs::path helper_dir = cat.Store().Root().parent_path();

    UniValue res;
    std::string code;
    BOOST_REQUIRE(CallHelper(cat, "hostmodel", OneParam(fs::PathToString(root / "a.dir")), res, code));
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(res["uri"].get_str(), 'a'), res, code), code);
    const std::string rid = res["release_id"].get_str();

    constexpr int PLEDGES{150};
    std::atomic<bool> done{false};
    std::atomic<int> pledged{0};
    std::atomic<int> pledge_failed{0};
    std::atomic<int> feed_failed{0};
    std::thread pledger([&] {
        for (int i = 0; i < PLEDGES; ++i) {
            UniValue params(UniValue::VARR);
            params.push_back(rid);
            params.push_back(1);
            UniValue r;
            std::string c;
            if (CallHelper(cat, "pledgemodelrelease", params, r, c)) {
                ++pledged;
            } else {
                ++pledge_failed;
            }
        }
        done = true;
    });
    std::thread reader([&] {
        UniValue query(UniValue::VOBJ);
        query.pushKV("scope", "local");
        while (!done) {
            UniValue r;
            std::string c;
            if (!CallHelper(cat, "getreleasefeed", OneParam(query), r, c)) ++feed_failed;
        }
    });
    int64_t highest{0};
    int went_down{0};
    int unreadable{0};
    while (!done) {
        std::vector<ReleaseCampaign> on_disk;
        std::string err;
        if (!LoadCampaigns(helper_dir, on_disk, err) || on_disk.size() != 1) {
            ++unreadable;
            continue;
        }
        if (on_disk[0].pledged_atoms < highest) ++went_down;
        highest = std::max(highest, on_disk[0].pledged_atoms);
    }
    pledger.join();
    reader.join();

    BOOST_CHECK_MESSAGE(pledge_failed == 0, "pledges refused while feed reads ran: " + std::to_string(pledge_failed.load()) +
                                                " of " + std::to_string(PLEDGES));
    BOOST_CHECK_EQUAL(feed_failed.load(), 0);
    BOOST_CHECK_MESSAGE(went_down == 0, "campaigns.json went back to an older pledge " + std::to_string(went_down) + " times");
    BOOST_CHECK_MESSAGE(unreadable == 0, "campaigns.json could not be read " + std::to_string(unreadable) + " times");
    std::vector<ReleaseCampaign> on_disk;
    std::string err;
    BOOST_REQUIRE(LoadCampaigns(helper_dir, on_disk, err));
    BOOST_REQUIRE_EQUAL(on_disk.size(), 1U);
    BOOST_CHECK_EQUAL(on_disk[0].pledged_atoms, pledged.load());
}

// createmodelrelease imports a BtxEnc2 ciphertext of the model so that a
// distinct ciphertext object can be seeded while the plaintext is withheld. The
// import refused .btxenc ("no weight files"), so every campaign named the
// plaintext object instead. The ciphertext was also written to one fixed file
// that the two helper RPC workers shared; whatever holds that old name must not
// change which ciphertext a campaign gets.
BOOST_AUTO_TEST_CASE(createmodelrelease_stores_its_ciphertext_in_a_directory_of_its_own)
{
    const fs::path root = m_path_root / "release-temp-file";
    WriteTinySafeTensors(root / "a.dir", "{}");
    ModelCatalog cat{root, 8 << 20};
    const fs::path helper_dir = cat.Store().Root().parent_path();
    UniValue res;
    std::string code;
    BOOST_REQUIRE(CallHelper(cat, "hostmodel", OneParam(fs::PathToString(root / "a.dir")), res, code));
    const std::string uri = res["uri"].get_str();
    const auto model_count = [&] {
        UniValue listed;
        cat.List(listed);
        return listed["models"].size();
    };
    const size_t hosted = model_count();

    // A refused campaign leaves no ciphertext behind.
    UniValue low = CreateParams(uri, 'a')[0];
    low.pushKV("refund_height", 3);
    BOOST_CHECK(!CallHelper(cat, "createmodelrelease", OneParam(low), res, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK_EQUAL(model_count(), hosted);

    // Another call still busy with the old name, here as a directory.
    fs::create_directories(helper_dir / "tmp-cipher.btxenc");
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(uri, 'a'), res, code), code);
    BOOST_REQUIRE(CallHelper(cat, "getmodelrelease", UniValue(UniValue::VARR), res, code));
    BOOST_REQUIRE_EQUAL(res["campaigns"].size(), 1U);
    const UniValue& campaign = res["campaigns"][0];
    BOOST_CHECK_MESSAGE(campaign["ciphertext_artifact_id"].get_str() != campaign["artifact_id"].get_str(),
                        "campaign names the plaintext object as its ciphertext: " + campaign.write());
    BOOST_CHECK(fs::is_directory(helper_dir / "tmp-cipher.btxenc"));
    BOOST_CHECK_EQUAL(model_count(), hosted + 1);
    // The stored file keeps its usual name, which is part of its identity.
    Digest48 cid;
    std::string err;
    BOOST_REQUIRE(Digest48::FromHex(campaign["ciphertext_artifact_id"].get_str(), cid, err));
    CatalogEntry enc;
    BOOST_REQUIRE(cat.Find(cid, enc));
    BOOST_REQUIRE_EQUAL(enc.core.files.size(), 1U);
    BOOST_CHECK_EQUAL(enc.core.files[0].path, "tmp-cipher.btxenc");
    // And the directory it was written to is gone.
    for (const auto& ent : fs::directory_iterator(helper_dir)) {
        BOOST_CHECK_MESSAGE(fs::PathToString(ent.path().filename()).rfind("tmp-cipher-", 0) != 0,
                            "left behind: " + fs::PathToString(ent.path()));
    }
}

// createmodelrelease read refund_height as int64 and cast it to uint32 with no
// range check: -1 became 4294967295 and 2^32 + 100 became 100. A height from
// 500000000 on was stored and signed, although the funding path refuses it.
BOOST_AUTO_TEST_CASE(createmodelrelease_refuses_a_refund_height_that_is_not_a_block_height)
{
    const fs::path root = m_path_root / "release-refund-height-range";
    WriteTinySafeTensors(root / "a.dir", "{}");
    ModelCatalog cat{root, 8 << 20};
    UniValue res;
    std::string code;
    BOOST_REQUIRE(CallHelper(cat, "hostmodel", OneParam(fs::PathToString(root / "a.dir")), res, code));
    const std::string uri = res["uri"].get_str();

    const int64_t u32_max{std::numeric_limits<uint32_t>::max()};
    for (const int64_t bad : {int64_t{-1}, u32_max + 1, u32_max + 100, int64_t{500'000'000}, u32_max}) {
        UniValue body = CreateParams(uri, 'a')[0];
        body.pushKV("refund_height", bad);
        BOOST_CHECK_MESSAGE(!CallHelper(cat, "createmodelrelease", OneParam(body), res, code), "object form accepted " << bad);
        BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
        UniValue positional(UniValue::VARR);
        positional.push_back(uri);
        positional.push_back(std::string(64, 'a'));
        positional.push_back(bad);
        BOOST_CHECK_MESSAGE(!CallHelper(cat, "createmodelrelease", positional, res, code), "positional form accepted " << bad);
        BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    }
    BOOST_REQUIRE(CallHelper(cat, "getmodelrelease", UniValue(UniValue::VARR), res, code));
    BOOST_CHECK_EQUAL(res["campaigns"].size(), 0U);

    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(uri, 'a'), res, code), code);
    BOOST_REQUIRE(CallHelper(cat, "getmodelrelease", UniValue(UniValue::VARR), res, code));
    BOOST_REQUIRE_EQUAL(res["campaigns"].size(), 1U);
    BOOST_CHECK_EQUAL(res["campaigns"][0]["refund_height"].getInt<int64_t>(), 100000);
}

namespace {

//! A SafeTensors file of exactly total_bytes: one U8 tensor fills the rest.
void WriteSafeTensorsOfSize(const fs::path& dir, uint64_t total_bytes)
{
    fs::create_directories(dir);
    std::string header;
    for (uint64_t data = total_bytes;;) {
        header = "{\"w\":{\"dtype\":\"U8\",\"shape\":[" + std::to_string(data) +
                 "],\"data_offsets\":[0," + std::to_string(data) + "]}}";
        const uint64_t fit = total_bytes - 8 - header.size();
        if (fit == data) break;
        data = fit;
    }
    std::vector<unsigned char> head(8 + header.size());
    WriteLE64(head.data(), header.size());
    std::copy(header.begin(), header.end(), head.begin() + 8);
    std::ofstream out(dir / "w.safetensors", std::ios::binary);
    out.write(reinterpret_cast<const char*>(head.data()), static_cast<std::streamsize>(head.size()));
    const std::vector<char> zeros(1 << 20, 0);
    for (uint64_t left = total_bytes - head.size(); left > 0;) {
        const uint64_t n = std::min<uint64_t>(left, zeros.size());
        out.write(zeros.data(), static_cast<std::streamsize>(n));
        left -= n;
    }
}

std::string HostedUri(ModelCatalog& cat, const fs::path& dir)
{
    UniValue res;
    std::string code;
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "hostmodel", OneParam(fs::PathToString(dir)), res, code), "hostmodel: " + code);
    return res["uri"].get_str();
}

UniValue ClaimParams(const std::string& release_id, char secret)
{
    UniValue params(UniValue::VARR);
    params.push_back(release_id);
    params.push_back(std::string(64, secret));
    return params;
}

} // namespace

// createmodelrelease wraps one file, read whole, and the unlock reads the
// wrapped object back under the same 64 MiB bound. A model it could not wrap (a
// second file, a file over the bound) got a campaign that named the plaintext
// object as its ciphertext, and a plaintext just under the bound got a
// ciphertext over it that no node could read back. Neither reported an error.
BOOST_AUTO_TEST_CASE(createmodelrelease_refuses_a_model_it_cannot_encrypt)
{
    const fs::path root = m_path_root / "release-fail-closed";
    ModelCatalog cat{root, uint64_t{512} << 20};
    UniValue res;
    std::string code;
    const auto campaign_count = [&] {
        UniValue listed;
        BOOST_REQUIRE(CallHelper(cat, "getmodelrelease", UniValue(UniValue::VARR), listed, code));
        return listed["campaigns"].size();
    };

    // Two files: files are imported in path order, so config.json came first
    // and was the only file wrapped.
    WriteTinySafeTensors(root / "two", "{}");
    {
        std::ofstream cfg(root / "two" / "config.json");
        cfg << "{}";
    }
    BOOST_CHECK(!CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "two"), 'a'), res, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");

    // One byte over the largest plaintext whose ciphertext stays readable.
    WriteSafeTensorsOfSize(root / "over", RELEASE_PLAINTEXT_MAX_BYTES + 1);
    BOOST_CHECK(!CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "over"), 'a'), res, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK_EQUAL(campaign_count(), 0U);

    // At the bound: encrypted, and the ciphertext unlocks again.
    WriteSafeTensorsOfSize(root / "at", RELEASE_PLAINTEXT_MAX_BYTES);
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "at"), 'a'), res, code), code);
    BOOST_CHECK(res["ciphertext_artifact_id"].get_str() != res["artifact_id"].get_str());
    const std::string release_id = res["release_id"].get_str();
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "claimmodelrelease", ClaimParams(release_id, 'a'), res, code), code);
    BOOST_CHECK_MESSAGE(res["plaintext_verified"].get_bool(), res.write());
    BOOST_CHECK(res.find_value("unlock_error_code").isNull());
}

// claimmodelrelease marked the secret disclosed and reported nothing else when
// the secret did not open the ciphertext, so a failed decryption looked like a
// ciphertext that was not fetched yet.
BOOST_AUTO_TEST_CASE(claimmodelrelease_reports_a_ciphertext_its_secret_does_not_open)
{
    const fs::path root = m_path_root / "release-unlock-error";
    ModelCatalog cat{root, 8 << 20};
    UniValue res;
    std::string code;
    // A model that is already a BTXENC2 object: the campaign names it as is.
    const auto write_wrapped = [&](const fs::path& dir, unsigned char key_byte) {
        WriteTinySafeTensors(root / "plain", "{}");
        std::ifstream in(root / "plain" / "toy.safetensors", std::ios::binary);
        const std::vector<unsigned char> plain{std::istreambuf_iterator<char>(in), {}};
        const std::vector<unsigned char> secret(32, key_byte);
        std::vector<unsigned char> wrapped;
        std::string err;
        BOOST_REQUIRE(WrapBtxEnc2(secret, plain, wrapped, err));
        fs::create_directories(dir);
        std::ofstream out(dir / "model.btxenc", std::ios::binary);
        out.write(reinterpret_cast<const char*>(wrapped.data()), static_cast<std::streamsize>(wrapped.size()));
    };

    // Wrapped under 0xbb, campaign secret 0xaa.
    write_wrapped(root / "other", 0xbb);
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "other"), 'a'), res, code), code);
    BOOST_CHECK_EQUAL(res["ciphertext_artifact_id"].get_str(), res["artifact_id"].get_str());
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "claimmodelrelease", ClaimParams(res["release_id"].get_str(), 'a'), res, code), code);
    BOOST_CHECK(res["secret_disclosed"].get_bool());
    BOOST_CHECK(!res["unlocked_locally"].get_bool());
    BOOST_CHECK(!res["plaintext_verified"].get_bool());
    BOOST_CHECK_EQUAL(res.find_value("unlock_error_code").getValStr(), "DECRYPT_FAILED");
    BOOST_CHECK(!res.find_value("unlock_error").getValStr().empty());

    // Control: wrapped under the campaign's own secret, it unlocks.
    write_wrapped(root / "own", 0xcc);
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "own"), 'c'), res, code), code);
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "claimmodelrelease", ClaimParams(res["release_id"].get_str(), 'c'), res, code), code);
    BOOST_CHECK_MESSAGE(res["plaintext_verified"].get_bool(), res.write());
    BOOST_CHECK(res.find_value("unlock_error_code").isNull());
}

// claimmodelrelease marked the campaign disclosed in memory and ignored the
// result of saving campaigns.json. When the save failed the claim still
// reported SECRET_DISCLOSED, and after a restart the campaign was FUNDING
// again. A claim that cannot be saved is now refused and changes nothing.
BOOST_AUTO_TEST_CASE(claimmodelrelease_refuses_a_disclosure_it_cannot_save)
{
    // root ignores directory permissions, so the save below would not fail.
    if (geteuid() == 0) return;
    const fs::path root = m_path_root / "release-claim-save";
    WriteTinySafeTensors(root / "a.dir", "{}");
    ModelCatalog cat{root, 8 << 20};
    const fs::path helper_dir = cat.Store().Root().parent_path();
    UniValue res;
    std::string code;
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "a.dir"), 'a'), res, code), code);
    const std::string release_id = res["release_id"].get_str();
    const auto disclosed_on_disk = [&] {
        std::vector<ReleaseCampaign> on_disk;
        std::string err;
        BOOST_REQUIRE(LoadCampaigns(helper_dir, on_disk, err));
        BOOST_REQUIRE_EQUAL(on_disk.size(), 1U);
        return on_disk[0].secret_disclosed;
    };

    // No new file can be created next to campaigns.json, so it cannot be saved.
    const auto perms = fs::status(helper_dir).permissions();
    fs::permissions(helper_dir, fs::perms::owner_read | fs::perms::owner_exec);
    const bool claimed{CallHelper(cat, "claimmodelrelease", ClaimParams(release_id, 'a'), res, code)};
    const std::string claim_code{code};
    fs::permissions(helper_dir, perms);
    BOOST_CHECK_MESSAGE(!claimed && claim_code == "INTERNAL", "claimmodelrelease reported a disclosure it did not save");
    BOOST_CHECK(!disclosed_on_disk());
    BOOST_REQUIRE(CallHelper(cat, "getmodelrelease", OneParam(release_id), res, code));
    BOOST_CHECK(!res["campaigns"][0]["secret_disclosed"].get_bool());

    // Once the file can be written, the same claim is saved.
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "claimmodelrelease", ClaimParams(release_id, 'a'), res, code), code);
    BOOST_CHECK(res["secret_disclosed"].get_bool());
    BOOST_CHECK_MESSAGE(res["plaintext_verified"].get_bool(), res.write());
    BOOST_CHECK(disclosed_on_disk());
}
#endif // WIN32

// A campaigns.json that is there but cannot be read used to load as an empty
// list. The helper then found no campaign for its own release and served the
// plaintext of a release that was still being funded.
BOOST_AUTO_TEST_CASE(loadcampaigns_reports_a_file_that_cannot_be_read)
{
    const fs::path dir = m_path_root / "release-campaigns-unreadable";
    fs::create_directories(dir);
    std::string err;
    std::vector<ReleaseCampaign> out;
    BOOST_CHECK(LoadCampaigns(dir, out, err));
    BOOST_CHECK(out.empty());
    for (const std::string text : {"", "{", "[]", "{}", R"({"campaigns":5})"}) {
        BOOST_TEST_CONTEXT(text) {
            {
                std::ofstream f(dir / "campaigns.json", std::ios::trunc);
                f << text;
            }
            err.clear();
            BOOST_CHECK(!LoadCampaigns(dir, out, err));
            BOOST_CHECK(!err.empty());
            BOOST_CHECK(out.empty());
        }
    }
}

BOOST_AUTO_TEST_CASE(loadcampaigns_names_the_entries_it_skips)
{
    const fs::path dir = m_path_root / "release-campaigns-skipped";
    fs::create_directories(dir);
    std::string err;
    ReleaseCampaign a;
    BOOST_REQUIRE(Digest48::FromHex(std::string(96, 'a'), a.release_id, err));
    a.target_atoms = 111;
    BOOST_REQUIRE(SaveCampaigns(dir, {a}, err));

    UniValue file;
    {
        std::ifstream in(dir / "campaigns.json");
        const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        BOOST_REQUIRE(file.read(raw));
    }
    UniValue bad(UniValue::VOBJ);
    bad.pushKV("release_id", std::string(96, 'B'));
    bad.pushKV("target_atoms", "not a number");
    UniValue campaigns = file["campaigns"];
    campaigns.push_back(bad);
    UniValue rewritten(UniValue::VOBJ);
    rewritten.pushKV("campaigns", campaigns);
    {
        std::ofstream f(dir / "campaigns.json", std::ios::trunc);
        f << rewritten.write();
    }

    std::vector<ReleaseCampaign> out;
    std::vector<std::string> skipped;
    BOOST_CHECK(LoadCampaigns(dir, out, err, &skipped));
    BOOST_REQUIRE_EQUAL(out.size(), 1U);
    BOOST_CHECK(out[0].release_id == a.release_id);
    BOOST_REQUIRE_EQUAL(skipped.size(), 1U);
    BOOST_CHECK_EQUAL(skipped[0], std::string(96, 'b'));
}

// Starting the helper selects the public CryptoCore provider for new release
// encryption (ConfigurePq1CryptoRuntime with no manifest). That provider seals
// one release in a single operation, so it must accept more than its 16 MiB
// default: a 32 MiB release is encrypted and unlocks again.
BOOST_AUTO_TEST_CASE(createmodelrelease_above_16_mib_with_the_public_storage_provider)
{
    std::string err;
    BOOST_REQUIRE_MESSAGE(ConfigurePq1CryptoRuntime("", err), err);
    const fs::path root = m_path_root / "release-public-provider";
    ModelCatalog cat{root, uint64_t{512} << 20};
    UniValue res;
    std::string code;
    WriteSafeTensorsOfSize(root / "big", uint64_t{32} << 20);
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "big"), 'a'), res, code), code);
    BOOST_CHECK(res["ciphertext_artifact_id"].get_str() != res["artifact_id"].get_str());
    const std::string release_id = res["release_id"].get_str();
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "claimmodelrelease", ClaimParams(release_id, 'a'), res, code), code);
    BOOST_CHECK_MESSAGE(res["plaintext_verified"].get_bool(), res.write());
    BOOST_CHECK(res.find_value("unlock_error_code").isNull());
}

// With the public provider selected a new release is BTXENC3, which adds more
// bytes than BTXENC2. A release at RELEASE_PLAINTEXT_MAX_BYTES must still be
// encrypted and unlock.
BOOST_AUTO_TEST_CASE(createmodelrelease_at_the_bound_with_the_public_storage_provider)
{
    std::string err;
    BOOST_REQUIRE_MESSAGE(ConfigurePq1CryptoRuntime("", err), err);
    const fs::path root = m_path_root / "release-public-provider-bound";
    ModelCatalog cat{root, uint64_t{512} << 20};
    UniValue res;
    std::string code;
    WriteSafeTensorsOfSize(root / "at", RELEASE_PLAINTEXT_MAX_BYTES);
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "at"), 'a'), res, code), code);
    const std::string release_id = res["release_id"].get_str();
    BOOST_REQUIRE_MESSAGE(CallHelper(cat, "claimmodelrelease", ClaimParams(release_id, 'a'), res, code), code);
    BOOST_CHECK_MESSAGE(res["plaintext_verified"].get_bool(), res.write());
    WriteSafeTensorsOfSize(root / "over", RELEASE_PLAINTEXT_MAX_BYTES + 1);
    BOOST_CHECK(!CallHelper(cat, "createmodelrelease", CreateParams(HostedUri(cat, root / "over"), 'a'), res, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
}

BOOST_AUTO_TEST_SUITE_END()
