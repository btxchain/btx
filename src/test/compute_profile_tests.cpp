// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <matmul/compute_passport.h>
#include <matmul/compute_profile.h>
#include <matmul/compute_qualification.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(compute_profile_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(production_profile_is_deterministic_and_frozen)
{
    const auto& a = pwc::ProductionProfile();
    const auto& b = pwc::ProductionProfile();
    BOOST_CHECK_EQUAL(a.profile_name, "btx-rc-p1e-v1");
    BOOST_CHECK(!a.test_only);
    BOOST_CHECK_EQUAL(a.params.d_model, 4096u);
    BOOST_CHECK_EQUAL(a.params.rounds, 4u);
    BOOST_CHECK_EQUAL(a.params.L_lyr, 16u);
    BOOST_CHECK_EQUAL(a.params.b_seq, 16384u);
    BOOST_CHECK_EQUAL(a.params.T_leaf, 1024u);
    BOOST_CHECK_EQUAL(a.microunits_per_episode, 1000000u);
    BOOST_CHECK(a.id == b.id);
    const std::string id = pwc::ProfileIdHex(a);
    BOOST_CHECK_EQUAL(id, "5881650112bf7b69a3bfe2dbe587e781aee4b54699cd5dca2bea67773eb83b33942de50e132ac71a0b623cc452cd12c5");
    pwc::WorkProfile mutated = a;
    mutated.id = {};
    mutated.params.rounds = 5;
    BOOST_CHECK(pwc::ProfileId(mutated) != a.id);
    mutated = a;
    mutated.id = {};
    mutated.profile_name = "btx-rc-p1e-v1-gitdeadbeef";
    BOOST_CHECK(pwc::ProfileId(mutated) != a.id);
}

BOOST_AUTO_TEST_CASE(toy_profile_is_distinct_and_hidden_on_mainnet)
{
    const auto& toy = pwc::ToyProfile();
    BOOST_CHECK(toy.test_only);
    BOOST_CHECK(toy.id != pwc::ProductionProfile().id);
    std::string code;
    BOOST_CHECK(pwc::FindWorkProfile("btx-rc-p1e-toy-v1", false, code) == nullptr);
    BOOST_CHECK_EQUAL(code, "COMPUTE_TEST_PROFILE_DISABLED");
    code.clear();
    BOOST_CHECK(pwc::FindWorkProfile(pwc::ProfileIdHex(toy), true, code) == &toy);
    code.clear();
    BOOST_CHECK(pwc::FindWorkProfile("no-such", true, code) == nullptr);
    BOOST_CHECK_EQUAL(code, "COMPUTE_PROFILE_UNKNOWN");
    const UniValue json = pwc::WorkProfileJson(toy);
    BOOST_CHECK_EQUAL(json["profile_name"].get_str(), toy.profile_name);
    BOOST_CHECK_EQUAL(json["profile_id"].get_str(), pwc::ProfileIdHex(toy));
}

BOOST_AUTO_TEST_CASE(passport_rate_and_p99)
{
    std::vector<uint64_t> walls(99, 1000);
    pwc::PassportSamples samples;
    samples.profile_name = "btx-rc-p1e-toy-v1";
    samples.wall_us = walls;
    samples.cpu_fallbacks = 0;
    UniValue passport;
    std::string err;
    BOOST_CHECK(pwc::BuildPassport(samples, passport, err));
    BOOST_CHECK(!passport["p99_claimable"].get_bool());
    samples.wall_us.push_back(1000);
    BOOST_CHECK(pwc::BuildPassport(samples, passport, err));
    BOOST_CHECK(passport["p99_claimable"].get_bool());
    BOOST_CHECK(passport["public_evidence"]["host_identity_omitted"].get_bool());
    BOOST_CHECK(!passport.exists("hostname"));
    uint64_t rate = 0;
    BOOST_CHECK(pwc::MicrounitsPerHour(1, 1000000, rate, err));
    BOOST_CHECK_EQUAL(rate, 3600000000ull);
    BOOST_CHECK(!pwc::MicrounitsPerHour(0, 1, rate, err));
}

BOOST_AUTO_TEST_CASE(qualification_header_binds_challenge_and_episode)
{
    pwc::QualificationFreshness a;
    a.network = "regtest";
    a.profile_name = "btx-rc-p1e-toy-v1";
    a.subject.fill(1);
    a.issuer_nonce.fill(2);
    a.issued_at_ms = 10;
    a.expires_at_ms = 20;
    a.episode_count = 2;
    a.anchor_height = 1;
    const auto id1 = pwc::ChallengeId(a);
    const auto id2 = pwc::ChallengeId(a);
    BOOST_CHECK(id1 == id2);
    a.subject.fill(3);
    const auto id3 = pwc::ChallengeId(a);
    BOOST_CHECK(id1 != id3);
    const auto h0 = pwc::EpisodeHeader(id1, 0);
    const auto h0b = pwc::EpisodeHeader(id1, 0);
    const auto h1 = pwc::EpisodeHeader(id1, 1);
    BOOST_CHECK(h0.seed_a == h0b.seed_a);
    BOOST_CHECK(h0.seed_a != h1.seed_a);
    BOOST_CHECK(h0.seed_b != h0.seed_a);
}

BOOST_AUTO_TEST_CASE(toy_qualification_solves_verifies_and_rejects_replay)
{
    pwc::QualificationFreshness in;
    in.network = "regtest";
    in.profile_name = "btx-rc-p1e-toy-v1";
    in.subject.fill(9);
    in.issuer_nonce.fill(4);
    in.issued_at_ms = 1'000;
    in.expires_at_ms = 1'000'000;
    in.episode_count = 1;
    UniValue challenge;
    std::string code, err;
    BOOST_REQUIRE(pwc::IssueQualification(in, true, challenge, code, err));
    UniValue response;
    BOOST_REQUIRE(pwc::SolveQualification(challenge, /*time_budget_ms=*/60000, false, response, code, err));
    const fs::path path = m_path_root / "qual.dat";
    pwc::QualificationRegistry reg;
    BOOST_REQUIRE(reg.Open(path, err));
    BOOST_REQUIRE(reg.RememberIssued(challenge, code, err));
    UniValue summary;
    UniValue swapped = challenge;
    swapped.pushKV("anchor_hash", std::string(64, 'a'));
    BOOST_CHECK(!reg.Verify(swapped, response, false, 2'000, summary, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_INVALID");
    BOOST_REQUIRE(reg.Verify(challenge, response, false, 2'000, summary, code, err));
    BOOST_CHECK(summary["valid"].get_bool());
    BOOST_CHECK_EQUAL((summary["demonstrated_p1e_microunits"].getInt<uint64_t>()), 1000000u);
    BOOST_CHECK(!summary["client_timing_authoritative"].get_bool());
    BOOST_REQUIRE(reg.Verify(challenge, response, true, 2'100, summary, code, err));
    BOOST_CHECK(!reg.Verify(challenge, response, true, 2'200, summary, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_REDEEMED");
    pwc::QualificationRegistry again;
    BOOST_REQUIRE(again.Open(path, err));
    BOOST_CHECK(!again.Verify(challenge, response, true, 2'300, summary, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_REDEEMED");
}

BOOST_AUTO_TEST_CASE(qualification_rejects_bounds_expiry_and_corrupt_registry)
{
    pwc::QualificationFreshness in;
    in.network = "regtest";
    in.profile_name = "btx-rc-p1e-toy-v1";
    in.episode_count = 0;
    in.issued_at_ms = 1;
    in.expires_at_ms = 2;
    UniValue challenge;
    std::string code, err;
    BOOST_CHECK(!pwc::IssueQualification(in, true, challenge, code, err));
    in.episode_count = 17;
    BOOST_CHECK(!pwc::IssueQualification(in, true, challenge, code, err));
    in.episode_count = 1;
    in.expires_at_ms = 1;
    BOOST_CHECK(!pwc::IssueQualification(in, true, challenge, code, err));
    in.expires_at_ms = 10'000;
    in.issued_at_ms = 1'000;
    BOOST_REQUIRE(pwc::IssueQualification(in, true, challenge, code, err));
    UniValue response;
    BOOST_REQUIRE(pwc::SolveQualification(challenge, 60000, false, response, code, err));
    const fs::path path = m_path_root / "qual-expire.dat";
    pwc::QualificationRegistry reg;
    BOOST_REQUIRE(reg.Open(path, err));
    BOOST_REQUIRE(reg.RememberIssued(challenge, code, err));
    UniValue summary;
    BOOST_CHECK(!reg.Verify(challenge, response, false, 20'000, summary, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_EXPIRED");
    {
        std::ofstream bad(path, std::ios::trunc);
        bad << "{not-json";
    }
    pwc::QualificationRegistry broken;
    BOOST_CHECK(!broken.Open(path, err));
    BOOST_CHECK(!broken.Healthy());
    const fs::path quarantine = fs::PathFromString(fs::PathToString(path) + ".quarantine");
    BOOST_CHECK(fs::exists(quarantine));
    BOOST_CHECK(!fs::exists(path));
    std::ifstream isolated(quarantine);
    const std::string isolated_bytes((std::istreambuf_iterator<char>(isolated)), std::istreambuf_iterator<char>());
    BOOST_CHECK_EQUAL(isolated_bytes, "{not-json");
    BOOST_CHECK_EQUAL(broken.Health()["quarantine_path"].get_str(), fs::PathToString(quarantine));
    BOOST_CHECK_EQUAL(err, "registry quarantined");
    pwc::QualificationRegistry recovered;
    BOOST_REQUIRE(recovered.Open(path, err));
    BOOST_CHECK(recovered.Healthy());
    BOOST_CHECK_EQUAL(recovered.Health()["entries"].getInt<uint64_t>(), 0u);
    BOOST_REQUIRE(recovered.Status(challenge["challenge_id"].get_str(), 2'000, summary, code, err));
    BOOST_CHECK_EQUAL(summary["status"].get_str(), "unknown");
    BOOST_CHECK(!recovered.Verify(challenge, response, true, 2'000, summary, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_UNKNOWN");
}


BOOST_AUTO_TEST_CASE(qualification_quarantines_non_object_rows_and_recovers_empty)
{
    pwc::QualificationFreshness in;
    in.network = "regtest";
    in.profile_name = "btx-rc-p1e-toy-v1";
    in.subject.fill(9);
    in.issuer_nonce.fill(4);
    in.issued_at_ms = 1'000;
    in.expires_at_ms = 1'000'000;
    in.episode_count = 1;
    std::string code, err;
    UniValue redeemed_challenge, redeemed_response, pending_challenge, pending_response, summary;
    BOOST_REQUIRE(pwc::IssueQualification(in, true, redeemed_challenge, code, err));
    BOOST_REQUIRE(pwc::SolveQualification(redeemed_challenge, 60000, false, redeemed_response, code, err));
    in.issuer_nonce.fill(5);
    BOOST_REQUIRE(pwc::IssueQualification(in, true, pending_challenge, code, err));
    BOOST_REQUIRE(pwc::SolveQualification(pending_challenge, 60000, false, pending_response, code, err));
    const fs::path path = m_path_root / "qual-non-object.dat";
    const fs::path quarantine = fs::PathFromString(fs::PathToString(path) + ".quarantine");
    pwc::QualificationRegistry issuer;
    BOOST_REQUIRE(issuer.Open(path, err));
    BOOST_REQUIRE(issuer.RememberIssued(redeemed_challenge, code, err));
    BOOST_REQUIRE(issuer.Verify(redeemed_challenge, redeemed_response, true, 2'000, summary, code, err));
    BOOST_REQUIRE(issuer.RememberIssued(pending_challenge, code, err));
    const std::string corrupt = "{\"schema\":1,\"entries\":[null]}\n";
    {
        std::ofstream bad(path, std::ios::trunc);
        bad << corrupt;
        BOOST_REQUIRE(bad.good());
    }
    pwc::QualificationRegistry broken;
    BOOST_CHECK(!broken.Open(path, err));
    BOOST_CHECK(!broken.Healthy());
    BOOST_CHECK_EQUAL(err, "registry quarantined");
    BOOST_CHECK(!broken.RememberIssued(pending_challenge, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_INVALID");
    BOOST_CHECK(!broken.Verify(redeemed_challenge, redeemed_response, true, 2'100, summary, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_INVALID");
    BOOST_CHECK(!broken.Status(pending_challenge["challenge_id"].get_str(), 2'100, summary, code, err));
    BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_INVALID");
    BOOST_CHECK_MESSAGE(!fs::exists(path), "corrupt registry source was not moved aside");
    BOOST_CHECK_MESSAGE(fs::exists(quarantine), "corrupt registry quarantine was not created");
    std::ifstream isolated(quarantine);
    const std::string isolated_bytes((std::istreambuf_iterator<char>(isolated)), std::istreambuf_iterator<char>());
    BOOST_CHECK_EQUAL(isolated_bytes, corrupt);
    pwc::QualificationRegistry recovered;
    BOOST_REQUIRE_MESSAGE(recovered.Open(path, err), "new registry instance did not recover after quarantine");
    BOOST_CHECK(recovered.Healthy());
    BOOST_CHECK_EQUAL(recovered.Health()["entries"].getInt<uint64_t>(), 0u);
    for (const auto& pair : {std::make_pair(redeemed_challenge, redeemed_response), std::make_pair(pending_challenge, pending_response)}) {
        BOOST_REQUIRE(recovered.Status(pair.first["challenge_id"].get_str(), 2'200, summary, code, err));
        BOOST_CHECK_EQUAL(summary["status"].get_str(), "unknown");
        BOOST_CHECK(!recovered.Verify(pair.first, pair.second, true, 2'200, summary, code, err));
        BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_UNKNOWN");
    }
    // Recovering storage must not discard the preserved corrupt evidence.
    std::ifstream retained(quarantine);
    const std::string retained_bytes((std::istreambuf_iterator<char>(retained)), std::istreambuf_iterator<char>());
    BOOST_CHECK_EQUAL(retained_bytes, corrupt);
}

BOOST_AUTO_TEST_CASE(qualification_quarantine_failure_preserves_source_and_reports_error)
{
    for (const auto& corrupt : {std::string("{not-json\n"), std::string("{\"schema\":1,\"entries\":[null]}\n")}) {
        const fs::path path = m_path_root / "qual-rename-failure.dat";
        const fs::path quarantine = fs::PathFromString(fs::PathToString(path) + ".quarantine");
        fs::create_directory(quarantine);
        const fs::path marker = quarantine / "preserve-marker";
        {
            std::ofstream bad(path, std::ios::trunc);
            bad << corrupt;
            BOOST_REQUIRE(bad.good());
            std::ofstream keep(marker);
            keep << "existing destination data";
            BOOST_REQUIRE(keep.good());
        }
        std::string code, err;
        pwc::QualificationRegistry broken;
        BOOST_CHECK(!broken.Open(path, err));
        BOOST_CHECK(!broken.Healthy());
        BOOST_CHECK_MESSAGE(err.find("registry quarantine failed: ") == 0, "rename failure falsely reported as successful quarantine: " << err);
        const UniValue health = broken.Health();
        BOOST_CHECK_EQUAL(health["error"].get_str(), err);
        BOOST_CHECK(!health.exists("quarantine_path"));
        std::ifstream original(path);
        const std::string original_bytes((std::istreambuf_iterator<char>(original)), std::istreambuf_iterator<char>());
        BOOST_CHECK_EQUAL(original_bytes, corrupt);
        original.close();
        std::ifstream kept(marker);
        const std::string marker_bytes((std::istreambuf_iterator<char>(kept)), std::istreambuf_iterator<char>());
        BOOST_CHECK_EQUAL(marker_bytes, "existing destination data");
        kept.close();
        UniValue summary;
        BOOST_CHECK(!broken.Status(std::string(96, '0'), 2'000, summary, code, err));
        BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_INVALID");
        // Clear only the test-owned obstruction, then require normal quarantine and a later empty reopen.
        fs::remove_all(quarantine);
        pwc::QualificationRegistry retry;
        BOOST_CHECK(!retry.Open(path, err));
        BOOST_CHECK(!retry.Healthy());
        BOOST_CHECK_EQUAL(err, "registry quarantined");
        BOOST_CHECK(!fs::exists(path));
        BOOST_CHECK(fs::exists(quarantine));
        std::ifstream retry_isolated(quarantine);
        const std::string retry_bytes((std::istreambuf_iterator<char>(retry_isolated)), std::istreambuf_iterator<char>());
        BOOST_CHECK_EQUAL(retry_bytes, corrupt);
        retry_isolated.close();
        pwc::QualificationRegistry recovered;
        BOOST_REQUIRE(recovered.Open(path, err));
        BOOST_CHECK(recovered.Healthy());
        BOOST_CHECK_EQUAL(recovered.Health()["entries"].getInt<uint64_t>(), 0u);
        fs::remove(quarantine);
    }
}


BOOST_AUTO_TEST_CASE(qualification_quarantines_invalid_field_types_and_schema_overflow)
{
    const std::vector<std::string> payloads{
        "{\"schema\":1,\"entries\":[{}]}\n",
        "{\"schema\":18446744073709551616,\"entries\":[]}\n",
    };
    for (size_t i = 0; i < payloads.size(); ++i) {
        const fs::path path = m_path_root / fs::PathFromString("qual-field-error-" + std::to_string(i) + ".dat");
        const fs::path quarantine = fs::PathFromString(fs::PathToString(path) + ".quarantine");
        {
            std::ofstream bad(path);
            bad << payloads[i];
            BOOST_REQUIRE(bad.good());
        }
        std::string code, err;
        pwc::QualificationRegistry broken;
        bool opened = true;
        BOOST_CHECK_NO_THROW(opened = broken.Open(path, err));
        BOOST_CHECK(!opened);
        BOOST_CHECK(!broken.Healthy());
        BOOST_CHECK_EQUAL(err, "registry quarantined");
        BOOST_CHECK(!fs::exists(path));
        BOOST_CHECK(fs::exists(quarantine));
        std::ifstream isolated(quarantine);
        const std::string isolated_bytes((std::istreambuf_iterator<char>(isolated)), std::istreambuf_iterator<char>());
        BOOST_CHECK_EQUAL(isolated_bytes, payloads[i]);
        UniValue summary;
        BOOST_CHECK(!broken.Status(std::string(96, '0'), 2'000, summary, code, err));
        BOOST_CHECK_EQUAL(code, "COMPUTE_CHALLENGE_INVALID");
        pwc::QualificationRegistry recovered;
        bool recovered_opened = false;
        BOOST_CHECK_NO_THROW(recovered_opened = recovered.Open(path, err));
        BOOST_CHECK(recovered_opened);
        BOOST_CHECK(recovered.Healthy());
        BOOST_CHECK_EQUAL(recovered.Health()["entries"].getInt<uint64_t>(), 0u);
    }
}

namespace {

struct SolvedQualification {
    UniValue challenge;
    UniValue response;
};

//! Issues, solves and remembers `count` one-episode toy challenges, valid for
//! ten minutes from `now_ms`.
std::vector<SolvedQualification> IssueSolvedQualifications(pwc::QualificationRegistry& reg, size_t count, int64_t now_ms)
{
    std::vector<SolvedQualification> solved;
    for (size_t i = 0; i < count; ++i) {
        pwc::QualificationFreshness in;
        in.network = "regtest";
        in.profile_name = "btx-rc-p1e-toy-v1";
        in.subject.fill(9);
        in.issuer_nonce.fill(static_cast<unsigned char>(i + 1));
        in.issued_at_ms = now_ms;
        in.expires_at_ms = now_ms + 600'000;
        in.episode_count = 1;
        SolvedQualification s;
        std::string code, err;
        BOOST_REQUIRE(pwc::IssueQualification(in, true, s.challenge, code, err));
        BOOST_REQUIRE(pwc::SolveQualification(s.challenge, /*time_budget_ms=*/60000, false, s.response, code, err));
        BOOST_REQUIRE(reg.RememberIssued(s.challenge, code, err));
        solved.push_back(std::move(s));
    }
    return solved;
}

//! Starts one redeem of `s` per entry of `callers` at the same moment, plus an
//! optional thread that reads `reader`'s health meanwhile. Returns how many
//! redeems succeeded and appends the error codes of the others to `failed`.
int RedeemAtOnce(const std::vector<pwc::QualificationRegistry*>& callers, const SolvedQualification& s, int64_t now_ms,
                 pwc::QualificationRegistry* reader, std::vector<std::string>& failed)
{
    std::atomic<bool> go{false};
    std::vector<int> won(callers.size(), 0);
    std::vector<std::string> codes(callers.size());
    std::vector<std::thread> threads;
    for (size_t t = 0; t < callers.size(); ++t) {
        threads.emplace_back([&, t] {
            while (!go.load()) std::this_thread::yield();
            UniValue out;
            std::string err;
            won[t] = callers[t]->Verify(s.challenge, s.response, /*redeem=*/true, now_ms, out, codes[t], err) ? 1 : 0;
        });
    }
    if (reader) {
        threads.emplace_back([&] {
            while (!go.load()) std::this_thread::yield();
            for (int i = 0; i < 100; ++i) {
                (void)reader->Health();
                (void)reader->Healthy();
            }
        });
    }
    go = true;
    for (auto& thread : threads) thread.join();
    int wins = 0;
    for (size_t t = 0; t < callers.size(); ++t) {
        if (won[t]) {
            ++wins;
        } else {
            failed.push_back(codes[t]);
        }
    }
    return wins;
}

} // namespace

BOOST_AUTO_TEST_CASE(qualification_redeems_once_across_threads)
{
    // Every RPC thread shares one registry (rpc/compute.cpp), so concurrent
    // redeemcomputequalification calls for one challenge reach the same object,
    // while getcomputestatus reads its health.
    const int64_t now = GetTime<std::chrono::milliseconds>().count();
    const fs::path path = m_path_root / "qual-threads.dat";
    std::string code, err;
    pwc::QualificationRegistry reg;
    BOOST_REQUIRE(reg.Open(path, err));
    const auto solved = IssueSolvedQualifications(reg, 8, now);
    const std::vector<pwc::QualificationRegistry*> callers(4, &reg);
    for (const auto& s : solved) {
        std::vector<std::string> failed;
        BOOST_CHECK_EQUAL(RedeemAtOnce(callers, s, now + 1'000, &reg, failed), 1);
        for (const auto& c : failed) BOOST_CHECK_EQUAL(c, "COMPUTE_CHALLENGE_REDEEMED");
    }
    BOOST_CHECK(reg.Healthy());
    pwc::QualificationRegistry reopened;
    BOOST_REQUIRE(reopened.Open(path, err));
    for (const auto& s : solved) {
        UniValue st;
        BOOST_REQUIRE(reopened.Status(s.challenge["challenge_id"].get_str(), now + 2'000, st, code, err));
        BOOST_CHECK_EQUAL(st["status"].get_str(), "redeemed");
    }
}

BOOST_AUTO_TEST_CASE(qualification_redeems_once_across_instances)
{
    // Registries opened separately on one file (two nodes given one
    // -computequalificationfile) are ordered only by the file lock.
    const int64_t now = GetTime<std::chrono::milliseconds>().count();
    const fs::path path = m_path_root / "qual-instances.dat";
    std::string code, err;
    pwc::QualificationRegistry issuer;
    BOOST_REQUIRE(issuer.Open(path, err));
    const auto solved = IssueSolvedQualifications(issuer, 8, now);
    for (const auto& s : solved) {
        std::vector<std::unique_ptr<pwc::QualificationRegistry>> owned;
        std::vector<pwc::QualificationRegistry*> callers;
        for (int i = 0; i < 4; ++i) {
            owned.push_back(std::make_unique<pwc::QualificationRegistry>());
            BOOST_REQUIRE(owned.back()->Open(path, err));
            callers.push_back(owned.back().get());
        }
        std::vector<std::string> failed;
        BOOST_CHECK_EQUAL(RedeemAtOnce(callers, s, now + 1'000, nullptr, failed), 1);
        for (const auto& c : failed) BOOST_CHECK_EQUAL(c, "COMPUTE_CHALLENGE_REDEEMED");
    }
    pwc::QualificationRegistry reopened;
    BOOST_REQUIRE(reopened.Open(path, err));
    for (const auto& s : solved) {
        UniValue st;
        BOOST_REQUIRE(reopened.Status(s.challenge["challenge_id"].get_str(), now + 2'000, st, code, err));
        BOOST_CHECK_EQUAL(st["status"].get_str(), "redeemed");
    }
}

BOOST_AUTO_TEST_SUITE_END()
