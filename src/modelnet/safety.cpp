// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/safety.h>

#include <modelnet/admission_routes.h>
#include <modelnet/types.h>
#include <util/strencodings.h>

#include <algorithm>
#include <fstream>
#include <sstream>
#include <system_error>

namespace modelnet {
namespace {

bool Hex96(const std::string& s)
{
    if (s.size() != 96) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

bool ReadJson(const fs::path& path, UniValue& out)
{
    std::ifstream in(path);
    if (!in) {
        out = UniValue(UniValue::VOBJ);
        return true;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    if (!out.read(ss.str()) || (!out.isObject() && !out.isArray())) {
        out = UniValue(UniValue::VOBJ);
        return false;
    }
    return true;
}

//! Read a saved list. True when a regular file is there but cannot be read:
//! it may still hold entries, so it must not be saved over. A missing file,
//! or anything other than a regular file at the path, reads as an empty list.
bool ReadJsonKeepsUnreadable(const fs::path& path, UniValue& out)
{
    std::error_code ec;
    const bool regular{fs::is_regular_file(path, ec)};
    if (ec && ec != std::errc::no_such_file_or_directory) {
        // The path cannot even be inspected; something may be there, as for
        // bounty-store.json (a status error other than "missing" is present).
        out = UniValue(UniValue::VOBJ);
        return true;
    }
    if (!regular) {
        out = UniValue(UniValue::VOBJ);
        return false;
    }
    // ReadJson reads a file it cannot open as an empty list. A regular file
    // that is there but cannot be opened (permissions, EMFILE, EIO) may still
    // hold entries, as in bounty-store.json.
    if (!std::ifstream{path}) {
        out = UniValue(UniValue::VOBJ);
        return true;
    }
    return !ReadJson(path, out);
}

bool WriteJsonAtomic(const fs::path& path, const UniValue& obj, std::string& err)
{
    // Report a directory that cannot be created like any other failed write;
    // a throw would leave UnpinPublisher without its pin in memory only.
    try {
        fs::create_directories(path.parent_path());
    } catch (const fs::filesystem_error& e) {
        err = e.what();
        return false;
    }
    const fs::path tmp = fs::PathFromString(fs::PathToString(path) + ".tmp");
    {
        std::ofstream out(tmp);
        if (!out) {
            err = "write safety";
            return false;
        }
        out << obj.write() << "\n";
        // close() writes the buffered bytes; on a full disk only that fails.
        out.close();
        if (!out) {
            std::error_code ec;
            fs::remove(tmp, ec);
            err = "write safety";
            return false;
        }
    }
    std::error_code ec;
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        err = "rename safety";
        return false;
    }
    return true;
}

bool EndsUnsafe(const std::string& lower)
{
    static const char* ext[] = {
        ".pt", ".pth", ".pkl", ".py", ".so", ".bin", ".exe", ".dll", ".ipynb", ".cu", ".sig",
        ".bat", ".cmd", ".ps1", ".sh", ".dylib", ".wasm", ".class", ".jar", ".com", ".scr",
        ".msi", ".apk", ".dex", ".app", ".dmg", ".pkg", ".rpm", ".elf", ".ko",
    };
    for (const char* e : ext) {
        if (lower.ends_with(e)) return true;
    }
    return false;
}

bool InnerUnsafe(const std::string& lower)
{
    static const char* inner[] = {
        ".exe.", ".dll.", ".so.", ".dylib.", ".bat.", ".cmd.", ".ps1.", ".scr.", ".com.",
        ".msi.", ".apk.", ".jar.", ".wasm.", ".class.", ".elf.",
    };
    for (const char* e : inner) {
        if (lower.find(e) != std::string::npos) return true;
    }
    return false;
}

UniValue AdvisoryToJson(const SafetyRegistry::Advisory& a)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("publisher_id", a.publisher_id);
    o.pushKV("record_id", a.record_id);
    o.pushKV("target_id", a.target_id);
    o.pushKV("target_kind", a.target_kind);
    o.pushKV("severity", a.severity);
    o.pushKV("reason_code", a.reason_code);
    o.pushKV("content_sha384", a.content_sha384);
    o.pushKV("note", a.note);
    o.pushKV("expires_at", a.expires_at);
    o.pushKV("local", a.local);
    return o;
}

} // namespace

bool RelPathLooksUnsafe(const std::string& rel)
{
    const auto lower = ToLower(rel);
    if (lower.empty() || lower.starts_with(".") || lower.find("/.") != std::string::npos) return true;
    if (lower.find('\0') != std::string::npos) return true;
    if (lower.find("..") != std::string::npos || lower.find('\\') != std::string::npos) return true;
    if (EndsUnsafe(lower) || InnerUnsafe(lower)) return true;
    return false;
}

namespace {
//! Make room for one more advisory in a bounded list: drop the expired ones,
//! then, if the list is still full, the oldest one a publisher signed. The
//! operator's own unexpired reports are never dropped to make room. False
//! when only those fill the list.
bool MakeRoomForAdvisory(std::vector<SafetyRegistry::Advisory>& list, size_t cap, int64_t now)
{
    if (now > 0) {
        list.erase(std::remove_if(list.begin(), list.end(), [&](const SafetyRegistry::Advisory& a) {
                       return a.expires_at && a.expires_at < now;
                   }),
                   list.end());
    }
    if (list.size() < cap) return true;
    const auto oldest_signed = std::find_if(list.begin(), list.end(), [](const SafetyRegistry::Advisory& a) {
        return !a.local;
    });
    if (oldest_signed == list.end()) return false;
    list.erase(oldest_signed);
    return true;
}
} // namespace

void SafetyRegistry::RebuildLocked(int64_t now)
{
    m_deny.clear();
    m_quarantine.clear();
    auto apply = [&](const Advisory& a) {
        if (a.expires_at && now > 0 && a.expires_at < now) return;
        m_deny.insert(a.target_id);
        m_quarantine.insert(a.target_id);
        if (Hex96(a.content_sha384) && a.content_sha384 != std::string(96, '0')) {
            m_deny.insert(a.content_sha384);
            m_quarantine.insert(a.content_sha384);
        }
    };
    for (const auto& a : m_advisories) apply(a);
}

void SafetyRegistry::LoadLocked()
{
    m_publishers.clear();
    m_advisories.clear();
    m_warnings.clear();
    m_deny.clear();
    m_quarantine.clear();
    m_publishers_unreadable = false;
    m_advisories_unreadable = false;
    if (m_dir.empty()) return;
    UniValue pubs;
    // A missing file is an empty pin list. A file that is present but cannot be
    // read (truncated by a crash, or not an object) may still hold pinned
    // publishers: keep it, start with an empty list in memory, and refuse to
    // save over it (PersistPublishersLocked) until it is repaired. Starting
    // empty used to let the next save overwrite the file with the empty list.
    m_publishers_unreadable = ReadJsonKeepsUnreadable(m_dir / "safety_publishers.json", pubs);
    if (!m_publishers_unreadable && pubs.isObject() && pubs.exists("publishers") && pubs["publishers"].isArray()) {
        for (const auto& p : pubs["publishers"].getValues()) {
            if (!p.isObject() || !p.exists("id") || !p["id"].isStr()) continue;
            const std::string id = ToLower(p["id"].get_str());
            if (!Hex96(id)) continue;
            std::string label;
            if (p.exists("label") && p["label"].isStr()) label = p["label"].get_str();
            if (m_publishers.size() >= MAX_SAFETY_PUBLISHERS) break;
            m_publishers.emplace(id, label);
        }
    }
    UniValue ads;
    // Same for advisories and warnings: an unreadable file may hold takedowns
    // that still apply, so keep it and refuse to save over it (PersistLocked).
    m_advisories_unreadable = ReadJsonKeepsUnreadable(m_dir / "safety_advisories.json", ads);
    auto load_list = [&](const char* key, std::vector<Advisory>& dest, size_t cap) {
        if (!ads.isObject() || !ads.exists(key) || !ads[key].isArray()) return;
        for (const auto& x : ads[key].getValues()) {
            if (!x.isObject() || dest.size() >= cap) break;
            if (!x.exists("target_id") || !x["target_id"].isStr()) continue;
            Advisory a;
            a.publisher_id = x.exists("publisher_id") && x["publisher_id"].isStr() ? ToLower(x["publisher_id"].get_str()) : "";
            a.record_id = x.exists("record_id") && x["record_id"].isStr() ? x["record_id"].get_str() : "";
            a.target_id = ToLower(x["target_id"].get_str());
            if (!Hex96(a.target_id)) continue;
            a.target_kind = x.exists("target_kind") ? static_cast<uint8_t>(x["target_kind"].getInt<int>()) : SAFETY_TARGET_MODEL;
            a.severity = x.exists("severity") ? static_cast<uint8_t>(x["severity"].getInt<int>()) : SAFETY_MALWARE;
            a.reason_code = x.exists("reason_code") ? static_cast<uint16_t>(x["reason_code"].getInt<int>()) : 0;
            a.content_sha384 = x.exists("content_sha384") && x["content_sha384"].isStr() ? ToLower(x["content_sha384"].get_str()) : std::string(96, '0');
            a.note = x.exists("note") && x["note"].isStr() ? x["note"].get_str() : "";
            a.expires_at = x.exists("expires_at") ? x["expires_at"].getInt<int64_t>() : 0;
            a.local = x.exists("local") && x["local"].isTrue();
            dest.push_back(std::move(a));
        }
    };
    if (!m_advisories_unreadable) {
        load_list("advisories", m_advisories, MAX_SAFETY_ADVISORIES);
        load_list("warnings", m_warnings, MAX_SAFETY_WARNINGS);
    }
    RebuildLocked(0);
}

bool SafetyRegistry::PersistPublishersLocked(std::string& err) const
{
    if (m_dir.empty()) return true;
    if (m_publishers_unreadable) {
        err = "safety_publishers.json cannot be read; repair it before changing safety pins";
        return false;
    }
    UniValue pubs(UniValue::VOBJ);
    UniValue parr(UniValue::VARR);
    for (const auto& [id, label] : m_publishers) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("id", id);
        o.pushKV("label", label);
        parr.push_back(o);
    }
    pubs.pushKV("schema_version", 2);
    pubs.pushKV("automatic_spend_atoms", 0);
    pubs.pushKV("consensus", false);
    pubs.pushKV("publishers", parr);
    return WriteJsonAtomic(m_dir / "safety_publishers.json", pubs, err);
}

bool SafetyRegistry::PersistLocked(std::string& err) const
{
    if (m_dir.empty()) return true;
    if (m_advisories_unreadable) {
        err = "safety_advisories.json cannot be read; repair it before changing safety reports";
        return false;
    }
    if (!PersistPublishersLocked(err)) return false;
    UniValue ads(UniValue::VOBJ);
    UniValue aarr(UniValue::VARR);
    UniValue warr(UniValue::VARR);
    for (const auto& a : m_advisories) aarr.push_back(AdvisoryToJson(a));
    for (const auto& a : m_warnings) warr.push_back(AdvisoryToJson(a));
    ads.pushKV("schema_version", 2);
    ads.pushKV("advisories", aarr);
    ads.pushKV("warnings", warr);
    return WriteJsonAtomic(m_dir / "safety_advisories.json", ads, err);
}

void SafetyRegistry::Bind(const fs::path& helper_dir)
{
    std::lock_guard<std::mutex> lock(m_mu);
    if (m_dir == helper_dir && !m_dir.empty()) return;
    m_dir = helper_dir;
    LoadLocked();
}

void SafetyRegistry::ResetForTests()
{
    std::lock_guard<std::mutex> lock(m_mu);
    m_dir.clear();
    m_publishers.clear();
    m_advisories.clear();
    m_warnings.clear();
    m_deny.clear();
    m_quarantine.clear();
    m_publishers_unreadable = false;
    m_advisories_unreadable = false;
}

bool SafetyRegistry::PinPublisher(const std::string& publisher_id_hex, const std::string& label, std::string& err)
{
    const std::string id = ToLower(publisher_id_hex);
    if (!Hex96(id)) {
        err = "publisher_id";
        return false;
    }
    std::string admission;
    if (!RouteMayServe(id, true, admission)) {
        err = admission.empty() ? std::string("BTX035_ADMISSION_DENIED") : admission;
        return false;
    }
    std::lock_guard<std::mutex> lock(m_mu);
    if (!m_publishers.count(id) && m_publishers.size() >= MAX_SAFETY_PUBLISHERS) {
        err = "too many safety publishers";
        return false;
    }
    const auto saved_publishers = m_publishers;
    m_publishers[id] = CutUtf8(label, 96);
    RebuildLocked(0);
    // Only the publisher list changes, so only its file is written, as
    // UnpinPublisher already does. PersistLocked writes that file first; if
    // the advisories write then failed, the new pin would be on disk while
    // this rollback restored memory.
    if (!PersistPublishersLocked(err)) {
        // The file still has the previous pin list. Keep memory the same, as
        // UnpinPublisher already does when its save fails.
        m_publishers = saved_publishers;
        RebuildLocked(0);
        return false;
    }
    return true;
}

bool SafetyRegistry::UnpinPublisher(const std::string& publisher_id_hex, std::string& err)
{
    const std::string id = ToLower(publisher_id_hex);
    std::lock_guard<std::mutex> lock(m_mu);
    err.clear();
    auto pin = m_publishers.extract(id);
    if (pin.empty()) return false;
    RebuildLocked(0);
    // Only the publisher list changes, so only its file is written. If that
    // fails, the old file still pins the publisher, and so does memory.
    if (!PersistPublishersLocked(err)) {
        m_publishers.insert(std::move(pin));
        return false;
    }
    return true;
}

bool SafetyRegistry::PublisherPinned(const std::string& publisher_id_hex) const
{
    const std::string id = ToLower(publisher_id_hex);
    std::lock_guard<std::mutex> lock(m_mu);
    return m_publishers.count(id) > 0;
}

bool SafetyRegistry::LocalReport(const std::string& target_hex, uint8_t target_kind, uint8_t severity,
                                 const std::string& note, int64_t now, std::string& err)
{
    const std::string tid = ToLower(target_hex);
    if (!Hex96(tid)) {
        err = "target_id";
        return false;
    }
    if (target_kind != SAFETY_TARGET_MODEL && target_kind != SAFETY_TARGET_ARTIFACT &&
        target_kind != SAFETY_TARGET_DIGEST) {
        err = "target_kind";
        return false;
    }
    if (severity < SAFETY_MALWARE || severity > SAFETY_GARBAGE) {
        err = "severity";
        return false;
    }
    Advisory a;
    a.publisher_id = "local-operator";
    a.record_id = tid;
    a.target_id = tid;
    a.target_kind = target_kind;
    a.severity = severity;
    a.note = CutUtf8(note, 192);
    a.expires_at = now > 0 ? now + 30 * DAY_SECONDS : 0;
    a.local = true;
    a.content_sha384 = std::string(96, '0');
    std::lock_guard<std::mutex> lock(m_mu);
    const auto saved_advisories = m_advisories;
    for (auto& ex : m_advisories) {
        if (ex.local && ex.target_id == tid) {
            ex = a;
            RebuildLocked(now);
            if (!PersistLocked(err)) {
                m_advisories = saved_advisories;
                RebuildLocked(now);
                return false;
            }
            return true;
        }
    }
    if (!MakeRoomForAdvisory(m_advisories, MAX_SAFETY_ADVISORIES, now)) {
        err = "advisory cap";
        return false;
    }
    m_advisories.push_back(std::move(a));
    RebuildLocked(now);
    if (!PersistLocked(err)) {
        // MakeRoomForAdvisory may already have dropped expired or signed
        // entries. Restore the list and the deny/quarantine sets from before
        // this report.
        m_advisories = saved_advisories;
        RebuildLocked(now);
        return false;
    }
    return true;
}

bool SafetyRegistry::IngestSigned(const UniValue& body, const std::string& signer_id, const std::string& record_id,
                                  int64_t now, bool& applied, std::string& err)
{
    applied = false;
    if (!body.isObject() || !body.exists("target_id") || !body["target_id"].isStr()) {
        err = "advisory shape";
        return false;
    }
    const std::string sid = ToLower(signer_id);
    if (sid == "local-operator") {
        err = "reserved signer";
        return false;
    }
    Advisory a;
    a.publisher_id = sid;
    a.record_id = record_id;
    a.target_id = ToLower(body["target_id"].get_str());
    if (!Hex96(a.target_id)) {
        err = "target_id";
        return false;
    }
    a.target_kind = body.exists("target_kind") ? static_cast<uint8_t>(body["target_kind"].getInt<int>()) : SAFETY_TARGET_MODEL;
    a.severity = body.exists("severity") ? static_cast<uint8_t>(body["severity"].getInt<int>()) : SAFETY_MALWARE;
    a.reason_code = body.exists("reason_code") ? static_cast<uint16_t>(body["reason_code"].getInt<int>()) : 0;
    a.content_sha384 = body.exists("content_sha384") && body["content_sha384"].isStr()
                           ? ToLower(body["content_sha384"].get_str())
                           : std::string(96, '0');
    a.note = body.exists("note") && body["note"].isStr() ? body["note"].get_str().substr(0, 192) : "";
    a.expires_at = body.exists("expires_at") ? body["expires_at"].getInt<int64_t>() : 0;
    a.local = false;
    std::lock_guard<std::mutex> lock(m_mu);
    const bool pinned = m_publishers.count(sid) > 0;
    auto& dest = pinned ? m_advisories : m_warnings;
    const size_t cap = pinned ? MAX_SAFETY_ADVISORIES : MAX_SAFETY_WARNINGS;
    for (const auto& ex : dest) {
        if (!record_id.empty() && ex.record_id == record_id) {
            applied = pinned;
            return true;
        }
    }
    const auto saved_advisories = m_advisories;
    const auto saved_warnings = m_warnings;
    if (!MakeRoomForAdvisory(dest, cap, now)) {
        err = "advisory cap";
        return false;
    }
    dest.push_back(std::move(a));
    if (pinned) {
        RebuildLocked(now);
        applied = true;
    }
    if (!PersistLocked(err)) {
        m_advisories = saved_advisories;
        m_warnings = saved_warnings;
        if (pinned) RebuildLocked(now);
        applied = false;
        return false;
    }
    return true;
}

bool SafetyRegistry::SubjectBlocked(const std::string& hex_id) const
{
    const std::string id = ToLower(hex_id);
    {
        std::lock_guard<std::mutex> lock(m_mu);
        if (m_deny.count(id) > 0) return true;
    }
    std::string admission;
    return !RouteMayServe(id, true, admission);
}

bool SafetyRegistry::SubjectQuarantined(const std::string& hex_id) const
{
    const std::string id = ToLower(hex_id);
    std::lock_guard<std::mutex> lock(m_mu);
    return m_quarantine.count(id) > 0;
}

UniValue SafetyRegistry::PublishersJson() const
{
    std::lock_guard<std::mutex> lock(m_mu);
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("automatic_spend_atoms", 0);
    o.pushKV("consensus", false);
    UniValue arr(UniValue::VARR);
    for (const auto& [id, label] : m_publishers) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("id", id);
        p.pushKV("label", label);
        arr.push_back(p);
    }
    o.pushKV("publishers", arr);
    o.pushKV("note", "operator-pinned safety publishers; unsigned gossip is stored as warnings only");
    return o;
}

UniValue SafetyRegistry::AdvisoriesJson(int64_t now) const
{
    std::lock_guard<std::mutex> lock(m_mu);
    UniValue arr(UniValue::VARR);
    for (const auto& a : m_advisories) {
        if (a.expires_at && now > 0 && a.expires_at < now) continue;
        arr.push_back(AdvisoryToJson(a));
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("advisories", arr);
    return o;
}

UniValue SafetyRegistry::WarningsJson(int64_t now) const
{
    std::lock_guard<std::mutex> lock(m_mu);
    UniValue arr(UniValue::VARR);
    for (const auto& a : m_warnings) {
        if (a.expires_at && now > 0 && a.expires_at < now) continue;
        arr.push_back(AdvisoryToJson(a));
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("warnings", arr);
    o.pushKV("automatic_deny", false);
    return o;
}

SafetyRegistry& GlobalSafety()
{
    static SafetyRegistry g;
    return g;
}

void EnsureSafetyBound(const fs::path& helper_dir)
{
    GlobalSafety().Bind(helper_dir);
}

} // namespace modelnet
