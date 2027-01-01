// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/search.h>

#include <crypto/common.h>
#include <modelnet/crypto.h>
#include <modelnet/resource_uri.h>
#include <random.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <exception>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <string>
#include <vector>

namespace modelnet {
namespace {

void PutU16(std::vector<unsigned char>& b, uint16_t v)
{
    unsigned char t[2];
    WriteLE16(t, v);
    b.insert(b.end(), t, t + 2);
}
void PutU64(std::vector<unsigned char>& b, uint64_t v)
{
    unsigned char t[8];
    WriteLE64(t, v);
    b.insert(b.end(), t, t + 8);
}
void PutI64(std::vector<unsigned char>& b, int64_t v)
{
    PutU64(b, static_cast<uint64_t>(v));
}
void PutStr(std::vector<unsigned char>& b, const std::string& s)
{
    // AUTH-011: never collapse an oversize suffix into a colliding empty prefix.
    // ValidateSearchRecord rejects strings above SEARCH_SIGNED_STR_MAX before Sign/Verify.
    CHECK_NONFATAL(s.size() <= SEARCH_SIGNED_STR_MAX);
    PutU16(b, static_cast<uint16_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}
void PutStrList(std::vector<unsigned char>& b, const std::vector<std::string>& v)
{
    CHECK_NONFATAL(v.size() <= 65535);
    PutU16(b, static_cast<uint16_t>(v.size()));
    for (const auto& s : v) PutStr(b, s);
}

bool FieldHas(const std::vector<std::string>& v, const std::string& n)
{
    const std::string x = NormalizeSearchText(n);
    for (const auto& e : v) {
        if (NormalizeSearchText(e) == x) return true;
    }
    return false;
}

} // namespace

const char* SearchScopeName(SearchScope s)
{
    switch (s) {
    case SearchScope::LOCAL: return "LOCAL";
    case SearchScope::PEERS: return "PEERS";
    case SearchScope::ALL: return "ALL";
    case SearchScope::NETWORK:
    default: return "NETWORK";
    }
}
const char* SearchSortName(SearchSort s)
{
    switch (s) {
    case SearchSort::AVAILABILITY: return "AVAILABILITY";
    case SearchSort::NEWEST: return "NEWEST";
    case SearchSort::OLDEST: return "OLDEST";
    case SearchSort::SIZE_ASC: return "SIZE_ASC";
    case SearchSort::SIZE_DESC: return "SIZE_DESC";
    case SearchSort::PROVIDERS: return "PROVIDERS";
    case SearchSort::RARITY: return "RARITY";
    case SearchSort::PUBLISHER: return "PUBLISHER";
    case SearchSort::NAME: return "NAME";
    case SearchSort::NEWEST_RELEASES: return "NEWEST_RELEASES";
    case SearchSort::RECENTLY_UNLOCKED: return "RECENTLY_UNLOCKED";
    case SearchSort::NEARLY_FUNDED: return "NEARLY_FUNDED";
    case SearchSort::MOST_FUNDED: return "MOST_FUNDED";
    case SearchSort::MOST_FUNDING_NEEDED: return "MOST_FUNDING_NEEDED";
    case SearchSort::RAREST_AVAILABLE: return "RAREST_AVAILABLE";
    case SearchSort::TRENDING: return "TRENDING";
    case SearchSort::RELEVANCE:
    default: return "RELEVANCE";
    }
}
const char* AvailabilityClassName(AvailabilityClass k)
{
    switch (k) {
    case AvailabilityClass::EXCELLENT: return "EXCELLENT";
    case AvailabilityClass::HIGH: return "HIGH";
    case AvailabilityClass::MEDIUM: return "MEDIUM";
    case AvailabilityClass::FRAGILE: return "FRAGILE";
    case AvailabilityClass::DEGRADED: return "DEGRADED";
    case AvailabilityClass::UNKNOWN:
    default: return "UNKNOWN";
    }
}
bool ParseSearchScope(const std::string& s, SearchScope& out)
{
    const std::string x = ToLower(s);
    if (x == "local") { out = SearchScope::LOCAL; return true; }
    if (x == "peers") { out = SearchScope::PEERS; return true; }
    if (x == "all") { out = SearchScope::ALL; return true; }
    if (x == "network" || x.empty()) { out = SearchScope::NETWORK; return true; }
    return false;
}
bool ParseSearchSort(const std::string& s, SearchSort& out)
{
    const std::string x = ToLower(s);
    if (x == "availability" || x == "available") { out = SearchSort::AVAILABILITY; return true; }
    if (x == "newest") { out = SearchSort::NEWEST; return true; }
    if (x == "oldest") { out = SearchSort::OLDEST; return true; }
    if (x == "size_asc") { out = SearchSort::SIZE_ASC; return true; }
    if (x == "size_desc") { out = SearchSort::SIZE_DESC; return true; }
    if (x == "providers" || x == "popular") { out = SearchSort::PROVIDERS; return true; }
    if (x == "rarity" || x == "rare") { out = SearchSort::RARITY; return true; }
    if (x == "publisher") { out = SearchSort::PUBLISHER; return true; }
    if (x == "name") { out = SearchSort::NAME; return true; }
    if (x == "newest_releases") { out = SearchSort::NEWEST_RELEASES; return true; }
    if (x == "recently_unlocked") { out = SearchSort::RECENTLY_UNLOCKED; return true; }
    if (x == "nearly_funded") { out = SearchSort::NEARLY_FUNDED; return true; }
    if (x == "most_funded") { out = SearchSort::MOST_FUNDED; return true; }
    if (x == "most_funding_needed" || x == "most_needed") { out = SearchSort::MOST_FUNDING_NEEDED; return true; }
    if (x == "rarest_available") { out = SearchSort::RAREST_AVAILABLE; return true; }
    if (x == "trending") { out = SearchSort::TRENDING; return true; }
    if (x == "relevance" || x.empty()) { out = SearchSort::RELEVANCE; return true; }
    return false;
}

std::string NormalizeSearchText(const std::string& in)
{
    std::string o;
    o.reserve(in.size());
    bool sp = false;
    for (unsigned char c : in) {
        if (std::isalnum(c) || static_cast<unsigned char>(c) >= 0x80) {
            o.push_back(static_cast<char>(std::tolower(c)));
            sp = false;
        } else if (!sp) {
            o.push_back(' ');
            sp = true;
        }
    }
    while (!o.empty() && o.front() == ' ') o.erase(o.begin());
    while (!o.empty() && o.back() == ' ') o.pop_back();
    return o;
}

std::vector<std::string> TokenizeSearch(const std::string& in)
{
    std::vector<std::string> t;
    std::string n = NormalizeSearchText(in);
    std::string cur;
    for (char c : n) {
        if (c == ' ') {
            if (!cur.empty() && t.size() < SEARCH_TERMS_MAX) t.push_back(cur);
            cur.clear();
        } else cur.push_back(c);
    }
    if (!cur.empty() && t.size() < SEARCH_TERMS_MAX) t.push_back(cur);
    return t;
}

bool SearchRecordHasAuthoredMetadata(const ModelSearchRecord& r)
{
    if (r.signed_ok) return true;
    if (!r.release_id.empty()) return true;
    if (!r.family.empty() || !r.architecture.empty() || !r.format.empty() ||
        !r.quantization.empty() || !r.short_description.empty() ||
        !r.publisher_display_name.empty()) {
        return true;
    }
    if (!r.tags.empty() || !r.aliases.empty() || !r.languages.empty() || !r.modalities.empty()) {
        return true;
    }
    return r.parameter_count > 0;
}

bool ValidateSearchRecord(const ModelSearchRecord& r, std::string& err)
{
    auto too_long = [&](const std::string& s, size_t max, const char* what) {
        if (s.size() > max) {
            err = what;
            return true;
        }
        return false;
    };
    if (too_long(r.display_name, SEARCH_NAME_MAX, "name too long") ||
        too_long(r.canonical_name, SEARCH_NAME_MAX, "name too long") ||
        too_long(r.family, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.architecture, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.format, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.quantization, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.publisher_display_name, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.btx_uri, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.release_id, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.release_state, SEARCH_SIGNED_STR_MAX, "string too long") ||
        too_long(r.assurance, SEARCH_SIGNED_STR_MAX, "string too long")) {
        return false;
    }
    if (r.aliases.size() > SEARCH_ALIASES_MAX) {
        err = "too many aliases";
        return false;
    }
    for (const auto& a : r.aliases) {
        if (a.size() > SEARCH_ALIAS_MAX) {
            err = "alias too long";
            return false;
        }
    }
    if (r.tags.size() > SEARCH_TAGS_MAX || r.languages.size() > SEARCH_LANGS_MAX ||
        r.modalities.size() > SEARCH_MODALITIES_MAX) {
        err = "tag/lang bound";
        return false;
    }
    for (const auto& t : r.tags) {
        if (too_long(t, SEARCH_SIGNED_STR_MAX, "string too long")) return false;
    }
    for (const auto& t : r.languages) {
        if (too_long(t, SEARCH_SIGNED_STR_MAX, "string too long")) return false;
    }
    for (const auto& t : r.modalities) {
        if (too_long(t, SEARCH_SIGNED_STR_MAX, "string too long")) return false;
    }
    if (r.short_description.size() > SEARCH_DESC_MAX || r.description.size() > SEARCH_DESC_MAX) {
        err = "description too long";
        return false;
    }
    if (r.short_description.find('<') != std::string::npos || r.display_name.find('<') != std::string::npos) {
        err = "html not permitted";
        return false;
    }
    if (!r.btx_uri.empty()) {
        Resource decoded;
        std::string uri_err;
        if (!DecodeResource(r.btx_uri, decoded, uri_err) || decoded.kind != ResourceKind::MODEL ||
            decoded.digest != r.model_id) {
            err = "uri mismatch";
            return false;
        }
    }
    if (SearchRecordToJson(r).write().size() > SEARCH_RECORD_MAX) {
        err = "record too large";
        return false;
    }
    return true;
}

std::vector<unsigned char> SearchRecordPreimageV1(const ModelSearchRecord& r)
{
    std::vector<unsigned char> b;
    b.insert(b.end(), r.model_id.data.begin(), r.model_id.data.end());
    b.insert(b.end(), r.artifact_id.data.begin(), r.artifact_id.data.end());
    PutU64(b, r.metadata_sequence);
    PutStr(b, r.canonical_name);
    PutStr(b, r.display_name);
    PutU16(b, static_cast<uint16_t>(r.aliases.size()));
    for (const auto& a : r.aliases) PutStr(b, a);
    PutStr(b, r.family);
    PutStr(b, r.architecture);
    PutStr(b, r.format);
    PutStr(b, r.quantization);
    PutStr(b, r.short_description);
    PutU64(b, r.size_bytes);
    PutU64(b, static_cast<uint64_t>(r.expires_at));
    b.push_back(r.tombstone ? 1 : 0);
    return b;
}

std::vector<unsigned char> SearchRecordPreimageV2(const ModelSearchRecord& r)
{
    std::vector<unsigned char> b = SearchRecordPreimageV1(r);
    b.insert(b.end(), r.publisher_identity.data.begin(), r.publisher_identity.data.end());
    PutStr(b, r.publisher_display_name);
    PutI64(b, r.parameter_count);
    PutStrList(b, r.languages);
    PutStrList(b, r.modalities);
    PutStrList(b, r.tags);
    PutI64(b, r.file_count);
    PutI64(b, r.published_at);
    PutI64(b, r.updated_at);
    PutStr(b, r.release_id);
    PutStr(b, r.release_state);
    PutI64(b, r.release_target_atoms);
    b.insert(b.end(), r.key_hash.data.begin(), r.key_hash.data.end());
    PutU64(b, r.refund_height);
    PutI64(b, r.campaign_created_at);
    b.insert(b.end(), r.ciphertext_artifact_id.data.begin(), r.ciphertext_artifact_id.data.end());
    PutStr(b, r.assurance);
    PutStr(b, r.btx_uri);
    return b;
}

std::vector<unsigned char> SearchRecordPreimage(const ModelSearchRecord& r)
{
    return r.record_version >= 2 ? SearchRecordPreimageV2(r) : SearchRecordPreimageV1(r);
}

bool PublisherFieldCoveredByV1(const std::string& field)
{
    const std::string x = ToLower(field);
    return x == "model_id" || x == "artifact_id" || x == "metadata_sequence" || x == "canonical_name" ||
           x == "display_name" || x == "aliases" || x == "family" || x == "architecture" || x == "format" ||
           x == "quantization" || x == "short_description" || x == "size_bytes" || x == "expires_at" ||
           x == "tombstone";
}

bool SignSearchRecord(ModelSearchRecord& r, Span<const unsigned char> sk, std::string& err)
{
    if (!ValidateSearchRecord(r, err)) return false;
    if (r.pubkey.size() != MLDSA44_PK) {
        err = "pubkey";
        return false;
    }
    r.record_version = 2;
    r.signer_id = ResearchIdentityId(Span<const unsigned char>{r.pubkey.data(), r.pubkey.size()});
    if (r.publisher_identity.IsNull()) r.publisher_identity = r.signer_id;
    if (r.btx_uri.empty()) EncodeResource(ResourceKind::MODEL, r.model_id, r.btx_uri, err);
    const auto pre = SearchRecordPreimageV2(r);
    const Digest48 h = DomainHash("BTX/ModelSearchRecord/v2", Span<const unsigned char>{pre.data(), pre.size()});
    return SignMlDsa44(sk, Span<const unsigned char>{h.data.data(), h.data.size()}, r.sig, err);
}

bool VerifySearchRecord(const ModelSearchRecord& r, int64_t now_ms, std::string& err)
{
    if (r.expires_at > 0 && r.expires_at <= now_ms) {
        err = "expired";
        return false;
    }
    if (r.pubkey.empty() || r.sig.empty()) {
        err = "unsigned";
        return false;
    }
    if (!ValidateSearchRecord(r, err)) return false;
    const Digest48 sid = ResearchIdentityId(Span<const unsigned char>{r.pubkey.data(), r.pubkey.size()});
    if (sid != r.signer_id) {
        err = "wrong signer";
        return false;
    }
    // Watches, mutes, publisher pages and the feed take publisher_identity as
    // the publisher. SignSearchRecord sets it to the signer; a record that
    // names another publisher, or none, would let any key speak for one. (A
    // v1 signature does not cover the field; Put sets it to the signer.)
    if (r.record_version >= 2 && r.publisher_identity != r.signer_id) {
        err = "publisher identity is not the signer";
        return false;
    }
    const bool v2 = r.record_version >= 2;
    const auto pre = v2 ? SearchRecordPreimageV2(r) : SearchRecordPreimageV1(r);
    const char* domain = v2 ? "BTX/ModelSearchRecord/v2" : "BTX/ModelSearchRecord/v1";
    const Digest48 h = DomainHash(domain, Span<const unsigned char>{pre.data(), pre.size()});
    if (!VerifyMlDsa44(Span<const unsigned char>{r.pubkey.data(), r.pubkey.size()},
                        Span<const unsigned char>{h.data.data(), h.data.size()},
                        Span<const unsigned char>{r.sig.data(), r.sig.size()})) {
        err = "bad signature";
        return false;
    }
    return true;
}

UniValue SearchRecordToJson(const ModelSearchRecord& r)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", r.schema_version);
    o.pushKV("type", "btx-model-search-v1");
    o.pushKV("record_version", r.record_version);
    o.pushKV("signing_domain", r.record_version >= 2 ? "BTX/ModelSearchRecord/v2" : "BTX/ModelSearchRecord/v1");
    o.pushKV("model_id", r.model_id.Hex());
    o.pushKV("artifact_id", r.artifact_id.Hex());
    o.pushKV("uri", r.btx_uri);
    o.pushKV("canonical_name", r.canonical_name);
    o.pushKV("display_name", r.display_name);
    UniValue al(UniValue::VARR);
    for (const auto& a : r.aliases) al.push_back(a);
    o.pushKV("aliases", al);
    o.pushKV("publisher_identity", r.publisher_identity.Hex());
    o.pushKV("publisher_display_name", r.publisher_display_name);
    o.pushKV("family", r.family);
    o.pushKV("architecture", r.architecture);
    o.pushKV("parameter_count", r.parameter_count);
    o.pushKV("format", r.format);
    o.pushKV("quantization", r.quantization);
    UniValue langs(UniValue::VARR);
    for (const auto& x : r.languages) langs.push_back(x);
    o.pushKV("languages", langs);
    UniValue mods(UniValue::VARR);
    for (const auto& x : r.modalities) mods.push_back(x);
    o.pushKV("modalities", mods);
    UniValue tags(UniValue::VARR);
    for (const auto& x : r.tags) tags.push_back(x);
    o.pushKV("tags", tags);
    o.pushKV("short_description", r.short_description);
    o.pushKV("size_bytes", r.size_bytes);
    o.pushKV("file_count", r.file_count);
    o.pushKV("published_at", r.published_at);
    o.pushKV("updated_at", r.updated_at);
    o.pushKV("release_id", r.release_id);
    o.pushKV("release_state", r.release_state);
    o.pushKV("release_target_atoms", r.release_target_atoms);
    o.pushKV("key_hash", r.key_hash.IsNull() ? "" : r.key_hash.Hex());
    o.pushKV("refund_height", static_cast<int64_t>(r.refund_height));
    o.pushKV("campaign_created_at", r.campaign_created_at);
    o.pushKV("ciphertext_artifact_id", r.ciphertext_artifact_id.Hex());
    o.pushKV("assurance", r.assurance.empty() ? "KEY_RELEASE_ONLY" : r.assurance);
    o.pushKV("metadata_sequence", static_cast<int64_t>(r.metadata_sequence));
    o.pushKV("expires_at", r.expires_at);
    o.pushKV("signer_id", r.signer_id.Hex());
    o.pushKV("pubkey", HexStr(r.pubkey));
    o.pushKV("signature", HexStr(r.sig));
    o.pushKV("signed_metadata", r.signed_ok);
    o.pushKV("tombstone", r.tombstone);
    o.pushKV("object_kind", r.object_kind.empty() ? "MODEL" : r.object_kind);
    if (!r.bounty_id.empty()) o.pushKV("bounty_id", r.bounty_id);
    if (!r.description.empty()) o.pushKV("description", r.description);
    if (!r.network_id.empty()) o.pushKV("network_id", r.network_id);
    return o;
}

namespace {

void LogSkippedJson(const std::string& why)
{
    std::cerr << "btx-modeld: skipped malformed json object (" << why << ")\n";
}

bool FailJson(std::string& err, const std::string& why)
{
    err = why;
    LogSkippedJson(why);
    return false;
}

bool ReadStr(const UniValue& o, const char* k, std::string& dst, std::string& err)
{
    if (!o.exists(k)) return true;
    if (!o[k].isStr()) return FailJson(err, std::string(k) + " type");
    dst = o[k].get_str();
    return true;
}

template <typename Int>
bool ReadInt(const UniValue& o, const char* k, Int& dst, std::string& err)
{
    if (!o.exists(k)) return true;
    if (!o[k].isNum()) return FailJson(err, std::string(k) + " type");
    try {
        dst = o[k].getInt<Int>();
    } catch (const std::exception&) {
        return FailJson(err, std::string(k) + " range");
    }
    return true;
}

bool ReadStrList(const UniValue& o, const char* k, std::vector<std::string>& dst, std::string& err)
{
    if (!o.exists(k)) return true;
    if (!o[k].isArray()) return FailJson(err, std::string(k) + " type");
    for (const auto& a : o[k].getValues()) {
        if (a.isStr()) dst.push_back(a.get_str());
    }
    return true;
}

bool ReadDigestField(const UniValue& o, const char* k, Digest48& dst, std::string& err, bool required)
{
    if (!o.exists(k)) {
        if (required) {
            err = k;
            return false;
        }
        return true;
    }
    if (!o[k].isStr()) return FailJson(err, std::string(k) + " type");
    if (o[k].get_str().empty()) return !required;
    return Digest48::FromHex(o[k].get_str(), dst, err);
}

} // namespace

bool SearchRecordFromJson(const UniValue& o, ModelSearchRecord& r, std::string& err)
{
    r = {};
    if (!o.isObject()) {
        err = "object";
        return false;
    }
    ModelSearchRecord parsed;
    try {
        if (o.exists("type")) {
            if (!o["type"].isStr()) return FailJson(err, "type type");
            const std::string ty = o["type"].get_str();
            if (ty != "btx-model-search-v1" && ty != "btx-model-search-v2") {
                err = "unknown record type";
                return false;
            }
        }
        if (!ReadInt(o, "record_version", parsed.record_version, err)) return false;
        if (!ReadDigestField(o, "model_id", parsed.model_id, err, false)) return false;
        if (!ReadDigestField(o, "artifact_id", parsed.artifact_id, err, false)) return false;
        if (!ReadStr(o, "uri", parsed.btx_uri, err) ||
            !ReadStr(o, "canonical_name", parsed.canonical_name, err) ||
            !ReadStr(o, "display_name", parsed.display_name, err) ||
            !ReadStr(o, "publisher_display_name", parsed.publisher_display_name, err) ||
            !ReadStr(o, "family", parsed.family, err) ||
            !ReadStr(o, "architecture", parsed.architecture, err) ||
            !ReadStr(o, "format", parsed.format, err) ||
            !ReadStr(o, "quantization", parsed.quantization, err) ||
            !ReadStr(o, "short_description", parsed.short_description, err) ||
            !ReadStr(o, "release_id", parsed.release_id, err) ||
            !ReadStr(o, "release_state", parsed.release_state, err) ||
            !ReadStr(o, "assurance", parsed.assurance, err)) {
            return false;
        }
        if (!ReadDigestField(o, "publisher_identity", parsed.publisher_identity, err, false)) return false;
        if (!ReadDigestField(o, "signer_id", parsed.signer_id, err, false)) return false;
        if (!ReadStrList(o, "aliases", parsed.aliases, err) ||
            !ReadStrList(o, "languages", parsed.languages, err) ||
            !ReadStrList(o, "modalities", parsed.modalities, err) ||
            !ReadStrList(o, "tags", parsed.tags, err)) {
            return false;
        }
        int64_t size_bytes = 0;
        int64_t metadata_sequence = 1;
        int64_t refund_height = 0;
        if (!ReadInt(o, "size_bytes", size_bytes, err) ||
            !ReadInt(o, "file_count", parsed.file_count, err) ||
            !ReadInt(o, "parameter_count", parsed.parameter_count, err) ||
            !ReadInt(o, "published_at", parsed.published_at, err) ||
            !ReadInt(o, "updated_at", parsed.updated_at, err) ||
            !ReadInt(o, "metadata_sequence", metadata_sequence, err) ||
            !ReadInt(o, "expires_at", parsed.expires_at, err) ||
            !ReadInt(o, "release_target_atoms", parsed.release_target_atoms, err) ||
            !ReadInt(o, "refund_height", refund_height, err) ||
            !ReadInt(o, "campaign_created_at", parsed.campaign_created_at, err)) {
            return false;
        }
        if (size_bytes < 0 || metadata_sequence < 0 || refund_height < 0 ||
            refund_height > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
            return FailJson(err, "numeric range");
        }
        if (o.exists("size_bytes")) parsed.size_bytes = static_cast<uint64_t>(size_bytes);
        if (o.exists("metadata_sequence")) parsed.metadata_sequence = static_cast<uint64_t>(metadata_sequence);
        if (o.exists("refund_height")) parsed.refund_height = static_cast<uint32_t>(refund_height);
        if (o.exists("key_hash")) {
            if (!o["key_hash"].isStr()) return FailJson(err, "key_hash type");
            if (!o["key_hash"].get_str().empty() &&
                !Hash32::FromHex(o["key_hash"].get_str(), parsed.key_hash, err)) {
                return false;
            }
        }
        if (!ReadDigestField(o, "ciphertext_artifact_id", parsed.ciphertext_artifact_id, err, false)) return false;
        if (o.exists("tombstone")) {
            if (!o["tombstone"].isBool()) return FailJson(err, "tombstone type");
            parsed.tombstone = o["tombstone"].get_bool();
        }
        if (o.exists("pubkey")) {
            if (!o["pubkey"].isStr()) return FailJson(err, "pubkey type");
            parsed.pubkey = ParseHex(o["pubkey"].get_str());
        }
        if (o.exists("signature")) {
            if (!o["signature"].isStr()) return FailJson(err, "signature type");
            parsed.sig = ParseHex(o["signature"].get_str());
        }
        parsed.signed_ok = false;
        if (!ReadStr(o, "object_kind", parsed.object_kind, err) ||
            !ReadStr(o, "bounty_id", parsed.bounty_id, err) ||
            !ReadStr(o, "description", parsed.description, err) ||
            !ReadStr(o, "network_id", parsed.network_id, err)) {
            return false;
        }
        if (parsed.object_kind.empty()) parsed.object_kind = "MODEL";
    } catch (const std::exception& ex) {
        return FailJson(err, ex.what());
    } catch (...) {
        return FailJson(err, "malformed json object");
    }
    r = std::move(parsed);
    return ValidateSearchRecord(r, err);
}

bool ParseSearchQuery(const UniValue& o, SearchQuery& q, std::string& err)
{
    q = {};
    try {
        if (o.isStr()) {
            q.text = o.get_str();
            return true;
        }
        if (!o.isObject()) {
            err = "query object";
            return false;
        }
        auto bad = [&](const std::string& why) {
            q = {};
            return FailJson(err, why);
        };
        auto take_str = [&](const UniValue& src, const char* k, std::string& dst) -> bool {
            if (!src.exists(k)) return true;
            if (!src[k].isStr()) return bad(std::string(k) + " type");
            dst = src[k].get_str();
            return true;
        };
        auto take_i64 = [&](const UniValue& src, const char* k, int64_t& dst) -> bool {
            if (!src.exists(k)) return true;
            if (!src[k].isNum()) return bad(std::string(k) + " type");
            try {
                dst = src[k].getInt<int64_t>();
            } catch (const std::exception&) {
                return bad(std::string(k) + " range");
            }
            return true;
        };
        auto take_int = [&](const UniValue& src, const char* k, int& dst) -> bool {
            if (!src.exists(k)) return true;
            if (!src[k].isNum()) return bad(std::string(k) + " type");
            try {
                dst = src[k].getInt<int>();
            } catch (const std::exception&) {
                return bad(std::string(k) + " range");
            }
            return true;
        };
        auto take_bool = [&](const UniValue& src, const char* k, bool& dst) -> bool {
            if (!src.exists(k)) return true;
            if (!src[k].isBool()) return bad(std::string(k) + " type");
            dst = src[k].get_bool();
            return true;
        };
        if (o.exists("text")) {
            if (!take_str(o, "text", q.text)) return false;
        } else if (o.exists("query")) {
            if (!take_str(o, "query", q.text)) return false;
        }
        if (o.exists("format") && !o.exists("filters")) {
            if (!take_str(o, "format", q.filters.format)) return false;
        }
        if (o.write().size() > SEARCH_QUERY_BYTES_MAX) {
            err = "query too large";
            q = {};
            return false;
        }
        if (!take_int(o, "limit", q.limit)) return false;
        if (q.limit <= 0) q.limit = 50;
        if (q.limit > static_cast<int>(SEARCH_PAGE_MAX)) q.limit = SEARCH_PAGE_MAX;
        if (!take_int(o, "offset", q.offset)) return false;
        if (!take_str(o, "cursor", q.cursor)) return false;
        if (o.exists("scope")) {
            if (!o["scope"].isStr()) return bad("scope type");
            if (!ParseSearchScope(o["scope"].get_str(), q.scope)) {
                err = "bad scope";
                return false;
            }
        }
        if (o.exists("sort")) {
            if (!o["sort"].isStr()) return bad("sort type");
            if (!ParseSearchSort(o["sort"].get_str(), q.sort)) {
                err = "bad sort";
                return false;
            }
        }
        UniValue filters_obj(UniValue::VOBJ);
        if (o.exists("filters") && o["filters"].isObject()) {
            filters_obj = o["filters"];
        } else if (o.exists("filter") && o["filter"].isObject()) {
            filters_obj = o["filter"];
        }
        if (filters_obj.isObject() && !filters_obj.getKeys().empty()) {
            const UniValue& f = filters_obj;
            if (!take_str(f, "publisher_id", q.filters.publisher_id) ||
                !take_str(f, "publisher_name", q.filters.publisher_name) ||
                !take_str(f, "family", q.filters.family) ||
                !take_str(f, "architecture", q.filters.architecture) ||
                !take_str(f, "format", q.filters.format) ||
                !take_str(f, "quantization", q.filters.quantization) ||
                !take_str(f, "object_kind", q.filters.object_kind)) {
                return false;
            }
            if (f.exists("license") && f["license"].isStr()) q.filters.license = f["license"].get_str();
            if (!take_i64(f, "min_size_bytes", q.filters.min_size_bytes) ||
                !take_i64(f, "max_size_bytes", q.filters.max_size_bytes) ||
                !take_i64(f, "min_parameters", q.filters.min_parameters) ||
                !take_i64(f, "max_parameters", q.filters.max_parameters) ||
                !take_bool(f, "public_only", q.filters.public_only) ||
                !take_int(f, "min_provider_count", q.filters.min_provider_count) ||
                !take_bool(f, "pinned", q.filters.pinned) ||
                !take_bool(f, "seeded", q.filters.seeded) ||
                !take_bool(f, "locally_available", q.filters.locally_available) ||
                !take_bool(f, "locally_verified", q.filters.locally_verified) ||
                !take_bool(f, "funding_only", q.filters.funding_only) ||
                !take_bool(f, "released_only", q.filters.released_only) ||
                !take_bool(f, "unreleased_only", q.filters.unreleased_only) ||
                !take_bool(f, "fundable_only", q.filters.fundable_only) ||
                !take_bool(f, "refund_available", q.filters.refund_available) ||
                !take_bool(f, "ciphertext_available", q.filters.ciphertext_available) ||
                !take_i64(f, "min_funded_percent", q.filters.min_funded_percent) ||
                !take_i64(f, "max_funded_percent", q.filters.max_funded_percent) ||
                !take_i64(f, "max_remaining_atoms", q.filters.max_remaining_atoms) ||
                !take_i64(f, "release_created_after", q.filters.release_created_after) ||
                !take_i64(f, "release_created_before", q.filters.release_created_before) ||
                !take_i64(f, "unlocked_after", q.filters.unlocked_after) ||
                !take_int(f, "min_ciphertext_provider_count", q.filters.min_ciphertext_provider_count)) {
                return false;
            }
            auto take_list = [&](const char* k, std::vector<std::string>& dst) -> bool {
                if (!f.exists(k)) return true;
                if (!f[k].isArray()) return bad(std::string(k) + " type");
                for (const auto& x : f[k].getValues()) {
                    if (x.isStr()) dst.push_back(x.get_str());
                }
                return true;
            };
            if (!take_list("lifecycle_state", q.filters.lifecycle_state)) return false;
            if (f.exists("state")) {
                if (!f["state"].isStr()) return bad("state type");
                q.filters.lifecycle_state.push_back(f["state"].get_str());
            }
            if (!take_list("modalities", q.filters.modalities) ||
                !take_list("language", q.filters.language) ||
                !take_list("tags", q.filters.tags)) {
                return false;
            }
        }
        return true;
    } catch (const std::exception& ex) {
        q = {};
        return FailJson(err, ex.what());
    } catch (...) {
        q = {};
        return FailJson(err, "malformed query");
    }
}

UniValue AppliedFiltersJson(const SearchFilters& f)
{
    UniValue a(UniValue::VARR);
    auto add = [&](const std::string& n) { a.push_back(n); };
    if (!f.publisher_id.empty()) add("publisher_id");
    if (!f.publisher_name.empty()) add("publisher_name");
    if (!f.family.empty()) add("family");
    if (!f.architecture.empty()) add("architecture");
    if (!f.format.empty()) add("format");
    if (!f.quantization.empty()) add("quantization");
    if (f.min_size_bytes >= 0) add("min_size_bytes");
    if (f.max_size_bytes >= 0) add("max_size_bytes");
    if (f.min_parameters >= 0) add("min_parameters");
    if (f.max_parameters >= 0) add("max_parameters");
    if (!f.license.empty()) add("license");
    if (f.locally_verified) add("locally_verified");
    return a;
}

namespace {
struct PieceSourceCounts {
    int min_sources{0};
    uint32_t with_0{0};
    uint32_t with_1{0};
    uint32_t with_2{0};
};

// Pieces of the model by how many providers cover them. A provider counts once
// for a piece, however many of its ranges cover it. The ranges come from peer
// records and may span far past the model, so each one is cut to the model's
// pieces and the work follows the number of ranges, not their span.
PieceSourceCounts CountPieceSources(uint32_t pieces_total, const std::vector<std::vector<PieceRange>>& providers)
{
    std::vector<std::pair<uint32_t, int>> edges;
    std::vector<std::pair<uint32_t, uint32_t>> spans;
    for (const auto& ranges : providers) {
        spans.clear();
        for (const auto& r : ranges) {
            // As RangeCovers: an empty or wrapping range covers nothing.
            if (r.count == 0 || r.first >= pieces_total ||
                r.first > std::numeric_limits<uint32_t>::max() - r.count) {
                continue;
            }
            spans.emplace_back(r.first, std::min(r.first + r.count, pieces_total));
        }
        std::sort(spans.begin(), spans.end());
        for (size_t i = 0; i < spans.size();) {
            const uint32_t begin = spans[i].first;
            uint32_t end = spans[i].second;
            for (++i; i < spans.size() && spans[i].first <= end; ++i) end = std::max(end, spans[i].second);
            edges.emplace_back(begin, 1);
            edges.emplace_back(end, -1);
        }
    }
    edges.emplace_back(pieces_total, 0);
    std::sort(edges.begin(), edges.end());
    PieceSourceCounts out;
    out.min_sources = std::numeric_limits<int>::max();
    uint32_t at = 0;
    int sources = 0;
    for (const auto& [index, step] : edges) {
        if (index > at) {
            const uint32_t pieces = index - at;
            if (sources == 0) out.with_0 += pieces;
            else if (sources == 1) out.with_1 += pieces;
            else if (sources == 2) out.with_2 += pieces;
            out.min_sources = std::min(out.min_sources, sources);
            at = index;
        }
        sources += step;
    }
    if (pieces_total == 0) out.min_sources = 0;
    return out;
}
} // namespace

bool UnionCoversAll(uint32_t pieces_total, const std::vector<std::vector<PieceRange>>& providers)
{
    if (pieces_total == 0) return true;
    return CountPieceSources(pieces_total, providers).with_0 == 0;
}

SwarmHealth ComputeSwarmHealth(uint32_t pieces_total, uint32_t pieces_local,
                               const std::vector<ProviderObservation>& obs)
{
    SwarmHealth h;
    h.pieces_total = pieces_total;
    h.pieces_local = pieces_local;
    std::set<std::string> ids;
    std::vector<std::vector<PieceRange>> ranges;
    for (const auto& o : obs) {
        const std::string k = o.provider_id.empty() ? o.endpoint : o.provider_id;
        if (!ids.insert(k).second) continue;
        h.providers_observed += 1;
        if (o.complete) ++h.providers_complete;
        else ++h.providers_partial;
        if (o.direct) ++h.reachable_direct;
        if (o.relayed) ++h.reachable_relay;
        ranges.push_back(o.ranges);
    }
    if (pieces_total > 0) {
        const PieceSourceCounts counts = CountPieceSources(pieces_total, ranges);
        h.reconstructable_known = true;
        h.reconstructable = counts.with_0 == 0;
        const auto as_int = [](uint32_t n) { return static_cast<int>(std::min<uint32_t>(n, std::numeric_limits<int>::max())); };
        h.min_piece_sources = counts.min_sources;
        h.pieces_with_0_sources = as_int(counts.with_0);
        h.pieces_with_1_source = as_int(counts.with_1);
        h.pieces_with_2_sources = as_int(counts.with_2);
        h.missing_piece_count = counts.with_0;
        h.fragile = counts.with_1 > 0;
        if (obs.empty()) h.klass = AvailabilityClass::UNKNOWN;
        else if (!h.reconstructable) h.klass = AvailabilityClass::DEGRADED;
        else if (h.fragile) h.klass = AvailabilityClass::FRAGILE;
        else if (h.providers_complete >= 3 && h.min_piece_sources >= 3) h.klass = AvailabilityClass::EXCELLENT;
        else if (h.providers_complete >= 1) h.klass = AvailabilityClass::HIGH;
        else h.klass = AvailabilityClass::MEDIUM;
    } else if (h.providers_observed == 0) {
        h.klass = AvailabilityClass::UNKNOWN;
        h.reconstructable = false;
        h.reconstructable_known = false;
    } else {
        // Piece count is not on the search record. A provider observation is
        // still evidence: HIGH, and reconstructable only when one is complete.
        h.klass = AvailabilityClass::HIGH;
        h.reconstructable = h.providers_complete > 0;
        h.reconstructable_known = true;
    }
    return h;
}

int DiversityAwareProviderScore(const std::vector<ProviderObservation>& obs)
{
    std::set<std::string> ids, ngs, eps;
    for (const auto& o : obs) {
        ids.insert(o.provider_id.empty() ? o.endpoint : o.provider_id);
        if (!o.netgroup.empty()) ngs.insert(o.netgroup);
        if (!o.endpoint.empty()) eps.insert(o.endpoint);
    }
    const int raw = static_cast<int>(ids.size());
    const int div = std::max(1, static_cast<int>(ngs.empty() ? eps.size() : ngs.size()));
    return std::min(raw, div * 4);
}

int RelevanceScore(const ModelSearchRecord& r, const std::vector<std::string>& terms)
{
    if (terms.empty()) return 1;
    int s = 0;
    const std::string cn = NormalizeSearchText(r.canonical_name);
    const std::string dn = NormalizeSearchText(r.display_name);
    const std::string joined = NormalizeSearchText(r.canonical_name + " " + r.display_name);
    const std::string q = [&] {
        std::string o;
        for (size_t i = 0; i < terms.size(); ++i) {
            if (i) o += " ";
            o += terms[i];
        }
        return o;
    }();
    if (cn == q || dn == q) s += 1000;
    for (const auto& a : r.aliases) {
        if (NormalizeSearchText(a) == q) s += 800;
    }
    for (const auto& t : terms) {
        if (cn.find(t) != std::string::npos || dn.find(t) != std::string::npos) s += 200;
        if (NormalizeSearchText(r.family).find(t) != std::string::npos) s += 120;
        if (NormalizeSearchText(r.architecture).find(t) != std::string::npos) s += 80;
        for (const auto& tag : r.tags) {
            if (NormalizeSearchText(tag).find(t) != std::string::npos) s += 60;
        }
        if (NormalizeSearchText(r.short_description).find(t) != std::string::npos) s += 20;
        if (NormalizeSearchText(r.description).find(t) != std::string::npos) s += 20;
        if (NormalizeSearchText(r.publisher_display_name).find(t) != std::string::npos) s += 90;
        for (const auto& lang : r.languages) {
            if (NormalizeSearchText(lang).find(t) != std::string::npos) s += 40;
        }
        for (const auto& m : r.modalities) {
            if (NormalizeSearchText(m).find(t) != std::string::npos) s += 50;
        }
        (void)joined;
    }
    if (s == 0) return 0;
    if (r.signed_ok) s += 50;
    return s;
}

UniValue AvailabilityJson(const SwarmHealth& h)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("providers_total", h.providers_observed);
    o.pushKV("providers_complete", h.providers_complete);
    o.pushKV("providers_partial", h.providers_partial);
    o.pushKV("min_piece_sources", h.min_piece_sources);
    o.pushKV("pieces_with_0_sources", h.pieces_with_0_sources);
    o.pushKV("pieces_with_1_source", h.pieces_with_1_source);
    o.pushKV("pieces_with_2_sources", h.pieces_with_2_sources);
    o.pushKV("reconstructable", h.reconstructable);
    o.pushKV("reconstructable_known", h.reconstructable_known);
    o.pushKV("missing_piece_count", static_cast<int>(h.missing_piece_count));
    o.pushKV("fragile", h.fragile);
    o.pushKV("class", AvailabilityClassName(h.klass));
    o.pushKV("observed_provider_count", h.providers_observed);
    o.pushKV("global_complete", false);
    return o;
}

UniValue PeerCountJson(const SwarmHealth& h)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("total", h.providers_observed);
    o.pushKV("complete", h.providers_complete);
    o.pushKV("partial", h.providers_partial);
    o.pushKV("reachable_direct", h.reachable_direct);
    o.pushKV("reachable_relay", h.reachable_relay);
    o.pushKV("observed_provider_count", h.providers_observed);
    o.pushKV("note", "this node's current network view; not a global census");
    return o;
}

UniValue SearchResultCard(const SearchHit& h)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("model_id", h.rec.model_id.Hex());
    o.pushKV("artifact_id", h.rec.artifact_id.Hex());
    o.pushKV("uri", h.rec.btx_uri);
    o.pushKV("name", h.rec.display_name.empty() ? h.rec.canonical_name : h.rec.display_name);
    UniValue al(UniValue::VARR);
    for (const auto& a : h.rec.aliases) al.push_back(a);
    o.pushKV("aliases", al);
    UniValue pub(UniValue::VOBJ);
    // A null identity is absent. Do not render it as 96 zero hex.
    if (!h.rec.publisher_identity.IsNull()) pub.pushKV("id", h.rec.publisher_identity.Hex());
    if (!h.rec.publisher_display_name.empty()) pub.pushKV("display_name", h.rec.publisher_display_name);
    o.pushKV("publisher", pub);
    o.pushKV("family", h.rec.family);
    o.pushKV("architecture", h.rec.architecture);
    o.pushKV("parameters", h.rec.parameter_count);
    o.pushKV("format", h.rec.format);
    o.pushKV("quantization", h.rec.quantization);
    UniValue langs(UniValue::VARR);
    for (const auto& x : h.rec.languages) langs.push_back(x);
    o.pushKV("languages", langs);
    UniValue tags(UniValue::VARR);
    for (const auto& x : h.rec.tags) tags.push_back(x);
    o.pushKV("tags", tags);
    UniValue mods(UniValue::VARR);
    for (const auto& x : h.rec.modalities) mods.push_back(x);
    o.pushKV("modalities", mods);
    o.pushKV("description", h.rec.short_description);
    o.pushKV("size_bytes", h.rec.size_bytes);
    o.pushKV("file_count", h.rec.file_count);
    o.pushKV("published_at", h.rec.published_at);
    o.pushKV("availability", AvailabilityJson(h.health));
    UniValue loc(UniValue::VOBJ);
    loc.pushKV("known", h.local.known);
    loc.pushKV("downloaded", h.local.downloaded);
    loc.pushKV("partial", h.local.partial);
    loc.pushKV("seeded", h.local.seeded);
    loc.pushKV("pinned", h.local.pinned);
    loc.pushKV("qualification", h.local.qualification);
    o.pushKV("local", loc);
    UniValue rel(UniValue::VOBJ);
    rel.pushKV("id", h.rec.release_id);
    rel.pushKV("state", h.rec.release_state.empty() ? "PUBLIC" : h.rec.release_state);
    o.pushKV("release", rel);
    UniValue se(UniValue::VOBJ);
    se.pushKV("score", h.score);
    o.pushKV("sources", h.sources);
    se.pushKV("metadata_verified", h.rec.signed_ok);
    UniValue prov(UniValue::VARR);
    for (const auto& p : h.provenance) prov.push_back(p);
    se.pushKV("provenance", prov);
    o.pushKV("search", se);
    UniValue share(UniValue::VOBJ);
    share.pushKV("uri", h.rec.btx_uri);
    std::string copy = h.rec.btx_uri;
    if (!h.rec.family.empty()) copy += " family=" + h.rec.family;
    if (!h.rec.format.empty()) copy += " format=" + h.rec.format;
    if (!h.rec.quantization.empty()) copy += " quant=" + h.rec.quantization;
    share.pushKV("copy_text", copy);
    share.pushKV("family", h.rec.family);
    share.pushKV("format", h.rec.format);
    share.pushKV("quantization", h.rec.quantization);
    share.pushKV("signed", h.rec.signed_ok);
    o.pushKV("share", share);
    UniValue actions(UniValue::VARR);
    actions.push_back("getmodelsharecard");
    actions.push_back("getmodel FREE_ONLY");
    actions.push_back("showmodel");
    actions.push_back("automatic_spend_atoms stays 0");
    o.pushKV("next_actions", actions);
    return o;
}

UniValue DirectoryEntryJson(const SearchHit& h)
{
    UniValue o = SearchResultCard(h);
    o.pushKV("metadata", SearchRecordToJson(h.rec));
    o.pushKV("swarm", AvailabilityJson(h.health));
    return o;
}

namespace {

std::string PublisherQuotaKey(const ModelSearchRecord& r, const std::string& transport_endpoint)
{
    // Charge the key that signed the record (Put() has verified it by now).
    // publisher_identity is a field the record states about itself and is not
    // bound to the signer, so it is not a sound quota key. Every path that
    // takes records from a peer verifies them first, so an unsigned record
    // here is local and keeps the old key.
    if (!r.sig.empty() && !r.signer_id.IsNull()) return std::string("signer:") + r.signer_id.Hex();
    if (!r.publisher_identity.IsNull()) return std::string("pub:") + r.publisher_identity.Hex();
    if (!transport_endpoint.empty()) return std::string("ep:") + transport_endpoint;
    return "anonymous";
}

constexpr int kPublisherQuota = 64;

} // namespace

bool SearchIndex::Put(const ModelSearchRecord& r, int64_t now_ms, std::string& err, const std::string& transport_endpoint, bool hosted)
{
    const bool has_sig = !r.sig.empty();
    bool verified = false;
    if (has_sig || r.tombstone) {
        if (!VerifySearchRecord(r, now_ms, err)) {
            if (r.tombstone) {
                err = err.empty() ? "unsigned tombstone" : err;
            }
            return false;
        }
        verified = true;
    } else {
        if (!ValidateSearchRecord(r, err)) return false;
        if (r.expires_at != 0 && r.expires_at <= now_ms) {
            err = "expired";
            return false;
        }
        if (!r.local_catalog && r.expires_at == 0) {
            err = "unsigned expiry";
            return false;
        }
    }
    // A peer record counts against its publisher quota while it is in the
    // index. One that expired is pruned here and gives its place back, or 64
    // records seen since the start block every new one of that key.
    const auto release = [this](const std::string& model_key) {
        const auto c = m_pub_charge.find(model_key);
        if (c == m_pub_charge.end()) return;
        const auto w = m_pub_window.find(c->second);
        if (w != m_pub_window.end() && --w->second <= 0) m_pub_window.erase(w);
        m_pub_charge.erase(c);
    };
    for (auto pit = m_by_model.begin(); pit != m_by_model.end();) {
        const int64_t exp = pit->second.expires_at;
        if (exp > 0 && exp <= now_ms) {
            if (pit->second.signed_ok) {
                NoteSequenceFloor(pit->second.model_id, pit->second.signer_id, pit->second.metadata_sequence,
                                  pit->second.local_catalog);
            }
            release(pit->first);
            pit = m_by_model.erase(pit);
        } else {
            ++pit;
        }
    }
    const std::string key = r.model_id.Hex();
    auto it = m_by_model.find(key);
    // A record of this signer up to this sequence expired and was pruned,
    // also when this node's unsigned catalog stub came back in its place.
    // One with the same sequence is that record or another one under its
    // number; either way not taken.
    const auto floor = verified ? m_seq_floor.find({r.model_id, r.signer_id}) : m_seq_floor.end();
    if (floor != m_seq_floor.end() && r.metadata_sequence <= floor->second.seq) {
        err = "sequence rollback";
        return false;
    }
    if (it != m_by_model.end()) {
        if (it->second.signed_ok) {
            if (!verified) {
                err = "unsigned cannot override signed";
                return false;
            }
            // A model this node hosts may take back a peer signer. An unsigned
            // record still cannot, and a model this node does not host keeps
            // the signer already stored.
            const bool hosted_replacement = hosted && verified && r.local_catalog && !it->second.local_catalog;
            if (r.signer_id != it->second.signer_id && !hosted_replacement) {
                err = "wrong signer";
                return false;
            }
            if (hosted_replacement) {
                const auto charge = m_pub_charge.find(key);
                if (charge != m_pub_charge.end()) {
                    const auto window = m_pub_window.find(charge->second);
                    if (window != m_pub_window.end() && window->second > 0) window->second -= 1;
                    m_pub_charge.erase(charge);
                }
            }
            if (r.metadata_sequence < it->second.metadata_sequence) {
                err = "sequence rollback";
                return false;
            }
            if (r.metadata_sequence == it->second.metadata_sequence) {
                const auto a = SearchRecordToJson(it->second).write();
                ModelSearchRecord tmp = r;
                tmp.signed_ok = it->second.signed_ok;
                if (tmp.record_version < 2) tmp.publisher_identity = tmp.signer_id; // as stored
                if (SearchRecordToJson(tmp).write() != a && !r.tombstone) {
                    err = "same sequence conflict";
                    return false;
                }
            }
        }
    }
    // The cap and the publisher quota below limit what peers can add. Local
    // records come only from this node's own catalog and its own RPCs.
    if (m_by_model.size() >= m_cap && it == m_by_model.end() && !r.local_catalog) {
        err = "index cap";
        return false;
    }
    if (!r.local_catalog && it == m_by_model.end()) {
        const std::string qk = PublisherQuotaKey(r, transport_endpoint);
        if (m_pub_window[qk] >= kPublisherQuota) {
            err = "publisher spam";
            return false;
        }
        m_pub_window[qk] += 1;
        m_pub_charge[key] = qk;
    }
    if (floor != m_seq_floor.end()) {
        // The record in the index holds the sequence from here on.
        if (!floor->second.own) m_seq_floor_order.erase(floor->second.stamp);
        m_seq_floor.erase(floor);
    }
    ModelSearchRecord stored = r;
    stored.signed_ok = verified;
    if (verified && stored.record_version < 2) stored.publisher_identity = stored.signer_id;
    // A newer version of a record this node signed (an alias change, for
    // example) is still its own. A record that only replaces the unsigned
    // catalog stub is not: any key may sign one for the same model.
    if (it != m_by_model.end() && it->second.local_catalog && it->second.signed_ok) stored.local_catalog = true;
    if (r.tombstone) stored.tombstone = true;
    m_by_model[key] = std::move(stored);
    ++m_seq;
    return true;
}

void SearchIndex::NoteSequenceFloor(const Digest48& model_id, const Digest48& signer, uint64_t seq, bool own)
{
    // Nothing is older than sequence 0; SequenceFloor() reads 0 as none.
    if (seq == 0) return;
    const SeqFloorKey k{model_id, signer};
    auto [it, added] = m_seq_floor.try_emplace(k);
    SeqFloor& f = it->second;
    if (!added && seq <= f.seq && (f.own || !own)) return;
    f.seq = std::max(f.seq, seq);
    if (!added && !f.own) m_seq_floor_order.erase(f.stamp);
    f.own = f.own || own;
    if (f.own) return;
    // Peers can make floors with new keys; their number is bounded like the
    // index, the oldest go first. Floors of this node's own records stay.
    f.stamp = m_seq_floor_stamp++;
    m_seq_floor_order.emplace(f.stamp, k);
    while (m_seq_floor_order.size() > m_cap) {
        m_seq_floor.erase(m_seq_floor_order.begin()->second);
        m_seq_floor_order.erase(m_seq_floor_order.begin());
    }
}

uint64_t SearchIndex::SequenceFloor(const Digest48& model_id, const Digest48& signer) const
{
    const auto it = m_seq_floor.find({model_id, signer});
    return it == m_seq_floor.end() ? 0 : it->second.seq;
}

bool SearchIndex::Tombstone(const Digest48& model_id, uint64_t seq, int64_t now_ms, std::string& err)
{
    (void)seq;
    (void)now_ms;
    (void)model_id;
    err = "unsigned tombstone rejected; supply a signed tombstone record via Put";
    return false;
}

const ModelSearchRecord* SearchIndex::Get(const Digest48& model_id) const
{
    auto it = m_by_model.find(model_id.Hex());
    if (it == m_by_model.end()) return nullptr;
    return &it->second;
}

const ModelSearchRecord* SearchIndex::FindByAlias(const std::string& alias, int64_t now_ms, bool* ambiguous) const
{
    if (ambiguous) *ambiguous = false;
    if (alias.empty()) return nullptr;
    const std::string needle = ToLower(alias);
    // Any key may sign a record that names any alias, and the index is ordered
    // by model id, so the first match used to be whichever record sorted first.
    // This node's own records answer first (also one the operator hid), then
    // a peer record search would show (live, not hidden, not muted). Two
    // records of the same kind that name the alias resolve to neither: a peer
    // can make a peer alias ambiguous, but not take it, and an own alias set
    // on a second model must not keep loading the first one.
    const ModelSearchRecord* found[2][2]{}; // [own][exact]
    bool clash[2][2]{};                     // [own][exact]
    for (const auto& kv : m_by_model) {
        const ModelSearchRecord& r = kv.second;
        if (r.tombstone) continue;
        if (now_ms > 0 && r.expires_at > 0 && r.expires_at <= now_ms) continue;
        if (!r.local_catalog &&
            (m_hidden.count(r.model_id.Hex()) || m_muted_publishers.count(r.publisher_identity.Hex()))) {
            continue;
        }
        int exact = -1;
        for (const auto& a : r.aliases) {
            if (a == alias) {
                exact = 1;
                break;
            }
            if (ToLower(a) == needle) exact = 0;
        }
        if (exact < 0) continue;
        const int own = r.local_catalog ? 1 : 0;
        if (!found[own][exact]) {
            found[own][exact] = &r;
        } else {
            clash[own][exact] = true;
        }
    }
    for (const int own : {1, 0}) {
        for (const int exact : {1, 0}) {
            if (!found[own][exact]) continue;
            if (clash[own][exact]) {
                if (ambiguous) *ambiguous = true;
                return nullptr;
            }
            return found[own][exact];
        }
    }
    return nullptr;
}

Digest48 SearchIndex::ResolveAlias(const std::string& alias, int64_t now_ms, bool* ambiguous) const
{
    bool clash{false};
    const ModelSearchRecord* rec = FindByAlias(alias, now_ms, &clash);
    const std::string needle = ToLower(alias);
    // As in FindByAlias: an exact name before one that differs in case only.
    std::set<std::string> named[2]; // [exact]
    for (const auto& [name, id] : m_local_aliases) {
        if (ToLower(name) == needle) named[name == alias ? 1 : 0].insert(id);
    }
    if (!needle.empty()) {
        for (const auto& kv : m_by_model) {
            const ModelSearchRecord& r = kv.second;
            if (!r.local_catalog || r.tombstone || (now_ms > 0 && r.expires_at > 0 && r.expires_at <= now_ms)) continue;
            int exact{-1};
            for (const auto& a : r.aliases) {
                if (ToLower(a) == needle) exact = std::max(exact, a == alias ? 1 : 0);
            }
            if (exact >= 0) named[exact].insert(kv.first);
        }
    }
    for (const int exact : {1, 0}) {
        if (named[exact].empty()) continue;
        if (ambiguous) *ambiguous = named[exact].size() > 1;
        Digest48 id;
        std::string err;
        if (named[exact].size() == 1 && Digest48::FromHex(*named[exact].begin(), id, err)) return id;
        return {};
    }
    if (ambiguous) *ambiguous = clash;
    return rec ? rec->model_id : Digest48{};
}

void SearchIndex::SetLocalAlias(const Digest48& model_id, const std::string& alias, bool on)
{
    if (on) m_local_aliases.emplace(alias, model_id.Hex());
    else m_local_aliases.erase({alias, model_id.Hex()});
}

std::vector<std::string> SearchIndex::LocalAliases(const Digest48& model_id) const
{
    std::vector<std::string> out;
    const std::string key = model_id.Hex();
    for (const auto& [alias, id] : m_local_aliases) {
        if (id == key) out.push_back(alias);
    }
    return out;
}

std::set<Digest48> SearchIndex::LocallyNamed() const
{
    std::set<Digest48> out;
    for (const auto& [alias, hex] : m_local_aliases) {
        Digest48 id;
        std::string err;
        if (Digest48::FromHex(hex, id, err)) out.insert(id);
    }
    return out;
}

std::vector<ModelSearchRecord> SearchIndex::List(int64_t updated_after, const std::string& cursor, int limit) const
{
    std::vector<ModelSearchRecord> out;
    // The record the cursor names may have expired since the last page; the
    // walk continues behind its place.
    for (auto it = m_by_model.upper_bound(cursor); it != m_by_model.end(); ++it) {
        const auto& kv = *it;
        if (kv.second.updated_at < updated_after) continue;
        out.push_back(kv.second);
        if (static_cast<int>(out.size()) >= limit) break;
    }
    return out;
}

std::vector<SearchHit> SearchIndex::Search(const SearchQuery& q, int64_t now_ms) const
{
    const auto terms = TokenizeSearch(q.text);
    std::vector<SearchHit> hits;
    for (const auto& kv : m_by_model) {
        const auto& r = kv.second;
        if (r.tombstone) continue;
        if (r.expires_at > 0 && r.expires_at <= now_ms) continue;
        if (m_hidden.count(r.model_id.Hex())) continue;
        if (m_muted_publishers.count(r.publisher_identity.Hex())) continue;
        if (!q.filters.publisher_id.empty() && r.publisher_identity.Hex() != q.filters.publisher_id) continue;
        if (!q.filters.publisher_name.empty() &&
            NormalizeSearchText(r.publisher_display_name).find(NormalizeSearchText(q.filters.publisher_name)) ==
                std::string::npos) {
            continue;
        }
        if (!q.filters.family.empty() && NormalizeSearchText(r.family) != NormalizeSearchText(q.filters.family)) continue;
        if (!q.filters.architecture.empty() &&
            NormalizeSearchText(r.architecture) != NormalizeSearchText(q.filters.architecture)) continue;
        if (!q.filters.format.empty() && NormalizeSearchText(r.format) != NormalizeSearchText(q.filters.format)) continue;
        if (!q.filters.quantization.empty() &&
            NormalizeSearchText(r.quantization) != NormalizeSearchText(q.filters.quantization)) continue;
        if (q.filters.min_size_bytes >= 0 && static_cast<int64_t>(r.size_bytes) < q.filters.min_size_bytes) continue;
        if (q.filters.max_size_bytes >= 0 && static_cast<int64_t>(r.size_bytes) > q.filters.max_size_bytes) continue;
        if (q.filters.min_parameters >= 0 && r.parameter_count < q.filters.min_parameters) continue;
        if (q.filters.max_parameters >= 0 && (r.parameter_count <= 0 || r.parameter_count > q.filters.max_parameters)) continue;
        if (q.filters.locally_verified && !r.signed_ok) continue;
        if (!q.filters.license.empty()) {
            const std::string tagged = std::string("license:") + q.filters.license;
            if (!FieldHas(r.tags, q.filters.license) && !FieldHas(r.tags, tagged)) continue;
        }
        if (!q.filters.language.empty()) {
            bool ok = false;
            for (const auto& l : q.filters.language) {
                if (FieldHas(r.languages, l)) ok = true;
            }
            if (!ok) continue;
        }
        if (!q.filters.tags.empty()) {
            bool ok = false;
            for (const auto& t : q.filters.tags) {
                if (FieldHas(r.tags, t)) ok = true;
            }
            if (!ok) continue;
        }
        if (q.filters.public_only && !r.release_id.empty() && ToUpper(r.release_state) != "PUBLIC" &&
            ToUpper(r.release_state) != "PUBLIC_RELEASED" && !r.release_state.empty()) {
            continue;
        }
        if (q.filters.funding_only && r.release_id.empty()) continue;
        if (q.filters.released_only && !r.release_id.empty() && ToUpper(r.release_state) != "PUBLIC" &&
            ToUpper(r.release_state) != "PUBLIC_RELEASED" && ToUpper(r.release_state) != "SECRET_DISCLOSED") {
            continue;
        }
        if (q.filters.unreleased_only && (r.release_id.empty() || ToUpper(r.release_state) == "PUBLIC" ||
                                            ToUpper(r.release_state) == "PUBLIC_RELEASED")) {
            continue;
        }
        if (!q.filters.lifecycle_state.empty()) {
            bool ok = false;
            const std::string st = r.release_state.empty() ? "PUBLIC" : ToUpper(r.release_state);
            for (const auto& ls : q.filters.lifecycle_state) {
                if (ToUpper(ls) == st) ok = true;
            }
            if (!ok) continue;
        }
        if (!q.filters.object_kind.empty() &&
            NormalizeSearchText(r.object_kind) != NormalizeSearchText(q.filters.object_kind)) {
            continue;
        }
        if (!terms.empty()) {
            if (RelevanceScore(r, terms) <= 0) continue;
        }
        SearchHit hit;
        hit.rec = r;
        hit.score = RelevanceScore(r, terms);
        hit.provenance.push_back("local_index");
        hits.push_back(hit);
    }
    SortHits(hits, q.sort);
    if (q.offset > 0 && q.offset < static_cast<int>(hits.size())) {
        hits.erase(hits.begin(), hits.begin() + q.offset);
    } else if (q.offset >= static_cast<int>(hits.size())) {
        hits.clear();
    }
    if (static_cast<int>(hits.size()) > q.limit) hits.resize(q.limit);
    return hits;
}

void SearchIndex::Hide(const Digest48& model_id, bool on)
{
    if (on) m_hidden.insert(model_id.Hex());
    else m_hidden.erase(model_id.Hex());
}
void SearchIndex::MutePublisher(const std::string& publisher_hex, bool on)
{
    // Records carry the publisher id as lower-case hex (Digest48::Hex).
    const std::string id = ToLower(publisher_hex);
    if (on) m_muted_publishers.insert(id);
    else m_muted_publishers.erase(id);
}
bool SearchIndex::Hidden(const Digest48& model_id) const
{
    return m_hidden.count(model_id.Hex()) > 0;
}
bool SearchIndex::Muted(const std::string& publisher_hex) const
{
    return m_muted_publishers.count(ToLower(publisher_hex)) > 0;
}
void SearchIndex::AddIndexPeer(const std::string& endpoint)
{
    if (endpoint.empty()) return;
    if (std::find(m_index_peers.begin(), m_index_peers.end(), endpoint) == m_index_peers.end()) {
        m_index_peers.push_back(endpoint);
    }
}
void SearchIndex::RemoveIndexPeer(const std::string& endpoint)
{
    m_index_peers.erase(std::remove(m_index_peers.begin(), m_index_peers.end(), endpoint), m_index_peers.end());
}
UniValue SearchIndex::ExportSince(uint64_t since, int limit) const
{
    UniValue arr(UniValue::VARR);
    int n = 0;
    uint64_t seq = 0;
    for (const auto& kv : m_by_model) {
        ++seq;
        if (seq <= since) continue;
        arr.push_back(SearchRecordToJson(kv.second));
        if (++n >= limit) break;
    }
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("sequence", static_cast<int64_t>(m_seq));
    o.pushKV("records", arr);
    return o;
}
UniValue SearchIndex::StatusJson() const
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("search_records_known", static_cast<int>(m_by_model.size()));
    o.pushKV("index_peers", static_cast<int>(m_index_peers.size()));
    o.pushKV("sequence", static_cast<int64_t>(m_seq));
    o.pushKV("global_complete", false);
    o.pushKV("authoritative", false);
    return o;
}

bool SearchIndex::Save(const fs::path& path, std::string& err) const
{
    // The file also holds the operator's search policy (hidden models, muted
    // publishers). Feed reads, publishing and moderation save it, so an index
    // that could not be read must not be written over until it is repaired.
    if (m_unreadable) {
        err = "search-index.json cannot be read; repair it before the search index is saved";
        return false;
    }
    UniValue arr(UniValue::VARR);
    for (const auto& kv : m_by_model) {
        const ModelSearchRecord& rec = kv.second;
        if (!rec.signed_ok && !rec.local_catalog) continue;
        UniValue row = SearchRecordToJson(rec);
        if (rec.local_catalog) row.pushKV("local_catalog", true);
        arr.push_back(std::move(row));
    }
    UniValue snap(UniValue::VOBJ);
    snap.pushKV("schema_version", 2);
    // The local search policy (hidesearchmodel, mutesearchpublisher) is kept
    // with the index, so a restart does not show the records again.
    UniValue hidden(UniValue::VARR);
    for (const auto& id : m_hidden) hidden.push_back(id);
    UniValue muted(UniValue::VARR);
    for (const auto& id : m_muted_publishers) muted.push_back(id);
    snap.pushKV("hidden", hidden);
    snap.pushKV("muted_publishers", muted);
    UniValue local_aliases(UniValue::VARR);
    for (const auto& [alias, id] : m_local_aliases) {
        UniValue row(UniValue::VOBJ);
        row.pushKV("alias", alias);
        row.pushKV("model_id", id);
        local_aliases.push_back(std::move(row));
    }
    snap.pushKV("local_aliases", local_aliases);
    // The index servers added with addmodelindex, as addmodelnode keeps its peers.
    UniValue index_peers(UniValue::VARR);
    for (const auto& endpoint : m_index_peers) index_peers.push_back(endpoint);
    snap.pushKV("index_peers", index_peers);
    snap.pushKV("sequence", static_cast<int64_t>(m_seq));
    snap.pushKV("records", arr);
    UniValue floors(UniValue::VARR);
    const auto push_floor = [&](const SeqFloorKey& k, const SeqFloor& fl) {
        UniValue f(UniValue::VOBJ);
        f.pushKV("model_id", k.first.Hex());
        f.pushKV("signer_id", k.second.Hex());
        f.pushKV("metadata_sequence", static_cast<int64_t>(fl.seq));
        if (fl.own) f.pushKV("own", true);
        floors.push_back(std::move(f));
    };
    for (const auto& [k, fl] : m_seq_floor) {
        if (fl.own) push_floor(k, fl);
    }
    for (const auto& [stamp, k] : m_seq_floor_order) push_floor(k, m_seq_floor.at(k)); // oldest first, as Load adds them
    snap.pushKV("sequence_floors", floors);
    fs::create_directories(path.parent_path());
    // Write a temp file, check it after close and rename it over the index, so
    // a write that a full disk cuts short keeps the previous file.
    const fs::path tmp = fs::PathFromString(fs::PathToString(path) + ".tmp");
    std::error_code ec;
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (out) {
            out << snap.write() << "\n";
            out.close();
        }
        if (!out) {
            fs::remove(tmp, ec);
            err = "search-index write";
            return false;
        }
    }
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        err = "search-index write";
        return false;
    }
    return true;
}

bool SearchIndex::Load(const fs::path& path, int64_t now_ms, std::string& err)
{
    m_unreadable = false;
    std::error_code ec;
    const bool present{std::filesystem::exists(path, ec) || (ec && ec != std::errc::no_such_file_or_directory)};
    if (!present) return true;
    const auto keep_unreadable = [&](const std::string& why) {
        m_unreadable = true;
        std::cerr << "btx-modeld: search-index.json cannot be read (" << why
                  << "); keeping it and not saving the search index until it is repaired\n";
        return true;
    };
    try {
        std::ifstream in(path);
        if (!in) return keep_unreadable("open");
        std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        UniValue o;
        if (!o.read(raw) || !o.isObject()) return keep_unreadable("parse");
        if (o.exists("records") && !o["records"].isArray()) return keep_unreadable("records type");
        // Floors first: a record below one is not taken back from the file.
        if (o.exists("sequence_floors") && o["sequence_floors"].isArray()) {
            for (const auto& f : o["sequence_floors"].getValues()) {
                Digest48 model_id, signer;
                std::string ferr;
                if (!f.isObject() || !f["model_id"].isStr() || !f["signer_id"].isStr() || !f["metadata_sequence"].isNum() ||
                    !Digest48::FromHex(f["model_id"].get_str(), model_id, ferr) ||
                    !Digest48::FromHex(f["signer_id"].get_str(), signer, ferr)) {
                    LogSkippedJson("sequence floor");
                    continue;
                }
                try {
                    const int64_t seq = f["metadata_sequence"].getInt<int64_t>();
                    const bool own = f.exists("own") && f["own"].isBool() && f["own"].get_bool();
                    if (seq > 0) NoteSequenceFloor(model_id, signer, static_cast<uint64_t>(seq), own);
                } catch (const std::exception& ex) {
                    LogSkippedJson(std::string("sequence floor ") + ex.what());
                }
            }
        }
        const UniValue no_records(UniValue::VARR);
        for (const auto& recj : (o.exists("records") ? o["records"] : no_records).getValues()) {
            ModelSearchRecord rec;
            std::string ierr;
            try {
                if (!SearchRecordFromJson(recj, rec, ierr)) continue;
                if (recj.isObject() && recj.exists("local_catalog") && recj["local_catalog"].isBool() &&
                    recj["local_catalog"].get_bool()) {
                    rec.local_catalog = true;
                }
            } catch (const std::exception& ex) {
                LogSkippedJson(ex.what());
                continue;
            } catch (...) {
                LogSkippedJson("record");
                continue;
            }
            // Put refuses a record that expired while the helper was down; its
            // sequence still counts for the key that signed it. (This file is
            // the one this node wrote; Put verified the record when it came.)
            if (!rec.sig.empty() && rec.pubkey.size() == MLDSA44_PK && rec.expires_at > 0 && rec.expires_at <= now_ms) {
                NoteSequenceFloor(rec.model_id, ResearchIdentityId(Span<const unsigned char>{rec.pubkey.data(), rec.pubkey.size()}),
                                  rec.metadata_sequence, rec.local_catalog);
            }
            (void)Put(rec, now_ms, err);
        }
        // The operator's policy: a list that cannot be read keeps the file.
        const auto load_ids = [&](const char* key, std::set<std::string>& dest) {
            if (!o.exists(key)) return true;
            if (!o[key].isArray()) return false;
            for (const auto& v : o[key].getValues()) {
                if (!v.isStr()) continue;
                const std::string id = ToLower(v.get_str());
                if (id.size() == 96 && IsHex(id)) dest.insert(id);
            }
            return true;
        };
        if (!load_ids("hidden", m_hidden)) return keep_unreadable("hidden type");
        if (!load_ids("muted_publishers", m_muted_publishers)) return keep_unreadable("muted_publishers type");
        if (o.exists("local_aliases")) {
            if (!o["local_aliases"].isArray()) return keep_unreadable("local_aliases type");
            for (const auto& row : o["local_aliases"].getValues()) {
                Digest48 model_id;
                std::string aerr;
                if (!row.isObject() || !row["alias"].isStr() || !row["model_id"].isStr() || row["alias"].get_str().empty() ||
                    row["alias"].get_str().size() > SEARCH_ALIAS_MAX ||
                    !Digest48::FromHex(row["model_id"].get_str(), model_id, aerr)) {
                    LogSkippedJson("local alias");
                    continue;
                }
                SetLocalAlias(model_id, row["alias"].get_str(), true);
            }
        }
        if (o.exists("index_peers")) {
            if (!o["index_peers"].isArray()) return keep_unreadable("index_peers type");
            for (const auto& v : o["index_peers"].getValues()) {
                if (v.isStr() && m_index_peers.size() < INDEX_PEERS_MAX && v.get_str().size() <= INDEX_ENDPOINT_MAX) {
                    AddIndexPeer(v.get_str());
                }
            }
        }
        if (o.exists("sequence")) {
            if (!o["sequence"].isNum()) {
                LogSkippedJson("sequence type");
            } else {
                try {
                    const int64_t seq = o["sequence"].getInt<int64_t>();
                    if (seq >= 0) m_seq = std::max(m_seq, static_cast<uint64_t>(seq));
                } catch (const std::exception& ex) {
                    LogSkippedJson(std::string("sequence ") + ex.what());
                }
            }
        }
        return true;
    } catch (const std::exception& ex) {
        err = ex.what();
        return keep_unreadable(err);
    } catch (...) {
        err = "search index";
        return keep_unreadable(err);
    }
}

void SearchIndex::Clear()
{
    m_unreadable = false;
    m_by_model.clear();
    m_hidden.clear();
    m_muted_publishers.clear();
    m_local_aliases.clear();
    m_index_peers.clear();
    m_pub_window.clear();
    m_pub_charge.clear();
    m_seq_floor.clear();
    m_seq_floor_order.clear();
    m_seq_floor_stamp = 0;
    m_seq = 0;
}

std::vector<ModelSearchRecord> SearchIndex::All() const
{
    std::vector<ModelSearchRecord> out;
    out.reserve(m_by_model.size());
    for (const auto& kv : m_by_model) {
        if (!kv.second.tombstone) out.push_back(kv.second);
    }
    return out;
}

bool QueryDedupe::Admit(const std::string& query_id)
{
    if (query_id.empty() || query_id.size() > 128) return false;
    if (seen.count(query_id)) return false;
    if (seen.size() >= 4096) seen.clear();
    seen.insert(query_id);
    return true;
}

bool ShouldForwardSearch(int ttl, int hop)
{
    if (ttl <= 0) return false;
    if (hop >= SEARCH_TTL_MAX) return false;
    if (ttl > SEARCH_TTL_MAX) return false;
    return true;
}

SearchRequest ParseSearchRequest(const UniValue& o, std::string& err)
{
    SearchRequest r;
    if (!o.isObject()) {
        err = "object";
        return r;
    }
    if (o.exists("query_id")) {
        if (!o["query_id"].isStr()) {
            err = "query_id type";
            LogSkippedJson(err);
            return r;
        }
        r.query_id = o["query_id"].get_str();
    }
    if (o.exists("ttl")) {
        if (!o["ttl"].isNum()) {
            err = "ttl type";
            LogSkippedJson(err);
            return r;
        }
        try {
            r.ttl = o["ttl"].getInt<int>();
        } catch (const std::exception&) {
            err = "ttl range";
            LogSkippedJson(err);
            return r;
        }
    }
    if (r.ttl > SEARCH_TTL_MAX) r.ttl = SEARCH_TTL_MAX;
    if (o.exists("limit")) {
        if (!o["limit"].isNum()) {
            err = "limit type";
            LogSkippedJson(err);
            return r;
        }
        try {
            r.limit = o["limit"].getInt<int>();
        } catch (const std::exception&) {
            err = "limit range";
            LogSkippedJson(err);
            return r;
        }
    }
    if (o.exists("text") && o["text"].isStr()) r.text_terms = TokenizeSearch(o["text"].get_str());
    if (o.exists("text_terms") && o["text_terms"].isArray()) {
        for (const auto& t : o["text_terms"].getValues()) {
            if (t.isStr()) r.text_terms.push_back(NormalizeSearchText(t.get_str()));
        }
    }
    if (o.exists("sort_hint") && o["sort_hint"].isStr()) ParseSearchSort(o["sort_hint"].get_str(), r.sort_hint);
    if (o.exists("sort") && o["sort"].isStr()) ParseSearchSort(o["sort"].get_str(), r.sort_hint);
    if (o.exists("filters") && o["filters"].isObject()) {
        SearchQuery q;
        UniValue wrap(UniValue::VOBJ);
        wrap.pushKV("filters", o["filters"]);
        std::string perr;
        ParseSearchQuery(wrap, q, perr);
        r.filters = q.filters;
    }
    return r;
}

UniValue SearchResponseJson(const std::string& query_id, const std::string& responder,
                            const std::vector<SearchHit>& hits, bool truncated)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("query_id", query_id);
    o.pushKV("responder_id", responder);
    UniValue arr(UniValue::VARR);
    for (const auto& h : hits) arr.push_back(SearchResultCard(h));
    o.pushKV("results", arr);
    UniValue recs(UniValue::VARR);
    for (const auto& h : hits) recs.push_back(SearchRecordToJson(h.rec));
    o.pushKV("records", recs);
    o.pushKV("truncated", truncated);
    o.pushKV("coverage_hint", "incomplete");
    return o;
}

bool SearchPeerTimedOut(int64_t elapsed_ms, int timeout_ms)
{
    return elapsed_ms >= timeout_ms;
}

void NoteSearchPeerTimeout(SearchCoverage& cov)
{
    cov.timed_out += 1;
    cov.complete = false;
}

bool SearchHitFromCard(const UniValue& card, SearchHit& out, std::string& err)
{
    out = {};
    if (!card.isObject() || !card.exists("model_id") || !card["model_id"].isStr()) {
        err = "card";
        return false;
    }
    if (!Digest48::FromHex(card["model_id"].get_str(), out.rec.model_id, err)) return false;
    if (card.exists("artifact_id") && card["artifact_id"].isStr() && !card["artifact_id"].get_str().empty()) {
        if (!Digest48::FromHex(card["artifact_id"].get_str(), out.rec.artifact_id, err)) return false;
    }
    if (card.exists("name") && card["name"].isStr()) {
        out.rec.display_name = card["name"].get_str();
        out.rec.canonical_name = out.rec.display_name;
    }
    if (card.exists("uri") && card["uri"].isStr()) out.rec.btx_uri = card["uri"].get_str();
    if (card.exists("description") && card["description"].isStr()) out.rec.short_description = card["description"].get_str();
    if (card.exists("family") && card["family"].isStr()) out.rec.family = card["family"].get_str();
    if (card.exists("release") && card["release"].isObject()) {
        const UniValue& rel = card["release"];
        if (rel.exists("id") && rel["id"].isStr()) out.rec.release_id = rel["id"].get_str();
        if (rel.exists("release_id") && rel["release_id"].isStr()) out.rec.release_id = rel["release_id"].get_str();
        if (rel.exists("state") && rel["state"].isStr()) out.rec.release_state = rel["state"].get_str();
    }
    out.provenance.push_back("peer");
    return true;
}

void SortHits(std::vector<SearchHit>& hits, SearchSort sort)
{
    std::sort(hits.begin(), hits.end(), [&](const SearchHit& a, const SearchHit& b) {
        switch (sort) {
        case SearchSort::NAME:
            return a.rec.display_name < b.rec.display_name;
        case SearchSort::NEWEST:
            return a.rec.published_at > b.rec.published_at;
        case SearchSort::OLDEST:
            return a.rec.published_at < b.rec.published_at;
        case SearchSort::SIZE_ASC:
            return a.rec.size_bytes < b.rec.size_bytes;
        case SearchSort::SIZE_DESC:
            return a.rec.size_bytes > b.rec.size_bytes;
        case SearchSort::PUBLISHER:
            return a.rec.publisher_display_name < b.rec.publisher_display_name;
        case SearchSort::PROVIDERS:
        case SearchSort::AVAILABILITY:
        case SearchSort::RARITY:
            if (a.health.providers_observed != b.health.providers_observed)
                return a.health.providers_observed > b.health.providers_observed;
            return a.score > b.score;
        case SearchSort::RELEVANCE:
        default:
            if (a.score != b.score) return a.score > b.score;
            return a.rec.model_id.Hex() < b.rec.model_id.Hex();
        }
    });
}

void MergeRemoteSearchHits(SearchJob& job, std::vector<SearchHit> extra)
{
    std::map<std::string, SearchHit> merged;
    for (auto& h : job.hits) merged[h.rec.model_id.Hex()] = std::move(h);
    for (auto& h : extra) {
        const std::string key = h.rec.model_id.Hex();
        auto it = merged.find(key);
        if (it == merged.end()) {
            h.sources = 1;
            merged[key] = std::move(h);
        } else {
            it->second.sources += 1;
            it->second.provenance.insert(it->second.provenance.end(), h.provenance.begin(), h.provenance.end());
        }
    }
    job.hits.clear();
    for (auto& kv : merged) job.hits.push_back(std::move(kv.second));
    SortHits(job.hits, job.q.sort);
    if (job.q.limit > 0 && static_cast<int>(job.hits.size()) > job.q.limit) {
        job.hits.resize(job.q.limit);
    }
    job.coverage.complete = false;
}

SearchJob SearchRuntime::Start(const SearchQuery& q, const std::vector<SearchIndex*>& extras, int64_t now_ms)
{
    SearchJob job;
    job.query_id = NewSearchQueryId();
    job.q = q;
    job.started_ms = now_ms;
    job.coverage.local = true;
    job.coverage.complete = false;
    std::map<std::string, SearchHit> merged;
    auto ingest = [&](SearchIndex* idx, const std::string& src, bool remote) {
        if (!idx) return;
        const auto hits = idx->Search(q, now_ms);
        if (remote) {
            job.coverage.responses_received += 1;
            const auto peers = idx->IndexPeers();
            if (std::find(peers.begin(), peers.end(), src) != peers.end() ||
                src.find("index") != std::string::npos) {
                job.coverage.index_peers_queried += 1;
            } else {
                job.coverage.connected_peers_queried += 1;
            }
        }
        for (auto h : hits) {
            h.provenance.push_back(src);
            auto it = merged.find(h.rec.model_id.Hex());
            if (it == merged.end()) {
                h.sources = 1;
                merged[h.rec.model_id.Hex()] = h;
            } else {
                it->second.sources += 1;
                it->second.health.providers_observed =
                    std::max(it->second.health.providers_observed, h.health.providers_observed);
            }
        }
    };
    ingest(m_idx, "local", false);
    if (q.scope != SearchScope::LOCAL) {
        for (auto* e : extras) ingest(e, "peer", true);
    }
    for (auto& kv : merged) job.hits.push_back(kv.second);
    SortHits(job.hits, q.sort);
    const int seen = static_cast<int>(job.hits.size());
    if (static_cast<int>(job.hits.size()) > q.limit) job.hits.resize(q.limit);
    job.state = (q.scope == SearchScope::LOCAL && extras.empty()) ? SearchJobState::COMPLETE : SearchJobState::RUNNING;
    job.elapsed_ms = 0;
    job.coverage.complete = false;
    Keep(job);
    if (job.state == SearchJobState::COMPLETE) ++m_completed;
    else ++m_running;
    (void)seen;
    return job;
}

bool SearchRuntime::Status(const std::string& query_id, SearchJob& out) const
{
    auto it = m_jobs.find(query_id);
    if (it == m_jobs.end()) return false;
    out = it->second;
    return true;
}
bool SearchRuntime::Cancel(const std::string& query_id)
{
    auto it = m_jobs.find(query_id);
    if (it == m_jobs.end()) return false;
    if (it->second.state == SearchJobState::RUNNING) m_cancelled_running.insert(query_id);
    if (it->second.state == SearchJobState::RUNNING && m_running > 0) --m_running;
    it->second.state = SearchJobState::CANCELLED;
    return true;
}

bool SearchRuntime::IsCancelled(const std::string& query_id) const
{
    auto it = m_jobs.find(query_id);
    return it != m_jobs.end() && it->second.state == SearchJobState::CANCELLED;
}

void SearchRuntime::Keep(const SearchJob& job)
{
    // Every search keeps its job with up to SEARCH_PAGE_MAX hits for
    // getsearchstatus and cancelmodelsearch; SEARCH_JOBS_KEPT jobs are kept.
    // Past that the oldest other job that is neither running nor cancelled
    // goes, so a running search can still be cancelled and a cancelled one
    // still stops; the oldest other one when there is no such job.
    if (m_jobs.insert_or_assign(job.query_id, job).second) m_order.push_back(job.query_id);
    while (m_jobs.size() > SEARCH_JOBS_KEPT) {
        auto drop = m_order.end();
        for (auto it = m_order.begin(); it != m_order.end(); ++it) {
            if (*it == job.query_id) continue;
            if (drop == m_order.end()) drop = it;
            const SearchJobState state = m_jobs.at(*it).state;
            if (state != SearchJobState::RUNNING && state != SearchJobState::CANCELLED) {
                drop = it;
                break;
            }
        }
        if (drop == m_order.end()) break;
        m_jobs.erase(*drop);
        m_order.erase(drop);
    }
}

void SearchRuntime::Finish(SearchJob& job)
{
    // Start already counted a LOCAL search as complete, and Cancel already took
    // a cancelled one off the running count: count each search once, and keep
    // a cancellation that came while the search ran.
    const auto it = m_jobs.find(job.query_id);
    const bool cancelled = (it != m_jobs.end() && it->second.state == SearchJobState::CANCELLED) ||
                           m_cancelled_running.erase(job.query_id) > 0;
    const bool was_running = job.state == SearchJobState::RUNNING;
    if (cancelled) {
        job.state = SearchJobState::CANCELLED;
    } else if (was_running) {
        job.state = SearchJobState::COMPLETE;
    }
    Keep(job);
    if (was_running && !cancelled) {
        if (m_running > 0) --m_running;
        ++m_completed;
    }
}

bool UnsignedCannotOverrideSigned()
{
    return true;
}
bool SearchTouchesMonetaryConsensus()
{
    return false;
}
std::string NewSearchQueryId()
{
    unsigned char b[8];
    GetStrongRandBytes(Span<unsigned char>{b, sizeof(b)});
    return HexStr(Span<const unsigned char>{b, sizeof(b)});
}

} // namespace modelnet
