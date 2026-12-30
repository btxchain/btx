// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MODELNET_BOUNTY_H
#define BITCOIN_MODELNET_BOUNTY_H

#include <modelnet/canonical_codec.h>
#include <modelnet/identity.h>
#include <modelnet/types.h>
#include <span.h>
#include <univalue.h>
#include <util/fs.h>

#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace modelnet {

class ModelCatalog;

constexpr int64_t BOUNTY_MAX_HEIGHT = 499999999;
constexpr int BOUNTY_PAGE_MAX = 100;
constexpr int BOUNTY_COUNCIL_MAX = 8;
constexpr int BOUNTY_LOTS_MAX = 16;
//! Bounty watches kept (and saved) at most, and the longest bounty_id a watch takes.
constexpr size_t BOUNTY_WATCHES_MAX{1024};
constexpr size_t BOUNTY_WATCH_ID_MAX{128};
constexpr const char* BOUNTY_TRUST_LABEL = "COUNCIL_CUSTODIAL_AUTHORITY_WITH_INDIVIDUAL_REFUND_PATHS";

struct SignedEnvelope {
    UniValue body{UniValue::VOBJ};
    std::vector<unsigned char> signature;
    Digest48 record_id;
    bool verified{false};
};

bool ValidateTimeline(int64_t funding, int64_t submission, int64_t evaluation, int64_t award,
                      int64_t last_safe, int64_t refund, int confirmations, int margin, std::string& err);
bool ValidateCouncil(const UniValue& council, int threshold, std::string& err);
bool ValidateBountyTerms(const UniValue& terms, const NetworkId& network, std::string& err);
UniValue FundingView(const std::string& target, const std::string& pledged, const UniValue& confirmed);
bool EligibleBps(const std::string& principal, const std::string& frozen_total, int min_bps, std::string& err);
bool AllocateFeeReserve(const std::vector<int64_t>& reserves, int64_t fee,
                        std::vector<int64_t>& charges, std::vector<int64_t>& remaining, std::string& err);
int64_t DedupePrincipal(const std::vector<std::pair<std::string, int64_t>>& lots, std::string& err);

bool BuildSignedEnvelope(const std::string& record_type, const NetworkId& network,
                         Span<const unsigned char> pk, Span<const unsigned char> sk,
                         const UniValue& payload, const UniValue& delegation_id,
                         SignedEnvelope& out, std::string& err);
bool VerifySignedEnvelope(const SignedEnvelope& env, const NetworkId& expected_network, std::string& err);
bool EnvelopeFromJson(const UniValue& o, SignedEnvelope& env, std::string& err);
UniValue EnvelopeToJson(const SignedEnvelope& env);

class MandateBudget {
    int64_t m_total{0};
    int64_t m_per_action{0};
    int64_t m_used{0};
    bool m_revoked{false};
    std::map<std::string, std::pair<int64_t, std::string>> m_req;
    mutable std::mutex m_mu;

public:
    void Reset(int64_t total, int64_t per_action);
    bool Reserve(const std::string& key, int64_t amount, std::string& err);
    bool Reserve(const std::string& key, int64_t amount, const std::string& refund_key, std::string& err);
    void Revoke();
    bool Revoked() const;
    int64_t Used() const;
    //! The limits, the revoked flag and the reservations, for the bounty store file.
    UniValue SaveState() const;
    //! Restore SaveState() output. Used is summed from the reservations.
    bool LoadState(const UniValue& state, std::string& err);
};

struct BountyChainFact {
    std::string outpoint;
    int64_t amount_atoms{0};
    int confirmations{0};
    uint32_t height{0};
    bool spent{false};
    std::string lot_id;
    std::string bounty_id;

    bool operator==(const BountyChainFact&) const = default;
};

class BountyChainIndex {
    //! What one Observe() changed: the outpoint and the fact it replaced
    //! (none if the outpoint was new). Not a copy of every fact.
    struct UndoStep {
        std::string outpoint;
        std::optional<BountyChainFact> previous;
    };
    std::map<std::string, BountyChainFact> m_facts;
    std::deque<UndoStep> m_undo;
    size_t m_undo_bytes{0};
    uint32_t m_height{0};
    uint64_t m_epoch{1};

    static size_t StepBytes(const UndoStep& step);
    void DropOldestUndo();

public:
    //! Observe() steps that DisconnectTip() can take back. The oldest steps
    //! are dropped beyond either limit, so the history stays bounded in steps
    //! and in the bytes of the strings it holds.
    static constexpr size_t MAX_UNDO_STEPS{10'000};
    static constexpr size_t MAX_UNDO_BYTES{8 << 20};

    void Observe(const BountyChainFact& f);
    void DisconnectTip();
    //! Undo steps held, the facts and the bytes they hold (for tests).
    size_t UndoSteps() const { return m_undo.size(); }
    size_t UndoFactsHeld() const;
    size_t UndoBytes() const { return m_undo_bytes; }
    void SetHeight(uint32_t h) { m_height = h; }
    uint32_t Height() const { return m_height; }
    uint64_t Epoch() const { return m_epoch; }
    const BountyChainFact* Get(const std::string& outpoint) const;
    int64_t ConfirmedAtoms(const std::string& bounty_id) const;
    UniValue Snapshot(const std::string& bounty_id) const;
    UniValue ExportRecovery(const std::string& bounty_id, const std::vector<std::string>& lot_ids) const;
    bool ImportManifest(const UniValue& manifest, std::string& err);
    //! The facts and the height, for the bounty store file (the undo stack stays in memory).
    UniValue SaveState() const;
    //! True if SaveState() of both gives the same facts and height.
    bool SameState(const BountyChainIndex& other) const { return m_height == other.m_height && m_facts == other.m_facts; }
    //! Restore SaveState() output.
    bool LoadState(const UniValue& state, std::string& err);
    //! Drop all facts, the undo stack and the height.
    void Clear();
};

//! Bounty events kept in memory for getbountyevents: the newest ones, within
//! both bounds; the newest event is always kept.
constexpr size_t BOUNTY_EVENTS_MAX{4096};
constexpr size_t BOUNTY_EVENT_BYTES_MAX{4 << 20};

class BountyStore {
    NetworkId m_network{};
    fs::path m_dir;
    std::map<std::string, UniValue> m_drafts;
    std::map<std::string, SignedEnvelope> m_terms;
    std::map<std::string, UniValue> m_bounties;
    std::map<std::string, std::vector<SignedEnvelope>> m_noms;
    std::map<std::string, std::vector<SignedEnvelope>> m_appointments;
    std::map<std::string, SignedEnvelope> m_pledges;
    std::map<std::string, UniValue> m_rounds;
    std::map<std::string, UniValue> m_submissions;
    std::map<std::string, UniValue> m_eval_plans;
    std::map<std::string, UniValue> m_eval_jobs;
    std::map<std::string, SignedEnvelope> m_eval_reports;
    std::map<std::string, SignedEnvelope> m_challenges;
    std::map<std::string, UniValue> m_awards;
    std::map<std::string, UniValue> m_watches;
    std::map<std::string, UniValue> m_mandates;
    std::vector<UniValue> m_events;
    //! Events of the running request; published once the store is saved.
    std::vector<UniValue> m_unsaved_events;
    //! What an idempotency key keeps: a hash of the request it answered and the
    //! reply as JSON text, which goes first when the reply budget is used up.
    struct KeptIdem {
        std::string request;
        std::string reply;
    };
    //! Idempotency keys the store keeps, and the reply text they keep in all.
    static constexpr size_t IDEM_KEYS_MAX{4096};
    static constexpr size_t IDEM_REPLY_BYTES_MAX{4 << 20};
    //! By hash of method and key; the keys in m_idem_order oldest first, and
    //! the keys whose reply is still kept in m_idem_replies, oldest first.
    std::map<std::string, KeptIdem> m_idem;
    std::deque<std::string> m_idem_order;
    std::deque<std::string> m_idem_replies;
    size_t m_idem_reply_bytes{0};
    std::map<std::string, UniValue> m_activity;
    std::set<std::string> m_revoked_delegations;
    uint64_t m_seq{0};
    uint64_t m_epoch{1};
    //! Size of the events in m_events as JSON text.
    size_t m_event_bytes{0};
    mutable std::mutex m_mu;
    BountyChainIndex m_chain;
    //! The directory whose chain facts are in m_chain (see Load()).
    fs::path m_chain_dir;
    //! True while bounty-store.json is there but cannot be read (see Load()):
    //! saving would replace it with the part of the store that is in memory.
    bool m_unreadable{false};
    //! Set while the file is missing or unreadable. The next successful read of
    //! that directory reloads the restored or repaired file.
    mutable bool m_reload_file{false};
    MandateBudget m_budget;
    std::map<std::string, std::unique_ptr<MandateBudget>> m_budgets;

    UniValue Event(const std::string& kind, const std::string& bounty_id, const UniValue& payload);
    const KeptIdem* FindIdemLocked(const std::string& method, const std::string& key) const;
    void Remember(const std::string& method, const std::string& key, const std::string& request, const UniValue& result);
    bool LoadIdentity(std::vector<unsigned char>& pk, std::vector<unsigned char>& sk, Digest48& id, std::string& err);
    bool PersistLocked(std::string& err) const;
    UniValue BountyEntryLocked(const std::string& bounty_id) const;
    void AppendEventLocked(const UniValue& event);
    void TrimEventsLocked();
    //! In-memory store at the start of a request. A failed save restores this
    //! when bounty-store.json cannot be read, so the last good drafts stay.
    struct MemorySnapshot {
        std::map<std::string, UniValue> drafts;
        std::map<std::string, SignedEnvelope> terms;
        std::map<std::string, UniValue> bounties;
        std::map<std::string, std::vector<SignedEnvelope>> noms;
        std::map<std::string, std::vector<SignedEnvelope>> appointments;
        std::map<std::string, SignedEnvelope> pledges;
        std::map<std::string, UniValue> rounds;
        std::map<std::string, UniValue> submissions;
        std::map<std::string, UniValue> eval_plans;
        std::map<std::string, UniValue> eval_jobs;
        std::map<std::string, SignedEnvelope> eval_reports;
        std::map<std::string, SignedEnvelope> challenges;
        std::map<std::string, UniValue> awards;
        std::map<std::string, UniValue> watches;
        std::map<std::string, UniValue> mandates;
        std::vector<UniValue> events;
        std::map<std::string, KeptIdem> idem;
        std::deque<std::string> idem_order;
        std::deque<std::string> idem_replies;
        size_t idem_reply_bytes{0};
        std::map<std::string, UniValue> activity;
        std::set<std::string> revoked_delegations;
        uint64_t seq{0};
        uint64_t epoch{1};
        size_t event_bytes{0};
        BountyChainIndex chain;
        fs::path chain_dir;
        bool unreadable{false};
        bool reload_file{false};
        UniValue budget{UniValue::VOBJ};
        std::map<std::string, UniValue> budgets;
    };
    MemorySnapshot CaptureLocked() const;
    void RestoreLocked(MemorySnapshot snapshot);
    //! After a failed save: drop the events of the running request and read the
    //! saved store again. If that file cannot be read, restore `before` instead
    //! of clearing the last good in-memory store. `saved_chain` holds the chain
    //! facts from before the change if the request touched them.
    void DropUnsavedLocked(std::optional<BountyChainIndex>&& saved_chain, MemorySnapshot before);

public:
    void Bind(const fs::path& dir, const NetworkId& network);
    NetworkId Network() const { return m_network; }
    void SetNetwork(const NetworkId& n) { m_network = n; }
    BountyChainIndex& Chain() { return m_chain; }
    MandateBudget& Budget() { return m_budget; }
    //! True when searchbounties lists this bounty from the store.
    bool Lists(const std::string& bounty_id) const;

    bool Dispatch(const std::string& method, const UniValue& params, UniValue& result, std::string& err_code, std::string& err);
    UniValue Capabilities() const;
    bool Load(std::string& err);
    bool Save(std::string& err) const;
};

//! Bounty drafts the store keeps (and saves) at most, and their JSON in all.
constexpr size_t BOUNTY_DRAFTS_MAX{256};
constexpr size_t BOUNTY_DRAFT_BYTES_MAX{16 << 20};

bool IsBountyHelperMethod(const std::string& method);
bool DispatchBountyHelperRpc(ModelCatalog& cat, const std::string& method, const UniValue& params,
                             UniValue& result, std::string& err_code, std::string& err);
BountyStore& GlobalBountyStore();

/** Isolated EXACT_CHECKS runner. Other profiles are advertised only when a harness binary exists. */
bool PrepareEvaluation(const UniValue& spec, const UniValue& submission, const UniValue& resources,
                        UniValue& plan, std::string& err);
bool RunEvaluationJob(UniValue& job, std::string& err);
bool CancelEvaluationJob(UniValue& job, std::string& err);
bool EvaluationProfileReady(const std::string& profile_id);

} // namespace modelnet

#endif // BITCOIN_MODELNET_BOUNTY_H
