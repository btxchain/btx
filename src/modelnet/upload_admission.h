// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MODELNET_UPLOAD_ADMISSION_H
#define BITCOIN_MODELNET_UPLOAD_ADMISSION_H

#include <modelnet/upload_scheduler.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

namespace modelnet {

/** Runtime bounds; transport identities are addresses/pins, not arbitrary text. */
inline constexpr size_t MODEL_UPLOAD_MAX_PEER_KEY_BYTES{256};
inline constexpr int MODEL_UPLOAD_MAX_SLOTS{1024};

struct ModelUploadState {
    UploadAdmission admission;
    int active{0};
    size_t ready{0};
    size_t tracked_peer_keys{0};
    // Admission accounting, not a claim that the socket delivered these bytes.
    uint64_t admitted_bytes{0};
    uint64_t admitted_requests{0};
};

/** One epoch per synchronous admission, with no retained refused request.
 *  Keys come from the accepted socket (or its transport pin in local callers). */
bool TryAdmitModelUpload(const std::string& identity, const std::string& netgroup, uint64_t bytes,
                         uint64_t& request_id, std::string& err);
/** The commercial book of the btxd that owns this helper. Its ModelNet
 *  allowlist is read again whenever the file changed. Empty: no allowlist. */
void SetModelUploadBook(const std::string& path);
/** False when a ModelNet allowlist is set and does not list this peer. Such a
 *  refusal is final, so callers answer 403 and not the 429 of a full slot. */
bool ModelNetAllowlistAdmits(const std::string& identity);
void ReleaseModelUpload(uint64_t request_id);
size_t ModelUploadTrackedPeerKeys();
ModelUploadState GetModelUploadState();
/** Missing fields keep their current values. Clamps the live slot budget to
 *  1..MODEL_UPLOAD_MAX_SLOTS; active requests survive a downward change. */
ModelUploadState SetModelUploadPolicy(std::optional<int> slots, std::optional<int> max_slots);

/** One admitted request, released exactly once when its last response owner
 *  goes away. A native response retains it through socket writes, cancellation
 *  and exceptions. The lease never owns a wallet or a network connection. */
class ModelUploadLease {
    uint64_t m_request_id{0};
    ModelUploadLease() = default;

public:
    ModelUploadLease(const ModelUploadLease&) = delete;
    ModelUploadLease& operator=(const ModelUploadLease&) = delete;
    ~ModelUploadLease();
    static std::shared_ptr<ModelUploadLease> Acquire(const std::string& identity,
                                                    const std::string& netgroup,
                                                    uint64_t bytes, std::string& err);
};

} // namespace modelnet

#endif // BITCOIN_MODELNET_UPLOAD_ADMISSION_H
