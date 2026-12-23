// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/upload_admission.h>

#include <commercial/book.h>
#include <modelnet/types.h>
#include <modelnet/upload_scheduler_drr.h>

#include <algorithm>
#include <filesystem>
#include <mutex>

namespace modelnet {
namespace {

// Separate from the Network02 RPC mutex. No upload operation calls back into
// the helper or takes its mutex while holding this one. Response destruction
// therefore does not invert the RPC -> upload lock order.
std::mutex g_upload_mu;
UploadSchedulerDrr g_upload_scheduler;
std::mutex g_book_mu;
std::filesystem::path g_book_path;

ModelUploadState StateLocked()
{
    return {g_upload_scheduler.Config().admission,
            g_upload_scheduler.Active(),
            g_upload_scheduler.Ready(),
            g_upload_scheduler.TrackedPeerKeys(),
            g_upload_scheduler.AccountedBytes(HostAccountingClass::NATIVE_P2P),
            g_upload_scheduler.AccountedCount(HostAccountingClass::NATIVE_P2P)};
}

std::filesystem::path BookPath()
{
    std::lock_guard<std::mutex> lock(g_book_mu);
    return g_book_path;
}

bool LowerHex64(const std::string& text)
{
    if (text.size() != 64) return false;
    for (unsigned char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

} // namespace

void SetModelUploadBook(const std::string& path)
{
    std::lock_guard<std::mutex> lock(g_book_mu);
    g_book_path = path;
}

// An empty ModelNet allowlist keeps today's admission. A listed book admits a
// 64-lowercase-hex identity, or a bound operator name.
bool ModelNetAllowlistAdmits(const std::string& identity)
{
    auto& book = btx::commercial::Book::Instance();
    if (const auto path = BookPath(); !path.empty()) book.Follow(path);
    bool admitted = false;
    if (LowerHex64(identity)) {
        try {
            admitted = book.Admits(btx::p2p::Service::ModelNet, btx::commercial::ParseId(identity));
        } catch (const std::exception&) {
            admitted = false;
        }
    }
    if (!admitted) {
        try {
            admitted = book.AdmitsName(btx::p2p::Service::ModelNet, identity);
        } catch (const std::exception&) {
            admitted = false;
        }
    }
    return admitted;
}

bool TryAdmitModelUpload(const std::string& identity, const std::string& netgroup, uint64_t bytes,
                         uint64_t& request_id, std::string& err)
{
    request_id = 0;
    if (identity.size() > MODEL_UPLOAD_MAX_PEER_KEY_BYTES || netgroup.size() > MODEL_UPLOAD_MAX_PEER_KEY_BYTES) {
        err = "upload peer key too long";
        return false;
    }
    if (!ModelNetAllowlistAdmits(identity)) {
        err = "identity is outside the ModelNet allowlist";
        return false;
    }
    DrrUploadRequest req;
    req.identity = identity;
    req.netgroup = netgroup;
    req.schedule = UploadClass::NORMAL;
    req.accounting = HostAccountingClass::NATIVE_P2P;
    req.bytes = bytes ? bytes : PIECE_SIZE;
    std::lock_guard<std::mutex> lock(g_upload_mu);
    if (!g_upload_scheduler.Enqueue(req, request_id, err)) return false;
    try {
        g_upload_scheduler.RunEpoch();
        DrrSelection sel;
        if (!g_upload_scheduler.Select(sel) || sel.request_id != request_id) {
            g_upload_scheduler.ReleaseAndForgetIdlePeer(request_id);
            request_id = 0;
            err = sel.reason.empty() ? "upload slots full" : sel.reason;
            return false;
        }
        if (!g_upload_scheduler.NoteAcceptedWork(request_id, req.bytes, err)) {
            g_upload_scheduler.ReleaseAndForgetIdlePeer(request_id);
            request_id = 0;
            return false;
        }
        err.clear();
        return true;
    } catch (...) {
        g_upload_scheduler.ReleaseAndForgetIdlePeer(request_id);
        request_id = 0;
        throw;
    }
}

void ReleaseModelUpload(uint64_t request_id)
{
    if (request_id == 0) return;
    std::lock_guard<std::mutex> lock(g_upload_mu);
    g_upload_scheduler.ReleaseAndForgetIdlePeer(request_id);
}

ModelUploadState GetModelUploadState()
{
    std::lock_guard<std::mutex> lock(g_upload_mu);
    return StateLocked();
}

size_t ModelUploadTrackedPeerKeys()
{
    return GetModelUploadState().tracked_peer_keys;
}

ModelUploadState SetModelUploadPolicy(std::optional<int> slots, std::optional<int> max_slots)
{
    std::lock_guard<std::mutex> lock(g_upload_mu);
    UploadAdmission admission = g_upload_scheduler.Config().admission;
    if (max_slots) admission.max_slots = std::clamp(*max_slots, 1, MODEL_UPLOAD_MAX_SLOTS);
    if (slots) admission.slots = *slots;
    g_upload_scheduler.SetAdmission(admission);
    return StateLocked();
}

ModelUploadLease::~ModelUploadLease()
{
    ReleaseModelUpload(m_request_id);
}

std::shared_ptr<ModelUploadLease> ModelUploadLease::Acquire(const std::string& identity,
                                                          const std::string& netgroup,
                                                          uint64_t bytes, std::string& err)
{
    // Allocate the object AND control block before admitting any request, so
    // an allocation failure cannot leave an unowned live reservation behind.
    std::shared_ptr<ModelUploadLease> lease(new ModelUploadLease);
    if (!TryAdmitModelUpload(identity, netgroup, bytes, lease->m_request_id, err)) return {};
    return lease;
}

} // namespace modelnet
