// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include <btx/cryptocore/tls.hpp>
#include <optional>

namespace btx::cryptocore {
// Call only after authenticating the snapshot against EnrollmentCheckpoint and
// installing it in TrustStore. The configured scope stays fixed, while a higher
// signed credential version may rotate its SPKI. Current channels retain the
// original enrollment and are invalidated by TrustStore's epoch replacement.
inline Enrollment SelectCurrentGatewayEnrollment(const Enrollment& previous,
        const std::vector<Enrollment>& entries,std::uint64_t snapshot_epoch,std::int64_t now)
{
    auto need=[](bool value,const char* message){
        if(!value)throw CryptoError(ErrorCode::AuthenticationFailed,message);
    };
    need(now>=0&&previous.credential_version>0&&previous.revocation_epoch>0&&
         previous.spki_sha384.size()==48&&!previous.revoked&&snapshot_epoch>=previous.revocation_epoch,
         "gateway enrollment baseline or epoch rejected");
    std::optional<Enrollment> selected;
    for(const auto& candidate:entries){
        need(candidate.organization==previous.organization&&candidate.revocation_epoch==snapshot_epoch,
             "gateway enrollment organization or epoch mismatch");
        if(candidate.node!=previous.node||candidate.service!=previous.service||
           candidate.endpoint!=previous.endpoint||candidate.application!=previous.application)continue;
        need(!selected,"gateway enrollment scope is ambiguous");
        need(!candidate.revoked&&candidate.not_before>=0&&candidate.not_before<=now&&
             candidate.not_after>now&&candidate.spki_sha384.size()==48&&
             candidate.credential_version>=previous.credential_version,
             "gateway peer revoked, expired or credential version rolled back");
        if(candidate.credential_version==previous.credential_version)
            need(constant_time_equal(candidate.spki_sha384,previous.spki_sha384),
                 "gateway same-version key substitution rejected");
        selected=candidate;
    }
    need(selected.has_value(),"gateway peer is not currently enrolled");
    return *selected;
}
}
