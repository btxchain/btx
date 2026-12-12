// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include <btx/cryptocore/types.hpp>
#include <cstdint>
#include <string>

namespace btx::cryptocore {
// Read a public authority document through a no-symlink descriptor walk. Every
// ancestor must be root/authority-owned and not group/world writable. A runtime
// service cannot enroll peers by replacing a writable configuration file.
Bytes read_authority_file(const std::string& path, std::uint64_t authority_uid,
                          std::size_t limit = 1024 * 1024);

// A durable local high-water record plus an independent authority checkpoint.
// The latter must be outside this service's backup/rollback domain. Approved
// services require an authority UID distinct from their own. Missing, stale,
// mismatched, or corrupted records fail closed. This is not a claim of protection
// against a host administrator rolling back *all* independent authority state.
class EnrollmentCheckpoint final {
public:
    EnrollmentCheckpoint(std::string state_file, std::string authority_checkpoint_file,
                         std::uint64_t authority_uid, bool require_separate_authority = true);
    void accept(const std::string& organization, std::uint64_t epoch, ByteView snapshot_sha384);
private:
    std::string state_file_, authority_file_;
    std::uint64_t authority_uid_;
};
}
