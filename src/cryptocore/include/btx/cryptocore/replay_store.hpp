// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include <btx/cryptocore/private_message.hpp>
#include <memory>
#include <string>

namespace btx::cryptocore {
// POSIX durable replay consumption. The caller provisions a private directory on
// a qualified local filesystem and retains it across process restarts/rotation.
// No record is ever automatically deleted. Each accepted authenticated envelope
// creates one private file; deployment must supply a bounded filesystem quota.
class PersistentReplayStore final {
public:
    PersistentReplayStore(std::shared_ptr<Provider> provider, const std::string& directory);
    ~PersistentReplayStore();
    PersistentReplayStore(const PersistentReplayStore&) = delete;
    PersistentReplayStore& operator=(const PersistentReplayStore&) = delete;
    // Call only through open_message's post-authentication callback. true means
    // the tombstone has been fsync'd along with its directory. false means replay
    // or conflict. An I/O error throws and leaves any uncertain record in place.
    // Atomic across threads/processes sharing the same local directory.
    bool consume(const MessageBinding& binding, ByteView authenticated_wire_sha384);
private:
    std::shared_ptr<Provider> provider_;
    int directory_fd_{-1};
    std::string directory_path_;
};
}
