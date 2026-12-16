// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#pragma once
#include <btx/cryptocore/provider.hpp>
#include <string>
#include <vector>

namespace btx::cryptocore {
struct BuildFile {
    std::string role;
    std::string path;
    std::string sha384;
    bool operator==(const BuildFile&) const = default;
};
struct BuildIdentity {
    std::string library_version;
    std::vector<BuildFile> files;
    bool operator==(const BuildIdentity&) const = default;
};
// Captures this process, not a caller-selected executable. Approved mode checks
// an administrator-owned loader on Linux, macOS, and Windows. Public mode never
// calls this.
BuildIdentity capture_build_identity(const Provider& provider, bool require_root = true);
void verify_build_identity(const Provider& provider, const BuildIdentity& expected,
                           bool require_root = true);
}
