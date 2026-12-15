// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#ifdef BTX_WITH_CRYPTOCORE
#include <btx/cryptocore/provider.hpp>
#include <memory>
#include <string>

namespace modelnet {
// Process-local selection made before the helper starts workers. Public PQ1
// never loads an enterprise manifest or depends on this runtime.
class Pq1ApprovedRuntime final {
public:
    explicit Pq1ApprovedRuntime(const std::string& manifest_file);
    ~Pq1ApprovedRuntime();
    Pq1ApprovedRuntime(const Pq1ApprovedRuntime&) = delete;
    Pq1ApprovedRuntime& operator=(const Pq1ApprovedRuntime&) = delete;
    void* AcquireContext(); // returns an owned SSL_CTX reference
    const std::shared_ptr<btx::cryptocore::Provider>& Provider() const;
    void Bind(void* ssl, const std::string& endpoint);
    void Authorize(void* ssl);
    void Qualify();
    void QualifyStorage();
    void AuthorizeReleaseSecret(btx::cryptocore::ByteView secret32);
    bool Approved() const;
    static bool AuthorizeIo(void* ssl, std::string& err);
private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

void SelectPq1ApprovedRuntime(const std::string& manifest_file);
std::shared_ptr<Pq1ApprovedRuntime> SelectedPq1ApprovedRuntime();
std::shared_ptr<btx::cryptocore::Provider> SelectedModelStorageProvider();
void AuthorizeSelectedModelReleaseSecret(btx::cryptocore::ByteView secret32);
} // namespace modelnet
#endif
