// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#pragma once
#include <openssl/crypto.h>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace btx::cryptocore {
using Bytes = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;

enum class ErrorCode {
    InvalidArgument, UnsupportedAlgorithm, Configuration, Integrity, ProviderUnavailable,
    UnapprovedOperation, SelfTestFailure, KeyMismatch, AuthenticationFailed, CryptoFailure,
    LimitExceeded, UnsafePath, UnqualifiedEnvironment
};
class CryptoError : public std::runtime_error {
public:
    CryptoError(ErrorCode code, const std::string& message) : std::runtime_error(message), code_(code) {}
    ErrorCode code() const noexcept { return code_; }
private:
    ErrorCode code_;
};

// Move-only, cleansing buffer. The caller must separately enforce OS swap/core-dump policy.
class Secret final {
public:
    Secret() = default;
    explicit Secret(std::size_t n) : data_(n) {}
    explicit Secret(ByteView bytes) : data_(bytes.begin(), bytes.end()) {}
    ~Secret() { clear(); }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
    Secret(Secret&& other) noexcept : data_(std::move(other.data_)) {}
    Secret& operator=(Secret&& other) noexcept {
        if (this != &other) { clear(); data_ = std::move(other.data_); }
        return *this;
    }
    std::uint8_t* data() noexcept { return data_.data(); }
    const std::uint8_t* data() const noexcept { return data_.data(); }
    std::size_t size() const noexcept { return data_.size(); }
    bool empty() const noexcept { return data_.empty(); }
    ByteView view() const noexcept { return {data(), size()}; }
    operator ByteView() const noexcept { return view(); }
    void resize(std::size_t n) {
        // Secret buffers only shrink after allocation; growth could leave a stale allocation.
        if (n > data_.size()) throw CryptoError(ErrorCode::InvalidArgument, "secret buffer cannot grow");
        if (n < data_.size()) OPENSSL_cleanse(data_.data() + n, data_.size() - n);
        data_.resize(n);
    }
    void clear() noexcept { if (!data_.empty()) OPENSSL_cleanse(data_.data(), data_.size()); data_.clear(); }
private:
    Bytes data_;
};
inline ByteView bytes_of(std::string_view value) {
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}
inline bool constant_time_equal(ByteView a, ByteView b) noexcept {
    return a.size() == b.size() && (a.empty() || CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0);
}
}
