// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/crypto.h>
#include <algorithm>

namespace computenet {
namespace cc = btx::cryptocore;
namespace { constexpr std::string_view RECORD_DOMAIN{"BTX/ComputeNet/Record/v1"}; }
CryptoContext::CryptoContext(std::shared_ptr<cc::Provider> provider,bool allow_public_test)
    :m_provider(std::move(provider)),m_allow_public_test(allow_public_test) { Check(); }
void CryptoContext::Check() const
{
    if(!m_provider) throw Error(ErrorCode::CryptoCoreUnavailable,"CryptoCore provider required");
    m_provider->require_healthy();
    if(m_provider->mode()!=cc::Mode::Approved&&!m_allow_public_test) throw Error(ErrorCode::CryptoCoreUnavailable,"approved CryptoCore required; public test requires explicit qualification mode");
}
bool CryptoContext::IsPublicTest() const noexcept { return m_provider&&m_provider->mode()==cc::Mode::PublicTest; }
Id CryptoContext::Hash(std::span<const std::uint8_t> bytes) const
{
    Check();auto digest=m_provider->hash(cc::Digest::Sha256,bytes);if(digest.size()!=32) throw Error(ErrorCode::CryptoCoreUnavailable,"CryptoCore returned invalid digest length");Id out{};std::copy(digest.begin(),digest.end(),out.begin());return out;
}
Id CryptoContext::Identity(std::span<const std::uint8_t> der) const
{
    Check();if(der.empty()||der.size()>4096) throw Error(ErrorCode::SignatureInvalid,"invalid public key length");
    auto key=m_provider->import_public_der(cc::Algorithm::MlDsa87,der);
    auto canonical=m_provider->export_public_der(key);
    if(canonical.size()!=der.size()||!std::equal(canonical.begin(),canonical.end(),der.begin())) throw Error(ErrorCode::SignatureInvalid,"noncanonical public key encoding");
    return Hash(der);
}
Id CryptoContext::RecordId(const Envelope& e) const { return Hash(SigningBytes(e)); }
cc::Key CryptoContext::GenerateIdentity() const { Check();return m_provider->generate_key(cc::Algorithm::MlDsa87); }
void CryptoContext::Sign(Envelope& e,const cc::Key& key) const
{
    Check();if(key.algorithm()!=cc::Algorithm::MlDsa87||!key.has_private()) throw Error(ErrorCode::SignatureInvalid,"dedicated ML-DSA-87 private identity required");
    e.role=RequiredRole(e.kind);e.public_key_der=m_provider->export_public_der(key);e.sender=Identity(e.public_key_der);
    if(IsZero(e.nonce)){auto random=m_provider->random(32);std::copy(random.data(),random.data()+32,e.nonce.begin());}
    const auto canonical=SigningBytes(e);e.signature=m_provider->sign(key,canonical,cc::bytes_of(RECORD_DOMAIN));
    if(e.signature.size()!=4627) throw Error(ErrorCode::SignatureInvalid,"CryptoCore signature length differs from ML-DSA-87");
}
void CryptoContext::Verify(const Envelope& e,const Id& genesis,std::uint64_t now_ms,bool historical) const
{
    Check();const auto canonical=SigningBytes(e); // Bounds and kinds before public-key work.
    if(e.signature.size()!=4627) throw Error(ErrorCode::SignatureInvalid,"invalid ML-DSA-87 signature length");
    if(e.genesis!=genesis) throw Error(ErrorCode::WrongGenesis,"record belongs to a different network");
    if(!historical) {
        if(e.created_ms>now_ms && e.created_ms-now_ms>60000) throw Error(ErrorCode::ClockRollback,"record timestamp exceeds local clock tolerance");
        if(now_ms>=e.expires_ms) throw Error(ErrorCode::Expired,"record has expired");
    }
    if(Identity(e.public_key_der)!=e.sender) throw Error(ErrorCode::SignatureInvalid,"public key does not match sender identity");
    auto key=m_provider->import_public_der(cc::Algorithm::MlDsa87,e.public_key_der);
    if(!m_provider->verify(key,canonical,e.signature,cc::bytes_of(RECORD_DOMAIN))) throw Error(ErrorCode::SignatureInvalid,"ComputeNet signature verification failed");
}
} // namespace computenet
