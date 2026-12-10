// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/private_message.hpp>
#include <algorithm>
#include <array>
#include <limits>

namespace btx::cryptocore {
namespace {
constexpr std::size_t MAX_PAYLOAD=1024*1024,MAX_WIRE=MAX_PAYLOAD+65536;
constexpr char MAGIC[]="BTXPM1";
[[noreturn]]void bad(){throw CryptoError(ErrorCode::AuthenticationFailed,"private message rejected");}
void number(Bytes& b,std::uint64_t v,unsigned int n){for(unsigned int i=0;i<n;++i)b.push_back(static_cast<std::uint8_t>(v>>(8*(n-i-1))));}
void blob(Bytes& b,ByteView data){if(data.size()>MAX_WIRE)bad();number(b,data.size(),4);b.insert(b.end(),data.begin(),data.end());}
void word(Bytes& b,const std::string& s){if(s.empty()||s.size()>256||!std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=33&&c<=126;}))bad();blob(b,bytes_of(s));}
struct Reader {
    ByteView b;std::size_t p=0;
    ByteView take(std::size_t n){if(n>b.size()-p)bad();auto v=b.subspan(p,n);p+=n;return v;}
    std::uint64_t num(unsigned int n){std::uint64_t v=0;for(auto c:take(n))v=(v<<8)|c;return v;}
    ByteView bytes(std::size_t cap){auto n=num(4);if(n>cap)bad();return take(n);}
    std::string str(){auto s=bytes(256);if(s.empty()||!std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=33&&c<=126;}))bad();return {s.begin(),s.end()};}
};
Bytes header(const MessageBinding& b,Algorithm kem,Algorithm sig){
    if(b.network.size()!=64||!std::all_of(b.network.begin(),b.network.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');})||!b.sequence||!b.expires_at)bad();
    Bytes h(MAGIC,MAGIC+sizeof(MAGIC)-1);h.push_back(1);word(h,algorithm_name(kem));word(h,algorithm_name(sig));
    word(h,b.network);word(h,b.application);word(h,b.sender);word(h,b.recipient);word(h,b.operation_id);number(h,b.sequence,8);number(h,b.expires_at,8);return h;
}
void pair(Algorithm kem,Algorithm sig){
    if(!((kem==Algorithm::MlKem768&&sig==Algorithm::MlDsa44)||(kem==Algorithm::MlKem1024&&sig==Algorithm::MlDsa87)))bad();
}
}
Bytes seal_message(Provider& p,const Key& signer,const Key& recipient,const MessageBinding& b,ByteView plaintext){
    p.require_healthy();if(plaintext.empty()||plaintext.size()>MAX_PAYLOAD)bad();pair(recipient.algorithm(),signer.algorithm());
    Bytes h=header(b,recipient.algorithm(),signer.algorithm());
    auto kem=p.encapsulate(recipient);blob(h,kem.ciphertext);
    const auto salt=p.hash(Digest::Sha384,h);
    auto key=p.hkdf(Digest::Sha384,kem.shared_secret,salt,bytes_of("BTX/CryptoCore/PrivateMessage/Key/v1"),32);
    const auto box=p.seal(key,plaintext,h);Bytes wire=h;
    wire.insert(wire.end(),box.nonce.begin(),box.nonce.end());blob(wire,box.ciphertext);wire.insert(wire.end(),box.tag.begin(),box.tag.end());
    auto signature=p.sign(signer,wire,bytes_of("BTX/CryptoCore/PrivateMessage/v1"));blob(wire,signature);return wire;
}
OpenedMessage open_message(Provider& p,const Key& recipient,const Key& signer,ByteView wire,const std::string& network,const std::string& app,const std::string& sender,const std::string& target,std::uint64_t now,const std::function<bool(const MessageBinding&,ByteView)>& consume){
    p.require_healthy();if(wire.size()>MAX_WIRE||!consume)bad();Reader r{wire};
    if(!constant_time_equal(r.take(sizeof(MAGIC)-1),bytes_of(MAGIC))||r.num(1)!=1)bad();
    Algorithm kem=algorithm_from_name(r.str()),sig=algorithm_from_name(r.str());pair(kem,sig);if(kem!=recipient.algorithm()||sig!=signer.algorithm())bad();
    MessageBinding b{r.str(),r.str(),r.str(),r.str(),r.str(),r.num(8),r.num(8)};
    if(b.network!=network||b.application!=app||b.sender!=sender||b.recipient!=target||!b.sequence||b.expires_at<=now||b.expires_at-now>86400)bad();
    auto ciphertext=r.bytes(4096);const auto aad=wire.first(r.p);AeadBox box;
    auto iv=r.take(12);std::copy(iv.begin(),iv.end(),box.nonce.begin());auto ct=r.bytes(MAX_PAYLOAD);if(ct.empty())bad();box.ciphertext.assign(ct.begin(),ct.end());
    auto tag=r.take(16);std::copy(tag.begin(),tag.end(),box.tag.begin());const auto signed_part=wire.first(r.p);auto signature=r.bytes(65536);
    if(r.p!=wire.size()||!p.verify(signer,signed_part,signature,bytes_of("BTX/CryptoCore/PrivateMessage/v1")))bad();
    auto secret=p.decapsulate(recipient,ciphertext);const auto salt=p.hash(Digest::Sha384,aad);
    auto key=p.hkdf(Digest::Sha384,secret,salt,bytes_of("BTX/CryptoCore/PrivateMessage/Key/v1"),32);
    auto plaintext=p.open(key,box,aad);auto hash=p.hash(Digest::Sha384,wire);
    if(!consume(b,hash))bad();
    return {std::move(b),std::move(plaintext)};
}
}
