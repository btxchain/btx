// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/ledger.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstring>
#include <set>
#include <utility>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace computenet {
namespace {
[[noreturn]] void Refuse(ErrorCode code,const char* why){throw Error(code,why);}
void Require(bool condition,ErrorCode code,const char* why){if(!condition)Refuse(code,why);}
void U32(Bytes& b,std::uint32_t n){for(int s=24;s>=0;s-=8)b.push_back(n>>s);}
void U64(Bytes& b,std::uint64_t n){for(int s=56;s>=0;s-=8)b.push_back(n>>s);}
std::uint64_t ReadN(std::span<const std::uint8_t> b,std::size_t& p,unsigned n){Require(p<=b.size()&&n<=b.size()-p,ErrorCode::RecoveryRequired,"truncated journal");std::uint64_t v=0;for(unsigned i=0;i<n;++i)v=(v<<8)|b[p++];return v;}
Id ReadId(std::span<const std::uint8_t>b,std::size_t& p){Require(p<=b.size()&&32<=b.size()-p,ErrorCode::RecoveryRequired,"truncated journal identity");Id id{};std::copy_n(b.begin()+p,32,id.begin());p+=32;return id;}
void AddId(Bytes& b,const Id& id){b.insert(b.end(),id.begin(),id.end());}
Fields PolicyFields(const Policy& p,bool with_digest)
{
    Fields f{{"hosting_enabled",p.hosting_enabled?"true":"false"},{"draining",p.draining?"true":"false"},
        {"revision",std::to_string(p.revision)},{"capacity_slots",std::to_string(p.capacity_slots)},
        {"per_requester_slots",std::to_string(p.per_requester_slots)},{"max_active_ms",std::to_string(p.max_active_ms)},
        {"max_quote_ttl_ms",std::to_string(p.max_quote_ttl_ms)},{"max_offer_ttl_ms",std::to_string(p.max_offer_ttl_ms)},
        {"price_atoms_per_hour",std::to_string(p.price_atoms_per_hour)},{"profile",p.profile},{"runtime",p.runtime},{"region",p.region},
        {"private_workloads_allowed",p.private_workloads_allowed?"true":"false"}};
    if(with_digest)f["digest"]=Hex(p.digest);
    return f;
}
void ValidatePolicy(const Policy& p)
{
    Require(p.revision>0&&p.capacity_slots<=1024&&p.per_requester_slots>0&&p.per_requester_slots<=1024,ErrorCode::InvalidArgument,"invalid policy capacity/revision");
    Require(!p.hosting_enabled||p.capacity_slots>0,ErrorCode::InvalidArgument,"hosting requires positive capacity");
    Require(p.max_active_ms>0&&p.max_active_ms<=MAX_ACTIVE_MS&&p.max_quote_ttl_ms>0&&p.max_quote_ttl_ms<=3600000&&p.max_offer_ttl_ms>0&&p.max_offer_ttl_ms<=3600000,ErrorCode::InvalidArgument,"invalid bounded policy time");
    Require(p.price_atoms_per_hour<=MAX_ATOMS,ErrorCode::InvalidArgument,"policy price exceeds bound");
    Require(!p.private_workloads_allowed,ErrorCode::ConfidentialityUnqualified,"private execution has not been qualified");
    for(const auto& token:{p.profile,p.runtime,p.region})Require(!token.empty()&&token.size()<=128&&std::all_of(token.begin(),token.end(),[](unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.'||c==':';}),ErrorCode::InvalidArgument,"invalid policy token");
}
Policy DecodePolicy(std::span<const std::uint8_t> bytes)
{
    const auto f=DecodeFields(bytes);Require(f.size()==14,ErrorCode::RecoveryRequired,"policy journal field count mismatch");
    auto boolean=[&](const char* name){const auto& value=Field(f,name);Require(value=="true"||value=="false",ErrorCode::RecoveryRequired,"invalid policy boolean");return value=="true";};
    Policy p;p.hosting_enabled=boolean("hosting_enabled");p.draining=boolean("draining");p.revision=Number(f,"revision");p.digest=IdField(f,"digest");p.capacity_slots=Number(f,"capacity_slots",1024);p.per_requester_slots=Number(f,"per_requester_slots",1024);p.max_active_ms=Number(f,"max_active_ms",MAX_ACTIVE_MS);p.max_quote_ttl_ms=Number(f,"max_quote_ttl_ms");p.max_offer_ttl_ms=Number(f,"max_offer_ttl_ms");p.price_atoms_per_hour=Number(f,"price_atoms_per_hour",MAX_ATOMS);p.profile=Field(f,"profile");p.runtime=Field(f,"runtime");p.region=Field(f,"region");p.private_workloads_allowed=boolean("private_workloads_allowed");ValidatePolicy(p);return p;
}
bool Occupies(const Lease& l){return l.state!=LeaseState::Closed&&l.state!=LeaseState::Expired;}
#ifndef _WIN32
void Sync(int fd){while(fsync(fd)!=0){if(errno!=EINTR)Refuse(ErrorCode::PersistenceFailure,"journal fsync failed; service fenced");}}
void WriteAll(int fd,std::span<const std::uint8_t> bytes){std::size_t p=0;while(p<bytes.size()){auto n=write(fd,bytes.data()+p,bytes.size()-p);if(n<0&&errno==EINTR)continue;Require(n>0,ErrorCode::PersistenceFailure,"journal write failed; service fenced");p+=n;}}
std::pair<int,std::string> OpenParent(const std::string& path)
{
    Require(!path.empty()&&path.front()=='/'&&path.back()!='/'&&path.size()<=4096&&path.find('\0')==std::string::npos,ErrorCode::UnsafePath,"absolute private journal path required");
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);Require(fd>=0,ErrorCode::UnsafePath,"cannot open journal root");
    try{
        std::size_t start=1;
        while(true){auto end=path.find('/',start);if(end==std::string::npos)end=path.size();auto part=path.substr(start,end-start);Require(!part.empty()&&part!="."&&part!=".."&&part.size()<=255,ErrorCode::UnsafePath,"unsafe journal path component");
            if(end==path.size()){struct stat st{};Require(fstat(fd,&st)==0&&S_ISDIR(st.st_mode)&&st.st_uid==geteuid()&&(st.st_mode&0077)==0,ErrorCode::UnsafePath,"journal directory must be owned and mode 0700");return{fd,part};}
            const int next=openat(fd,part.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);Require(next>=0,ErrorCode::UnsafePath,"symlink or missing journal ancestor");close(fd);fd=next;struct stat st{};
            Require(fstat(fd,&st)==0&&S_ISDIR(st.st_mode)&&(st.st_uid==0||st.st_uid==geteuid())&&(!(st.st_mode&0022)||((st.st_mode&S_ISVTX)&&st.st_uid==0)),ErrorCode::UnsafePath,"unsafe writable journal ancestor");start=end+1;
        }
    }catch(...){close(fd);throw;}
}
#endif
Bytes ControlBody(const ControlNote& n)
{
    Require(n.kind==NoteKind::Pause||n.kind==NoteKind::Resume||n.kind==NoteKind::Payout||n.kind==NoteKind::Epoch,ErrorCode::InvalidArgument,"unknown control note kind");
    Require(n.sequence>0&&!IsZero(n.nonce)&&!IsZero(n.genesis)&&!IsZero(n.sender)&&!IsZero(n.recipient),ErrorCode::InvalidArgument,"control note is missing identity");
    Require(!IsZero(n.lease_id)&&!IsZero(n.attempt_id),ErrorCode::InvalidArgument,"control note requires a lease and attempt");
    Require(n.expires_ms>n.created_ms&&n.expires_ms-n.created_ms<=MAX_ACTIVE_MS+3600000ULL,ErrorCode::InvalidArgument,"control note validity window is invalid");
    Require(!n.public_key_der.empty()&&n.public_key_der.size()<=4096,ErrorCode::InvalidArgument,"control note public key is invalid");
    Require(n.amount_atoms<=MAX_ATOMS,ErrorCode::InvalidArgument,"control note amount exceeds the asset bound");
    if(n.kind==NoteKind::Pause)Require(IsZero(n.link_id)&&IsZero(n.payer)&&IsZero(n.beneficiary)&&IsZero(n.idempotency_id)&&n.amount_atoms==0,ErrorCode::InvalidArgument,"pause note carries only the meter high-water");
    if(n.kind==NoteKind::Resume)Require(!IsZero(n.link_id)&&IsZero(n.payer)&&IsZero(n.beneficiary)&&IsZero(n.idempotency_id)&&n.amount_atoms==0,ErrorCode::InvalidArgument,"resume note must bind the pause and no payment");
    if(n.kind==NoteKind::Payout)Require(!IsZero(n.receipt_id)&&!IsZero(n.link_id)&&!IsZero(n.payer)&&!IsZero(n.beneficiary)&&!IsZero(n.idempotency_id)&&n.amount_atoms>0,ErrorCode::InvalidArgument,"payout note must bind the exact unpaid obligation");
    if(n.kind==NoteKind::Epoch)Require(!IsZero(n.link_id)&&n.link_id!=n.attempt_id&&IsZero(n.payer)&&IsZero(n.beneficiary)&&IsZero(n.idempotency_id)&&n.amount_atoms==0,ErrorCode::InvalidArgument,"epoch note names the next attempt and no payment");
    Bytes out{'B','T','X','C','N','C','T','L'};out.push_back(1);out.push_back(static_cast<std::uint8_t>(n.kind));
    AddId(out,n.genesis);AddId(out,n.sender);AddId(out,n.recipient);U64(out,n.sequence);AddId(out,n.nonce);U64(out,n.created_ms);U64(out,n.expires_ms);
    AddId(out,n.lease_id);AddId(out,n.attempt_id);AddId(out,n.receipt_id);AddId(out,n.link_id);AddId(out,n.payer);AddId(out,n.beneficiary);AddId(out,n.idempotency_id);U64(out,n.amount_atoms);
    U32(out,static_cast<std::uint32_t>(n.public_key_der.size()));out.insert(out.end(),n.public_key_der.begin(),n.public_key_der.end());return out;
}
} // namespace
Bytes ControlSigningBytes(const ControlNote& note){return ControlBody(note);}
Bytes EncodeControlNote(const ControlNote& note)
{
    Require(note.signature.size()==4627,ErrorCode::SignatureInvalid,"ML-DSA-87 signature length required");
    auto out=ControlBody(note);U32(out,static_cast<std::uint32_t>(note.signature.size()));out.insert(out.end(),note.signature.begin(),note.signature.end());return out;
}
ControlNote DecodeControlNote(std::span<const std::uint8_t> bytes,bool journal)
{
    const auto bad=journal?ErrorCode::RecoveryRequired:ErrorCode::InvalidArgument;
    Require(bytes.size()>=8,bad,"truncated control note");
    constexpr std::array<std::uint8_t,8> magic{'B','T','X','C','N','C','T','L'};
    Require(std::equal(magic.begin(),magic.end(),bytes.begin()),bad,"invalid control note framing");
    std::size_t p=8;Require(ReadN(bytes,p,1)==1,bad,"unsupported control note version");const auto kind=ReadN(bytes,p,1);
    ControlNote n;Require(kind==1||kind==2||kind==3||kind==4,bad,"unknown control note kind");n.kind=static_cast<NoteKind>(kind);
    n.genesis=ReadId(bytes,p);n.sender=ReadId(bytes,p);n.recipient=ReadId(bytes,p);n.sequence=ReadN(bytes,p,8);n.nonce=ReadId(bytes,p);n.created_ms=ReadN(bytes,p,8);n.expires_ms=ReadN(bytes,p,8);
    n.lease_id=ReadId(bytes,p);n.attempt_id=ReadId(bytes,p);n.receipt_id=ReadId(bytes,p);n.link_id=ReadId(bytes,p);n.payer=ReadId(bytes,p);n.beneficiary=ReadId(bytes,p);n.idempotency_id=ReadId(bytes,p);n.amount_atoms=ReadN(bytes,p,8);
    const auto key_len=ReadN(bytes,p,4);Require(key_len>0&&key_len<=4096&&p<=bytes.size()&&key_len<=bytes.size()-p,bad,"invalid control note public key");
    n.public_key_der=Bytes(bytes.begin()+p,bytes.begin()+p+key_len);p+=key_len;
    Bytes expected;try{expected=ControlBody(n);}catch(const Error& error){if(journal)Refuse(ErrorCode::RecoveryRequired,error.what());throw;}
    auto prefix=bytes.subspan(0,p);Require(expected.size()==prefix.size()&&std::equal(expected.begin(),expected.end(),prefix.begin()),bad,"control note is not canonical");
    const auto sig_len=ReadN(bytes,p,4);Require(sig_len==4627&&p<=bytes.size()&&sig_len<=bytes.size()-p,ErrorCode::SignatureInvalid,"ML-DSA-87 signature length required");
    n.signature=Bytes(bytes.begin()+p,bytes.begin()+p+sig_len);p+=sig_len;Require(p==bytes.size(),bad,"trailing control note bytes");return n;
}

namespace {
struct Accounts {
    Policy policy;
    bool policy_installed{false};
    std::map<Id,Lease> leases;
    std::map<Id,Obligation> obligations;
    std::map<std::pair<Id,Kind>,std::uint64_t> sequences;
    std::map<std::pair<Id,Id>,Id> reservations;
    std::map<Id,Id> quote_leases;
    std::map<Id,Id> request_quotes;
    std::map<Id,Id> mandate_leases;
    std::map<Id,Id> ready_records;
    std::set<Id> jobs;
    std::set<Id> revoked;
    std::map<Id,ControlNote> notes;
    std::map<Id,PayoutRequest> payouts;
    std::map<Id,Id> payout_by_idempotency;
    std::map<Id,Id> payout_by_obligation;
    std::set<Id> suppressed;
    std::map<std::pair<Id,std::uint8_t>,std::uint64_t> control_sequences;
    std::uint64_t owner_epoch{0};
    std::uint64_t last_now_ms{0};
};
} // namespace
struct Ledger::State : Accounts {
    std::map<Id,Envelope> records;
};
// Works on a copy of the accounts and borrows the retained records, which can
// be thousands. A change adds at most one record, and that is taken back unless
// the change is committed.
struct Ledger::Change {
    explicit Change(State& state):current(state) { static_cast<Accounts&>(next)=state;next.records.swap(state.records); }
    ~Change() { if(committed)return;if(added)next.records.erase(*added);current.records.swap(next.records); }
    Change(const Change&)=delete;
    Change& operator=(const Change&)=delete;
    void Commit() noexcept { current=std::move(next);committed=true; }
    State& current;
    State next;
    std::optional<Id> added;
    bool committed{false};
};
const char* StateName(LeaseState state) noexcept
{
    switch(state){case LeaseState::Held:return"HELD";case LeaseState::Acknowledged:return"ACKNOWLEDGED";case LeaseState::JobAdmitted:return"JOB_ADMITTED";case LeaseState::Ready:return"READY";case LeaseState::Running:return"RUNNING";case LeaseState::Paused:return"PAUSED";case LeaseState::Draining:return"DRAINING";case LeaseState::Interrupted:return"INTERRUPTED";case LeaseState::StopAttested:return"STOP_ATTESTED";case LeaseState::Closed:return"CLOSED";case LeaseState::Expired:return"EXPIRED";}return"UNKNOWN";
}
Ledger::Ledger(std::shared_ptr<CryptoContext> crypto,LedgerConfig config):m_crypto(std::move(crypto)),m_config(std::move(config)),m_state(std::make_unique<State>())
{
    Require(m_crypto&&!IsZero(m_config.genesis)&&!IsZero(m_config.provider_identity)&&!IsZero(m_config.owner_identity),ErrorCode::InvalidArgument,"ledger requires exact network/provider/owner anchors");
    Require(m_config.max_records>0&&m_config.max_records<=100000&&m_config.max_page_size>0&&m_config.max_page_size<=1000&&m_config.max_journal_bytes>=1024&&m_config.max_journal_bytes<=1024ULL*1024*1024,ErrorCode::InvalidArgument,"invalid ledger bounds");
    try{OpenAndReplay();}catch(...){
#ifndef _WIN32
        if(m_fd>=0)close(m_fd);
    if(m_directory_fd>=0)close(m_directory_fd);
#endif
        m_fd=-1;m_directory_fd=-1;throw;
    }
}
Ledger::~Ledger(){
#ifndef _WIN32
    if(m_fd>=0)close(m_fd);
    if(m_directory_fd>=0)close(m_directory_fd);
#endif
}
void Ledger::Check() const {Require(!m_fenced,ErrorCode::RecoveryRequired,"ComputeNet journal fenced; reconcile before admitting more work");m_crypto->Provider()->require_healthy();}
void Ledger::OpenAndReplay()
{
#ifdef _WIN32
    Refuse(ErrorCode::SandboxUnavailable,"durable ComputeNet journal is not qualified on this platform");
#else
    auto parent=OpenParent(m_config.journal_path);m_directory_fd=parent.first;
    m_fd=openat(m_directory_fd,parent.second.c_str(),O_RDWR|O_CREAT|O_APPEND|O_CLOEXEC|O_NOFOLLOW,0600);
    Require(m_fd>=0,ErrorCode::UnsafePath,"cannot open private ComputeNet journal");struct stat st{};
    Require(fstat(m_fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&(st.st_mode&0077)==0&&st.st_nlink==1,ErrorCode::UnsafePath,"unsafe journal ownership, mode or hardlink");
    Require(flock(m_fd,LOCK_EX|LOCK_NB)==0,ErrorCode::Conflict,"ComputeNet journal already held by another process");
    Bytes header{'B','T','X','C','N','J','0','1'};AddId(header,m_config.genesis);AddId(header,m_config.provider_identity);AddId(header,m_config.owner_identity);
    if(st.st_size==0){WriteAll(m_fd,header);Sync(m_fd);Sync(m_directory_fd);m_journal_size=header.size();m_journal_hash=m_crypto->Hash(header);return;}
    Require(st.st_size>=static_cast<off_t>(header.size())&&static_cast<std::uint64_t>(st.st_size)<=m_config.max_journal_bytes,ErrorCode::RecoveryRequired,"journal size or header is invalid");
    Bytes bytes(st.st_size);std::size_t done=0;while(done<bytes.size()){auto n=pread(m_fd,bytes.data()+done,bytes.size()-done,done);if(n<0&&errno==EINTR)continue;Require(n>0,ErrorCode::PersistenceFailure,"journal read failed");done+=n;}
    Require(std::equal(header.begin(),header.end(),bytes.begin()),ErrorCode::WrongGenesis,"journal network/provider/owner anchors mismatch");
    m_journal_hash=m_crypto->Hash(header);std::size_t pos=header.size();
    while(pos<bytes.size()){
        const auto start=pos;const auto len=ReadN(bytes,pos,4);Require(len>0&&len<=MAX_FRAME_BYTES+9,ErrorCode::RecoveryRequired,"invalid journal record length");
        const auto seq=ReadN(bytes,pos,8);const auto prev=ReadId(bytes,pos);Require(seq==m_journal_sequence+1&&prev==m_journal_hash,ErrorCode::RecoveryRequired,"journal sequence or hash chain mismatch");
        Require(pos<=bytes.size()&&len+32<=bytes.size()-pos,ErrorCode::RecoveryRequired,"torn journal tail; no automatic truncation");const auto type=bytes[pos++];auto payload=std::span<const std::uint8_t>(bytes).subspan(pos,len-1);pos+=len-1;const auto digest=m_crypto->Hash(std::span<const std::uint8_t>(bytes).subspan(start,pos-start));const auto stored=ReadId(bytes,pos);Require(digest==stored,ErrorCode::RecoveryRequired,"journal record digest mismatch");
        if(type==1){auto policy=DecodePolicy(payload);Require(policy.digest==m_crypto->Hash(EncodeFields(PolicyFields(policy,false))),ErrorCode::RecoveryRequired,"policy digest mismatch");Require(!m_state->policy_installed||policy.revision>m_state->policy.revision,ErrorCode::RecoveryRequired,"policy revision rollback");m_state->policy=policy;m_state->policy_installed=true;}
        else if(type==2){std::size_t p=0;const auto now=ReadN(payload,p,8);auto record=DecodeEnvelope(payload.subspan(p));ApplyTo(*m_state,record,now,true);}
        else if(type==3){std::size_t p=0;auto lease_id=ReadId(payload,p);auto attempt=ReadId(payload,p);auto stop=ReadId(payload,p);Require(p==payload.size(),ErrorCode::RecoveryRequired,"invalid stop observation record");auto it=m_state->leases.find(lease_id);Require(it!=m_state->leases.end()&&it->second.attempt_id==attempt&&it->second.state==LeaseState::StopAttested,ErrorCode::RecoveryRequired,"invalid physical stop journal ordering");auto r=m_state->records.find(stop);Require(r!=m_state->records.end()&&r->second.kind==Kind::Stop&&IdField(r->second.fields,"lease_id")==lease_id,ErrorCode::RecoveryRequired,"physical stop journal record binding mismatch");it->second.state=LeaseState::Closed;it->second.process_stop_observed=true;}
        else if(type==4){std::size_t p=0;const auto now=ReadN(payload,p,8);Require(p==payload.size()&&now>=m_state->last_now_ms,ErrorCode::RecoveryRequired,"invalid reservation expiry journal time");for(auto& [key,lease]:m_state->leases)if((lease.state==LeaseState::Held||lease.state==LeaseState::Acknowledged)&&IsZero(lease.job_id)&&now>=lease.deadline_ms){lease.state=LeaseState::Expired;lease.recovery_required=false;}m_state->last_now_ms=now;}
        else if(type==5){std::size_t p=0;const auto lid=ReadId(payload,p),attempt=ReadId(payload,p),job=ReadId(payload,p);Require(p==payload.size(),ErrorCode::RecoveryRequired,"invalid no-execution observation record");auto it=m_state->leases.find(lid);Require(it!=m_state->leases.end()&&it->second.attempt_id==attempt&&it->second.job_id==job&&!IsZero(job),ErrorCode::RecoveryRequired,"no-execution identity binding mismatch");auto& lease=it->second;Require((lease.state==LeaseState::JobAdmitted||lease.state==LeaseState::Interrupted||lease.state==LeaseState::Draining)&&!lease.execution_started&&lease.active_ms==0&&IsZero(lease.result_id)&&IsZero(lease.meter_epoch)&&!m_state->ready_records.contains(lid),ErrorCode::RecoveryRequired,"no-execution observation contradicts durable lease state");lease.state=LeaseState::Closed;lease.no_execution_confirmed=true;lease.recovery_required=false;}
        else if(type==6){std::size_t p=0;const auto now=ReadN(payload,p,8);auto note=DecodeControlNote(payload.subspan(p),true);ApplyControlTo(*m_state,note,now,true);}
        else if(type==7)ApplyCheckpointPayload(*m_state,payload,true);
        else Refuse(ErrorCode::RecoveryRequired,"unsupported journal event version");
        m_journal_hash=digest;m_journal_sequence=seq;
    }
    m_journal_size=bytes.size();
    // Restart fences every admitted hold, including a paused one. It does not
    // expire that hold, close it, or turn a never-started job into a reap.
    for(auto& [id,lease]:m_state->leases)if(Occupies(lease)&&!IsZero(lease.job_id))lease.recovery_required=true;
#endif
}
std::uint64_t Ledger::JournalLimit(bool safety) const
{
    const std::uint64_t safety_reserve=safety?0:std::min<std::uint64_t>(m_config.max_journal_bytes/8,2ULL*1024*1024);
    return m_config.max_journal_bytes>safety_reserve?m_config.max_journal_bytes-safety_reserve:m_config.max_journal_bytes;
}
bool Ledger::HasRoom(const State& state,std::uint64_t entries_per_lease,std::uint64_t new_leases) const
{
    auto leases=new_leases;for(const auto& [id,l]:state.leases)if(Occupies(l))++leases;
    const auto limit=JournalLimit(false);
    return m_journal_size<=limit&&leases*entries_per_lease<=(limit-m_journal_size)/JOURNAL_ENTRY_BYTES;
}
bool Ledger::HasMeterRoom() const {std::lock_guard lock(m_mutex);return HasRoom(*m_state,LEASE_CLOSING_ENTRIES,0);}
void Ledger::Append(std::uint8_t type,std::span<const std::uint8_t> payload,bool safety)
{
    Check();Require(payload.size()<=MAX_FRAME_BYTES+8,ErrorCode::FrameTooLarge,"journal payload too large");Bytes record;U32(record,payload.size()+1);U64(record,m_journal_sequence+1);AddId(record,m_journal_hash);record.push_back(type);record.insert(record.end(),payload.begin(),payload.end());auto hash=m_crypto->Hash(record);AddId(record,hash);
    const std::uint64_t limit=JournalLimit(safety);
    Require(m_journal_size<=limit&&record.size()<=limit-m_journal_size,ErrorCode::ResourceExhausted,"journal quota reached; drain and archive with retained highwaters");
#ifdef _WIN32
    Refuse(ErrorCode::SandboxUnavailable,"journal platform unsupported");
#else
    try{WriteAll(m_fd,record);Sync(m_fd);}catch(...){m_fenced=true;throw;}
    m_journal_size+=record.size();++m_journal_sequence;m_journal_hash=hash;
#endif
}
void Ledger::SetPolicy(const Policy& supplied)
{
    std::lock_guard lock(m_mutex);Check();ValidatePolicy(supplied);Policy policy=supplied;policy.digest=m_crypto->Hash(EncodeFields(PolicyFields(policy,false)));
    Require(IsZero(supplied.digest)||supplied.digest==policy.digest,ErrorCode::InvalidArgument,"supplied policy digest mismatch");Require(!m_state->policy_installed||policy.revision>m_state->policy.revision,ErrorCode::PolicyChanged,"policy revision must increase");
    std::uint64_t occupied=0;for(const auto& [id,l]:m_state->leases)if(Occupies(l))occupied+=l.slots;Require(policy.capacity_slots>=occupied,ErrorCode::ResourceExhausted,"policy cannot erase active resource holds");
    Append(1,EncodeFields(PolicyFields(policy,true)),true);m_state->policy=policy;m_state->policy_installed=true;
}
Policy Ledger::GetPolicy() const {std::lock_guard lock(m_mutex);return m_state->policy;}
std::uint64_t Ledger::NextSequence(const Id& sender) const {std::lock_guard lock(m_mutex);std::uint64_t highest=0;for(const auto& [key,value]:m_state->sequences)if(key.first==sender)highest=std::max(highest,value);Require(highest<UINT64_MAX,ErrorCode::ResourceExhausted,"identity sequence exhausted");return highest+1;}
std::uint64_t Ledger::OwnerEpoch() const {std::lock_guard lock(m_mutex);return m_state->owner_epoch;}
std::size_t Ledger::ExpireReservations(std::uint64_t now_ms)
{
    std::lock_guard lock(m_mutex);Check();
    std::vector<Id> expired;
    for(const auto& [id,l]:m_state->leases)if((l.state==LeaseState::Held||l.state==LeaseState::Acknowledged)&&IsZero(l.job_id)&&now_ms>=l.deadline_ms)expired.push_back(id);
    if(expired.empty())return 0;
    Require(now_ms>=m_state->last_now_ms,ErrorCode::ClockRollback,"expiry clock moved behind committed time");
    Bytes payload;U64(payload,now_ms);Append(4,payload,true);
    for(const auto& id:expired){auto& lease=m_state->leases.at(id);lease.state=LeaseState::Expired;lease.recovery_required=false;}
    m_state->last_now_ms=now_ms;return expired.size();
}
std::vector<Lease> Ledger::GetLeases() const {std::lock_guard lock(m_mutex);std::vector<Lease> out;for(const auto& [id,l]:m_state->leases)out.push_back(l);return out;}
std::optional<Lease> Ledger::FindJob(const Id& job) const {std::lock_guard lock(m_mutex);for(const auto& [id,l]:m_state->leases)if(l.job_id==job)return l;return std::nullopt;}
ApplyResult Ledger::Apply(const Envelope& envelope,std::uint64_t now_ms)
{
    std::lock_guard lock(m_mutex);Check();Change change(*m_state);auto result=ApplyTo(change.next,envelope,now_ms,false);if(result.duplicate)return result;
    change.added=result.record_id;
    // A fault ends a lease and is written once, so it may use the reserve too.
    const bool safety=envelope.kind==Kind::Revoke||envelope.kind==Kind::Cancel||envelope.kind==Kind::Stop||envelope.kind==Kind::Fault;
    Bytes body;U64(body,now_ms);auto wire=EncodeEnvelope(envelope);body.insert(body.end(),wire.begin(),wire.end());Append(2,body,safety);change.Commit();return result;
}
ApplyResult Ledger::ApplyTo(State& s,const Envelope& e,std::uint64_t now_ms,bool replay)
{
    const auto id=m_crypto->RecordId(e);auto existing=s.records.find(id);const bool known=existing!=s.records.end()||s.suppressed.contains(id);
    m_crypto->Verify(e,m_config.genesis,now_ms,replay||known);
    if(known){ApplyResult r{id,{},true};if(e.fields.contains("lease_id"))r.lease_id=IdField(e.fields,"lease_id");return r;}
    const bool safety_kind=e.kind==Kind::Revoke||e.kind==Kind::Cancel||e.kind==Kind::Stop;
    const bool advisory_kind=e.kind==Kind::CommercialTerms||e.kind==Kind::ReputationStatement;
    const std::size_t safety_reserve=(replay||safety_kind)?0:(m_config.max_records>=8?std::min<std::size_t>(64,m_config.max_records/8):(m_config.max_records>1?1:0));
    const std::size_t record_limit=m_config.max_records>safety_reserve?m_config.max_records-safety_reserve:m_config.max_records;
    Require(s.records.size()<record_limit,ErrorCode::ResourceExhausted,"record quota reached");
    if(!replay&&advisory_kind){
        const std::size_t advisory_cap=std::max<std::size_t>(1,m_config.max_records/4);
        std::size_t advisory_count=0;
        for(const auto& [rid,rec]:s.records)if(rec.kind==Kind::CommercialTerms||rec.kind==Kind::ReputationStatement)++advisory_count;
        Require(advisory_count<advisory_cap,ErrorCode::ResourceExhausted,"advisory record quota reached");
    }
    Require(now_ms>=s.last_now_ms,ErrorCode::ClockRollback,"local clock moved behind committed journal time");
    const auto sequence_key=std::make_pair(e.sender,e.kind);auto high=s.sequences.find(sequence_key);Require(high==s.sequences.end()||e.sequence>high->second,ErrorCode::Replay,"record sequence did not advance");
    const auto& f=e.fields;ApplyResult result{id,{},false};
    auto record=[&](const Id& ref,Kind kind)->const Envelope&{auto it=s.records.find(ref);Require(it!=s.records.end(),ErrorCode::NotFound,"referenced record not found");Require(it->second.kind==kind,ErrorCode::Conflict,"reference has wrong record kind");return it->second;};
    auto local_provider=[&](){Require(e.sender==m_config.provider_identity,ErrorCode::WrongRole,"record not signed by configured provider");};
    auto local_recipient=[&](){Require(e.recipient==m_config.provider_identity,ErrorCode::WrongRecipient,"record addressed to another provider");};
    auto active_mandate=[&](const Lease& l){const auto& mandate=record(l.mandate_id,Kind::Mandate);Require(!s.revoked.contains(l.mandate_id)&&Number(mandate.fields,"revocation_epoch")==s.owner_epoch&&now_ms<mandate.expires_ms,ErrorCode::SpendNotAuthorized,"mandate revoked, stale or expired");};
    if(e.kind==Kind::Offer){
        Require(e.expires_ms-e.created_ms<=3600000,ErrorCode::Expired,"offer validity exceeds limit");
        Require(Field(f,"isolation_profile")!="NONE",ErrorCode::SandboxUnavailable,"unisolated offers are unsupported");
        if(e.sender==m_config.provider_identity){Require(s.policy_installed&&s.policy.hosting_enabled&&!s.policy.draining,ErrorCode::HostingDisabled,"provider hosting disabled");Require(IdField(f,"policy_digest")==s.policy.digest&&Field(f,"profile_id")==s.policy.profile&&Field(f,"runtime_profile")==s.policy.runtime&&Field(f,"region")==s.policy.region&&Number(f,"price_atoms_per_hour")==s.policy.price_atoms_per_hour&&Number(f,"capacity_slots")<=s.policy.capacity_slots&&Number(f,"max_active_ms")<=s.policy.max_active_ms,ErrorCode::PolicyChanged,"offer differs from current operator policy");}
    }else if(e.kind==Kind::Capability){Require(Number(f,"max_control_frame_bytes")<=MAX_FRAME_BYTES,ErrorCode::FrameTooLarge,"capability frame limit exceeds native bound");
    }else if(e.kind==Kind::QuoteRequest){
        local_recipient();Require(s.policy_installed&&s.policy.hosting_enabled&&!s.policy.draining,ErrorCode::HostingDisabled,"provider is not admitting quote requests");
        const auto& offer=record(IdField(f,"offer_id"),Kind::Offer);
        Require(offer.sender==m_config.provider_identity&&now_ms<offer.expires_ms,ErrorCode::Expired,"quote request references an expired or foreign offer");
        Require(IdField(offer.fields,"policy_digest")==s.policy.digest,ErrorCode::PolicyChanged,"quote request references an obsolete operator policy");
        Require(Number(f,"max_active_ms")<=s.policy.max_active_ms&&Number(f,"max_active_ms")<=Number(offer.fields,"max_active_ms")&&Number(f,"slots")<=s.policy.capacity_slots&&Number(f,"slots")<=Number(offer.fields,"capacity_slots"),ErrorCode::ResourceExhausted,"quote request exceeds advertised resource bounds");
        Require(Number(f,"max_atoms")>=CumulativeCharge(Number(offer.fields,"price_atoms_per_hour"),Number(f,"max_active_ms")),ErrorCode::SpendNotAuthorized,"quote request cap is below advertised exact rate");
    }else if(e.kind==Kind::Quote){
        local_provider();Require(s.policy_installed&&s.policy.hosting_enabled&&!s.policy.draining,ErrorCode::HostingDisabled,"provider is not admitting new quotes");
        const auto& offer=record(IdField(f,"offer_id"),Kind::Offer);Require(offer.sender==e.sender&&now_ms<offer.expires_ms,ErrorCode::Expired,"offer expired or belongs to another provider");
        Require(e.recipient==IdField(f,"requester_identity"),ErrorCode::WrongRecipient,"quote requester binding mismatch");
        Require(IdField(f,"policy_digest")==s.policy.digest&&Field(f,"profile_id")==s.policy.profile&&Field(f,"runtime_profile")==s.policy.runtime&&Field(f,"price_atoms_per_hour")==Field(offer.fields,"price_atoms_per_hour")&&IdField(offer.fields,"policy_digest")==s.policy.digest,ErrorCode::PolicyChanged,"quote changed advertised policy or rate");
        Require(Number(f,"max_active_ms")<=s.policy.max_active_ms&&Number(f,"slots")<=s.policy.capacity_slots&&e.expires_ms-e.created_ms<=s.policy.max_quote_ttl_ms,ErrorCode::ResourceExhausted,"quote exceeds provider limits");
        Require(Number(f,"max_atoms")==CumulativeCharge(Number(f,"price_atoms_per_hour"),Number(f,"max_active_ms"))&&Number(f,"fee_cap_atoms")==0,ErrorCode::InvalidArgument,"quote must bind exact resource rate; wallet fees are separately authorized");
        Require(Number(f,"ready_deadline_ms")>now_ms&&Number(f,"ready_deadline_ms")-now_ms<=3600000,ErrorCode::Expired,"invalid readiness deadline");
        const auto request_id=IdField(f,"request_id",true);
        if(!IsZero(request_id)){
            const auto& request=record(request_id,Kind::QuoteRequest);
            Require(!s.request_quotes.contains(request_id),ErrorCode::Conflict,"quote request already has an immutable response");
            Require(request.sender==e.recipient&&request.recipient==e.sender&&now_ms<request.expires_ms,ErrorCode::WrongRecipient,"quote response requester/provider or expiry mismatch");
            for(const char* key:{"offer_id","artifact_digest","input_digest","max_active_ms","slots"})Require(Field(f,key)==Field(request.fields,key),ErrorCode::Conflict,"quote response changed signed request terms");
            Require(Number(f,"max_atoms")<=Number(request.fields,"max_atoms"),ErrorCode::SpendNotAuthorized,"quote exceeds requester maximum amount");
            s.request_quotes.emplace(request_id,id);
        }
    }else if(e.kind==Kind::Mandate){
        local_recipient();Require(e.sender==m_config.owner_identity,ErrorCode::SpendNotAuthorized,"mandate issuer is not local owner trust anchor");const auto& q=record(IdField(f,"quote_id"),Kind::Quote);
        Require(IdField(f,"provider_identity")==m_config.provider_identity&&IdField(f,"requester_identity")==q.recipient&&Field(f,"asset")==Field(q.fields,"asset"),ErrorCode::SpendNotAuthorized,"mandate principal/provider/asset mismatch");
        Require(Number(f,"revocation_epoch")==s.owner_epoch&&Number(f,"max_atoms")>=Number(q.fields,"max_atoms")&&Number(f,"max_active_ms")>=Number(q.fields,"max_active_ms")&&Number(f,"slots")>=Number(q.fields,"slots"),ErrorCode::SpendNotAuthorized,"mandate limits insufficient or epoch stale");
    }else if(e.kind==Kind::Revoke){
        local_recipient();Require(e.sender==m_config.owner_identity,ErrorCode::SpendNotAuthorized,"revocation issuer is not local owner");const auto mid=IdField(f,"mandate_id");record(mid,Kind::Mandate);Require(Number(f,"revocation_epoch")>s.owner_epoch,ErrorCode::Replay,"revocation epoch must advance");s.owner_epoch=Number(f,"revocation_epoch");s.revoked.insert(mid);
        // The owner's epoch invalidates every older mandate immediately. A
        // signed revocation stops new billing before asynchronous child drain.
        // Unlaunched holds have no process; admitted work retains its slot until
        // an independently observed reap or a qualified no-start tombstone.
        for(auto& [key,lease]:s.leases)if(Occupies(lease)){
            if((lease.state==LeaseState::Held||lease.state==LeaseState::Acknowledged)&&IsZero(lease.job_id)){lease.state=LeaseState::Closed;lease.no_execution_confirmed=true;lease.recovery_required=false;}
            else if(lease.state!=LeaseState::StopAttested){lease.state=LeaseState::Draining;lease.cancel_ms=now_ms;}
        }
    }else if(e.kind==Kind::Reservation){
        local_recipient();const auto qid=IdField(f,"quote_id"),mid=IdField(f,"mandate_id"),lid=IdField(f,"lease_id"),attempt=IdField(f,"attempt_id");result.lease_id=lid;
        const auto idem=std::make_pair(e.sender,IdField(f,"idempotency_key"));auto duplicate=s.reservations.find(idem);if(duplicate!=s.reservations.end()){const auto& prior=s.records.at(duplicate->second);Require(prior.fields==e.fields,ErrorCode::Conflict,"idempotency key reused for different reservation");return{duplicate->second,lid,true};}
        Require(!s.leases.contains(lid)&&!s.quote_leases.contains(qid)&&!s.mandate_leases.contains(mid),ErrorCode::Conflict,"lease, quote or mandate already reserved");
        Require(s.policy_installed&&s.policy.hosting_enabled&&!s.policy.draining,ErrorCode::HostingDisabled,"provider not accepting new work");
        const auto& q=record(qid,Kind::Quote);const auto& mandate=record(mid,Kind::Mandate);
        Require(q.sender==m_config.provider_identity&&q.recipient==e.sender&&IdField(mandate.fields,"requester_identity")==e.sender&&IdField(mandate.fields,"quote_id")==qid&&mandate.sender==m_config.owner_identity,ErrorCode::SpendNotAuthorized,"reservation principal or authority chain mismatch");
        Require(now_ms<q.expires_ms&&now_ms<mandate.expires_ms&&now_ms<Number(q.fields,"ready_deadline_ms"),ErrorCode::Expired,"quote, mandate or reservation deadline expired");
        Require(!s.revoked.contains(mid)&&Number(mandate.fields,"revocation_epoch")==s.owner_epoch,ErrorCode::SpendNotAuthorized,"mandate revoked or stale");
        Require(IdField(q.fields,"policy_digest")==s.policy.digest,ErrorCode::PolicyChanged,"operator policy changed since quote");
        std::uint64_t occupied=0,buyer=0;for(const auto& [key,l]:s.leases)if(Occupies(l)){Require(!l.recovery_required,ErrorCode::RecoveryRequired,"existing worker state needs physical reconciliation");occupied+=l.slots;if(l.requester==e.sender)buyer+=l.slots;}
        const auto slots=Number(q.fields,"slots");Require(slots<=s.policy.capacity_slots&&occupied<=s.policy.capacity_slots-slots&&slots<=s.policy.per_requester_slots&&buyer<=s.policy.per_requester_slots-slots,ErrorCode::ResourceExhausted,"atomic provider/requester capacity exhausted");
        Require(replay||HasRoom(s,LEASE_START_ENTRIES,1),ErrorCode::ResourceExhausted,"journal has no room for another lease; drain and archive with retained highwaters");
        Lease l;l.id=lid;l.quote_id=qid;l.mandate_id=mid;l.requester=e.sender;l.provider=m_config.provider_identity;l.attempt_id=attempt;l.artifact_digest=IdField(q.fields,"artifact_digest");l.policy_digest=IdField(q.fields,"policy_digest");l.profile=Field(q.fields,"profile_id");l.slots=slots;l.max_active_ms=Number(q.fields,"max_active_ms");l.max_atoms=Number(q.fields,"max_atoms");l.price_atoms_per_hour=Number(q.fields,"price_atoms_per_hour");l.deadline_ms=Number(q.fields,"ready_deadline_ms");l.mandate_expires_ms=mandate.expires_ms;
        s.leases.emplace(lid,l);s.reservations.emplace(idem,id);s.quote_leases.emplace(qid,lid);s.mandate_leases.emplace(mid,lid);
    }else if(e.kind==Kind::CommercialTerms){
        local_recipient();
        Require(Field(f,"native_asset")=="BTX",ErrorCode::InvalidArgument,"native asset must be BTX");
        const auto native_price=Number(f,"native_price_atoms_per_hour",MAX_ATOMS);
        const auto price=Number(f,"price_per_hour",MAX_ATOMS);
        const auto& unit=Field(f,"unit_code");
        Require(unit.size()>=2&&unit.size()<=8&&std::all_of(unit.begin(),unit.end(),[](unsigned char c){return (c>='A'&&c<='Z')||(c>='0'&&c<='9');}),ErrorCode::InvalidArgument,"unit_code must match [A-Z0-9]{2,8}");
        const auto& name=Field(f,"operator_name");
        Require(name.size()>=1&&name.size()<=128&&std::all_of(name.begin(),name.end(),[](unsigned char c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='.'||c==':'||c=='-';}),ErrorCode::InvalidArgument,"operator_name must match [A-Za-z0-9_.:-]{1,128}");
        const auto qid=IdField(f,"quote_id",true);const auto oid=IdField(f,"offer_id");IdField(f,"unit_account_id");
        (void)record(oid,Kind::Offer);
        if(!IsZero(qid))(void)record(qid,Kind::Quote);
        if(unit=="BTX"){Require(price==native_price,ErrorCode::InvalidArgument,"BTX unit price must equal the native price");IdField(f,"swapnet_operator_id",true);}
        else IdField(f,"swapnet_operator_id");
    }else if(e.kind==Kind::ReputationStatement){
        local_recipient();
        const auto& service=Field(f,"service_id");
        Require(service=="1"||service=="2"||service=="3",ErrorCode::InvalidArgument,"service_id must be 1, 2, or 3");
        Number(f,"cancelled",UINT32_MAX);Number(f,"completed",UINT32_MAX);Number(f,"faulted",UINT32_MAX);
        Number(f,"observed_through_ms");IdField(f,"subject_identity");
    }else{
        const auto lid=IdField(f,"lease_id");result.lease_id=lid;auto it=s.leases.find(lid);Require(it!=s.leases.end(),ErrorCode::NotFound,"lease not found");auto& l=it->second;
        Require(IdField(f,"attempt_id")==l.attempt_id,ErrorCode::Conflict,"attempt substitution rejected");
        if(e.role==Role::Provider){Require(e.sender==l.provider&&e.recipient==l.requester,ErrorCode::WrongRole,"provider/requester signature binding mismatch");}
        else{Require(e.sender==l.requester&&e.recipient==l.provider,ErrorCode::WrongRole,"requester/provider signature binding mismatch");}
        if(f.contains("quote_id"))Require(IdField(f,"quote_id")==l.quote_id,ErrorCode::Conflict,"quote substitution rejected");
        if(f.contains("job_id")&&e.kind!=Kind::Job)Require(IdField(f,"job_id")==l.job_id,ErrorCode::Conflict,"job substitution rejected");
        if(e.kind!=Kind::Cancel&&e.kind!=Kind::Stop&&e.kind!=Kind::Fault&&e.kind!=Kind::Acceptance&&e.kind!=Kind::Result)Require(!l.recovery_required,ErrorCode::RecoveryRequired,"lease requires physical recovery before continuation");
        if(e.kind==Kind::LeaseAck){Require(l.state==LeaseState::Held,ErrorCode::InvalidState,"lease ACK requires held reservation");Require(now_ms<l.deadline_ms&&Number(f,"max_active_ms")==l.max_active_ms&&Field(f,"profile_id")==l.profile,ErrorCode::Conflict,"lease acknowledgment changes reserved terms");active_mandate(l);l.state=LeaseState::Acknowledged;}
        else if(e.kind==Kind::Job){
            Require(l.state==LeaseState::Acknowledged,ErrorCode::InvalidState,"job requires provider acknowledgment");active_mandate(l);Require(now_ms<l.deadline_ms&&l.policy_digest==s.policy.digest&&s.policy.hosting_enabled&&!s.policy.draining,ErrorCode::PolicyChanged,"new job no longer admitted by local policy");const auto& q=record(l.quote_id,Kind::Quote);
            Require(IdField(f,"artifact_digest")==l.artifact_digest&&IdField(f,"input_digest")==IdField(q.fields,"input_digest")&&IdField(f,"policy_digest")==l.policy_digest&&Field(f,"runtime_profile")==Field(q.fields,"runtime_profile"),ErrorCode::Conflict,"job artifact/input/runtime binding mismatch");
            Require(Field(f,"data_class")=="PUBLIC",ErrorCode::ConfidentialityUnqualified,"private workloads are not qualified");Require(Number(f,"max_output_bytes")>=32&&Number(f,"max_output_bytes")<=16*1024*1024,ErrorCode::ResourceExhausted,"job output cap invalid");l.job_id=IdField(f,"job_id");Require(s.jobs.insert(l.job_id).second,ErrorCode::Conflict,"job identity already admitted");l.state=LeaseState::JobAdmitted;
        }else if(e.kind==Kind::Ready){
            Require(l.state==LeaseState::JobAdmitted&&now_ms<l.deadline_ms,ErrorCode::InvalidState,"readiness requires admitted job before deadline");active_mandate(l);Require(IdField(f,"artifact_digest")==l.artifact_digest&&IdField(f,"policy_digest")==l.policy_digest&&Field(f,"profile_id")==l.profile,ErrorCode::Conflict,"readiness changed pinned resources");const auto& q=record(l.quote_id,Kind::Quote);const auto& offer=record(IdField(q.fields,"offer_id"),Kind::Offer);Require(Field(f,"sandbox_profile")==Field(offer.fields,"isolation_profile"),ErrorCode::SandboxUnavailable,"readiness sandbox differs from advertised isolation");l.meter_epoch=IdField(f,"meter_epoch");l.ready_ms=now_ms;l.state=LeaseState::Ready;s.ready_records[lid]=id;
        }else if(e.kind==Kind::Start){
            Require(l.state==LeaseState::Ready,ErrorCode::InvalidState,"billing start requires readiness");active_mandate(l);Require(now_ms<l.deadline_ms,ErrorCode::Expired,"execution start missed the immutable readiness deadline");Require(IdField(f,"meter_epoch")==l.meter_epoch&&IdField(f,"ready_id")==s.ready_records.at(lid),ErrorCode::Conflict,"start must acknowledge exact ready receipt");l.ready_ms=now_ms;l.execution_started=true;l.state=LeaseState::Running;
        }else if(e.kind==Kind::Usage){
            Require(l.state==LeaseState::Running,ErrorCode::InvalidState,"usage after pause/cancel/fault is not billable");Require(IdField(f,"meter_epoch")==l.meter_epoch&&Field(f,"profile_id")==l.profile,ErrorCode::RecoveryRequired,"meter epoch/profile substitution rejected");
            const auto sequence=Number(f,"receipt_sequence"),active=Number(f,"cumulative_active_ms",MAX_ACTIVE_MS),charge=Number(f,"cumulative_charge_atoms",MAX_ATOMS),begin=Number(f,"window_start_ns"),end=Number(f,"window_end_ns");
            Require(sequence==l.receipt_sequence+1&&IdField(f,"prev_receipt_id",true)==l.last_receipt_id,ErrorCode::ReceiptGap,"missing or out-of-order usage receipt");
            Require(active>=l.active_ms&&begin>=l.last_window_end_ns&&end>=begin,ErrorCode::MeterReplay,"cumulative usage or monotonic window rolled back");Require(active-l.active_ms<=(end-begin)/1000000+1,ErrorCode::MeterReplay,"usage exceeds monotonic interval");
            Require(active<=l.max_active_ms&&charge==CumulativeCharge(l.price_atoms_per_hour,active)&&charge<=l.max_atoms,ErrorCode::SpendNotAuthorized,"usage exceeds exact authorized time or amount");
            Require(now_ms>=l.ready_ms&&now_ms<=l.mandate_expires_ms&&e.created_ms<=l.mandate_expires_ms&&l.paused_wall_ms<=now_ms-l.ready_ms&&active<=now_ms-l.ready_ms-l.paused_wall_ms+60000,ErrorCode::SpendNotAuthorized,"usage is outside authorized ready/expiry interval");
            l.active_ms=active;l.charged_atoms=charge;l.receipt_sequence=sequence;l.last_window_end_ns=end;l.last_receipt_id=id;
        }else if(e.kind==Kind::Acceptance){
            const auto rid=IdField(f,"receipt_id");const auto& receipt=record(rid,Kind::Usage);Require(IdField(receipt.fields,"lease_id")==lid&&IdField(receipt.fields,"attempt_id")==l.attempt_id&&receipt.sender==l.provider,ErrorCode::Conflict,"acceptance receipt belongs to another lease/attempt");const auto amount=Number(f,"accepted_charge_atoms"),active=Number(f,"accepted_active_ms");
            Require(amount==Number(receipt.fields,"cumulative_charge_atoms")&&active==Number(receipt.fields,"cumulative_active_ms")&&amount>=l.accepted_atoms&&active>=l.accepted_ms&&amount<=l.charged_atoms,ErrorCode::MeterReplay,"acceptance must match exact nondecreasing usage");
            const auto delta=amount-l.accepted_atoms;if(delta){std::uint64_t total=delta;for(const auto& [key,existing_obligation]:s.obligations){Require(existing_obligation.amount_atoms<=UINT64_MAX-total,ErrorCode::ResourceExhausted,"aggregate liability exceeds accounting width");total+=existing_obligation.amount_atoms;}Bytes binding{'B','T','X','/','C','N','/','O','b','l','i','g','a','t','i','o','n','/','v','1'};AddId(binding,id);Obligation ob;ob.id=m_crypto->Hash(binding);ob.lease_id=lid;ob.quote_id=l.quote_id;ob.acceptance_id=id;ob.receipt_id=rid;ob.payer=record(l.mandate_id,Kind::Mandate).sender;ob.beneficiary=l.provider;ob.amount_atoms=delta;s.obligations.emplace(ob.id,ob);}l.accepted_ms=active;l.accepted_atoms=amount;
        }else if(e.kind==Kind::Cancel){
            if(!l.ended_by&&l.accepted_atoms==0&&IsZero(l.result_id))l.ended_by=Kind::Cancel;
            if(l.state==LeaseState::Held||l.state==LeaseState::Acknowledged){l.state=LeaseState::Closed;l.no_execution_confirmed=true;l.recovery_required=false;}else if(Occupies(l)&&l.state!=LeaseState::StopAttested){l.state=LeaseState::Draining;l.cancel_ms=now_ms;}
        }else if(e.kind==Kind::Fault){Require(Occupies(l)&&(replay||l.state!=LeaseState::StopAttested),ErrorCode::InvalidState,"closed, expired or stop-attested lease cannot fault");Require(IdField(f,"last_receipt_id",true)==l.last_receipt_id,ErrorCode::ReceiptGap,"fault missing latest meter receipt");l.state=LeaseState::Interrupted;if(!l.ended_by)l.ended_by=Kind::Fault;}
        else if(e.kind==Kind::Stop){
            Require(Occupies(l),ErrorCode::InvalidState,"lease already closed or expired");Require(IdField(f,"last_receipt_id",true)==l.last_receipt_id&&Number(f,"final_active_ms")==l.active_ms,ErrorCode::ReceiptGap,"stop must bind last recorded usage without new charge");Require(Field(f,"process_terminated")=="true"&&Field(f,"sandbox_disposed")=="true",ErrorCode::InvalidState,"stop attestation is incomplete");l.state=LeaseState::StopAttested;
        }else if(e.kind==Kind::Result){
            Require(!IsZero(l.job_id)&&l.execution_started,ErrorCode::InvalidState,"result requires an explicitly started job");Require(IsZero(l.result_id),ErrorCode::Conflict,"result already committed");std::uint64_t cap=0;for(const auto& [key,r]:s.records)if(r.kind==Kind::Job&&IdField(r.fields,"job_id")==l.job_id)cap=Number(r.fields,"max_output_bytes");Require(Number(f,"output_size_bytes")<=cap,ErrorCode::ResourceExhausted,"result exceeds admitted output limit");Require(m_crypto->Hash(ParseHex(Field(f,"output_hex"),32))==IdField(f,"output_digest"),ErrorCode::Conflict,"result output digest does not authenticate supplied public output bytes");l.result_id=id;
        }else Refuse(ErrorCode::InvalidArgument,"unsupported lease record kind");
    }
    // The record goes in last: if anything before it throws, there is none to take back.
    s.sequences[sequence_key]=e.sequence;s.last_now_ms=now_ms;s.records.emplace(id,e);return result;
}
std::optional<Lease> Ledger::GetLease(const Id& id) const {std::lock_guard lock(m_mutex);auto it=m_state->leases.find(id);return it==m_state->leases.end()?std::nullopt:std::optional<Lease>(it->second);}
std::optional<Envelope> Ledger::GetRecord(const Id& id) const {std::lock_guard lock(m_mutex);auto it=m_state->records.find(id);return it==m_state->records.end()?std::nullopt:std::optional<Envelope>(it->second);}
std::optional<Envelope> Ledger::FindQuoteForRequest(const Id& request) const {std::lock_guard lock(m_mutex);auto it=m_state->request_quotes.find(request);return it==m_state->request_quotes.end()?std::nullopt:std::optional<Envelope>(m_state->records.at(it->second));}
RecordPage Ledger::ListOffers(std::uint64_t now,std::size_t limit,const std::string& cursor) const
{
    std::lock_guard lock(m_mutex);Require(limit>0&&limit<=m_config.max_page_size,ErrorCode::InvalidArgument,"page limit out of range");Id after{};if(!cursor.empty())after=ParseId(cursor);RecordPage out;
    auto it=cursor.empty()?m_state->records.begin():m_state->records.upper_bound(after);
    for(;it!=m_state->records.end();++it){if(it->second.kind!=Kind::Offer||it->second.expires_ms<=now)continue;if(out.records.size()==limit){out.next_cursor=Hex(m_crypto->RecordId(out.records.back()));break;}out.records.push_back(it->second);}return out;
}
RecordPage Ledger::ListReceipts(const Id& lease,std::size_t limit,const std::string& cursor) const
{
    std::lock_guard lock(m_mutex);Require(limit>0&&limit<=m_config.max_page_size,ErrorCode::InvalidArgument,"page limit out of range");Id after{};if(!cursor.empty())after=ParseId(cursor);RecordPage out;auto it=cursor.empty()?m_state->records.begin():m_state->records.upper_bound(after);
    for(;it!=m_state->records.end();++it){const auto& e=it->second;if(!e.fields.contains("lease_id")||IdField(e.fields,"lease_id")!=lease)continue;if(out.records.size()==limit){out.next_cursor=Hex(m_crypto->RecordId(out.records.back()));break;}out.records.push_back(e);}return out;
}
std::vector<Obligation> Ledger::GetObligations(const std::optional<Id>& lease) const {std::lock_guard lock(m_mutex);std::vector<Obligation> out;for(const auto& [id,ob]:m_state->obligations)if(!lease||ob.lease_id==*lease)out.push_back(ob);return out;}
LedgerHealth Ledger::Health() const
{
    std::lock_guard lock(m_mutex);LedgerHealth out;out.recovery_required=m_fenced;out.records=m_state->records.size();out.leases=m_state->leases.size();for(const auto& [id,l]:m_state->leases){out.recovery_required|=l.recovery_required;if(!Occupies(l))continue;if(l.state==LeaseState::Running)out.active_slots+=l.slots;else if(l.state==LeaseState::Paused)out.paused_slots+=l.slots;else if(l.state==LeaseState::Draining||l.state==LeaseState::Interrupted||l.state==LeaseState::StopAttested)out.draining_slots+=l.slots;else out.held_slots+=l.slots;}for(const auto& [id,ob]:m_state->obligations)out.outstanding_atoms+=ob.amount_atoms;return out;
}
void Ledger::ObservePhysicalStop(const Id& lid,const Id& attempt,const Id& stop)
{
    std::lock_guard lock(m_mutex);Check();auto it=m_state->leases.find(lid);Require(it!=m_state->leases.end()&&it->second.attempt_id==attempt,ErrorCode::NotFound,"physical stop lease/attempt mismatch");auto& lease=it->second;if(lease.state==LeaseState::Closed&&lease.process_stop_observed)return;
    Require(lease.state==LeaseState::StopAttested,ErrorCode::InvalidState,"physical observation requires signed stop attestation first");auto r=m_state->records.find(stop);Require(r!=m_state->records.end()&&r->second.kind==Kind::Stop&&IdField(r->second.fields,"lease_id")==lid&&IdField(r->second.fields,"attempt_id")==attempt,ErrorCode::Conflict,"physical stop receipt binding mismatch");Bytes b;AddId(b,lid);AddId(b,attempt);AddId(b,stop);Append(3,b,true);lease.state=LeaseState::Closed;lease.process_stop_observed=true;lease.recovery_required=false;
}
void Ledger::ObserveNoExecution(const Id& lid,const Id& attempt,const Id& job)
{
    std::lock_guard lock(m_mutex);Check();auto it=m_state->leases.find(lid);
    Require(it!=m_state->leases.end()&&it->second.attempt_id==attempt&&it->second.job_id==job&&!IsZero(job),ErrorCode::NotFound,"no-execution observation must bind exact lease, attempt and admitted job");
    auto& lease=it->second;
    if(lease.state==LeaseState::Closed&&lease.no_execution_confirmed)return;
    Require((lease.state==LeaseState::JobAdmitted||lease.state==LeaseState::Interrupted||lease.state==LeaseState::Draining)&&!lease.execution_started&&lease.active_ms==0&&IsZero(lease.result_id)&&IsZero(lease.meter_epoch)&&!m_state->ready_records.contains(lid),ErrorCode::InvalidState,"no-execution observation contradicts admitted execution state");
    Bytes payload;AddId(payload,lid);AddId(payload,attempt);AddId(payload,job);Append(5,payload,true);
    lease.state=LeaseState::Closed;lease.no_execution_confirmed=true;lease.recovery_required=false;
}
std::vector<PayoutRequest> Ledger::GetPayouts(const std::optional<Id>& lease) const {std::lock_guard lock(m_mutex);std::vector<PayoutRequest> out;for(const auto& [id,req]:m_state->payouts)if(!lease||req.lease_id==*lease)out.push_back(req);return out;}
Id Ledger::ObligationDigest(const State& s) const
{
    Bytes b;for(const auto& [id,ob]:s.obligations){AddId(b,id);U64(b,ob.amount_atoms);AddId(b,ob.payer);AddId(b,ob.beneficiary);AddId(b,ob.receipt_id);AddId(b,ob.acceptance_id);AddId(b,ob.lease_id);AddId(b,ob.quote_id);b.push_back(static_cast<std::uint8_t>(ob.status.size()));b.insert(b.end(),ob.status.begin(),ob.status.end());}
    return m_crypto->Hash(b);
}
Id Ledger::RevocationDigest(const State& s) const {Bytes b;U64(b,s.owner_epoch);for(const auto& id:s.revoked)AddId(b,id);return m_crypto->Hash(b);}
Id Ledger::SequenceDigest(const State& s) const
{
    Bytes b;for(const auto& [key,seq]:s.sequences){b.push_back('E');AddId(b,key.first);b.push_back(static_cast<std::uint8_t>(key.second));U64(b,seq);}
    for(const auto& [key,seq]:s.control_sequences){b.push_back('C');AddId(b,key.first);b.push_back(key.second);U64(b,seq);}return m_crypto->Hash(b);
}
Id Ledger::SuppressedDigest(const State& s) const {Bytes b;for(const auto& id:s.suppressed)AddId(b,id);return m_crypto->Hash(b);}
bool Ledger::SupersededRecord(const State& s,const Id& id,const Envelope& record) const
{
    if(record.kind==Kind::CommercialTerms){
        const auto oid=IdField(record.fields,"offer_id");const auto& unit=Field(record.fields,"unit_code");
        for(const auto& [other_id,other]:s.records){
            if(other_id==id||other.kind!=Kind::CommercialTerms||other.sender!=record.sender)continue;
            if(other.sequence>record.sequence&&IdField(other.fields,"offer_id")==oid&&Field(other.fields,"unit_code")==unit)return true;
        }
        return false;
    }
    if(record.kind==Kind::ReputationStatement){
        const auto subj=IdField(record.fields,"subject_identity");const auto& svc=Field(record.fields,"service_id");
        for(const auto& [other_id,other]:s.records){
            if(other_id==id||other.kind!=Kind::ReputationStatement||other.sender!=record.sender)continue;
            if(other.sequence>record.sequence&&IdField(other.fields,"subject_identity")==subj&&Field(other.fields,"service_id")==svc)return true;
        }
        return false;
    }
    if(record.kind!=Kind::Usage||!record.fields.contains("lease_id"))return false;
    const auto lid=IdField(record.fields,"lease_id");auto it=s.leases.find(lid);if(it==s.leases.end())return false;const auto& lease=it->second;
    if(id==lease.last_receipt_id||Number(record.fields,"receipt_sequence")>=lease.receipt_sequence)return false;
    for(const auto& [oid,ob]:s.obligations)if(ob.receipt_id==id||ob.acceptance_id==id||ob.id==id)return false;
    for(const auto& [rid,kept]:s.records)if(kept.kind==Kind::Acceptance&&kept.fields.contains("receipt_id")&&IdField(kept.fields,"receipt_id")==id)return false;
    return true;
}
ApplyResult Ledger::ApplyControl(const ControlNote& note,std::uint64_t now_ms)
{
    std::lock_guard lock(m_mutex);Check();Change change(*m_state);auto result=ApplyControlTo(change.next,note,now_ms,false);if(result.duplicate)return result;
    Bytes body;U64(body,now_ms);auto wire=EncodeControlNote(note);body.insert(body.end(),wire.begin(),wire.end());const bool safety=note.kind==NoteKind::Pause&&(note.sender==m_config.provider_identity||note.sender==m_config.owner_identity);Append(6,body,safety);change.Commit();return result;
}
ApplyResult Ledger::ApplyControlTo(State& s,const ControlNote& note,std::uint64_t now_ms,bool replay)
{
    namespace cc=btx::cryptocore;
    const auto canonical=ControlSigningBytes(note);const auto id=m_crypto->Hash(canonical);auto prior=s.notes.find(id);const bool historical=replay||prior!=s.notes.end();
    Require(note.signature.size()==4627,ErrorCode::SignatureInvalid,"control note signature length");
    Require(note.genesis==m_config.genesis,ErrorCode::WrongGenesis,"control note belongs to another network");
    Require(m_crypto->Identity(note.public_key_der)==note.sender,ErrorCode::SignatureInvalid,"control note key does not match sender");
    if(!historical){if(note.created_ms>now_ms&&note.created_ms-now_ms>60000)Refuse(ErrorCode::ClockRollback,"control note timestamp exceeds local clock tolerance");Require(now_ms<note.expires_ms,ErrorCode::Expired,"control note has expired");}
    auto key=m_crypto->Provider()->import_public_der(cc::Algorithm::MlDsa87,std::span<const std::uint8_t>(note.public_key_der));
    Require(m_crypto->Provider()->verify(key,canonical,note.signature,cc::bytes_of(CONTROL_NOTE_DOMAIN)),ErrorCode::SignatureInvalid,"control note signature verification failed");
    if(prior!=s.notes.end())return {id,note.lease_id,true};
    const bool safety_note=note.kind==NoteKind::Pause&&(note.sender==m_config.provider_identity||note.sender==m_config.owner_identity);
    const std::size_t note_reserve=(replay||safety_note)?0:(m_config.max_records>=8?std::min<std::size_t>(64,m_config.max_records/8):(m_config.max_records>1?1:0));
    const std::size_t note_limit=m_config.max_records>note_reserve?m_config.max_records-note_reserve:m_config.max_records;
    Require(s.notes.size()<note_limit,ErrorCode::ResourceExhausted,"control note quota reached");
    Require(now_ms>=s.last_now_ms,ErrorCode::ClockRollback,"local clock moved behind committed journal time");
    const auto seq_key=std::make_pair(note.sender,static_cast<std::uint8_t>(note.kind));auto high=s.control_sequences.find(seq_key);
    Require(high==s.control_sequences.end()||note.sequence>high->second,ErrorCode::Replay,"control note sequence did not advance");
    auto it=s.leases.find(note.lease_id);Require(it!=s.leases.end(),ErrorCode::NotFound,"lease not found");auto& l=it->second;
    Require(note.attempt_id==l.attempt_id,ErrorCode::Conflict,"control note attempt substitution rejected");
    auto party=[&](const char* action){const bool provider=note.sender==l.provider;const bool requester=note.sender==l.requester;Require(provider||requester,ErrorCode::WrongRole,action);Require(note.recipient==(provider?l.requester:l.provider),ErrorCode::WrongRecipient,"control note recipient is not the counterparty");};
    if(note.kind==NoteKind::Pause){
        party("pause signer is not a party to this lease");
        Require(l.state==LeaseState::Running&&l.execution_started,ErrorCode::InvalidState,"pause requires a started running hold");
        Require(!l.recovery_required,ErrorCode::RecoveryRequired,"ambiguous active hold cannot pause or resume until reconciliation");
        Require(note.receipt_id==l.last_receipt_id,ErrorCode::ReceiptGap,"pause must bind the last usage high-water");
        l.state=LeaseState::Paused;l.pause_started_ms=now_ms;l.pause_note_id=id;
    }else if(note.kind==NoteKind::Resume){
        party("resume signer is not a party to this lease");
        Require(l.state==LeaseState::Paused&&l.execution_started,ErrorCode::InvalidState,"resume requires the same paused hold");
        Require(!l.recovery_required,ErrorCode::RecoveryRequired,"ambiguous active hold cannot pause or resume until reconciliation");
        Require(note.receipt_id==l.last_receipt_id,ErrorCode::ReceiptGap,"resume cannot move the meter high-water");
        Require(note.link_id==l.pause_note_id&&!IsZero(l.pause_note_id),ErrorCode::Conflict,"resume must bind the exact pause note");
        auto pause_it=s.notes.find(l.pause_note_id);
        Require(pause_it!=s.notes.end()&&pause_it->second.kind==NoteKind::Pause&&note.sender==pause_it->second.sender,ErrorCode::WrongRole,"resume must be signed by the party that paused the lease");
        Require(now_ms>=l.pause_started_ms,ErrorCode::ClockRollback,"resume clock moved behind the pause");
        auto mandate=s.records.find(l.mandate_id);Require(mandate!=s.records.end()&&mandate->second.kind==Kind::Mandate,ErrorCode::NotFound,"mandate missing");
        Require(!s.revoked.contains(l.mandate_id)&&Number(mandate->second.fields,"revocation_epoch")==s.owner_epoch&&now_ms<mandate->second.expires_ms,ErrorCode::SpendNotAuthorized,"mandate revoked, stale or expired");
        const auto gap=now_ms-l.pause_started_ms;Require(l.paused_wall_ms<=UINT64_MAX-gap,ErrorCode::ResourceExhausted,"paused wall time exceeded accounting width");
        l.paused_wall_ms+=gap;l.pause_started_ms=0;l.state=LeaseState::Running;
    }else if(note.kind==NoteKind::Payout){
        Require(note.sender==m_config.owner_identity,ErrorCode::SpendNotAuthorized,"payout request is not signed by the local owner");
        Require(note.recipient==m_config.provider_identity,ErrorCode::WrongRecipient,"payout request is not addressed to the configured provider");
        auto acceptance=s.records.find(note.link_id);auto receipt=s.records.find(note.receipt_id);
        Require(acceptance!=s.records.end()&&acceptance->second.kind==Kind::Acceptance,ErrorCode::NotFound,"payout acceptance is not retained");
        Require(receipt!=s.records.end()&&receipt->second.kind==Kind::Usage,ErrorCode::NotFound,"payout receipt is not retained");
        const Obligation* match=nullptr;Id obligation_id{};bool same_acceptance=false;
        for(const auto& [oid,ob]:s.obligations){
            if(ob.lease_id!=l.id||ob.acceptance_id!=note.link_id) continue;
            same_acceptance=true;
            if(ob.receipt_id==note.receipt_id&&ob.payer==note.payer&&ob.beneficiary==note.beneficiary&&ob.amount_atoms==note.amount_atoms&&ob.status=="ACCRUED_UNSETTLED"){match=&ob;obligation_id=oid;}
        }
        Require(match!=nullptr,same_acceptance?ErrorCode::SpendNotAuthorized:ErrorCode::NotFound,same_acceptance?"payout amount or parties differ from the accepted obligation":"payout request does not match an accepted obligation");
        auto by_idem=s.payout_by_idempotency.find(note.idempotency_id);if(by_idem!=s.payout_by_idempotency.end())Require(by_idem->second==id,ErrorCode::Conflict,"payout idempotency key reused for a different request");
        auto by_ob=s.payout_by_obligation.find(obligation_id);if(by_ob!=s.payout_by_obligation.end())Require(by_ob->second==id,ErrorCode::Conflict,"obligation already has a different payout request");
        PayoutRequest req;req.id=id;req.lease_id=l.id;req.receipt_id=note.receipt_id;req.acceptance_id=note.link_id;req.payer=note.payer;req.beneficiary=note.beneficiary;req.idempotency_id=note.idempotency_id;req.amount_atoms=note.amount_atoms;req.status="PAYMENT_UNQUALIFIED";
        s.payouts.emplace(id,req);s.payout_by_idempotency.emplace(note.idempotency_id,id);s.payout_by_obligation.emplace(obligation_id,id);
    }else if(note.kind==NoteKind::Epoch){
        Require(note.sender==m_config.owner_identity,ErrorCode::SpendNotAuthorized,"epoch rollover is not signed by the local owner");
        Require(note.recipient==m_config.provider_identity,ErrorCode::WrongRecipient,"epoch rollover is not addressed to the configured provider");
        Require(!l.recovery_required,ErrorCode::RecoveryRequired,"epoch rollover requires physical reconciliation first");
        Require(l.state==LeaseState::Interrupted&&!l.execution_started&&l.active_ms==0&&l.charged_atoms==0&&IsZero(l.meter_epoch)&&!s.ready_records.contains(l.id),ErrorCode::InvalidState,"epoch rollover requires an interrupted attempt that never reached ready and never billed");
        Require(note.receipt_id==l.last_receipt_id,ErrorCode::ReceiptGap,"epoch rollover must bind the current receipt high-water");
        l.job_id={};l.attempt_id=note.link_id;l.state=LeaseState::Acknowledged;
    }else Refuse(ErrorCode::InvalidArgument,"unsupported control note kind");
    s.notes.emplace(id,note);s.control_sequences[seq_key]=note.sequence;s.last_now_ms=now_ms;return {id,l.id,false};
}
void Ledger::ApplyCheckpointPayload(State& s,std::span<const std::uint8_t> payload,bool replay)
{
    const auto bad=replay?ErrorCode::RecoveryRequired:ErrorCode::Conflict;
    std::size_t p=0;const auto now=ReadN(payload,p,8);const auto epoch=ReadN(payload,p,8);const auto outstanding=ReadN(payload,p,8);const auto ob_count=ReadN(payload,p,8);const auto revoked_count=ReadN(payload,p,8);const auto sequence_count=ReadN(payload,p,8);
    const auto ob_digest=ReadId(payload,p);const auto rev_digest=ReadId(payload,p);const auto seq_digest=ReadId(payload,p);const auto sup_digest=ReadId(payload,p);const auto drop_count=ReadN(payload,p,4);
    Require(drop_count<=512,bad,"checkpoint drop list exceeds the bounded note");std::vector<Id> dropped;dropped.reserve(drop_count);for(std::uint64_t i=0;i<drop_count;++i)dropped.push_back(ReadId(payload,p));
    Require(p==payload.size(),bad,"checkpoint note has trailing bytes");Require(now>=s.last_now_ms,bad,"checkpoint clock moved behind committed time");
    Require(epoch==s.owner_epoch,bad,"checkpoint would reset or rewrite the owner epoch");
    std::uint64_t sum=0;for(const auto& [id,ob]:s.obligations){Require(ob.status=="ACCRUED_UNSETTLED",bad,"checkpoint found a mutated obligation status");Require(ob.amount_atoms<=UINT64_MAX-sum,bad,"checkpoint liability width mismatch");sum+=ob.amount_atoms;}
    Require(sum==outstanding&&s.obligations.size()==ob_count,bad,"checkpoint does not retain accepted liabilities");
    Require(s.revoked.size()==revoked_count,bad,"checkpoint does not retain the revocation high-water");
    Require(s.sequences.size()+s.control_sequences.size()==sequence_count,bad,"checkpoint does not retain replay bounds");
    Require(ob_digest==ObligationDigest(s)&&rev_digest==RevocationDigest(s)&&seq_digest==SequenceDigest(s)&&sup_digest==SuppressedDigest(s),bad,"checkpoint high-water digest mismatch");
    for(const auto& id:dropped){auto it=s.records.find(id);Require(it!=s.records.end(),bad,"checkpoint drop is not a live superseded record");Require(SupersededRecord(s,id,it->second),bad,"checkpoint tried to drop a live liability or replay anchor");s.suppressed.insert(id);s.records.erase(it);}
    Require(s.owner_epoch==epoch,bad,"checkpoint reset the owner epoch");
    sum=0;for(const auto& [id,ob]:s.obligations){Require(ob.status=="ACCRUED_UNSETTLED"&&ob.amount_atoms<=UINT64_MAX-sum,bad,"checkpoint deleted or rewrote accepted debt");sum+=ob.amount_atoms;}
    Require(sum==outstanding&&s.obligations.size()==ob_count&&s.revoked.size()==revoked_count,bad,"checkpoint deleted accepted debt or revocation high-water");
    Require(ob_digest==ObligationDigest(s)&&rev_digest==RevocationDigest(s)&&seq_digest==SequenceDigest(s),bad,"checkpoint changed liabilities or replay bounds");
    s.last_now_ms=now;
}
CheckpointResult Ledger::Checkpoint(std::uint64_t now_ms)
{
    std::lock_guard lock(m_mutex);Check();Require(now_ms>=m_state->last_now_ms,ErrorCode::ClockRollback,"checkpoint clock moved behind committed time");
    std::vector<Id> dropped;for(const auto& [id,rec]:m_state->records){if(dropped.size()==512)break;if(SupersededRecord(*m_state,id,rec))dropped.push_back(id);}
    std::uint64_t outstanding=0;for(const auto& [id,ob]:m_state->obligations){Require(ob.amount_atoms<=UINT64_MAX-outstanding,ErrorCode::ResourceExhausted,"aggregate liability exceeds accounting width");outstanding+=ob.amount_atoms;}
    Bytes payload;U64(payload,now_ms);U64(payload,m_state->owner_epoch);U64(payload,outstanding);U64(payload,m_state->obligations.size());U64(payload,m_state->revoked.size());U64(payload,m_state->sequences.size()+m_state->control_sequences.size());
    AddId(payload,ObligationDigest(*m_state));AddId(payload,RevocationDigest(*m_state));AddId(payload,SequenceDigest(*m_state));AddId(payload,SuppressedDigest(*m_state));
    U32(payload,static_cast<std::uint32_t>(dropped.size()));for(const auto& id:dropped)AddId(payload,id);
    auto next=*m_state;ApplyCheckpointPayload(next,payload,false);Append(7,payload,true);*m_state=std::move(next);
    return {dropped.size(),m_state->owner_epoch,outstanding,m_state->obligations.size(),m_state->revoked.size()};
}
} // namespace computenet
