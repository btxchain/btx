// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/protocol.h>
#include <algorithm>
#include <limits>
#include <set>

namespace computenet {
namespace {
[[noreturn]] void Invalid(const char* why) { throw Error(ErrorCode::InvalidArgument, why); }
void U8(Bytes& out, std::uint8_t n) { out.push_back(n); }
void U16(Bytes& out, std::uint16_t n) { out.push_back(n >> 8); out.push_back(n & 0xff); }
void U32(Bytes& out, std::uint32_t n) { for (int s = 24; s >= 0; s -= 8) out.push_back(n >> s); }
void U64(Bytes& out, std::uint64_t n) { for (int s = 56; s >= 0; s -= 8) out.push_back(n >> s); }
void Blob(Bytes& out, std::span<const std::uint8_t> value) { U32(out, value.size()); out.insert(out.end(), value.begin(), value.end()); }
void Text(Bytes& out, std::string_view value) { Blob(out, {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()}); }
class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> bytes) : m_bytes(bytes) {}
    std::span<const std::uint8_t> Take(std::size_t n) {
        if (n > m_bytes.size() - m_pos) Invalid("truncated canonical record");
        auto value = m_bytes.subspan(m_pos, n); m_pos += n; return value;
    }
    std::uint64_t Uint(unsigned n) { std::uint64_t v{0}; for (auto b : Take(n)) v = (v << 8) | b; return v; }
    Bytes Blob(std::size_t max) { const auto n = Uint(4); if (n > max) throw Error(ErrorCode::FrameTooLarge, "bounded field exceeded"); auto v = Take(n); return {v.begin(), v.end()}; }
    std::string Text(std::size_t max) { auto b = Blob(max); return {b.begin(), b.end()}; }
    Id Identity() { Id id{}; auto b = Take(id.size()); std::copy(b.begin(), b.end(), id.begin()); return id; }
    void End() { if (m_pos != m_bytes.size()) Invalid("trailing canonical bytes"); }
private:
    std::span<const std::uint8_t> m_bytes;
    std::size_t m_pos{0};
};
const std::vector<std::string>& Keys(Kind kind)
{
    static const std::map<Kind, std::vector<std::string>> keys{
        {Kind::Offer, {"asset", "capacity_slots", "egress_policy", "isolation_profile", "max_active_ms", "policy_digest", "price_atoms_per_hour", "profile_id", "region", "runtime_profile"}},
        {Kind::Quote, {"artifact_digest", "asset", "fee_cap_atoms", "input_digest", "max_active_ms", "max_atoms", "offer_id", "policy_digest", "price_atoms_per_hour", "profile_id", "ready_deadline_ms", "request_id", "requester_identity", "runtime_profile", "slots"}},
        {Kind::Mandate, {"asset", "max_active_ms", "max_atoms", "provider_identity", "quote_id", "requester_identity", "revocation_epoch", "slots"}},
        {Kind::Reservation, {"attempt_id", "idempotency_key", "lease_id", "mandate_id", "quote_id"}},
        {Kind::LeaseAck, {"attempt_id", "lease_id", "max_active_ms", "profile_id", "quote_id"}},
        {Kind::Job, {"artifact_digest", "attempt_id", "data_class", "input_digest", "job_id", "lease_id", "max_output_bytes", "policy_digest", "quote_id", "runtime_profile", "workload_dimension", "workload_iterations", "workload_seed"}},
        {Kind::Ready, {"artifact_digest", "attempt_id", "job_id", "lease_id", "meter_epoch", "policy_digest", "profile_id", "quote_id", "sandbox_profile"}},
        {Kind::Start, {"attempt_id", "job_id", "lease_id", "meter_epoch", "ready_id"}},
        {Kind::Usage, {"attempt_id", "cumulative_active_ms", "cumulative_charge_atoms", "evidence_digest", "job_id", "lease_id", "meter_epoch", "prev_receipt_id", "profile_id", "quote_id", "receipt_sequence", "window_end_ns", "window_start_ns"}},
        {Kind::Acceptance, {"accepted_active_ms", "accepted_charge_atoms", "attempt_id", "lease_id", "receipt_id"}},
        {Kind::Cancel, {"attempt_id", "lease_id", "reason"}},
        {Kind::Fault, {"attempt_id", "fault_code", "job_id", "last_receipt_id", "lease_id"}},
        {Kind::Stop, {"attempt_id", "final_active_ms", "job_id", "last_receipt_id", "lease_id", "process_terminated", "reason", "sandbox_disposed"}},
        {Kind::Result, {"attempt_id", "evidence_digest", "job_id", "lease_id", "output_digest", "output_hex", "output_size_bytes", "result_class"}},
        {Kind::Revoke, {"mandate_id", "revocation_epoch"}},
        {Kind::Capability, {"isolation_profile", "max_control_frame_bytes", "private_workloads", "profile_id", "runtime_profile"}},
        {Kind::QuoteRequest, {"artifact_digest", "input_digest", "max_active_ms", "max_atoms", "offer_id", "slots"}},
        {Kind::ChannelHello, {"challenge", "local_challenge"}},
        {Kind::HistoryRequest, {"attempt_id", "cursor", "lease_id", "page_limit", "requester_identity"}},
        {Kind::HistoryPage, {"attempt_id", "complete", "cursor", "lease_id", "next_cursor", "page_size", "receipt_chain", "request_id", "requester_identity"}},
        {Kind::CommercialTerms, {"native_asset", "native_price_atoms_per_hour", "offer_id", "operator_name", "price_per_hour", "quote_id", "swapnet_operator_id", "unit_account_id", "unit_code"}},
        {Kind::ReputationStatement, {"cancelled", "completed", "faulted", "observed_through_ms", "service_id", "subject_identity"}},
    };
    auto it = keys.find(kind); if (it == keys.end()) Invalid("unknown record kind"); return it->second;
}
bool IdentifierField(const std::string& key)
{
    return key == "attempt_id" || key == "artifact_digest" || key == "input_digest" ||
           key == "policy_digest" || key == "requester_identity" || key == "provider_identity" ||
           key == "lease_id" || key == "mandate_id" || key == "quote_id" || key == "offer_id" ||
           key == "job_id" || key == "meter_epoch" || key == "ready_id" || key == "receipt_id" ||
           key == "prev_receipt_id" || key == "last_receipt_id" || key == "evidence_digest" ||
           key == "output_digest" || key == "idempotency_key" || key == "request_id" || key == "challenge" || key == "local_challenge" ||
           key == "cursor" || key == "next_cursor" || key == "swapnet_operator_id" ||
           key == "unit_account_id" || key == "subject_identity";
}
bool NumericField(const std::string& key)
{
    return key == "capacity_slots" || key == "slots" || key == "max_active_ms" ||
           key == "price_atoms_per_hour" || key == "max_atoms" || key == "fee_cap_atoms" ||
           key == "ready_deadline_ms" || key == "revocation_epoch" || key == "max_output_bytes" ||
           key == "cumulative_active_ms" || key == "cumulative_charge_atoms" || key == "receipt_sequence" ||
           key == "window_start_ns" || key == "window_end_ns" || key == "accepted_active_ms" ||
           key == "accepted_charge_atoms" || key == "final_active_ms" || key == "output_size_bytes" ||
           key == "max_control_frame_bytes" || key == "workload_dimension" || key == "workload_iterations" || key == "workload_seed" ||
           key == "page_limit" || key == "page_size" || key == "native_price_atoms_per_hour" ||
           key == "price_per_hour" || key == "cancelled" || key == "completed" || key == "faulted" ||
           key == "observed_through_ms";
}
void Header(const Envelope& e)
{
    if (e.version != PROTOCOL_VERSION || e.service != SERVICE_ID) throw Error(ErrorCode::UnsupportedVersion, "unsupported ComputeNet version or service");
    if (RequiredRole(e.kind) != e.role) throw Error(ErrorCode::WrongRole, "signer role does not match record kind");
    if (IsZero(e.genesis) || IsZero(e.sender) || IsZero(e.nonce) || e.sequence == 0) Invalid("missing envelope identity, sequence or nonce");
    if (IsZero(e.recipient) && e.kind != Kind::Offer && e.kind != Kind::Capability) throw Error(ErrorCode::WrongRecipient, "private record requires exact recipient");
    if (!IsZero(e.recipient) && (e.kind == Kind::Offer || e.kind == Kind::Capability)) throw Error(ErrorCode::WrongRecipient, "public record must use zero recipient");
    if (e.created_ms > static_cast<std::uint64_t>(INT64_MAX) || e.expires_ms <= e.created_ms || e.expires_ms - e.created_ms > MAX_ACTIVE_MS + 3600000ULL) Invalid("invalid bounded validity window");
    if (e.kind == Kind::ChannelHello && e.expires_ms - e.created_ms > 60000) throw Error(ErrorCode::Expired, "channel proof validity must be at most 60 seconds");
    if (e.public_key_der.empty() || e.public_key_der.size() > 4096) Invalid("invalid public key size");
    ValidateFields(e.kind, e.fields);
}
} // namespace

const char* ErrorName(ErrorCode code) noexcept
{
    switch (code) {
#define E(x, s) case ErrorCode::x: return s
        E(InvalidArgument,"INVALID_ARGUMENT"); E(UnsupportedVersion,"UNSUPPORTED_VERSION"); E(FrameTooLarge,"FRAME_TOO_LARGE");
        E(SignatureInvalid,"SIGNATURE_INVALID"); E(WrongGenesis,"WRONG_GENESIS"); E(WrongRecipient,"WRONG_RECIPIENT"); E(WrongRole,"WRONG_ROLE");
        E(Expired,"EXPIRED"); E(ClockRollback,"CLOCK_ROLLBACK"); E(Replay,"REPLAY"); E(NotFound,"NOT_FOUND"); E(Conflict,"CONFLICT");
        E(HostingDisabled,"HOSTING_DISABLED"); E(PolicyChanged,"POLICY_CHANGED"); E(ResourceExhausted,"RESOURCE_EXHAUSTED");
        E(SpendNotAuthorized,"SPEND_NOT_AUTHORIZED"); E(ReceiptGap,"RECEIPT_GAP"); E(MeterReplay,"METER_REPLAY");
        E(RecoveryRequired,"RECOVERY_REQUIRED"); E(InvalidState,"INVALID_STATE"); E(PaymentUnqualified,"PAYMENT_UNQUALIFIED");
        E(UnsafePath,"UNSAFE_PATH"); E(PersistenceFailure,"PERSISTENCE_FAILURE"); E(CryptoCoreUnavailable,"CRYPTOCORE_UNAVAILABLE");
        E(ConfidentialityUnqualified,"CONFIDENTIALITY_UNQUALIFIED"); E(SandboxUnavailable,"SANDBOX_UNAVAILABLE");
#undef E
    }
    return "UNKNOWN";
}
const char* KindName(Kind kind) noexcept
{
    switch (kind) {
#define K(x, s) case Kind::x: return s
        K(Offer,"offer"); K(Quote,"quote"); K(Mandate,"mandate"); K(Reservation,"reservation"); K(LeaseAck,"lease_ack");
        K(Job,"job"); K(Ready,"ready"); K(Start,"start"); K(Usage,"usage"); K(Acceptance,"acceptance");
        K(Cancel,"cancel"); K(Fault,"fault"); K(Stop,"stop"); K(Result,"result"); K(Revoke,"revoke"); K(Capability,"capability"); K(QuoteRequest,"quote_request"); K(ChannelHello,"channel_hello");
        K(HistoryRequest,"history_request"); K(HistoryPage,"history_page"); // 19 and 20; kinds 1..18 unchanged
        K(CommercialTerms,"commercial_terms"); K(ReputationStatement,"reputation_statement"); // 21 and 22; kinds 1..20 unchanged
#undef K
    }
    return "unknown";
}
Kind ParseKind(std::string_view name) { for (unsigned i = 1; i <= static_cast<unsigned>(Kind::ReputationStatement); ++i) if (name == KindName(static_cast<Kind>(i))) return static_cast<Kind>(i); Invalid("unknown record kind"); }
const char* RoleName(Role r) noexcept { switch (r) { case Role::Provider: return "provider"; case Role::Owner: return "owner"; case Role::Requester: return "requester"; } return "unknown"; }
Role RequiredRole(Kind kind)
{
    switch (kind) {
    case Kind::Offer: case Kind::Quote: case Kind::LeaseAck: case Kind::Ready: case Kind::Usage: case Kind::Fault: case Kind::Stop: case Kind::Result: case Kind::Capability: case Kind::HistoryPage: return Role::Provider;
    case Kind::Mandate: case Kind::Revoke: return Role::Owner;
    case Kind::Reservation: case Kind::Job: case Kind::Start: case Kind::Acceptance: case Kind::Cancel: case Kind::QuoteRequest: case Kind::ChannelHello: case Kind::HistoryRequest: case Kind::CommercialTerms: case Kind::ReputationStatement: return Role::Requester;
    }
    Invalid("unknown record kind");
}
bool IsZero(const Id& id) noexcept { return std::all_of(id.begin(), id.end(), [](auto b) { return b == 0; }); }
std::string Hex(std::span<const std::uint8_t> bytes) { constexpr char digits[] = "0123456789abcdef"; std::string out; out.reserve(bytes.size()*2); for (auto b : bytes) { out.push_back(digits[b>>4]); out.push_back(digits[b&15]); } return out; }
Bytes ParseHex(std::string_view text, std::size_t maximum_bytes)
{
    if (text.size() % 2 || text.size()/2 > maximum_bytes) Invalid("invalid bounded lowercase hexadecimal");
    auto digit=[](char c) -> unsigned { if (c >= '0' && c <= '9') return c-'0'; if (c >= 'a' && c <= 'f') return c-'a'+10; Invalid("invalid lowercase hexadecimal"); };
    Bytes out; out.reserve(text.size()/2); for (std::size_t i=0;i<text.size();i+=2) out.push_back((digit(text[i])<<4)|digit(text[i+1])); return out;
}
Id ParseId(std::string_view text) { if (text.size()!=64) Invalid("identity requires exactly 32 bytes"); auto bytes=ParseHex(text,32); Id out{}; std::copy(bytes.begin(),bytes.end(),out.begin()); return out; }
std::uint64_t ParseUnsigned(std::string_view text, std::uint64_t maximum)
{
    if (text.empty() || text.size()>20 || (text.size()>1 && text[0]=='0')) Invalid("noncanonical unsigned integer");
    std::uint64_t out=0;
    for (char c:text) { if(c<'0'||c>'9'||static_cast<unsigned>(c-'0')>maximum||out>(maximum-static_cast<unsigned>(c-'0'))/10) Invalid("unsigned integer exceeds bound"); out=out*10+static_cast<unsigned>(c-'0'); }
    return out;
}
const std::string& Field(const Fields& fields,std::string_view key) { auto it=fields.find(std::string(key)); if(it==fields.end()) Invalid("missing typed field"); return it->second; }
std::uint64_t Number(const Fields& fields,std::string_view name,std::uint64_t maximum) { return ParseUnsigned(Field(fields,name),maximum); }
Id IdField(const Fields& fields,std::string_view name,bool allow_zero) { auto id=ParseId(Field(fields,name)); if(!allow_zero&&IsZero(id)) Invalid("zero identity is not permitted"); return id; }
std::vector<Id> ReceiptChain(const Fields& fields)
{
    const auto count=Number(fields,"page_size",MAX_HISTORY_PAGE_SIZE);
    if(count==0) Invalid("history page size must be positive");
    const auto& text=Field(fields,"receipt_chain");
    if(text.size()!=count*64) Invalid("history receipt chain length mismatch");
    std::vector<Id> ids; ids.reserve(static_cast<std::size_t>(count)); std::set<Id> seen;
    for(std::uint64_t i=0;i<count;++i){
        auto id=ParseId(std::string_view(text).substr(static_cast<std::size_t>(i*64),64));
        if(IsZero(id)||!seen.insert(id).second) Invalid("history receipt chain repeats an id or uses zero");
        ids.push_back(id);
    }
    return ids;
}
void ValidateFields(Kind kind,const Fields& fields)
{
    const auto& expected=Keys(kind);
    if(fields.size()!=expected.size()||fields.size()>MAX_FIELDS) Invalid("record fields do not match kind");
    for(const auto& key:expected) {
        const auto& value=Field(fields,key);
        if(value.empty()||value.size()>MAX_FIELD_BYTES||!std::all_of(value.begin(),value.end(),[](unsigned char c){return c>=32&&c<=126;})) Invalid("invalid bounded ASCII field");
        const bool allow_zero=key=="prev_receipt_id"||key=="last_receipt_id"||key=="request_id"||key=="cursor"||key=="swapnet_operator_id"||(key=="quote_id"&&kind==Kind::CommercialTerms);
        if(IdentifierField(key)) IdField(fields,key,allow_zero);
        else if(NumericField(key)) Number(fields,key);
        else if(key=="output_hex") { if(value.size()!=64) Invalid("fixed CPU output must be exactly 32 bytes"); ParseHex(value,32); }
        else if(key=="process_terminated"||key=="sandbox_disposed"||key=="private_workloads"||key=="complete") { if(value!="true"&&value!="false") Invalid("invalid boolean field"); }
        else if(key=="receipt_chain") ParseHex(value,static_cast<std::size_t>(MAX_HISTORY_PAGE_SIZE)*32);
        else if(key=="operator_name") { if(value.size()>128||!std::all_of(value.begin(),value.end(),[](unsigned char c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='.'||c==':'||c=='-';})) Invalid("operator_name must match [A-Za-z0-9_.:-]{1,128}"); }
        else if(value.size()>128||!std::all_of(value.begin(),value.end(),[](unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.'||c==':';})) Invalid("invalid bounded token field");
    }
    if(kind==Kind::HistoryRequest&&Number(fields,"page_limit",MAX_HISTORY_PAGE_SIZE)==0) Invalid("history page limit must be positive");
    if(kind==Kind::HistoryPage){
        if(IsZero(IdField(fields,"request_id",true))) Invalid("history page requires the exact request");
        const auto ids=ReceiptChain(fields);
        if(ids.back()!=IdField(fields,"next_cursor")) Invalid("history next_cursor is not the last receipt");
    }
    if(kind==Kind::CommercialTerms){
        if(Field(fields,"native_asset")!="BTX") Invalid("native asset must be BTX");
        const auto native_price=Number(fields,"native_price_atoms_per_hour",MAX_ATOMS);
        const auto price=Number(fields,"price_per_hour",MAX_ATOMS);
        const auto& unit=Field(fields,"unit_code");
        if(unit.size()<2||unit.size()>8||!std::all_of(unit.begin(),unit.end(),[](unsigned char c){return (c>='A'&&c<='Z')||(c>='0'&&c<='9');})) Invalid("unit_code must match [A-Z0-9]{2,8}");
        const auto& name=Field(fields,"operator_name");
        if(name.size()<1||name.size()>128||!std::all_of(name.begin(),name.end(),[](unsigned char c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='.'||c==':'||c=='-';})) Invalid("operator_name must match [A-Za-z0-9_.:-]{1,128}");
        if(unit=="BTX"){ if(price!=native_price) Invalid("BTX unit price must equal the native price"); }
        else if(IsZero(IdField(fields,"swapnet_operator_id",true))) Invalid("non-BTX unit requires a swapnet operator");
    }
    if(kind==Kind::ReputationStatement){
        const auto& service=Field(fields,"service_id");
        if(service!="1"&&service!="2"&&service!="3") Invalid("service_id must be 1, 2, or 3");
        Number(fields,"cancelled",UINT32_MAX);Number(fields,"completed",UINT32_MAX);Number(fields,"faulted",UINT32_MAX);
        Number(fields,"observed_through_ms");
    }
    if(fields.contains("asset")&&Field(fields,"asset")!="BTX") Invalid("unsupported asset in native v1");
    if(fields.contains("max_active_ms")&&(Number(fields,"max_active_ms",MAX_ACTIVE_MS)==0)) Invalid("duration must be positive");
    for(const auto* key:{"price_atoms_per_hour","native_price_atoms_per_hour","price_per_hour","max_atoms","fee_cap_atoms","cumulative_charge_atoms","accepted_charge_atoms"}) if(fields.contains(key)) Number(fields,key,MAX_ATOMS);
    if(fields.contains("slots")&&(Number(fields,"slots",1024)==0)) Invalid("slot count must be positive");
    if(fields.contains("capacity_slots")) Number(fields,"capacity_slots",1024);
    if(fields.contains("workload_dimension")&&(Number(fields,"workload_dimension",64)<16||Number(fields,"workload_iterations",1000000)==0)) Invalid("invalid fixed CPU workload bounds");
    if(kind==Kind::Job&&Field(fields,"runtime_profile")=="btx-cpu-matmul-v1"&&Number(fields,"max_output_bytes")<32) Invalid("fixed CPU workload requires a 32-byte output cap");
    if(kind==Kind::Result&&(Field(fields,"result_class")!="BATCH_CPU"||Number(fields,"output_size_bytes")!=32)) Invalid("native result requires exact fixed CPU output size and class");
    if(fields.contains("egress_policy")&&Field(fields,"egress_policy")!="DENY") Invalid("only deny-egress qualified by v1 core");
    if(fields.contains("private_workloads")&&Field(fields,"private_workloads")!="false") throw Error(ErrorCode::ConfidentialityUnqualified,"private workloads unqualified");
}
Bytes EncodeFields(const Fields& fields)
{
    if(fields.size()>MAX_FIELDS) throw Error(ErrorCode::FrameTooLarge,"too many fields");
    Bytes out; U16(out,fields.size());
    for(const auto& [key,value]:fields) { if(key.empty()||key.size()>64||value.empty()||value.size()>MAX_FIELD_BYTES) Invalid("invalid field bounds"); Text(out,key); Text(out,value); }
    if(out.size()>MAX_PAYLOAD_BYTES) throw Error(ErrorCode::FrameTooLarge,"payload exceeded bound");
    return out;
}
Fields DecodeFields(std::span<const std::uint8_t> bytes)
{
    if(bytes.size()>MAX_PAYLOAD_BYTES) throw Error(ErrorCode::FrameTooLarge,"payload exceeded bound");
    Reader in(bytes); auto count=in.Uint(2); if(count>MAX_FIELDS) throw Error(ErrorCode::FrameTooLarge,"too many fields");
    Fields out; std::string previous;
    for(std::size_t i=0;i<count;++i){auto key=in.Text(64);auto value=in.Text(MAX_FIELD_BYTES);if(key.empty()||value.empty()||(!previous.empty()&&key<=previous)) Invalid("noncanonical field ordering");previous=key;out.emplace(std::move(key),std::move(value));}
    in.End();return out;
}
Bytes SigningBytes(const Envelope& e)
{
    Header(e); Bytes out{'B','T','X','C','N','0','0','1'}; U16(out,e.version); U8(out,e.service); U8(out,static_cast<std::uint8_t>(e.kind)); U8(out,static_cast<std::uint8_t>(e.role)); U8(out,87); // ML-DSA-87, no negotiation/fallback
    for(const auto& id:{e.genesis,e.sender,e.recipient}) out.insert(out.end(),id.begin(),id.end());
    U64(out,e.sequence); out.insert(out.end(),e.nonce.begin(),e.nonce.end());U64(out,e.created_ms);U64(out,e.expires_ms);
    Blob(out,e.public_key_der); auto fields=EncodeFields(e.fields);Blob(out,fields);return out;
}
Bytes EncodeEnvelope(const Envelope& e)
{
    if(e.signature.size()!=4627) throw Error(ErrorCode::SignatureInvalid,"ML-DSA-87 signature length required");
    auto out=SigningBytes(e); Blob(out,e.signature);if(out.size()>MAX_FRAME_BYTES) throw Error(ErrorCode::FrameTooLarge,"frame exceeded bound");return out;
}
Envelope DecodeEnvelope(std::span<const std::uint8_t> bytes)
{
    if(bytes.size()>MAX_FRAME_BYTES) throw Error(ErrorCode::FrameTooLarge,"frame exceeded bound");
    Reader in(bytes);auto magic=in.Take(8);constexpr std::array<std::uint8_t,8> expected{'B','T','X','C','N','0','0','1'};if(!std::equal(magic.begin(),magic.end(),expected.begin())) Invalid("invalid ComputeNet framing");
    Envelope e;e.version=in.Uint(2);e.service=in.Uint(1);e.kind=static_cast<Kind>(in.Uint(1));e.role=static_cast<Role>(in.Uint(1));if(in.Uint(1)!=87) throw Error(ErrorCode::SignatureInvalid,"unsupported signature algorithm");
    e.genesis=in.Identity();e.sender=in.Identity();e.recipient=in.Identity();e.sequence=in.Uint(8);e.nonce=in.Identity();e.created_ms=in.Uint(8);e.expires_ms=in.Uint(8);e.public_key_der=in.Blob(4096);e.fields=DecodeFields(in.Blob(MAX_PAYLOAD_BYTES));e.signature=in.Blob(4627);in.End();Header(e);
    if(e.signature.size()!=4627) throw Error(ErrorCode::SignatureInvalid,"ML-DSA-87 signature length required");
    return e;
}
std::uint64_t CumulativeCharge(std::uint64_t rate,std::uint64_t active_ms)
{
    if(rate>MAX_ATOMS||active_ms>MAX_ACTIVE_MS) Invalid("meter input exceeds protocol bound");
    constexpr std::uint64_t hour=3600000;
    // Decomposition avoids overflow without nonportable 128-bit arithmetic.
    const auto whole=rate*(active_ms/hour);
    const auto remainder=active_ms%hour;
    const auto partial=(rate/hour)*remainder+((rate%hour)*remainder+hour/2)/hour;
    if(whole>MAX_ATOMS||partial>MAX_ATOMS-whole) Invalid("cumulative charge exceeds asset bound");
    return whole+partial;
}
} // namespace computenet
