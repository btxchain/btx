// Copyright (c) 2026 The BTX developers. MIT software license.
// One requester and two providers: three native Services, shared-core Transports
// and CryptoCore private channels, relayed in one test process on one physical
// Linux host. One pinned btx-cpu-matmul-v1 lease runs against provider A.
// Provider B stays a second live offer. This is not two-host acceptance.
#include <computenet/service.h>
#include <computenet/transport.h>
#include <computenet/private_transport.h>
#include <computenet/worker/controller.h>
#include <btx/cryptocore/provider.hpp>

#include <algorithm>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>

#ifdef __linux__
#include <sched.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace cn=computenet;
namespace cc=btx::cryptocore;
using namespace std::chrono_literals;
namespace {
int checks{0};
void Check(bool value,const std::string& reason){if(!value)throw std::runtime_error(reason);++checks;}
UniValue Object(std::initializer_list<std::pair<std::string,UniValue>> fields){
    UniValue out(UniValue::VOBJ);for(const auto& [key,value]:fields)out.pushKV(key,value);return out;
}
std::filesystem::path PrivateDirectory(const std::filesystem::path& path){
    Check(std::filesystem::create_directory(path),"fresh endpoint directory");
#ifdef __linux__
    Check(chmod(path.c_str(),0700)==0,"private endpoint directory permissions");
#endif
    return path;
}
struct Endpoint {
    std::shared_ptr<cc::Provider> provider=std::make_shared<cc::Provider>(cc::Config::public_test());
    std::shared_ptr<cn::CryptoContext> crypto=std::make_shared<cn::CryptoContext>(provider,true);
    std::shared_ptr<cc::Key> signer=std::make_shared<cc::Key>(crypto->GenerateIdentity());
    std::shared_ptr<cc::Key> kem=std::make_shared<cc::Key>(provider->generate_key(cc::Algorithm::MlKem1024));
    cn::Id identity=crypto->Identity(provider->export_public_der(*signer));
    cn::Id genesis{};
    cn::ServiceConfig config;
    std::shared_ptr<cn::PrivateTransport> private_channel;
    std::shared_ptr<cn::Service> service;
    btx::p2p::Core core;
    std::unique_ptr<cn::Transport> transport;
    cn::Caller caller{true,identity};
    std::uint64_t sequence{0};
    std::mutex emitted_mutex;
    std::vector<cn::Envelope> emitted;
    Endpoint(cn::Id network,const cn::Id& owner_anchor,const std::filesystem::path& directory,
             bool hosting,const std::string& worker):genesis(network){
        config.ledger={network,identity,cn::IsZero(owner_anchor)?identity:owner_anchor,(directory/"ledger.bin").string()};
        config.allow_hosting=hosting;
        if(hosting){
            config.worker_executable=worker;config.worker_sha256=cn::worker::ExecutableDigest(*provider,worker);
            config.worker_directory=PrivateDirectory(directory/"worker").string();
            config.admission_gate=[](const cn::worker::JobRequest& request){
#ifdef __linux__
                cpu_set_t affinity;CPU_ZERO(&affinity);
                return sched_getaffinity(0,sizeof(affinity),&affinity)==0&&CPU_COUNT(&affinity)>0&&
                    request.gpu_devices==0&&!request.confidential_payload&&request.workload.engine==cn::worker::CPU_ENGINE;
#else
                (void)request;return false;
#endif
            };
        }
        config.sign=[this](cn::Envelope& envelope){crypto->Sign(envelope,*signer);};
        private_channel=std::make_shared<cn::PrivateTransport>(crypto,genesis,signer,kem);
        core.Start(cn::Hex(genesis),directory/"catalog");
    }
    ~Endpoint(){Stop();}
    void Enroll(const Endpoint& peer){
        const auto now=cn::EpochMs();private_channel->Enroll({peer.identity,peer.provider->export_public_der(*peer.signer),
            peer.provider->export_public_der(*peer.kem),now-1000,now+600000,1});
    }
    void Start(){
        service=std::make_shared<cn::Service>(crypto,config);transport=std::make_unique<cn::Transport>(service,core,private_channel);
        service->SetEmitter([this](const cn::Envelope& envelope){
            {std::lock_guard lock(emitted_mutex);emitted.push_back(envelope);}
            transport->QueueRecord(envelope);
        });
        service->SetDirectedEmitter([this](std::int64_t peer,const cn::Envelope& envelope){return transport->QueueToPeer(peer,envelope);});
    }
    void Stop(){
        if(service){service->SetEmitter({});service->SetDirectedEmitter({});}
        if(transport){transport->Stop();transport.reset();}
        if(service){service->Stop();service.reset();}
    }
    cn::Id Named(std::string_view name)const{return crypto->Hash(cc::bytes_of(name));}
    cn::Envelope Signed(cn::Kind kind,const cn::Id& recipient,cn::Fields fields){
        cn::Envelope e;e.kind=kind;e.genesis=genesis;e.recipient=recipient;e.sequence=++sequence;
        e.created_ms=cn::EpochMs();e.expires_ms=e.created_ms+120000;e.fields=std::move(fields);crypto->Sign(e,*signer);return e;
    }
    UniValue Call(const std::string& method,const UniValue& request){return service->Execute(method,request,caller);}
    UniValue Send(const cn::Envelope& envelope,std::int64_t peer){
        return Call("sendcomputenetrecord",Object({{"envelope_hex",cn::Hex(cn::EncodeEnvelope(envelope))},{"peer_id",peer}}));
    }
    std::vector<cn::Envelope> Mail(const std::string& direction){
        std::vector<cn::Envelope> result;std::string cursor;
        do{
            auto request=Object({{"direction",direction},{"limit",64}});if(!cursor.empty())request.pushKV("cursor",cursor);
            const auto page=Call("listcomputenetmessages",request);
            Check(page["evidence_only"].get_bool()&&!page["payment_confirmed"].get_bool(),"mailbox does not imply economic acceptance or payment");
            for(const auto& item:page["records"].getValues()){
                auto e=cn::DecodeEnvelope(cn::ParseHex(item["envelope_hex"].get_str(),cn::MAX_FRAME_BYTES));
                crypto->Verify(e,genesis,cn::EpochMs(),true);Check(cn::Hex(crypto->RecordId(e))==item["record_id"].get_str(),"mailbox identity independently verified");
                result.push_back(std::move(e));
            }
            cursor=page["next_cursor"].get_str();
        }while(!cursor.empty());return result;
    }
    std::optional<cn::Envelope> Inbox(cn::Kind kind,const std::string& field={},const std::string& value={}){
        std::optional<cn::Envelope> newest;
        for(const auto& e:Mail("inbox"))if(e.kind==kind&&(field.empty()||cn::Field(e.fields,field)==value))
            if(!newest||e.sequence>newest->sequence)newest=e;
        return newest;
    }
};
void CheckPrivateFrame(const cn::WireFrame& frame,const cn::Id& sender,const cn::Id& recipient){
    const cn::Bytes magic{'B','T','X','C','N','P','M','1'};
    Check(frame.payload.size()>=76&&std::equal(magic.begin(),magic.end(),frame.payload.begin()),"real CryptoCore private frame wrapper");
    Check(std::equal(sender.begin(),sender.end(),frame.payload.begin()+8),"private frame sender stayed on its leg");
    Check(std::equal(recipient.begin(),recipient.end(),frame.payload.begin()+40),"private frame recipient stayed on its leg");
    bool rejected=false;try{(void)cn::DecodeEnvelope(frame.payload);}catch(...){rejected=true;}
    Check(rejected,"private frame must not be a plaintext native envelope");
}
struct Relay {
    Endpoint& requester;Endpoint& provider_a;Endpoint& provider_b;
    std::deque<cn::WireFrame> a_to_provider,a_to_requester,b_to_provider,b_to_requester;
    std::uint64_t private_into_a{0},private_into_b{0};
    explicit Relay(Endpoint& r,Endpoint& a,Endpoint& b):requester(r),provider_a(a),provider_b(b){}
    // Requester peer 1 is provider A. Requester peer 2 is provider B.
    // Each provider's only connection is the requester, as peer 1.
    void Connect(){
        requester.transport->PeerReady(1,"provider-a");requester.transport->PeerReady(2,"provider-b");
        provider_a.transport->PeerReady(1,"requester");provider_b.transport->PeerReady(1,"requester");
    }
    void Ciphertext(const cn::WireFrame& frame){
        for(auto* endpoint:{&requester,&provider_a,&provider_b}){
            std::lock_guard lock(endpoint->emitted_mutex);
            for(const auto& record:endpoint->emitted){
                if(cn::IsZero(record.recipient))continue;
                const auto bytes=cn::EncodeEnvelope(record);
                Check(std::search(frame.payload.begin(),frame.payload.end(),bytes.begin(),bytes.end())==frame.payload.end(),"provider native record is encrypted");
            }
        }
    }
    void RejectCross(const cn::WireFrame& frame,const std::deque<cn::WireFrame>& left,const std::deque<cn::WireFrame>& right){
        if(frame.command!="cnprivate"&&frame.command!="cnoffer")return;
        auto clash=[&](const std::deque<cn::WireFrame>& queue){return std::any_of(queue.begin(),queue.end(),[&](const cn::WireFrame& queued){return queued.payload==frame.payload;});};
        Check(!clash(left)&&!clash(right),"frame payload crossed peers");
    }
    void Observe(const cn::WireFrame& frame,bool toward_provider,const cn::Id& provider){
        if(frame.command=="cnprivate"){
            CheckPrivateFrame(frame,toward_provider?requester.identity:provider,toward_provider?provider:requester.identity);
            Ciphertext(frame);
        }else if(frame.command=="cnoffer"){
            Check(!toward_provider,"offer announcement stays on the publishing provider leg");
            const auto envelope=cn::DecodeEnvelope(frame.payload);
            Check(envelope.kind==cn::Kind::Offer&&envelope.sender==provider,"public offer stayed on its provider leg");
        }else Check(frame.command=="cnhello"||frame.command=="cnget","public channel remains discovery only");
    }
    void DrainInto(Endpoint& from,std::int64_t from_peer,std::deque<cn::WireFrame>& dest,bool toward_provider,const cn::Id& provider,
                   const std::deque<cn::WireFrame>& other_left,const std::deque<cn::WireFrame>& other_right){
        for(auto& frame:from.transport->Drain(from_peer,2)){
            Observe(frame,toward_provider,provider);RejectCross(frame,other_left,other_right);dest.push_back(std::move(frame));
        }
    }
    void Deliver(std::deque<cn::WireFrame>& queue,Endpoint& dest,std::int64_t peer,bool toward_provider,const cn::Id& provider){
        if(queue.empty())return;
        if(toward_provider)Check(peer==1,"provider transport receives the requester as peer 1");
        else if(provider==provider_a.identity)Check(peer==1,"provider A is requester peer 1");
        else Check(provider==provider_b.identity&&peer==2,"provider B is requester peer 2");
        const auto& frame=queue.front();
        if(frame.command=="cnprivate")CheckPrivateFrame(frame,toward_provider?requester.identity:provider,toward_provider?provider:requester.identity);
        else if(frame.command=="cnoffer"){
            Check(!toward_provider&&cn::DecodeEnvelope(frame.payload).sender==provider,"offer delivered on its own leg");
        }
        // A node reads each frame once and ignores the result. Do not offer it again.
        if(!dest.transport->Receive(peer,frame.command,frame.payload)){queue.pop_front();return;}
        if(toward_provider&&frame.command=="cnprivate"){if(provider==provider_a.identity)++private_into_a;else ++private_into_b;}
        queue.pop_front();
    }
    void Step(){
        DrainInto(requester,1,a_to_provider,true,provider_a.identity,b_to_provider,b_to_requester);
        DrainInto(provider_a,1,a_to_requester,false,provider_a.identity,b_to_provider,b_to_requester);
        DrainInto(requester,2,b_to_provider,true,provider_b.identity,a_to_provider,a_to_requester);
        DrainInto(provider_b,1,b_to_requester,false,provider_b.identity,a_to_provider,a_to_requester);
        Deliver(a_to_provider,provider_a,1,true,provider_a.identity);
        Deliver(a_to_requester,requester,1,false,provider_a.identity);
        Deliver(b_to_provider,provider_b,1,true,provider_b.identity);
        Deliver(b_to_requester,requester,2,false,provider_b.identity);
        std::this_thread::sleep_for(10ms);
    }
    template<typename F>void Until(F&& condition,const std::string& why,int seconds=25){
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);
        do{Step();if(condition())return;}while(std::chrono::steady_clock::now()<deadline);
        throw std::runtime_error(why+"; requester="+requester.Call("getcomputenetstatus",Object({})).write()+
            "; provider_a="+provider_a.Call("getcomputenetstatus",Object({})).write()+
            "; provider_b="+provider_b.Call("getcomputenetstatus",Object({})).write()+
            "; requester_transport="+requester.transport->Status().write()+
            "; provider_a_transport="+provider_a.transport->Status().write()+
            "; provider_b_transport="+provider_b.transport->Status().write());
    }
};
} // namespace

int main(int argc,char** argv){
#ifndef __linux__
    (void)argc;(void)argv;std::cout<<"NOT_RUN computenet multi-provider session requires Linux\n";return 77;
#else
    if(argc<2||argc>3){std::cerr<<"usage: computenet_multi_provider_session_tests ABSOLUTE_BTX_COMPUTED [FRESH_EVIDENCE_DIRECTORY]\n";return 2;}
    std::filesystem::path root;bool keep=argc==3;
    try{
        if(keep){root=std::filesystem::absolute(argv[2]);Check(!std::filesystem::exists(root),"fresh evidence root required");std::filesystem::create_directories(root);chmod(root.c_str(),0700);}
        else{char path[]="/tmp/btx-cn-multi-XXXXXX";const char* made=mkdtemp(path);Check(made!=nullptr,"temporary multi-provider evidence root");root=made;}
        const std::filesystem::path worker_path{argv[1]};
        Check(worker_path.is_absolute(),"ABSOLUTE_BTX_COMPUTED is required");
        const auto executable=std::filesystem::canonical(worker_path).string();
        cn::Id genesis{};genesis.fill(0x8b);
        Endpoint requester(genesis,{},PrivateDirectory(root/"requester"),false,executable);
        Endpoint provider_a(genesis,requester.identity,PrivateDirectory(root/"provider-a"),true,executable);
        Endpoint provider_b(genesis,requester.identity,PrivateDirectory(root/"provider-b"),true,executable);
        Check(provider_a.identity!=provider_b.identity&&provider_a.identity!=requester.identity&&provider_b.identity!=requester.identity,"the two provider identities differ");
        Check(!requester.config.allow_hosting&&provider_a.config.allow_hosting&&provider_b.config.allow_hosting,"one requester and two hosting providers");
        requester.Enroll(provider_a);requester.Enroll(provider_b);
        provider_a.Enroll(requester);provider_a.Enroll(provider_b);
        provider_b.Enroll(requester);provider_b.Enroll(provider_a);
        const auto enrolled_at=cn::EpochMs();
        Check(requester.private_channel->Enrolled(provider_a.identity,enrolled_at)&&requester.private_channel->Enrolled(provider_b.identity,enrolled_at),"requester enrolled both providers");
        Check(provider_a.private_channel->Enrolled(requester.identity,enrolled_at)&&provider_a.private_channel->Enrolled(provider_b.identity,enrolled_at),"provider A enrolled the requester and provider B");
        Check(provider_b.private_channel->Enrolled(requester.identity,enrolled_at)&&provider_b.private_channel->Enrolled(provider_a.identity,enrolled_at),"provider B enrolled the requester and provider A");
        requester.Start();provider_a.Start();provider_b.Start();
        Relay relay(requester,provider_a,provider_b);relay.Connect();
        const auto policy_a=provider_a.Call("setcomputenetpolicy",Object({{"hosting_enabled",true},{"draining",false},{"capacity_slots",1},
            {"per_requester_slots",1},{"max_active_ms",2000},{"price_atoms_per_hour","3600000"},{"region","LOCAL_ENCRYPTED_QUALIFICATION"}}));
        const auto policy_b=provider_b.Call("setcomputenetpolicy",Object({{"hosting_enabled",true},{"draining",false},{"capacity_slots",1},
            {"per_requester_slots",1},{"max_active_ms",2000},{"price_atoms_per_hour","3600000"},{"region","LOCAL_ENCRYPTED_QUALIFICATION"}}));
        Check(policy_a["runtime_profile"].get_str()==cn::worker::CPU_ENGINE&&policy_b["runtime_profile"].get_str()==cn::worker::CPU_ENGINE,"both providers pin btx-cpu-matmul-v1");
        const auto offer_a_json=provider_a.Call("publishcomputenetoffer",Object({}));
        const auto offer_b_json=provider_b.Call("publishcomputenetoffer",Object({}));
        const auto offer_a=cn::DecodeEnvelope(cn::ParseHex(offer_a_json["envelope_hex"].get_str(),cn::MAX_FRAME_BYTES));
        const auto offer_b=cn::DecodeEnvelope(cn::ParseHex(offer_b_json["envelope_hex"].get_str(),cn::MAX_FRAME_BYTES));
        const auto offer_a_id=cn::Hex(provider_a.crypto->RecordId(offer_a)),offer_b_id=cn::Hex(provider_b.crypto->RecordId(offer_b));
        Check(offer_a.sender==provider_a.identity&&offer_b.sender==provider_b.identity&&offer_a_id!=offer_b_id,"each provider published its own offer");
        relay.Until([&]{return requester.Call("listcomputenetoffers",Object({}))["records"].size()==2&&
            requester.transport->Status()["authenticated_peers"].getInt<int>()==2&&
            provider_a.transport->Status()["authenticated_peers"].getInt<int>()==1&&
            provider_b.transport->Status()["authenticated_peers"].getInt<int>()==1;},
            "two public offers and three authenticated private channels");
        const auto discovered=requester.Call("listcomputenetoffers",Object({}))["records"];
        Check(discovered.size()==2,"requester observes exactly two offers before any job");
        bool saw_a=false,saw_b=false;
        for(const auto& record:discovered.getValues()){
            const auto sender=record["sender"].get_str();const auto record_id=record["record_id"].get_str();
            Check(record["fields"]["runtime_profile"].get_str()==cn::worker::CPU_ENGINE&&record["fields"]["profile_id"].get_str()==cn::worker::CPU_ENGINE,"offer pins btx-cpu-matmul-v1");
            if(sender==cn::Hex(provider_a.identity)&&record_id==offer_a_id)saw_a=true;
            else if(sender==cn::Hex(provider_b.identity)&&record_id==offer_b_id)saw_b=true;
            else Check(false,"unexpected offer before the job");
        }
        Check(saw_a&&saw_b,"the two offers are provider A and provider B");
        for(auto* endpoint:{&requester,&provider_a,&provider_b}){
            const auto status=endpoint->Call("getcomputenetstatus",Object({}));
            Check(status["automatic_spend_atoms"].get_str()=="0","discovery cannot authorize spending");
            Check(!status["gpu_qualified"].get_bool(),"gpu_qualified stays false");
            Check(!status.exists("production_qualified")||!status["production_qualified"].get_bool(),"production_qualified stays unset");
            Check(!status.exists("physical_two_host_qualified")||!status["physical_two_host_qualified"].get_bool(),"physical two-host qualification stays unset");
        }
        Check(requester.Mail("outbox").empty(),"no job is sent before both offers are observed");
        const auto private_a_at_discovery=relay.private_into_a,private_b_at_discovery=relay.private_into_b;

        cn::worker::CpuWorkload workload;workload.seed=42;workload.dimension=64;workload.iterations=600;
        const auto input=cn::worker::InputDigest(*requester.provider,workload);
        auto send_a=[&](const cn::Envelope& envelope){
            Check(envelope.recipient==provider_a.identity&&envelope.recipient!=provider_b.identity,"pinned lease record is addressed only to provider A");
            return requester.Send(envelope,1);
        };
        auto quote_request=requester.Signed(cn::Kind::QuoteRequest,provider_a.identity,{{"artifact_digest",provider_a.config.worker_sha256},
            {"input_digest",input},{"max_active_ms","2000"},{"max_atoms","2000"},{"offer_id",offer_a_id},{"slots","1"}});
        const auto queued_quote=send_a(quote_request);
        Check(queued_quote["queued"].get_bool()&&!queued_quote["delivery_confirmed"].get_bool(),"quote request queued only to provider A");
        std::optional<cn::Envelope> quote;
        relay.Until([&]{quote=requester.Inbox(cn::Kind::Quote,"request_id",cn::Hex(requester.crypto->RecordId(quote_request)));return quote.has_value();},"encrypted correlated quote reply from provider A");
        const auto quote_id=requester.crypto->RecordId(*quote);
        Check(quote->sender==provider_a.identity&&cn::Field(quote->fields,"input_digest")==input&&cn::Field(quote->fields,"artifact_digest")==provider_a.config.worker_sha256,
            "remote quote binds provider A's executable and input");
        Check(provider_a.Call("getcomputenetstatus",Object({}))["held_slots"].getInt<std::uint64_t>()==0,"quote cannot reserve resources or create debt");
        Check(provider_b.Call("getcomputenetstatus",Object({}))["leases"].getInt<std::uint64_t>()==0,"provider B is not reserved by provider A's quote");
        const auto lease_id=requester.Named("multi-provider-lease"),attempt_id=requester.Named("multi-provider-attempt"),job_id=requester.Named("multi-provider-job");
        const auto mandate=requester.Signed(cn::Kind::Mandate,provider_a.identity,{{"asset","BTX"},{"max_active_ms","2000"},{"max_atoms","2000"},
            {"provider_identity",cn::Hex(provider_a.identity)},{"quote_id",cn::Hex(quote_id)},{"requester_identity",cn::Hex(requester.identity)},
            {"revocation_epoch","0"},{"slots","1"}});
        Check(send_a(mandate)["queued"].get_bool(),"signed owner mandate queued only to provider A");
        const auto reservation=requester.Signed(cn::Kind::Reservation,provider_a.identity,{{"attempt_id",cn::Hex(attempt_id)},
            {"idempotency_key",cn::Hex(lease_id)},{"lease_id",cn::Hex(lease_id)},{"mandate_id",cn::Hex(requester.crypto->RecordId(mandate))},{"quote_id",cn::Hex(quote_id)}});
        Check(send_a(reservation)["queued"].get_bool(),"mandated reservation queued only to provider A");
        relay.Until([&]{return requester.Inbox(cn::Kind::LeaseAck,"lease_id",cn::Hex(lease_id)).has_value();},"authenticated lease acknowledgment from provider A");
        const auto job=requester.Signed(cn::Kind::Job,provider_a.identity,{{"artifact_digest",provider_a.config.worker_sha256},
            {"attempt_id",cn::Hex(attempt_id)},{"data_class","PUBLIC"},{"input_digest",input},{"job_id",cn::Hex(job_id)},
            {"lease_id",cn::Hex(lease_id)},{"max_output_bytes","32"},{"policy_digest",policy_a["policy_digest"].get_str()},
            {"quote_id",cn::Hex(quote_id)},{"runtime_profile",cn::worker::CPU_ENGINE},{"workload_dimension","64"},
            {"workload_iterations","600"},{"workload_seed","42"}});
        Check(send_a(job)["queued"].get_bool(),"exact signed job queued only to provider A");
        std::optional<cn::Envelope> ready;
        relay.Until([&]{ready=requester.Inbox(cn::Kind::Ready,"lease_id",cn::Hex(lease_id));return ready.has_value();},"actual worker READY private receipt from provider A",40);
        Check(ready->sender==provider_a.identity,"READY is signed by provider A");
        auto lease=provider_a.Call("getcomputenetlease",Object({{"lease_id",cn::Hex(lease_id)}}));
        Check(lease["state"].get_str()=="READY"&&lease["active_ms"].getInt<std::uint64_t>()==0,"READY does not imply active execution");
        const auto start=requester.Signed(cn::Kind::Start,provider_a.identity,{{"attempt_id",cn::Hex(attempt_id)},{"job_id",cn::Hex(job_id)},
            {"lease_id",cn::Hex(lease_id)},{"meter_epoch",cn::Field(ready->fields,"meter_epoch")},{"ready_id",cn::Hex(requester.crypto->RecordId(*ready))}});
        Check(send_a(start)["queued"].get_bool(),"exact READY acceptance queued only to provider A");
        std::size_t jobs=0;
        for(const auto& envelope:requester.Mail("outbox")){
            if(envelope.kind!=cn::Kind::QuoteRequest&&envelope.kind!=cn::Kind::Mandate&&envelope.kind!=cn::Kind::Reservation&&envelope.kind!=cn::Kind::Job&&envelope.kind!=cn::Kind::Start)continue;
            Check(envelope.recipient==provider_a.identity,"outbox lease path addresses only provider A");
            if(envelope.kind==cn::Kind::Job){
                ++jobs;
                Check(cn::Field(envelope.fields,"runtime_profile")==cn::worker::CPU_ENGINE,"job pins btx-cpu-matmul-v1");
                Check(cn::Field(envelope.fields,"workload_dimension")=="64"&&cn::Field(envelope.fields,"workload_iterations")=="600"&&cn::Field(envelope.fields,"workload_seed")=="42","job uses the remote-flow CPU shape");
            }
        }
        Check(jobs==1,"one pinned job was sent");
        std::optional<cn::Envelope> stop,result,usage;
        relay.Until([&]{stop=requester.Inbox(cn::Kind::Stop,"lease_id",cn::Hex(lease_id));result=requester.Inbox(cn::Kind::Result,"lease_id",cn::Hex(lease_id));
            usage=requester.Inbox(cn::Kind::Usage,"lease_id",cn::Hex(lease_id));return stop&&result&&usage;},"encrypted real usage, result and physical stop chain",40);
        Check(stop->sender==provider_a.identity&&result->sender==provider_a.identity&&usage->sender==provider_a.identity,"terminal evidence is signed by provider A");
        lease=provider_a.Call("getcomputenetlease",Object({{"lease_id",cn::Hex(lease_id)}}));
        Check(lease["state"].get_str()=="CLOSED"&&lease["physical_stop_confirmed"].get_bool(),"provider A closure follows actual supervisor reaping");
        Check(lease["provider_identity"].get_str()==cn::Hex(provider_a.identity)&&lease["provider_identity"].get_str()!=cn::Hex(provider_b.identity),"closed lease is pinned to provider A");
        Check(lease["max_active_ms"].getInt<std::uint64_t>()==2000,"lease pins the 2000ms ceiling");
        const auto active=lease["active_ms"].getInt<std::uint64_t>();
        Check(active>0&&active<=2000&&cn::Number(usage->fields,"cumulative_active_ms")==active&&cn::Number(usage->fields,"cumulative_charge_atoms")==active,"real CPU usage stays inside the exact mandate");
        const auto output=cn::ParseHex(cn::Field(result->fields,"output_hex"),32);
        Check(output.size()==32&&cn::Hex(requester.crypto->Hash(output))==cn::Field(result->fields,"output_digest"),"received exact output bytes independently verified");
        const auto settlement=provider_a.Call("getcomputenetsettlementstatus",Object({{"lease_id",cn::Hex(lease_id)}}));
        Check(settlement["obligations"].empty()&&!settlement["payment_confirmed"].get_bool()&&settlement["automatic_spend_atoms"].get_str()=="0"&&!settlement.exists("txid"),
            "provider work creates no accepted payment and no wallet transaction");
        bool provider_b_missing=false;
        try{provider_b.Call("getcomputenetlease",Object({{"lease_id",cn::Hex(lease_id)}}));}
        catch(const cn::Error& error){provider_b_missing=error.code()==cn::ErrorCode::NotFound;}
        Check(provider_b_missing,"provider B did not admit the pinned lease");
        const auto idle=provider_b.Call("getcomputenetstatus",Object({}));
        Check(idle["leases"].getInt<std::uint64_t>()==0&&idle["held_slots"].getInt<std::uint64_t>()==0&&idle["active_slots"].getInt<std::uint64_t>()==0,"provider B admitted no lease");
        Check(idle["hosting_enabled"].get_bool()&&idle["automatic_spend_atoms"].get_str()=="0","provider B stays hosted with no spend authority");
        Check(provider_a.Call("getcomputenetstatus",Object({}))["leases"].getInt<std::uint64_t>()==1,"provider A admitted the one pinned lease");
        {
            std::lock_guard lock(provider_b.emitted_mutex);
            Check(!provider_b.emitted.empty(),"provider B published its offer");
            for(const auto& record:provider_b.emitted){
                Check(record.kind==cn::Kind::Offer&&record.sender==provider_b.identity,"provider B emitted no quote, job, or receipt");
            }
        }
        for(const auto& envelope:provider_b.Mail("inbox")){
            Check(envelope.kind!=cn::Kind::QuoteRequest&&envelope.kind!=cn::Kind::Mandate&&envelope.kind!=cn::Kind::Reservation&&envelope.kind!=cn::Kind::Job&&envelope.kind!=cn::Kind::Start,
                "provider B mailbox received no lease-path record");
            Check(envelope.fields.find("lease_id")==envelope.fields.end()||envelope.fields.at("lease_id")!=cn::Hex(lease_id),"provider B mailbox does not carry the pinned lease");
        }
        Check(relay.private_into_a>private_a_at_discovery,"provider A received the pinned lease on peer 1");
        Check(relay.private_into_b==private_b_at_discovery,"provider B received no private job frame on peer 2");
        const auto remaining=requester.Call("listcomputenetoffers",Object({}))["records"];
        Check(remaining.size()==2,"both offers remain after the single job");
        bool still_b=false;
        for(const auto& record:remaining.getValues())if(record["record_id"].get_str()==offer_b_id&&record["sender"].get_str()==cn::Hex(provider_b.identity))still_b=true;
        Check(still_b,"provider B stays a second live offer");
        for(auto* endpoint:{&requester,&provider_a,&provider_b}){
            const auto status=endpoint->Call("getcomputenetstatus",Object({}));
            Check(status["automatic_spend_atoms"].get_str()=="0","automatic_spend_atoms stays 0");
            Check(!status["gpu_qualified"].get_bool(),"gpu_qualified stays false");
            Check(!status.exists("production_qualified")||!status["production_qualified"].get_bool(),"production_qualified stays unset");
            Check(!status.exists("physical_two_host_qualified")||!status["physical_two_host_qualified"].get_bool(),"physical two-host qualification stays unset");
        }
        Check(checks>0,"session recorded its checks");
        if(keep){
            UniValue evidence(UniValue::VOBJ);evidence.pushKV("status","PASS");evidence.pushKV("scope","one_requester_two_providers_one_process_one_physical_host");
            evidence.pushKV("providers",2);evidence.pushKV("jobs",1);evidence.pushKV("active_ms",active);evidence.pushKV("physical_stop_confirmed",true);
            evidence.pushKV("physical_two_host_qualified",false);evidence.pushKV("gpu_qualified",false);evidence.pushKV("funded_payment",false);
            evidence.pushKV("wallet_transaction_created",false);evidence.pushKV("checks",checks);
            evidence.pushKV("provider_a",cn::Hex(provider_a.identity));evidence.pushKV("provider_b",cn::Hex(provider_b.identity));
            std::ofstream file(root/"multi_provider_session_evidence.json");file<<evidence.write(2)<<'\n';Check(static_cast<bool>(file),"persist multi-provider session evidence");
        }
        std::cout<<"{\"suite\":\"computenet_multi_provider\",\"status\":\"PASS\",\"providers\":2,\"jobs\":1,\"active_ms\":"<<active
            <<",\"physical_two_host_qualified\":false,\"funded_payment\":false}\n";
        requester.Stop();provider_a.Stop();provider_b.Stop();if(!keep){std::error_code error;std::filesystem::remove_all(root,error);}return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL computenet_multi_provider: "<<e.what()<<"; evidence_root="<<root.string()<<'\n';return 1;}
#endif
}
