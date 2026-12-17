// Copyright (c) 2026 The BTX developers. MIT software license.
// Two native Services, shared-core Transports and actual CryptoCore private
// channels, relayed in one test process on one physical Linux host. The provider
// runs a real fresh-exec sandboxed CPU child. This is not two-host acceptance.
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
    UniValue Send(const cn::Envelope& envelope,std::int64_t peer=1){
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

struct Relay {
    Endpoint& requester;Endpoint& supplier;
    std::deque<cn::WireFrame> to_supplier,to_requester;
    UniValue trace{UniValue::VARR};
    std::uint64_t private_frames{0},public_frames{0};
    explicit Relay(Endpoint& a,Endpoint& b):requester(a),supplier(b){}
    void Connect(){requester.transport->PeerReady(1,"test-provider");supplier.transport->PeerReady(1,"test-requester");}
    void Observe(const cn::WireFrame& frame,const char* direction){
        if(frame.command=="cnprivate"){
            ++private_frames;const cn::Bytes prefix{'B','T','X','C','N','P','M','1'};
            Check(frame.payload.size()>prefix.size()&&std::equal(prefix.begin(),prefix.end(),frame.payload.begin()),"real CryptoCore private frame wrapper");
            bool rejected=false;try{(void)cn::DecodeEnvelope(frame.payload);}catch(...){rejected=true;}
            Check(rejected,"private frame must not be a plaintext native envelope");
            for(auto* endpoint:{&requester,&supplier}){
                std::lock_guard lock(endpoint->emitted_mutex);
                for(const auto& record:endpoint->emitted){
                    if(cn::IsZero(record.recipient))continue;
                    const auto bytes=cn::EncodeEnvelope(record);
                    Check(std::search(frame.payload.begin(),frame.payload.end(),bytes.begin(),bytes.end())==frame.payload.end(),"provider native record is encrypted");
                }
            }
        }else{++public_frames;Check(frame.command=="cnhello"||frame.command=="cnget"||frame.command=="cnoffer","public channel remains discovery only");}
        UniValue entry(UniValue::VOBJ);entry.pushKV("direction",direction);entry.pushKV("command",frame.command);
        entry.pushKV("size_bytes",static_cast<std::uint64_t>(frame.payload.size()));entry.pushKV("sha256",cn::Hex(requester.crypto->Hash(frame.payload)));
        trace.push_back(entry);
    }
    void Step(){
        for(auto& frame:requester.transport->Drain(1,2)){Observe(frame,"requester_to_provider");to_supplier.push_back(std::move(frame));}
        for(auto& frame:supplier.transport->Drain(1,2)){Observe(frame,"provider_to_requester");to_requester.push_back(std::move(frame));}
        // A frame delayed by a finite per-peer quota remains in this harness's
        // wire queue. It is not decrypted, modified or imported out of band.
        if(!to_supplier.empty()){
            const auto& frame=to_supplier.front();if(supplier.transport->Receive(1,frame.command,frame.payload))to_supplier.pop_front();
        }
        if(!to_requester.empty()){
            const auto& frame=to_requester.front();if(requester.transport->Receive(1,frame.command,frame.payload))to_requester.pop_front();
        }
        std::this_thread::sleep_for(10ms);
    }
    template<typename F>void Until(F&& condition,const std::string& why,int seconds=25){
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);
        do{Step();if(condition())return;}while(std::chrono::steady_clock::now()<deadline);
        throw std::runtime_error(why+"; requester="+requester.Call("getcomputenetstatus",Object({})).write()+
            "; provider="+supplier.Call("getcomputenetstatus",Object({})).write()+
            "; requester_transport="+requester.transport->Status().write()+"; provider_transport="+supplier.transport->Status().write());
    }
};
} // namespace

int main(int argc,char** argv){
#ifndef __linux__
    (void)argc;(void)argv;std::cout<<"NOT_RUN encrypted native worker flow requires Linux\n";return 77;
#else
    if(argc<2||argc>3){std::cerr<<"usage: computenet_remote_flow_tests ABSOLUTE_BTX_COMPUTED [FRESH_EVIDENCE_DIRECTORY]\n";return 2;}
    std::filesystem::path root;bool keep=argc==3;
    try{
        if(keep){root=std::filesystem::absolute(argv[2]);Check(!std::filesystem::exists(root),"fresh evidence root required");std::filesystem::create_directories(root);chmod(root.c_str(),0700);}
        else{char path[]="/tmp/btx-cn-remote-XXXXXX";const char* made=mkdtemp(path);Check(made!=nullptr,"temporary remote-flow evidence root");root=made;}
        const auto executable=std::filesystem::canonical(argv[1]).string();
        cn::Id genesis{};genesis.fill(0x8a);
        Endpoint requester(genesis,{},PrivateDirectory(root/"requester"),false,executable);
        Endpoint supplier(genesis,requester.identity,PrivateDirectory(root/"provider"),true,executable);
        requester.Enroll(supplier);supplier.Enroll(requester);requester.Start();supplier.Start();Relay relay(requester,supplier);relay.Connect();
        auto policy=supplier.Call("setcomputenetpolicy",Object({{"hosting_enabled",true},{"draining",false},{"capacity_slots",1},
            {"per_requester_slots",1},{"max_active_ms",2000},{"price_atoms_per_hour","3600000"},{"region","LOCAL_ENCRYPTED_QUALIFICATION"}}));
        const auto offer_json=supplier.Call("publishcomputenetoffer",Object({}));
        const auto offer=cn::DecodeEnvelope(cn::ParseHex(offer_json["envelope_hex"].get_str(),cn::MAX_FRAME_BYTES));
        relay.Until([&]{return requester.Call("listcomputenetoffers",Object({}))["records"].size()==1&&
            requester.transport->Status()["authenticated_peers"].getInt<int>()==1&&supplier.transport->Status()["authenticated_peers"].getInt<int>()==1;},
            "public discovery and fresh mutual private channel proof");
        Check(requester.Call("getcomputenetstatus",Object({}))["automatic_spend_atoms"].get_str()=="0","discovery cannot authorize spending");
        cn::worker::CpuWorkload workload;workload.seed=42;workload.dimension=64;workload.iterations=600;
        const auto input=cn::worker::InputDigest(*requester.provider,workload);
        auto quote_request=requester.Signed(cn::Kind::QuoteRequest,supplier.identity,{{"artifact_digest",supplier.config.worker_sha256},
            {"input_digest",input},{"max_active_ms","2000"},{"max_atoms","2000"},{"offer_id",cn::Hex(supplier.crypto->RecordId(offer))},{"slots","1"}});
        const auto failed_route=requester.Send(quote_request,999);
        Check(!failed_route["queued"].get_bool()&&!failed_route["delivery_confirmed"].get_bool(),"unavailable route must not claim delivery");
        auto outbox=requester.Mail("outbox");const auto queued_requests=std::count_if(outbox.begin(),outbox.end(),[&](const auto& envelope){
            return envelope.kind==cn::Kind::QuoteRequest&&requester.crypto->RecordId(envelope)==requester.crypto->RecordId(quote_request);
        });Check(queued_requests==1,"exact quote request saved before attempted send");

        // Restart with a durable but undelivered operation. Exact retry must
        // preserve the original signature, nonce and operation identity.
        supplier.transport->PeerClosed(1);requester.Stop();requester.Start();relay.Connect();
        relay.Until([&]{return requester.transport->Status()["authenticated_peers"].getInt<int>()==1&&supplier.transport->Status()["authenticated_peers"].getInt<int>()==1;},
            "fresh signed challenges authenticate reconnected peers");
        const auto retried=requester.Send(quote_request);
        Check(retried["duplicate"].get_bool()&&retried["queued"].get_bool()&&!retried["delivery_confirmed"].get_bool(),"durable exact retry only acknowledges queueing");
        std::optional<cn::Envelope> quote;
        relay.Until([&]{quote=requester.Inbox(cn::Kind::Quote,"request_id",cn::Hex(requester.crypto->RecordId(quote_request)));return quote.has_value();},"encrypted correlated quote reply");
        const auto quote_id=requester.crypto->RecordId(*quote);
        Check(cn::Field(quote->fields,"input_digest")==input&&cn::Field(quote->fields,"artifact_digest")==supplier.config.worker_sha256,
            "remote quote binds exact executable and input");
        Check(supplier.Call("getcomputenetstatus",Object({}))["held_slots"].getInt<int>()==0,"quote cannot reserve resources or create debt");
        const auto lease_id=requester.Named("encrypted-flow-lease"),attempt_id=requester.Named("encrypted-flow-attempt"),job_id=requester.Named("encrypted-flow-job");
        const auto mandate=requester.Signed(cn::Kind::Mandate,supplier.identity,{{"asset","BTX"},{"max_active_ms","2000"},{"max_atoms","2000"},
            {"provider_identity",cn::Hex(supplier.identity)},{"quote_id",cn::Hex(quote_id)},{"requester_identity",cn::Hex(requester.identity)},
            {"revocation_epoch","0"},{"slots","1"}});
        Check(requester.Send(mandate)["queued"].get_bool(),"signed owner mandate queued privately");
        const auto reservation=requester.Signed(cn::Kind::Reservation,supplier.identity,{{"attempt_id",cn::Hex(attempt_id)},
            {"idempotency_key",cn::Hex(lease_id)},{"lease_id",cn::Hex(lease_id)},{"mandate_id",cn::Hex(requester.crypto->RecordId(mandate))},{"quote_id",cn::Hex(quote_id)}});
        Check(requester.Send(reservation)["queued"].get_bool(),"mandated reservation queued privately");
        relay.Until([&]{return requester.Inbox(cn::Kind::LeaseAck,"lease_id",cn::Hex(lease_id)).has_value();},"authenticated lease acknowledgment");
        const auto job=requester.Signed(cn::Kind::Job,supplier.identity,{{"artifact_digest",supplier.config.worker_sha256},
            {"attempt_id",cn::Hex(attempt_id)},{"data_class","PUBLIC"},{"input_digest",input},{"job_id",cn::Hex(job_id)},
            {"lease_id",cn::Hex(lease_id)},{"max_output_bytes","32"},{"policy_digest",policy["policy_digest"].get_str()},
            {"quote_id",cn::Hex(quote_id)},{"runtime_profile",cn::worker::CPU_ENGINE},{"workload_dimension","64"},
            {"workload_iterations","600"},{"workload_seed","42"}});
        Check(requester.Send(job)["queued"].get_bool(),"exact signed job queued privately");
        std::optional<cn::Envelope> ready;
        relay.Until([&]{ready=requester.Inbox(cn::Kind::Ready,"lease_id",cn::Hex(lease_id));return ready.has_value();},"actual worker READY private receipt");
        auto lease=supplier.Call("getcomputenetlease",Object({{"lease_id",cn::Hex(lease_id)}}));
        Check(lease["state"].get_str()=="READY"&&lease["active_ms"].getInt<std::uint64_t>()==0,"READY does not imply active execution");
        const auto start=requester.Signed(cn::Kind::Start,supplier.identity,{{"attempt_id",cn::Hex(attempt_id)},{"job_id",cn::Hex(job_id)},
            {"lease_id",cn::Hex(lease_id)},{"meter_epoch",cn::Field(ready->fields,"meter_epoch")},{"ready_id",cn::Hex(requester.crypto->RecordId(*ready))}});
        Check(requester.Send(start)["queued"].get_bool(),"exact READY acceptance queued privately");
        std::optional<cn::Envelope> stop,result,usage;
        relay.Until([&]{stop=requester.Inbox(cn::Kind::Stop,"lease_id",cn::Hex(lease_id));result=requester.Inbox(cn::Kind::Result,"lease_id",cn::Hex(lease_id));
            usage=requester.Inbox(cn::Kind::Usage,"lease_id",cn::Hex(lease_id));return stop&&result&&usage;},"encrypted real usage, result and physical stop chain");
        lease=supplier.Call("getcomputenetlease",Object({{"lease_id",cn::Hex(lease_id)}}));
        Check(lease["state"].get_str()=="CLOSED"&&lease["physical_stop_confirmed"].get_bool(),"provider closure follows actual supervisor reaping");
        const auto active=cn::Number(usage->fields,"cumulative_active_ms");
        Check(active>0&&active<=2000&&cn::Number(usage->fields,"cumulative_charge_atoms")==active,"real CPU usage stays inside exact mandate");
        const auto output=cn::ParseHex(cn::Field(result->fields,"output_hex"),32);
        Check(output.size()==32&&cn::Hex(requester.crypto->Hash(output))==cn::Field(result->fields,"output_digest"),"received exact output bytes independently verified");
        const auto before=supplier.Call("getcomputenetsettlementstatus",Object({{"lease_id",cn::Hex(lease_id)}}));
        Check(before["obligations"].empty()&&!before["payment_confirmed"].get_bool(),"signed provider work alone creates no accepted financial liability");
        const auto acceptance=requester.Signed(cn::Kind::Acceptance,supplier.identity,{{"accepted_active_ms",cn::Field(usage->fields,"cumulative_active_ms")},
            {"accepted_charge_atoms",cn::Field(usage->fields,"cumulative_charge_atoms")},{"attempt_id",cn::Hex(attempt_id)},
            {"lease_id",cn::Hex(lease_id)},{"receipt_id",cn::Hex(requester.crypto->RecordId(*usage))}});
        Check(requester.Send(acceptance)["queued"].get_bool(),"explicit acceptance queued privately");
        UniValue settlement;
        relay.Until([&]{settlement=supplier.Call("getcomputenetsettlementstatus",Object({{"lease_id",cn::Hex(lease_id)}}));return settlement["obligations"].size()==1;},"provider durable accepted obligation");
        Check(settlement["obligations"][0]["amount_atoms"].get_str()==std::to_string(active)&&!settlement["payment_confirmed"].get_bool()&&
            !settlement["withdrawable"].get_bool()&&settlement["automatic_spend_atoms"].get_str()=="0","obligation remains distinct from wallet authority and settlement");

        const auto mailbox_before=requester.Mail("inbox");const auto outbox_before=requester.Mail("outbox");
        supplier.transport->PeerClosed(1);requester.Stop();requester.Start();
        const auto mailbox_after=requester.Mail("inbox");const auto outbox_after=requester.Mail("outbox");
        Check(mailbox_after.size()==mailbox_before.size()&&outbox_after.size()==outbox_before.size(),"requester inbox/outbox survives restart exactly");
        Check(requester.Inbox(cn::Kind::Stop,"lease_id",cn::Hex(lease_id)).has_value()&&requester.Inbox(cn::Kind::Result,"lease_id",cn::Hex(lease_id)).has_value(),"private terminal evidence survives restart");
        Check(requester.Call("getcomputenetstatus",Object({}))["automatic_spend_atoms"].get_str()=="0"&&
            !requester.Call("getcomputenetstatus",Object({}))["hosting_enabled"].get_bool(),"requester restart never enables hosting or automatic payment");
        Check(relay.private_frames>=10,"all economic/control phases traversed real private frames");

        UniValue evidence(UniValue::VOBJ);evidence.pushKV("status","PASS");evidence.pushKV("scope","two_native_services_and_transports_one_process_one_physical_host");
        evidence.pushKV("cryptocore_mode","PUBLIC_TEST");evidence.pushKV("record_signatures","ML-DSA-87");
        evidence.pushKV("private_transport","ML-KEM-1024/ML-DSA-87/AES-256-GCM");evidence.pushKV("physical_two_host_qualified",false);
        evidence.pushKV("network_sockets_exercised",false);evidence.pushKV("native_monetary_governor_exercised",false);
        evidence.pushKV("gpu_exercised",false);evidence.pushKV("funded_payment_exercised",false);evidence.pushKV("worker_binary_sha256",supplier.config.worker_sha256);
        evidence.pushKV("checks",checks);evidence.pushKV("private_frames",relay.private_frames);evidence.pushKV("public_frames",relay.public_frames);
        evidence.pushKV("network_genesis",cn::Hex(genesis));evidence.pushKV("requester_identity",cn::Hex(requester.identity));evidence.pushKV("provider_identity",cn::Hex(supplier.identity));
        evidence.pushKV("failed_route",failed_route);evidence.pushKV("exact_retry",retried);evidence.pushKV("lease",lease);evidence.pushKV("settlement",settlement);
        evidence.pushKV("quote_request",cn::EnvelopeJson(*requester.crypto,quote_request));evidence.pushKV("quote",cn::EnvelopeJson(*requester.crypto,*quote));
        UniValue inbox(UniValue::VARR),sent(UniValue::VARR);
        for(const auto& e:mailbox_after)inbox.push_back(cn::EnvelopeJson(*requester.crypto,e));
        for(const auto& e:outbox_after)sent.push_back(cn::EnvelopeJson(*requester.crypto,e));
        evidence.pushKV("requester_inbox",inbox);evidence.pushKV("requester_outbox",sent);evidence.pushKV("wire_trace",relay.trace);
        if(keep){std::ofstream file(root/"native_remote_flow_evidence.json");file<<evidence.write(2)<<'\n';Check(static_cast<bool>(file),"persist encrypted flow evidence");}
        std::cout<<"{\"suite\":\"computenet_remote_flow\",\"status\":\"PASS\",\"checks\":"<<checks<<",\"active_ms\":"<<active
            <<",\"private_frames\":"<<relay.private_frames<<",\"requester_restart_verified\":true,\"outbox_retry_verified\":true,"
            <<"\"physical_stop_confirmed\":true,\"physical_two_host_qualified\":false,\"funded_payment\":false,\"cryptocore_mode\":\"PUBLIC_TEST\"}\n";
        requester.Stop();supplier.Stop();if(!keep){std::error_code error;std::filesystem::remove_all(root,error);}return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL computenet_remote_flow: "<<e.what()<<"; evidence_root="<<root.string()<<'\n';return 1;}
#endif
}
