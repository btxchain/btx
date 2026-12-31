// Copyright (c) 2026 The BTX developers. MIT software license.
// Real local service -> sealed native worker -> signed receipts -> obligation.
// PublicTest is explicit. This test does not claim two hosts or funded payment.
#include <commercial/book.h>
#include <computenet/service.h>
#include <computenet/worker/controller.h>
#include <btx/cryptocore/provider.hpp>
#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <thread>
#ifndef _WIN32
#include <sched.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <sys/syscall.h>
// Replaces the C library function in this test process only, so that a test can
// set the system clock back. The worker is a separate program and is not affected.
static std::atomic<long> g_clock_step_seconds{0};
extern "C" int clock_gettime(clockid_t id,timespec* out) noexcept
{
    const auto result=syscall(SYS_clock_gettime,id,out);
    if(result==0&&id==CLOCK_REALTIME)out->tv_sec+=g_clock_step_seconds.load();
    return static_cast<int>(result);
}
#endif
using namespace computenet;
namespace cc=btx::cryptocore;
namespace {
void Check(bool v,const char* why){if(!v)throw std::runtime_error(why);}
template<typename F>void Refuses(ErrorCode code,F fn){try{fn();}catch(const Error& e){if(e.code()!=code)throw;return;}throw std::runtime_error(std::string("expected ")+ErrorName(code));}
UniValue Object(std::initializer_list<std::pair<std::string,UniValue>> values){UniValue out(UniValue::VOBJ);for(const auto& [k,v]:values)out.pushKV(k,v);return out;}
struct Suite {
    std::shared_ptr<cc::Provider> provider=std::make_shared<cc::Provider>(cc::Config::public_test());
    std::shared_ptr<CryptoContext> crypto=std::make_shared<CryptoContext>(provider,true);
    std::shared_ptr<cc::Key> provider_key=std::make_shared<cc::Key>(crypto->GenerateIdentity());
    cc::Key owner=crypto->GenerateIdentity(),buyer=crypto->GenerateIdentity(),outsider=crypto->GenerateIdentity();
    Id provider_id=crypto->Identity(provider->export_public_der(*provider_key));
    Id owner_id=crypto->Identity(provider->export_public_der(owner));
    Id buyer_id=crypto->Identity(provider->export_public_der(buyer));
    Id outsider_id=crypto->Identity(provider->export_public_der(outsider));
    Id genesis=Named("service-native-regtest-network");
    std::filesystem::path directory;
    bool keep{false};
    ServiceConfig config;
    std::shared_ptr<std::atomic<bool>> allow_admission{std::make_shared<std::atomic<bool>>(true)};
    std::unique_ptr<Service> service;
    Caller owner_caller{true,owner_id},requester{false,buyer_id};
    std::map<Id,std::uint64_t> sequences;
    std::vector<Envelope> submitted;
    UniValue evidence{UniValue::VOBJ};
    explicit Suite(const std::string& executable,const std::string& destination){
#ifndef _WIN32
        if(destination.empty()){std::string tmpl=(std::filesystem::temp_directory_path()/"btx-cn-service-XXXXXX").string();std::vector<char> tmp(tmpl.begin(),tmpl.end());tmp.push_back(0);auto* d=mkdtemp(tmp.data());if(!d)throw std::runtime_error("mkdtemp");directory=d;}
        else{directory=std::filesystem::absolute(destination);Check(!std::filesystem::exists(directory),"evidence destination must be fresh");std::filesystem::create_directories(directory);chmod(directory.c_str(),0700);keep=true;}
        std::filesystem::create_directory(directory/"worker");chmod((directory/"worker").c_str(),0700);
#else
        throw std::runtime_error("native service qualification requires Linux");
#endif
        config.ledger={genesis,provider_id,owner_id,(directory/"ledger.bin").string()};config.worker_executable=std::filesystem::absolute(executable).string();config.worker_sha256=worker::ExecutableDigest(*provider,config.worker_executable);config.worker_directory=(directory/"worker").string();config.allow_hosting=true;
        // Explicit local qualification policy with a live affinity check.
        // The complete btxd resource governor has separate integration tests.
        config.admission_gate=[allow=allow_admission](const worker::JobRequest& job){
            if(!allow->load())return false;
#ifdef __linux__
            cpu_set_t cpus;CPU_ZERO(&cpus);return sched_getaffinity(0,sizeof(cpus),&cpus)==0&&CPU_COUNT(&cpus)>0&&job.gpu_devices==0&&!job.confidential_payload&&job.memory_bytes<=128ULL*1024*1024&&job.workload.engine==worker::CPU_ENGINE;
#else
            return false;
#endif
        };
        config.sign=[crypto=crypto,key=provider_key](Envelope& e){crypto->Sign(e,*key);};service=std::make_unique<Service>(crypto,config);
        evidence.pushKV("cryptocore_mode","PUBLIC_TEST");evidence.pushKV("scope","one_service_process_and_actual_isolated_cpu_child");evidence.pushKV("two_physical_hosts",false);evidence.pushKV("native_monetary_governor_exercised",false);evidence.pushKV("funded_payment_exercised",false);evidence.pushKV("worker_binary_sha256",config.worker_sha256);evidence.pushKV("network_genesis",Hex(genesis));
    }
    ~Suite(){service.reset();if(!keep){std::error_code ec;std::filesystem::remove_all(directory,ec);}}
    Id Named(std::string_view text){return crypto->Hash(cc::bytes_of(text));}
    Envelope Sign(Kind kind,Fields fields,const cc::Key& key){Envelope e;e.kind=kind;e.genesis=genesis;e.recipient=provider_id;e.created_ms=EpochMs();e.expires_ms=e.created_ms+60000;e.fields=std::move(fields);const auto identity=crypto->Identity(provider->export_public_der(key));e.sequence=++sequences[identity];crypto->Sign(e,key);submitted.push_back(e);return e;}
    ControlNote SignControl(NoteKind kind,const cc::Key& key,const Id& recipient,const Id& lease,const Id& attempt,const Id& receipt,const Id& link,const Id& payer,const Id& beneficiary,const Id& idempotency,std::uint64_t amount){
        ControlNote n;n.kind=kind;n.genesis=genesis;n.recipient=recipient;n.lease_id=lease;n.attempt_id=attempt;n.receipt_id=receipt;n.link_id=link;n.payer=payer;n.beneficiary=beneficiary;n.idempotency_id=idempotency;n.amount_atoms=amount;n.created_ms=EpochMs();n.expires_ms=n.created_ms+3600000;
        n.public_key_der=provider->export_public_der(key);n.sender=crypto->Identity(n.public_key_der);n.sequence=++sequences[n.sender];n.nonce=Named(std::string("service-control-")+std::to_string(n.sequence)+std::to_string(static_cast<unsigned>(kind)));
        n.signature=provider->sign(key,ControlSigningBytes(n),cc::bytes_of(CONTROL_NOTE_DOMAIN));return n;
    }
    UniValue Call(const std::string& method,const UniValue& request,const Caller& caller){return service->Execute(method,request,caller);}
    UniValue Call(const std::string& method,const UniValue& request){return Call(method,request,requester);}
    UniValue Import(const Envelope& e){return Call("importcomputenetrecord",Object({{"envelope_hex",Hex(EncodeEnvelope(e))}}));}
    Envelope FromJson(const UniValue& v){auto e=DecodeEnvelope(ParseHex(v["envelope_hex"].get_str(),MAX_FRAME_BYTES));crypto->Verify(e,genesis,EpochMs(),true);Check(Hex(crypto->RecordId(e))==v["record_id"].get_str(),"returned record ID independently verified");return e;}
    std::vector<Envelope> Receipts(const Id& lid){std::vector<Envelope> out;std::string cursor;do{UniValue q=Object({{"lease_id",Hex(lid)},{"limit",64}});if(!cursor.empty())q.pushKV("cursor",cursor);auto page=Call("listcomputenetreceipts",q);for(const auto& row:page["records"].getValues())out.push_back(FromJson(row));cursor=page["next_cursor"].get_str();}while(!cursor.empty());return out;}
    void VerifyLostLedger(){
        Call("setcomputenetpolicy",Object({{"hosting_enabled",false},{"draining",false},{"capacity_slots",0},{"per_requester_slots",1},{"max_active_ms",60000},{"price_atoms_per_hour","1000"},{"region","kept"}}),owner_caller);
        const auto stored=Call("getcomputenetpolicy",Object({}),owner_caller).write();
        const std::filesystem::path ledger=config.ledger.journal_path,saved=directory/"saved";
        const auto start=[&]{service.reset();service=std::make_unique<Service>(crypto,config);};
        for(const bool removed:{false,true}){
            service.reset();std::filesystem::rename(ledger,saved);
            if(!removed){std::ofstream(ledger).close();chmod(ledger.c_str(),0600);}
            bool refused=false;
            try{start();}catch(const Error& e){refused=e.code()==ErrorCode::RecoveryRequired;}
            Check(refused,"a lost ledger is refused while its mailbox exists");
            Check(removed?!std::filesystem::exists(ledger):std::filesystem::file_size(ledger)==0,"a refused start creates no new ledger");
            std::filesystem::rename(saved,ledger);start();
            Check(Call("getcomputenetpolicy",Object({}),owner_caller).write()==stored,"the restored ledger opens unchanged");
        }
        // Without either file this is a first start.
        service.reset();std::filesystem::remove(ledger);std::filesystem::remove(config.ledger.journal_path+".mailbox");start();
    }
    void VerifyLostAckRetry(const Envelope& mandate,const Envelope& reservation,const Id& lid){
        // The first ACK was committed while no recipient emitter was installed.
        // Model only that lost response, then capture the exact retry delivery.
        Envelope original;std::size_t acknowledgments=0;
        for(const auto& record:Receipts(lid))if(record.kind==Kind::LeaseAck){original=record;++acknowledgments;}
        Check(acknowledgments==1,"one original durable lease acknowledgment");
        const auto original_id=crypto->RecordId(original);const auto original_bytes=EncodeEnvelope(original);
        const auto before=Call("getcomputenetstatus",Object({}));
        struct Capture{std::mutex mutex;std::vector<Envelope> records;};auto capture=std::make_shared<Capture>();
        service->SetEmitter([capture](const Envelope& record){std::lock_guard lock(capture->mutex);capture->records.push_back(record);});
        const auto retried=Call("reservecomputenetlease",Object({{"mandate_hex",Hex(EncodeEnvelope(mandate))},{"reservation_hex",Hex(EncodeEnvelope(reservation))}}));
        service->SetEmitter({});
        Check(retried["duplicate"].get_bool()&&retried["lease_id"].get_str()==Hex(lid)&&retried["state"].get_str()=="ACKNOWLEDGED",
              "lost-ACK retry reconciles the same existing reservation");
        {std::lock_guard lock(capture->mutex);Check(capture->records.size()==1&&capture->records.front().kind==Kind::LeaseAck&&
            crypto->RecordId(capture->records.front())==original_id&&EncodeEnvelope(capture->records.front())==original_bytes,
            "retry reemits exact original ACK bytes and record ID without resigning");}
        const auto after=Call("getcomputenetstatus",Object({}));
        Check(before["held_slots"].getInt<std::uint64_t>()==1&&after["held_slots"].getInt<std::uint64_t>()==1&&
              after["active_slots"].getInt<std::uint64_t>()==0&&after["draining_slots"].getInt<std::uint64_t>()==0&&
              after["leases"].getInt<std::uint64_t>()==1&&before["records"].getInt<std::uint64_t>()==after["records"].getInt<std::uint64_t>(),
              "lost-ACK retry creates no extra hold, lease or signed record");
        const auto settlement=Call("getcomputenetsettlementstatus",Object({{"lease_id",Hex(lid)}}));
        Check(settlement["obligations"].empty()&&!settlement["payment_confirmed"].get_bool()&&
              after["outstanding_atoms"].get_str()=="0"&&after["automatic_spend_atoms"].get_str()=="0"&&retried["charged_atoms"].get_str()=="0",
              "lost-ACK reconciliation has no financial effect");
        evidence.pushKV("lost_ack_retry",Object({{"status","PASS"},{"simulated_lost_response",true},{"physical_packet_loss_campaign",false},
            {"lease_id",Hex(lid)},{"reservation_record_id",Hex(crypto->RecordId(reservation))},{"original_ack_record_id",Hex(original_id)},
            {"replayed_ack_record_id",Hex(original_id)},{"exact_original_envelope",true},{"held_slots_before",1},{"held_slots_after",1},
            {"records_before",before["records"].getInt<std::uint64_t>()},{"records_after",after["records"].getInt<std::uint64_t>()},
            {"new_records",0},{"new_obligations",0},{"automatic_spend_atoms","0"}}));
    }
    void RecoverDurablePrefix(const Id& lid){
        // Deterministic crash consistency model: the child supervisor's real
        // completed journal is durable while the ledger has acknowledged only
        // a strict earlier checkpoint. Work on a separate private copy. Prefer
        // the first usage sample; if there is only one, checkpoint after Start
        // so there is always positive uncommitted usage to reject on recovery.
        service->Stop();service.reset();
        std::ifstream input(config.ledger.journal_path,std::ios::binary);Bytes ledger_bytes((std::istreambuf_iterator<char>(input)),{});input.close();
        Check(ledger_bytes.size()>=104,"read genuine ledger checkpoint fixture");std::size_t pos=104,prefix=0,start_prefix=0,usage_prefix=0;std::uint64_t committed_active=0,first_active=0,final_active=0;
        while(pos<ledger_bytes.size()){
            const auto start=pos;Check(ledger_bytes.size()-pos>=44,"journal framing while selecting checkpoint");std::uint64_t length=0;for(unsigned i=0;i<4;++i)length=(length<<8)|ledger_bytes[pos++];
            pos+=8+32;Check(length>0&&length+32<=ledger_bytes.size()-pos,"complete genuine journal entry");const auto type=ledger_bytes[pos];
            if(type==2){Check(length>=9,"signed ledger checkpoint");const auto e=DecodeEnvelope(std::span<const std::uint8_t>(ledger_bytes).subspan(pos+9,length-9));if(e.kind==Kind::Start)start_prefix=pos+length+32;if(e.kind==Kind::Usage){final_active=Number(e.fields,"cumulative_active_ms");if(!usage_prefix){first_active=final_active;usage_prefix=pos+length+32;}}}
            pos=start+4+8+32+length+32;
        }
        if(final_active>first_active){prefix=usage_prefix;committed_active=first_active;}else prefix=start_prefix;
        Check(prefix>0&&final_active>committed_active,"real committed checkpoint precedes positive durable worker usage");
        const auto destination=directory/"crash-prefix-recovery";std::filesystem::create_directory(destination);
#ifndef _WIN32
        chmod(destination.c_str(),0700);
#endif
        const auto worker_destination=destination/"worker";std::filesystem::copy(config.worker_directory,worker_destination,std::filesystem::copy_options::recursive);
#ifndef _WIN32
        chmod(worker_destination.c_str(),0700);
#endif
        auto recovery=config;recovery.ledger.journal_path=(destination/"ledger.bin").string();recovery.worker_directory=worker_destination.string();
        std::ofstream checkpoint(recovery.ledger.journal_path,std::ios::binary);checkpoint.write(reinterpret_cast<const char*>(ledger_bytes.data()),prefix);checkpoint.close();
#ifndef _WIN32
        chmod(recovery.ledger.journal_path.c_str(),0600);
#endif
        service=std::make_unique<Service>(crypto,recovery);UniValue recovered;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
        do{recovered=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));if(recovered["state"].get_str()=="CLOSED")break;std::this_thread::sleep_for(std::chrono::milliseconds(10));}while(std::chrono::steady_clock::now()<deadline);
        const auto status=Call("getcomputenetstatus",Object({}));Check(status["status"].get_str()=="READY",(std::string("recovery harvest failed: ")+status.write()).c_str());
        Check(recovered["state"].get_str()=="CLOSED"&&recovered["physical_stop_confirmed"].get_bool(),"real durable terminal supervisor evidence closes recovered lease");
        Check(recovered["active_ms"].getInt<std::uint64_t>()==committed_active,"uncommitted post-crash usage is never retroactively billed");
        Check(Call("getcomputenetsettlementstatus",Object({{"lease_id",Hex(lid)}}))["obligations"].empty(),"recovery creates no acceptance or debt");
        evidence.pushKV("recovery_injected_valid_prefix",Object({{"status","PASS"},{"actual_sigkill_trial",false},{"real_terminal_worker_journal",true},{"committed_active_ms",committed_active},{"uncommitted_worker_active_ms",final_active-committed_active},{"recovered_active_ms",committed_active},{"physical_stop_confirmed",true},{"new_obligations",0}}));
        service->Stop();
    }
    void Run(){
        auto status=Call("getcomputenetstatus",Object({}));Check(!status["hosting_enabled"].get_bool()&&status["automatic_spend_atoms"].get_str()=="0","defaults independent from CryptoCore enabled");
        auto policy=Object({{"hosting_enabled",true},{"draining",false},{"capacity_slots",1},{"per_requester_slots",1},{"max_active_ms",2000},{"price_atoms_per_hour","3600000"},{"region","LOCAL_QUALIFICATION"}});
        Refuses(ErrorCode::SpendNotAuthorized,[&]{Call("setcomputenetpolicy",policy);});const auto installed=Call("setcomputenetpolicy",policy,owner_caller);
        auto qualified=Call("getcomputenetstatus",Object({}));Check(qualified["isolation_qualified"].get_bool()&&qualified["performance_qualified"].get_bool()&&qualified["delivered_active_ms"].getInt<std::uint64_t>()>0&&qualified["capacity_authenticated"].get_bool()&&qualified["measured_cpu_slots"].getInt<std::uint64_t>()>=1,"hosting advertises only measured isolated work");
        auto published=Call("publishcomputenetoffer",Object({}),owner_caller);auto offer=FromJson(published);worker::CpuWorkload workload;workload.dimension=64;workload.iterations=600;workload.seed=42;
        const auto input=worker::InputDigest(*provider,workload);auto quote_json=Call("quotecomputenetlease",Object({{"offer_id",Hex(crypto->RecordId(offer))},{"requester_identity",Hex(buyer_id)},{"max_active_ms",2000},{"slots",1},{"max_atoms","2000"},{"artifact_digest",config.worker_sha256},{"input_digest",input}}));auto quote=FromJson(quote_json);const auto qid=crypto->RecordId(quote),lid=Named("native-service-lease"),attempt=Named("native-service-attempt"),job=Named("native-service-job");
        auto mandate=Sign(Kind::Mandate,{{"asset","BTX"},{"max_active_ms","2000"},{"max_atoms","2000"},{"provider_identity",Hex(provider_id)},{"quote_id",Hex(qid)},{"requester_identity",Hex(buyer_id)},{"revocation_epoch","0"},{"slots","1"}},owner);
        auto reservation=Sign(Kind::Reservation,{{"attempt_id",Hex(attempt)},{"idempotency_key",Hex(lid)},{"lease_id",Hex(lid)},{"mandate_id",Hex(crypto->RecordId(mandate))},{"quote_id",Hex(qid)}},buyer);
        auto reserved=Call("reservecomputenetlease",Object({{"mandate_hex",Hex(EncodeEnvelope(mandate))},{"reservation_hex",Hex(EncodeEnvelope(reservation))}}));Check(reserved["state"].get_str()=="ACKNOWLEDGED"&&reserved["active_ms"].getInt<std::uint64_t>()==0,"provider acknowledgment holds capacity without billing");
        VerifyLostAckRetry(mandate,reservation,lid);
        auto fields=Fields{{"artifact_digest",config.worker_sha256},{"attempt_id",Hex(attempt)},{"data_class","PUBLIC"},{"input_digest",input},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"max_output_bytes","4096"},{"policy_digest",installed["policy_digest"].get_str()},{"quote_id",Hex(qid)},{"runtime_profile",worker::CPU_ENGINE},{"workload_dimension","64"},{"workload_iterations","600"},{"workload_seed","42"}};
        auto wrong=fields;wrong["workload_seed"]="43";auto wrong_job=Sign(Kind::Job,wrong,buyer);Refuses(ErrorCode::Conflict,[&]{Call("startcomputenetjob",Object({{"envelope_hex",Hex(EncodeEnvelope(wrong_job))}}));});
        auto job_record=Sign(Kind::Job,fields,buyer);auto ready_response=Call("startcomputenetjob",Object({{"envelope_hex",Hex(EncodeEnvelope(job_record))}}));Check(ready_response["lease"]["state"].get_str()=="READY","real sandbox readiness precedes execution");
        std::this_thread::sleep_for(std::chrono::milliseconds(150));auto lease=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));Check(lease["active_ms"].getInt<std::uint64_t>()==0&&lease["charged_atoms"].get_str()=="0","waiting ready time unbilled");
        Envelope ready;bool found=false;for(const auto& e:Receipts(lid))if(e.kind==Kind::Ready){ready=e;found=true;}Check(found,"native signed readiness receipt exists");
        auto start=Sign(Kind::Start,{{"attempt_id",Hex(attempt)},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"meter_epoch",Field(ready.fields,"meter_epoch")},{"ready_id",Hex(crypto->RecordId(ready))}},buyer);Call("startcomputenetjob",Object({{"envelope_hex",Hex(EncodeEnvelope(start))}}));
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(15);do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));if(lease["state"].get_str()=="CLOSED")break;std::this_thread::sleep_for(std::chrono::milliseconds(10));}while(std::chrono::steady_clock::now()<deadline);
        auto health=Call("getcomputenetstatus",Object({}));Check(health["status"].get_str()=="READY",(std::string("service failure: ")+health.write()).c_str());Check(lease["state"].get_str()=="CLOSED"&&lease["physical_stop_confirmed"].get_bool(),"actual worker terminated and durable lease closed");Check(lease["active_ms"].getInt<std::uint64_t>()>0&&lease["active_ms"].getInt<std::uint64_t>()<=2000,"real bounded active CPU time recorded");
        auto receipts=Receipts(lid);Envelope latest;std::uint64_t sequence=0;bool result=false,stop=false;UniValue records(UniValue::VARR);for(const auto& e:receipts){records.push_back(EnvelopeJson(*crypto,e));if(e.kind==Kind::Usage&&Number(e.fields,"receipt_sequence")>sequence){sequence=Number(e.fields,"receipt_sequence");latest=e;}if(e.kind==Kind::Result){result=true;const auto output=ParseHex(Field(e.fields,"output_hex"),32);Check(output.size()==32&&crypto->Hash(output)==IdField(e.fields,"output_digest"),"actual public output bytes authenticate against immutable digest");}if(e.kind==Kind::Stop)stop=true;}Check(sequence>0&&result&&stop,"signed usage result stop chain present");
        auto before=Call("getcomputenetsettlementstatus",Object({{"lease_id",Hex(lid)}}));Check(before["obligations"].empty()&&!before["payment_confirmed"].get_bool(),"provider usage alone not customer acceptance or payment");
        // Number the acceptance the way the buyer SDK does, from the status.
        const auto next_sequence=[&]{return ParseUnsigned(Call("getcomputenetstatus",Object({}))["next_local_sequence"].get_str(),UINT64_MAX);};
        sequences[buyer_id]=next_sequence()-1;
        auto acceptance=Sign(Kind::Acceptance,{{"accepted_active_ms",Field(latest.fields,"cumulative_active_ms")},{"accepted_charge_atoms",Field(latest.fields,"cumulative_charge_atoms")},{"attempt_id",Hex(attempt)},{"lease_id",Hex(lid)},{"receipt_id",Hex(crypto->RecordId(latest))}},buyer);auto accepted=Import(acceptance);auto settlement=Call("getcomputenetsettlementstatus",Object({{"lease_id",Hex(lid)}}));Check(settlement["obligations"].size()==1&&settlement["obligations"][0]["amount_atoms"].get_str()==Field(latest.fields,"cumulative_charge_atoms")&&settlement["obligations"][0]["status"].get_str()=="ACCRUED_UNSETTLED"&&!settlement["payment_confirmed"].get_bool()&&!settlement["withdrawable"].get_bool(),"exact accepted obligation without payment claim");
        Check(next_sequence()>acceptance.sequence,"the next sequence passes the records of the calling principal");
        const auto receipt_id=crypto->RecordId(latest);const auto acceptance_id=ParseId(accepted["record_id"].get_str());const auto amount=ParseUnsigned(Field(latest.fields,"cumulative_charge_atoms"),MAX_ATOMS);const auto idem=Named("service-payout-once");
        auto payout=SignControl(NoteKind::Payout,owner,provider_id,lid,attempt,receipt_id,acceptance_id,owner_id,provider_id,idem,amount);
        Refuses(ErrorCode::SpendNotAuthorized,[&]{Call("paycomputenetobligation",Object({{"note_hex",Hex(EncodeControlNote(payout))}}));});
        auto paid=Call("paycomputenetobligation",Object({{"note_hex",Hex(EncodeControlNote(payout))}}),owner_caller);
        Check(paid["status"].get_str()=="PAYMENT_UNQUALIFIED"&&!paid["payment_confirmed"].get_bool()&&!paid["withdrawable"].get_bool()&&paid["automatic_spend_atoms"].get_str()=="0"&&!paid["wallet_transaction_created"].get_bool()&&!paid.exists("txid"),"payout request does not invent a transaction");
        Check(paid["obligation"]["status"].get_str()=="ACCRUED_UNSETTLED"&&paid["obligation"]["amount_atoms"].get_str()==Field(latest.fields,"cumulative_charge_atoms")&&paid["obligation"]["lease_id"].get_str()==Hex(lid)&&paid["obligation"]["receipt_id"].get_str()==Hex(receipt_id)&&paid["obligation"]["acceptance_id"].get_str()==Hex(acceptance_id)&&paid["idempotency_id"].get_str()==Hex(idem),"payout response binds the exact unsettled obligation");
        Check(Call("paycomputenetobligation",Object({{"note_hex",Hex(EncodeControlNote(payout))}}),owner_caller)["duplicate"].get_bool(),"payout request retry does not create another transaction");
        auto after_pay=Call("getcomputenetsettlementstatus",Object({{"lease_id",Hex(lid)}}));
        Check(after_pay["status"].get_str()=="PAYMENT_UNQUALIFIED"&&after_pay["obligations"][0]["status"].get_str()=="ACCRUED_UNSETTLED"&&after_pay["payout_requests"].size()==1&&!after_pay["payment_confirmed"].get_bool()&&after_pay["automatic_spend_atoms"].get_str()=="0"&&!after_pay.exists("txid"),"settlement stays unpaid after the payout request");
        const auto epoch=Call("getcomputenetstatus",Object({}))["owner_epoch"].getInt<std::uint64_t>();
        Refuses(ErrorCode::SpendNotAuthorized,[&]{Call("checkpointcomputenetledger",Object({}));});
        auto checkpoint=Call("checkpointcomputenetledger",Object({}),owner_caller);
        Check(checkpoint["owner_epoch"].getInt<std::uint64_t>()==epoch&&checkpoint["obligations"].getInt<std::uint64_t>()==1&&checkpoint["outstanding_atoms"].get_str()==Field(latest.fields,"cumulative_charge_atoms")&&checkpoint["automatic_spend_atoms"].get_str()=="0"&&!checkpoint["settlement_qualified"].get_bool(),"checkpoint retains the accepted liability");
        settlement=after_pay;
        Check(Import(acceptance)["duplicate"].get_bool(),"acceptance retry idempotent");Check(Call("startcomputenetjob",Object({{"envelope_hex",Hex(EncodeEnvelope(start))}}))["duplicate"].get_bool(),"start replay cannot run another worker");
        Refuses(ErrorCode::SpendNotAuthorized,[&]{Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}),Caller{false,outsider_id});});
        const auto active=lease["active_ms"].getInt<std::uint64_t>();service->Stop();service.reset();service=std::make_unique<Service>(crypto,config);std::this_thread::sleep_for(std::chrono::milliseconds(100));auto restored=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));Check(restored["state"].get_str()=="CLOSED"&&restored["active_ms"].getInt<std::uint64_t>()==active,"terminal restart retains charge and never relaunches");auto restarted_settlement=Call("getcomputenetsettlementstatus",Object({{"lease_id",Hex(lid)}}));Check(restarted_settlement["obligations"].size()==1&&restarted_settlement["obligations"][0]["status"].get_str()=="ACCRUED_UNSETTLED"&&restarted_settlement["status"].get_str()=="PAYMENT_UNQUALIFIED"&&restarted_settlement["payout_requests"].size()==1&&!restarted_settlement["payment_confirmed"].get_bool()&&restarted_settlement["automatic_spend_atoms"].get_str()=="0"&&!restarted_settlement.exists("txid"),"liability and unpaid payout request survive restart");
        evidence.pushKV("status","PASS");evidence.pushKV("lease",restored);evidence.pushKV("offer",published);evidence.pushKV("quote",quote_json);evidence.pushKV("lease_records",records);evidence.pushKV("settlement",settlement);UniValue requests(UniValue::VARR);for(const auto& e:submitted)requests.push_back(EnvelopeJson(*crypto,e));evidence.pushKV("submitted_signed_requests",requests);
        RecoverDurablePrefix(lid);if(keep){std::ofstream out(directory/"native_service_evidence.json");out<<evidence.write(2)<<'\n';}
        std::cout<<"{\"suite\":\"computenet_service_native\",\"status\":\"PASS\",\"active_ms\":"<<active<<",\"usage_receipts\":"<<sequence<<",\"lost_ack_retry_verified\":true,\"physical_stop_confirmed\":true,\"restart_verified\":true,\"recovery_prefix_model_verified\":true,\"obligations\":1,\"funded_payment\":false,\"cryptocore_mode\":\"public_test\"}\n";
    }
    struct StartedJob{Id lease{};Envelope mandate;};
    // Starts one job that needs far more CPU time than its lease allows.
    StartedJob StartJob(const std::string& name,std::uint64_t seed,std::uint64_t active_ms,const std::string& epoch="0",bool keep_policy=false){
        const auto ceiling=std::to_string(active_ms);
        auto policy=Object({{"hosting_enabled",true},{"draining",false},{"capacity_slots",1},{"per_requester_slots",1},{"max_active_ms",active_ms},{"price_atoms_per_hour","3600000"},{"region","LOCAL_QUALIFICATION"}});
        const auto installed=keep_policy?Call("getcomputenetpolicy",Object({}),owner_caller):Call("setcomputenetpolicy",policy,owner_caller);
        auto published=Call("publishcomputenetoffer",Object({}),owner_caller);auto offer=FromJson(published);
        worker::CpuWorkload workload;workload.dimension=64;workload.iterations=250000;workload.seed=seed;
        const auto input=worker::InputDigest(*provider,workload);
        auto quote_json=Call("quotecomputenetlease",Object({{"offer_id",Hex(crypto->RecordId(offer))},{"requester_identity",Hex(buyer_id)},{"max_active_ms",active_ms},{"slots",1},{"max_atoms",ceiling},{"artifact_digest",config.worker_sha256},{"input_digest",input}}));
        auto quote=FromJson(quote_json);const auto qid=crypto->RecordId(quote);
        const auto lid=Named(name+"-lease"),attempt=Named(name+"-attempt"),job=Named(name+"-job");
        auto mandate=Sign(Kind::Mandate,{{"asset","BTX"},{"max_active_ms",ceiling},{"max_atoms",ceiling},{"provider_identity",Hex(provider_id)},{"quote_id",Hex(qid)},{"requester_identity",Hex(buyer_id)},{"revocation_epoch",epoch},{"slots","1"}},owner);
        auto reservation=Sign(Kind::Reservation,{{"attempt_id",Hex(attempt)},{"idempotency_key",Hex(lid)},{"lease_id",Hex(lid)},{"mandate_id",Hex(crypto->RecordId(mandate))},{"quote_id",Hex(qid)}},buyer);
        Call("reservecomputenetlease",Object({{"mandate_hex",Hex(EncodeEnvelope(mandate))},{"reservation_hex",Hex(EncodeEnvelope(reservation))}}));
        auto fields=Fields{{"artifact_digest",config.worker_sha256},{"attempt_id",Hex(attempt)},{"data_class","PUBLIC"},{"input_digest",input},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"max_output_bytes","4096"},{"policy_digest",installed["policy_digest"].get_str()},{"quote_id",Hex(qid)},{"runtime_profile",worker::CPU_ENGINE},{"workload_dimension","64"},{"workload_iterations","250000"},{"workload_seed",std::to_string(seed)}};
        Call("startcomputenetjob",Object({{"envelope_hex",Hex(EncodeEnvelope(Sign(Kind::Job,fields,buyer)))}}));
        Envelope ready;bool found=false;for(const auto& e:Receipts(lid))if(e.kind==Kind::Ready){ready=e;found=true;}Check(found,"readiness receipt exists");
        auto start=Sign(Kind::Start,{{"attempt_id",Hex(attempt)},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"meter_epoch",Field(ready.fields,"meter_epoch")},{"ready_id",Hex(crypto->RecordId(ready))}},buyer);
        Call("startcomputenetjob",Object({{"envelope_hex",Hex(EncodeEnvelope(start))}}));
        return {lid,mandate};
    }
#ifdef __linux__
    void VerifyClockSetBack(){
        const auto lid=StartJob("clock-set-back",94,4000).lease;
        const auto usage=[&]{std::size_t count=0;for(const auto& e:Receipts(lid))if(e.kind==Kind::Usage)++count;return count;};
        const auto wait=[](const auto& done){const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(20);while(!done()&&std::chrono::steady_clock::now()<deadline)std::this_thread::sleep_for(std::chrono::milliseconds(10));};
        const auto status=[&]{return Call("getcomputenetstatus",Object({}));};
        const auto state=[&]{return Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}))["state"].get_str();};
        wait([&]{return usage()>0;});Check(usage()>0,"running job signs usage");
        g_clock_step_seconds=-5;
        wait([&]{return state()=="CLOSED";});
        const auto health=status();Check(health["status"].get_str()=="READY",(std::string("small clock step stopped the service: ")+health.write()).c_str());
        std::string faults;for(const auto& e:Receipts(lid))if(e.kind==Kind::Fault)faults+=Field(e.fields,"fault_code");
        Check(state()=="CLOSED"&&faults=="ACTIVE_LIMIT_REACHED","job runs to its own limit across a small clock step");
        g_clock_step_seconds=-300;
        Refuses(ErrorCode::ClockRollback,[&]{Call("publishcomputenetoffer",Object({}),owner_caller);});
        g_clock_step_seconds=0;service->Stop();
    }
#endif
    void VerifyCrashBeforeStopObservation(){
        const auto lid=StartJob("active-limit",93,300).lease;
        const auto settle=[&]{
            UniValue lease;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(15);
            do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));if(lease["state"].get_str()=="CLOSED")break;std::this_thread::sleep_for(std::chrono::milliseconds(10));}while(std::chrono::steady_clock::now()<deadline);
            return lease;
        };
        const auto faults=[&]{std::size_t count=0;for(const auto& e:Receipts(lid))if(e.kind==Kind::Fault){Check(Field(e.fields,"fault_code")=="ACTIVE_LIMIT_REACHED","lease ends at its active limit");++count;}return count;};
        Check(settle()["state"].get_str()=="CLOSED"&&faults()==1,"job at its active limit signs one fault and closes");
        service->Stop();service.reset();
        // The signed stop and the physical stop observation are two durable
        // writes. Drop the second one, as a crash between them would.
        std::ifstream input(config.ledger.journal_path,std::ios::binary);const Bytes journal((std::istreambuf_iterator<char>(input)),{});input.close();
        std::size_t last=0;
        for(std::size_t next=8+3*32;next<journal.size();){
            last=next;std::uint64_t length=0;for(unsigned i=0;i<4;++i)length=(length<<8)|journal[next+i];
            next+=4+8+32+length+32;
        }
        Check(last>0&&journal[last+4+8+32]==3,"physical stop observation is the last ledger entry");
        std::filesystem::resize_file(config.ledger.journal_path,last);
        service=std::make_unique<Service>(crypto,config);
        const auto lease=settle();const auto status=Call("getcomputenetstatus",Object({}));
        Check(status["status"].get_str()=="READY",(std::string("harvest after restart failed: ")+status.write()).c_str());
        Check(lease["state"].get_str()=="CLOSED"&&lease["physical_stop_confirmed"].get_bool()&&faults()==1,"restart closes the stopped lease without a second fault");
        service->Stop();
    }
    // The journal has room to start a job, but not for all its usage receipts.
    void VerifyFullJournalEndsOneJob(){
        service->Stop();service.reset();config.ledger.max_journal_bytes=160*1024;service=std::make_unique<Service>(crypto,config);
        const auto lid=StartJob("full-journal",97,20000).lease;UniValue lease;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(15);
        do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));if(lease["state"].get_str()=="CLOSED")break;std::this_thread::sleep_for(std::chrono::milliseconds(50));}while(std::chrono::steady_clock::now()<deadline);
        const auto status=Call("getcomputenetstatus",Object({}));
        Check(status["status"].get_str()=="READY",(std::string("a full journal must not fence the service: ")+status.write()).c_str());
        const auto active=lease["active_ms"].getInt<std::uint64_t>();
        Check(lease["state"].get_str()=="CLOSED"&&lease["physical_stop_confirmed"].get_bool()&&active>0&&active<20000,"a full journal closes the running lease");
        std::size_t faults=0;for(const auto& e:Receipts(lid))if(e.kind==Kind::Fault&&Field(e.fields,"fault_code")=="RESOURCE_EXHAUSTED")++faults;
        Check(faults==1,"the lease names the full journal once");
        service->Stop();service.reset();service=std::make_unique<Service>(crypto,config);
        Check(Call("getcomputenetstatus",Object({}))["status"].get_str()=="READY","the service restarts beside a full journal");
        service->Stop();
    }
    void VerifyCancelOnDrainOrRevoke(bool use_revoke){
        const auto [lid,mandate]=use_revoke?StartJob("revoke-active",91,10000):StartJob("drain-active",92,10000);
        if(use_revoke){
            auto revoke=Sign(Kind::Revoke,{{"mandate_id",Hex(crypto->RecordId(mandate))},{"revocation_epoch","1"}},owner);
            Call("importcomputenetrecord",Object({{"envelope_hex",Hex(EncodeEnvelope(revoke))}}),owner_caller);
        }else{
            auto draining=Object({{"hosting_enabled",true},{"draining",true},{"capacity_slots",1},{"per_requester_slots",1},{"max_active_ms",10000},{"price_atoms_per_hour","3600000"},{"region","LOCAL_QUALIFICATION"}});
            Call("setcomputenetpolicy",draining,owner_caller);
        }
        UniValue lease;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
        do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));if(lease["physical_stop_confirmed"].get_bool())break;std::this_thread::sleep_for(std::chrono::milliseconds(15));}while(std::chrono::steady_clock::now()<deadline);
        Check(lease["physical_stop_confirmed"].get_bool(),use_revoke?"Kind::Revoke must physically cancel running worker":"OWNER_DRAIN must physically cancel running worker");
        bool emitted_result=false;
        for(const auto& e:Receipts(lid))if(e.kind==Kind::Result)emitted_result=true;
        Check(!emitted_result,use_revoke?"cancelled worker after Kind::Revoke must not emit RESULT":"cancelled worker after OWNER_DRAIN must not emit RESULT");
        if(use_revoke){
            // Nobody changed the policy and the service still offers hosting. A lease
            // with a mandate of the new epoch has to run, one of the old epoch must not.
            Check(Call("getcomputenetstatus",Object({}))["hosting_enabled"].get_bool(),"hosting stays enabled after a revocation");
            Refuses(ErrorCode::SpendNotAuthorized,[&]{StartJob("old-epoch",95,300,"0",true);});
            const auto next=StartJob("new-epoch",96,300,"1",true).lease;
            const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
            do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(next)}}));if(lease["state"].get_str()=="CLOSED")break;std::this_thread::sleep_for(std::chrono::milliseconds(15));}while(std::chrono::steady_clock::now()<end);
            Check(lease["state"].get_str()=="CLOSED"&&lease["active_ms"].getInt<std::uint64_t>()>0,"a job under the new epoch runs after a revocation");
        }
        service->Stop();
    }
    // A policy the ledger refuses must leave the qualified worker in place.
    void VerifyRefusedPolicyKeepsWorker(){
        const auto policy=[](const char* region,std::uint64_t per_requester){return Object({{"hosting_enabled",true},{"draining",false},{"capacity_slots",1},{"per_requester_slots",per_requester},{"max_active_ms",2000},{"price_atoms_per_hour","3600000"},{"region",region}});};
        Call("setcomputenetpolicy",policy("LOCAL_QUALIFICATION",1),owner_caller);
        const auto before=Call("getcomputenetpolicy",Object({}),owner_caller).write();
        Refuses(ErrorCode::InvalidArgument,[&]{Call("setcomputenetpolicy",policy("NOT A TOKEN",1),owner_caller);});
        Refuses(ErrorCode::InvalidArgument,[&]{Call("setcomputenetpolicy",policy("LOCAL_QUALIFICATION",0),owner_caller);});
        Check(Call("getcomputenetpolicy",Object({}),owner_caller).write()==before,"refused policy leaves the installed policy");
        const auto offer=FromJson(Call("publishcomputenetoffer",Object({}),owner_caller));
        worker::CpuWorkload workload;workload.dimension=64;workload.iterations=600;workload.seed=42;
        const auto quote=Call("quotecomputenetlease",Object({{"offer_id",Hex(crypto->RecordId(offer))},{"requester_identity",Hex(buyer_id)},{"max_active_ms",2000},{"slots",1},{"max_atoms","2000"},{"artifact_digest",config.worker_sha256},{"input_digest",worker::InputDigest(*provider,workload)}}));
        Check(quote["kind"].get_str()=="quote","hosting still quotes after a refused policy");
        service->Stop();
    }
    // Reserves one lease and leaves it before its job.
    std::pair<Id,Id> ReserveOnly(const std::string& name,const Envelope& quote){
        const auto qid=crypto->RecordId(quote),lid=Named(name+"-lease"),attempt=Named(name+"-attempt");
        auto mandate=Sign(Kind::Mandate,{{"asset","BTX"},{"max_active_ms","300"},{"max_atoms","300"},{"provider_identity",Hex(provider_id)},{"quote_id",Hex(qid)},{"requester_identity",Hex(buyer_id)},{"revocation_epoch","0"},{"slots","1"}},owner);
        auto reservation=Sign(Kind::Reservation,{{"attempt_id",Hex(attempt)},{"idempotency_key",Hex(lid)},{"lease_id",Hex(lid)},{"mandate_id",Hex(crypto->RecordId(mandate))},{"quote_id",Hex(qid)}},buyer);
        if(service)Call("reservecomputenetlease",Object({{"mandate_hex",Hex(EncodeEnvelope(mandate))},{"reservation_hex",Hex(EncodeEnvelope(reservation))}}));
        else{Ledger ledger(crypto,config.ledger);ledger.Apply(quote,EpochMs());ledger.Apply(mandate,EpochMs());ledger.Apply(reservation,EpochMs());}
        return {lid,attempt};
    }
    // The book counts each lease once per process. A second process rebuilds
    // the counters from the journal and must reach the same numbers.
    void VerifyOutcomeAfterRestart(){
        namespace bc=btx::commercial;
        const auto counts=[&]{const auto r=bc::Book::Instance().Get(btx::p2p::Service::ComputeNet,buyer_id);return std::array<std::uint32_t,3>{r.completed,r.faulted,r.cancelled};};
        service->Stop();service.reset();
        Check(counts()==std::array<std::uint32_t,3>{},"no outcome before the first lease");
        int fds[2];Check(pipe(fds)==0,"outcome pipe");
        const auto child=fork();Check(child>=0,"first provider process");
        if(child==0){
            std::array<std::uint32_t,3> live{};int code=1;
            try{
                service=std::make_unique<Service>(crypto,config);
                const auto lid=StartJob("outcome-limit",94,300).lease;
                const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(15);
                UniValue lease;
                do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));if(lease["state"].get_str()=="CLOSED")break;std::this_thread::sleep_for(std::chrono::milliseconds(10));}while(std::chrono::steady_clock::now()<deadline);
                Check(lease["state"].get_str()=="CLOSED","limited job closes");
                const auto offer=FromJson(Call("publishcomputenetoffer",Object({}),owner_caller));
                worker::CpuWorkload workload;workload.dimension=64;workload.iterations=600;workload.seed=95;
                auto quote=FromJson(Call("quotecomputenetlease",Object({{"offer_id",Hex(crypto->RecordId(offer))},{"requester_identity",Hex(buyer_id)},{"max_active_ms",300},{"slots",1},{"max_atoms","300"},{"artifact_digest",config.worker_sha256},{"input_digest",worker::InputDigest(*provider,workload)}})));
                const auto [cancelled,attempt]=ReserveOnly("outcome-cancel",quote);
                Import(Sign(Kind::Cancel,{{"attempt_id",Hex(attempt)},{"lease_id",Hex(cancelled)},{"reason","BUYER_CANCEL"}},buyer));
                service->Stop();service.reset();
                // The same terms with a deadline this test can wait for.
                quote.created_ms=EpochMs();quote.sequence+=1000;quote.fields["ready_deadline_ms"]=std::to_string(quote.created_ms+1500);quote.expires_ms=quote.created_ms+1500;crypto->Sign(quote,*provider_key);
                const auto expired=ReserveOnly("outcome-expire",quote).first;
                service=std::make_unique<Service>(crypto,config);
                Check(Call("getcomputenetlease",Object({{"lease_id",Hex(expired)}}))["state"].get_str()=="HELD","reservation is still held");
                do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(expired)}}));if(lease["state"].get_str()=="EXPIRED")break;std::this_thread::sleep_for(std::chrono::milliseconds(10));}while(std::chrono::steady_clock::now()<deadline);
                Check(lease["state"].get_str()=="EXPIRED","reservation expires");
                service->Stop();service.reset();live=counts();
                code=write(fds[1],live.data(),sizeof(live))==static_cast<ssize_t>(sizeof(live))?0:1;
            }catch(const std::exception& e){std::cerr<<"FAIL first provider process: "<<e.what()<<'\n';}
            _exit(code);
        }
        close(fds[1]);std::array<std::uint32_t,3> live{};
        const auto got=read(fds[0],live.data(),sizeof(live));close(fds[0]);
        int status=0;Check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0&&got==static_cast<ssize_t>(sizeof(live)),"first provider process finished");
        Check(live==std::array<std::uint32_t,3>{0,1,2},("live counters: completed "+std::to_string(live[0])+", faulted "+std::to_string(live[1])+", cancelled "+std::to_string(live[2])).c_str());
        service=std::make_unique<Service>(crypto,config);
        const auto rebuilt=counts();service->Stop();
        Check(rebuilt==live,("rebuilt counters differ: completed "+std::to_string(rebuilt[0])+", faulted "+std::to_string(rebuilt[1])+", cancelled "+std::to_string(rebuilt[2])).c_str());
    }
    // Supervisor-detected faults (e.g. RESOURCE_GOVERNOR_REVOKED) emit STOP with
    // fault_code rather than a child FAULT event. Even after partial accepted
    // usage, HarvestLocked must sign Kind::Fault and record Outcome::Faulted.
    void VerifySupervisorFaultRecordsFaulted(){
        namespace bc=btx::commercial;
        const auto counts=[&]{const auto r=bc::Book::Instance().Get(btx::p2p::Service::ComputeNet,buyer_id);return std::array<std::uint32_t,3>{r.completed,r.faulted,r.cancelled};};
        // As above: the live work runs in a child, so the parent rebuilds from an empty book.
        service->Stop();service.reset();
        Check(counts()==std::array<std::uint32_t,3>{},"fresh buyer starts with zero counters");
        int fds[2];Check(pipe(fds)==0,"supervisor fault restart pipe");
        const auto child=fork();Check(child>=0,"supervisor fault live child");
        if(child==0){
            std::array<std::uint32_t,3> live{};int exit_code=1;
            try{
                service=std::make_unique<Service>(crypto,config);
                const auto lid=StartJob("supervisor-fault",98,5000).lease;
                const auto attempt=Named("supervisor-fault-attempt");
                Envelope usage;bool got_usage=false;
                const auto usage_deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
                while(std::chrono::steady_clock::now()<usage_deadline&&!got_usage){
                    for(const auto& e:Receipts(lid))if(e.kind==Kind::Usage&&Number(e.fields,"cumulative_charge_atoms")>0){usage=e;got_usage=true;break;}
                    if(!got_usage)std::this_thread::sleep_for(std::chrono::milliseconds(15));
                }
                Check(got_usage,"running job emits positive usage receipt before supervisor fault");
                auto acceptance=Sign(Kind::Acceptance,{{"accepted_active_ms",Field(usage.fields,"cumulative_active_ms")},{"accepted_charge_atoms",Field(usage.fields,"cumulative_charge_atoms")},{"attempt_id",Hex(attempt)},{"lease_id",Hex(lid)},{"receipt_id",Hex(crypto->RecordId(usage))}},buyer);
                Import(acceptance);
                allow_admission->store(false);
                UniValue lease;
                const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
                do{lease=Call("getcomputenetlease",Object({{"lease_id",Hex(lid)}}));if(lease["state"].get_str()=="CLOSED")break;std::this_thread::sleep_for(std::chrono::milliseconds(15));}while(std::chrono::steady_clock::now()<deadline);
                Check(lease["state"].get_str()=="CLOSED"&&lease["physical_stop_confirmed"].get_bool(),"supervisor fault closes lease with confirmed physical stop");
                std::size_t faults=0;std::string code;
                for(const auto& e:Receipts(lid))if(e.kind==Kind::Fault){++faults;code=Field(e.fields,"fault_code");}
                Check(faults==1&&code=="RESOURCE_GOVERNOR_REVOKED","supervisor fault signs one Kind::Fault with exact fault_code");
                live=counts();
                Check(live==std::array<std::uint32_t,3>{0,1,0},("supervisor fault misclassified: completed "+std::to_string(live[0])+", faulted "+std::to_string(live[1])+", cancelled "+std::to_string(live[2])).c_str());
                service->Stop();service.reset();
                exit_code=write(fds[1],live.data(),sizeof(live))==static_cast<ssize_t>(sizeof(live))?0:1;
            }catch(const std::exception& e){std::cerr<<"FAIL supervisor fault live child: "<<e.what()<<'\n';}
            _exit(exit_code);
        }
        close(fds[1]);std::array<std::uint32_t,3> live{};
        const auto got=read(fds[0],live.data(),sizeof(live));close(fds[0]);
        int status=0;Check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0&&got==static_cast<ssize_t>(sizeof(live)),"supervisor fault live child finished");
        Check(counts()==std::array<std::uint32_t,3>{},"parent book is empty before the rebuild");
        service=std::make_unique<Service>(crypto,config);
        const auto rebuilt=counts();service->Stop();
        Check(rebuilt==live,"supervisor fault outcome matches after restart rebuild");
    }
};
} // namespace
int main(int argc,char** argv){if(argc<2||argc>3){std::cerr<<"usage: computenet_service_tests /absolute/btx-computed [fresh-evidence-directory]\n";return 2;}
#ifndef __linux__
    std::cout<<"NOT_RUN native worker service qualification requires Linux\n";return 77;
#else
    try{
        Suite suite(argv[1],argc==3?argv[2]:"");suite.Run();
        Suite ledger_suite(argv[1],"");ledger_suite.VerifyLostLedger();
        Suite drain_suite(argv[1],"");drain_suite.VerifyCancelOnDrainOrRevoke(false);
        Suite full_suite(argv[1],"");full_suite.VerifyFullJournalEndsOneJob();
        Suite revoke_suite(argv[1],"");revoke_suite.VerifyCancelOnDrainOrRevoke(true);
        Suite clock_suite(argv[1],"");clock_suite.VerifyClockSetBack();
        Suite crash_suite(argv[1],"");crash_suite.VerifyCrashBeforeStopObservation();
        Suite policy_suite(argv[1],"");policy_suite.VerifyRefusedPolicyKeepsWorker();
        Suite outcome_suite(argv[1],"");outcome_suite.VerifyOutcomeAfterRestart();
        Suite supervisor_fault_suite(argv[1],"");supervisor_fault_suite.VerifySupervisorFaultRecordsFaulted();
        return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL computenet_service_native: "<<e.what()<<'\n';return 1;}
#endif
}
