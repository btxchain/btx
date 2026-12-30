// Copyright (c) 2026 The BTX developers. MIT software license.
// Native test vectors use real CryptoCore ML-DSA-87 signatures in explicitly
// labelled public-test mode. Synthetic times test accounting, not live meters.
#include <computenet/ledger.h>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <thread>
#ifndef _WIN32
#include <csignal>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using namespace computenet;
namespace cc=btx::cryptocore;
namespace {
void Check(bool v,const char* text){if(!v)throw std::runtime_error(text);}
template<typename F> void Refuses(ErrorCode code,F fn){try{fn();}catch(const Error& e){Check(e.code()==code,(std::string("wrong refusal: ")+e.what()).c_str());return;}throw std::runtime_error(std::string("missing refusal ")+ErrorName(code));}
struct Fixture {
    std::shared_ptr<cc::Provider> provider=std::make_shared<cc::Provider>(cc::Config::public_test());
    std::shared_ptr<CryptoContext> crypto=std::make_shared<CryptoContext>(provider,true);
    cc::Key signing=crypto->GenerateIdentity(),owner=crypto->GenerateIdentity(),buyer=crypto->GenerateIdentity(),other=crypto->GenerateIdentity();
    Id pid=crypto->Identity(provider->export_public_der(signing));
    Id oid=crypto->Identity(provider->export_public_der(owner));
    Id bid=crypto->Identity(provider->export_public_der(buyer));
    Id xid=crypto->Identity(provider->export_public_der(other));
    Id genesis=Named("network"),artifact=Named("pinned-runtime"),input=Named("input"),lid=Named("lease"),attempt=Named("attempt"),job=Named("job"),epoch=Named("epoch");
    std::filesystem::path directory;
    LedgerConfig config;
    std::unique_ptr<Ledger> ledger;
    std::uint64_t now{1000000};
    std::map<Id,std::uint64_t> seq;
    std::uint64_t notes{0};
    Envelope offer,quote,mandate,reservation,ack,jobrec,ready,start,usage;
    Fixture(){
#ifndef _WIN32
        std::string name=(std::filesystem::canonical(std::filesystem::temp_directory_path())/"btx-computenet-core-XXXXXX").string();std::vector<char> tmp(name.begin(),name.end());tmp.push_back(0);auto* made=mkdtemp(tmp.data());if(!made)throw std::runtime_error("mkdtemp failed");directory=made;
#else
        throw std::runtime_error("journal qualification requires POSIX");
#endif
        config={genesis,pid,oid,(directory/"ledger.bin").string()};ledger=std::make_unique<Ledger>(crypto,config);
    }
    ~Fixture(){ledger.reset();std::error_code ec;std::filesystem::remove_all(directory,ec);}
    Id Named(std::string_view s){return crypto->Hash(cc::bytes_of(s));}
    Envelope E(Kind kind,Fields fields,const cc::Key& key,const Id& recipient,std::uint64_t ttl=3600000){Envelope e;e.kind=kind;e.genesis=genesis;e.recipient=recipient;e.created_ms=now;e.expires_ms=now+ttl;e.fields=std::move(fields);const auto identity=crypto->Identity(provider->export_public_der(key));e.sequence=++seq[identity];crypto->Sign(e,key);return e;}
    ApplyResult Apply(const Envelope& e){return ledger->Apply(e,now);}
    Id Rid(const Envelope& e){return crypto->RecordId(e);}
    void Hosting(unsigned slots=2){Policy p;p.hosting_enabled=true;p.capacity_slots=slots;p.per_requester_slots=slots;p.price_atoms_per_hour=250000;ledger->SetPolicy(p);}
    Envelope MakeOffer(){const auto p=ledger->GetPolicy();return E(Kind::Offer,{{"asset","BTX"},{"capacity_slots",std::to_string(p.capacity_slots)},{"egress_policy","DENY"},{"isolation_profile","linux-seccomp-fixed-v1"},{"max_active_ms","3600000"},{"policy_digest",Hex(p.digest)},{"price_atoms_per_hour","250000"},{"profile_id",p.profile},{"region",p.region},{"runtime_profile",p.runtime}},signing,{});}
    Envelope MakeQuote(const Id& requester){const auto p=ledger->GetPolicy();return E(Kind::Quote,{{"artifact_digest",Hex(artifact)},{"asset","BTX"},{"fee_cap_atoms","0"},{"input_digest",Hex(input)},{"max_active_ms","3600000"},{"max_atoms","250000"},{"offer_id",Hex(Rid(offer))},{"policy_digest",Hex(p.digest)},{"price_atoms_per_hour","250000"},{"profile_id",p.profile},{"ready_deadline_ms",std::to_string(now+300000)},{"request_id",Hex(Id{})},{"requester_identity",Hex(requester)},{"runtime_profile",p.runtime},{"slots","1"}},signing,requester,300000);}
    Envelope MakeMandate(const Envelope& q){return E(Kind::Mandate,{{"asset","BTX"},{"max_active_ms","3600000"},{"max_atoms","250000"},{"provider_identity",Hex(pid)},{"quote_id",Hex(Rid(q))},{"requester_identity",Hex(q.recipient)},{"revocation_epoch",std::to_string(ledger->OwnerEpoch())},{"slots","1"}},owner,pid,7200000);}
    Envelope MakeReservation(const Envelope& q,const Envelope& m,const Id& lease,const cc::Key& key){return E(Kind::Reservation,{{"attempt_id",Hex(attempt)},{"idempotency_key",Hex(lease)},{"lease_id",Hex(lease)},{"mandate_id",Hex(Rid(m))},{"quote_id",Hex(Rid(q))}},key,pid);}
    void Held(){Hosting();offer=MakeOffer();Apply(offer);quote=MakeQuote(bid);Apply(quote);mandate=MakeMandate(quote);Apply(mandate);reservation=MakeReservation(quote,mandate,lid,buyer);Apply(reservation);}
    void Admitted(){Held();const auto p=ledger->GetPolicy();ack=E(Kind::LeaseAck,{{"attempt_id",Hex(attempt)},{"lease_id",Hex(lid)},{"max_active_ms","3600000"},{"profile_id",p.profile},{"quote_id",Hex(Rid(quote))}},signing,bid);Apply(ack);
        jobrec=E(Kind::Job,{{"artifact_digest",Hex(artifact)},{"attempt_id",Hex(attempt)},{"data_class","PUBLIC"},{"input_digest",Hex(input)},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"max_output_bytes","4096"},{"policy_digest",Hex(p.digest)},{"quote_id",Hex(Rid(quote))},{"runtime_profile",p.runtime},{"workload_seed","42"},{"workload_dimension","16"},{"workload_iterations","1000"}},buyer,pid);Apply(jobrec);
    }
    void Ready(){Admitted();const auto p=ledger->GetPolicy();
        ready=E(Kind::Ready,{{"artifact_digest",Hex(artifact)},{"attempt_id",Hex(attempt)},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"meter_epoch",Hex(epoch)},{"policy_digest",Hex(p.digest)},{"profile_id",p.profile},{"quote_id",Hex(Rid(quote))},{"sandbox_profile","linux-seccomp-fixed-v1"}},signing,bid);Apply(ready);
    }
    void Running(){Ready();
        start=E(Kind::Start,{{"attempt_id",Hex(attempt)},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"meter_epoch",Hex(epoch)},{"ready_id",Hex(Rid(ready))}},buyer,pid);Apply(start);
    }
    Envelope Usage(std::uint64_t ms,std::uint64_t n,const Id& previous,std::uint64_t begin=0){return E(Kind::Usage,{{"attempt_id",Hex(attempt)},{"cumulative_active_ms",std::to_string(ms)},{"cumulative_charge_atoms",std::to_string(CumulativeCharge(250000,ms))},{"evidence_digest",Hex(Named("meter"))},{"job_id",Hex(job)},{"lease_id",Hex(lid)},{"meter_epoch",Hex(epoch)},{"prev_receipt_id",Hex(previous)},{"profile_id",ledger->GetPolicy().profile},{"quote_id",Hex(Rid(quote))},{"receipt_sequence",std::to_string(n)},{"window_start_ns",std::to_string(begin)},{"window_end_ns",std::to_string(ms*1000000)}},signing,bid);}
    void Meter(std::uint64_t ms=600000){now+=ms;usage=Usage(ms,1,{});Apply(usage);}
    Envelope Accept(const Envelope& receipt){return E(Kind::Acceptance,{{"accepted_active_ms",Field(receipt.fields,"cumulative_active_ms")},{"accepted_charge_atoms",Field(receipt.fields,"cumulative_charge_atoms")},{"attempt_id",Hex(attempt)},{"lease_id",Hex(lid)},{"receipt_id",Hex(Rid(receipt))}},buyer,pid);}
    Envelope Stop(){const auto l=*ledger->GetLease(lid);return E(Kind::Stop,{{"attempt_id",Hex(attempt)},{"final_active_ms",std::to_string(l.active_ms)},{"job_id",Hex(job)},{"last_receipt_id",Hex(l.last_receipt_id)},{"lease_id",Hex(lid)},{"process_terminated","true"},{"reason","COMPLETE"},{"sandbox_disposed","true"}},signing,bid);}
    void Resign(Envelope& e,const cc::Key& key){crypto->Sign(e,key);}
    ControlNote SignControl(NoteKind kind,const cc::Key& key,const Id& recipient,const Id& receipt,const Id& link=Id{},const Id& payer=Id{},const Id& beneficiary=Id{},const Id& idempotency=Id{},std::uint64_t amount=0){
        ControlNote n;n.kind=kind;n.genesis=genesis;n.recipient=recipient;n.created_ms=now;n.expires_ms=now+3600000;n.lease_id=lid;n.attempt_id=attempt;n.receipt_id=receipt;n.link_id=link;n.payer=payer;n.beneficiary=beneficiary;n.idempotency_id=idempotency;n.amount_atoms=amount;
        n.public_key_der=provider->export_public_der(key);n.sender=crypto->Identity(n.public_key_der);n.sequence=++seq[n.sender];n.nonce=Named(std::string("control-note-")+std::to_string(++notes));
        n.signature=provider->sign(key,ControlSigningBytes(n),cc::bytes_of(CONTROL_NOTE_DOMAIN));return n;
    }
    ApplyResult ApplyControl(const ControlNote& note){return ledger->ApplyControl(note,now);}
    // Adds one signed record to a closed journal without the live ledger checks.
    void AppendRecord(const Envelope& e){
        std::ifstream input(config.journal_path,std::ios::binary);const Bytes journal((std::istreambuf_iterator<char>(input)),{});input.close();
        std::uint64_t sequence=1;
        for(std::size_t position=8+3*32;position<journal.size();++sequence){
            std::uint64_t length=0;for(unsigned i=0;i<4;++i)length=(length<<8)|journal[position+i];
            position+=4+8+32+length+32;
        }
        Bytes entry;const auto wire=EncodeEnvelope(e);
        const auto put=[&entry](std::uint64_t value,unsigned width){while(width--)entry.push_back(value>>(width*8));};
        put(1+8+wire.size(),4);put(sequence,8);entry.insert(entry.end(),journal.end()-32,journal.end());
        put(2,1);put(now,8);entry.insert(entry.end(),wire.begin(),wire.end());
        const auto digest=crypto->Hash(entry);entry.insert(entry.end(),digest.begin(),digest.end());
        std::ofstream output(config.journal_path,std::ios::binary|std::ios::app);output.write(reinterpret_cast<const char*>(entry.data()),entry.size());output.close();
        Check(static_cast<bool>(output),"append journal fixture");
    }
};
void CodecAndCrypto(){Fixture f;f.Hosting();auto offer=f.MakeOffer();const auto wire=EncodeEnvelope(offer);auto parsed=DecodeEnvelope(wire);Check(SigningBytes(parsed)==SigningBytes(offer),"canonical roundtrip");f.crypto->Verify(parsed,f.genesis,f.now);auto trailing=wire;trailing.push_back(0);Refuses(ErrorCode::InvalidArgument,[&]{DecodeEnvelope(trailing);});auto algorithm=wire;algorithm[13]=44;Refuses(ErrorCode::SignatureInvalid,[&]{DecodeEnvelope(algorithm);});auto modified=offer;modified.fields["price_atoms_per_hour"]="250001";Refuses(ErrorCode::SignatureInvalid,[&]{f.crypto->Verify(modified,f.genesis,f.now);});auto wrong=f.Named("other-network");Refuses(ErrorCode::WrongGenesis,[&]{f.crypto->Verify(offer,wrong,f.now);});auto extra=offer;extra.fields["wallet_rpc"]="sendtoaddress";Refuses(ErrorCode::InvalidArgument,[&]{SigningBytes(extra);});Refuses(ErrorCode::FrameTooLarge,[&]{DecodeEnvelope(Bytes(MAX_FRAME_BYTES+1));});Refuses(ErrorCode::InvalidArgument,[&]{ParseUnsigned("01");});Refuses(ErrorCode::InvalidArgument,[&]{ParseUnsigned("18446744073709551616");});Refuses(ErrorCode::CryptoCoreUnavailable,[&]{CryptoContext forbidden(f.provider);});}
void SignatureContext(){Fixture f;f.Hosting();auto e=f.MakeOffer();e.signature=f.provider->sign(f.signing,SigningBytes(e),cc::bytes_of("BTX/ModelNet/Record/v1"));Refuses(ErrorCode::SignatureInvalid,[&]{f.Apply(e);});auto forged=f.MakeOffer();forged.sender=f.oid;auto bytes=SigningBytes(forged);forged.signature=f.provider->sign(f.signing,bytes,cc::bytes_of("BTX/ComputeNet/Record/v1"));Refuses(ErrorCode::SignatureInvalid,[&]{f.Apply(forged);});}
void GoldenCharge(){Check(CumulativeCharge(250000,600000)==41667,"600-second exact vector");Check(CumulativeCharge(250000,3600000)==250000,"hour vector");Check(CumulativeCharge(250000,7200000)==500000,"two-hour vector");Check(CumulativeCharge(1,1800000)==1,"half-up boundary");std::uint64_t prior=0,total=0;for(unsigned i=1;i<=600;++i){auto current=CumulativeCharge(250000,i*1000);total+=current-prior;prior=current;}Check(total==41667,"heartbeat cumulative equivalence");Refuses(ErrorCode::InvalidArgument,[&]{CumulativeCharge(MAX_ATOMS,MAX_ACTIVE_MS);});}
void DefaultsAndAuthority(){Fixture f;auto h=f.ledger->Health();Check(!f.ledger->GetPolicy().hosting_enabled&&h.automatic_spend_atoms==0&&!h.settlement_qualified,"default host/spend closed");f.Hosting();f.offer=f.MakeOffer();f.Apply(f.offer);f.quote=f.MakeQuote(f.bid);f.Apply(f.quote);auto bad=f.MakeMandate(f.quote);f.Resign(bad,f.other);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(bad);});auto wrong=f.MakeMandate(f.quote);wrong.fields["provider_identity"]=Hex(f.xid);f.Resign(wrong,f.owner);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(wrong);});auto budget=f.MakeMandate(f.quote);budget.fields["max_atoms"]="249999";f.Resign(budget,f.owner);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(budget);});Check(f.ledger->Health().outstanding_atoms==0,"quotes and mandates never accrue");auto second=f.MakeQuote(f.xid);f.Apply(second);auto realm=f.MakeMandate(second);f.Resign(realm,f.other);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(realm);});auto foreign=f.E(Kind::Revoke,{{"mandate_id",Hex(f.Named("second-realm"))},{"revocation_epoch","1"}},f.other,f.pid);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(foreign);});Check(f.ledger->OwnerEpoch()==0&&f.ledger->GetObligations().empty()&&f.ledger->Health().automatic_spend_atoms==0&&!f.ledger->Health().settlement_qualified,"a second realm gains no spend right");}
void ImmutableQuoteAndPolicy(){Fixture f;f.Held();auto q=f.quote;q.fields["price_atoms_per_hour"]="300000";q.sequence+=1;f.Resign(q,f.signing);Refuses(ErrorCode::PolicyChanged,[&]{f.Apply(q);});auto p=f.ledger->GetPolicy();p.revision++;p.price_atoms_per_hour=300000;p.digest={};f.ledger->SetPolicy(p);Check(f.ledger->GetLease(f.lid)->price_atoms_per_hour==250000,"accepted quote never repriced");}
void ReservationIdempotency(){Fixture f;f.Held();auto before=f.ledger->Health();Check(f.Apply(f.reservation).duplicate,"exact reserve idempotence");auto repeated=f.reservation;repeated.sequence+=50;repeated.nonce=f.Named("retry-nonce");f.Resign(repeated,f.buyer);Check(f.Apply(repeated).duplicate,"requester scoped idempotence");auto conflict=repeated;conflict.fields["attempt_id"]=Hex(f.Named("different"));f.Resign(conflict,f.buyer);Refuses(ErrorCode::Conflict,[&]{f.Apply(conflict);});Check(f.ledger->Health().held_slots==before.held_slots,"retry retains one hold");Check(f.ledger->GetLease(f.lid)->state==LeaseState::Held,"reserve not ready or running");}
void ConcurrentCapacity(){Fixture f;f.Hosting(1);f.offer=f.MakeOffer();f.Apply(f.offer);auto q1=f.MakeQuote(f.bid);f.Apply(q1);auto m1=f.MakeMandate(q1);f.Apply(m1);auto q2=f.MakeQuote(f.xid);f.Apply(q2);auto m2=f.MakeMandate(q2);f.Apply(m2);auto r1=f.MakeReservation(q1,m1,f.lid,f.buyer);auto r2=f.MakeReservation(q2,m2,f.Named("lease-two"),f.other);std::atomic<int> success{0},refused{0};auto work=[&](Envelope r){try{f.ledger->Apply(r,f.now);++success;}catch(const Error& e){if(e.code()==ErrorCode::ResourceExhausted)++refused;}};std::thread a(work,r1),b(work,r2);a.join();b.join();Check(success==1&&refused==1&&f.ledger->Health().held_slots==1,"atomic no-overcommit");}
void UsageChainAndAccounting(){Fixture f;f.Running();f.Meter();Check(f.ledger->GetLease(f.lid)->charged_atoms==41667,"exact charge");Check(f.ledger->GetObligations().empty(),"provider receipt not requester acceptance");auto accepted=f.Accept(f.usage);f.Apply(accepted);Check(f.Apply(accepted).duplicate,"acceptance idempotent");auto debts=f.ledger->GetObligations();Check(debts.size()==1&&debts[0].amount_atoms==41667&&debts[0].payer==f.oid&&debts[0].beneficiary==f.pid&&debts[0].status=="ACCRUED_UNSETTLED","exact auditable liability");Check(f.Apply(f.usage).duplicate,"duplicate receipt no recharge");auto gap=f.Usage(660000,3,f.Rid(f.usage),600000000000);f.now+=60000;Refuses(ErrorCode::ReceiptGap,[&]{f.Apply(gap);});auto wrong=f.Usage(660000,2,f.Rid(f.usage),600000000000);wrong.fields["attempt_id"]=Hex(f.Named("wrong"));f.Resign(wrong,f.signing);Refuses(ErrorCode::Conflict,[&]{f.Apply(wrong);});Check(!f.ledger->Health().settlement_qualified,"receipt never proves settled payment");}
void MeterBoundsAndEpoch(){Fixture f;f.Running();auto premature=f.Usage(600000,1,{});Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(premature);});f.Meter(600000);f.now+=60000;auto epoch=f.Usage(660000,2,f.Rid(f.usage),600000000000);epoch.fields["meter_epoch"]=Hex(f.Named("second-epoch"));f.Resign(epoch,f.signing);Refuses(ErrorCode::RecoveryRequired,[&]{f.Apply(epoch);});auto rollback=f.Usage(599999,2,f.Rid(f.usage));Refuses(ErrorCode::MeterReplay,[&]{f.Apply(rollback);});auto overlap=f.Usage(660000,2,f.Rid(f.usage),0);Refuses(ErrorCode::MeterReplay,[&]{f.Apply(overlap);});auto over=f.Usage(3600001,2,f.Rid(f.usage),600000000000);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(over);});}
void CancellationAndPhysicalStop(){Fixture f;f.Running();f.Meter(1000);auto cancel=f.E(Kind::Cancel,{{"attempt_id",Hex(f.attempt)},{"lease_id",Hex(f.lid)},{"reason","OWNER_CANCEL"}},f.buyer,f.pid);f.Apply(cancel);Check(f.ledger->Health().draining_slots==1,"cancel retains safety hold");f.now+=1000;auto later=f.Usage(2000,2,f.Rid(f.usage),1000000000);Refuses(ErrorCode::InvalidState,[&]{f.Apply(later);});auto stop=f.Stop();f.Apply(stop);Check(f.ledger->GetLease(f.lid)->state==LeaseState::StopAttested&&f.ledger->Health().draining_slots==1,"signed provider boolean alone cannot release slot");Refuses(ErrorCode::NotFound,[&]{f.ledger->ObservePhysicalStop(f.lid,f.Named("wrong-attempt"),f.Rid(stop));});f.ledger->ObservePhysicalStop(f.lid,f.attempt,f.Rid(stop));Check(f.ledger->GetLease(f.lid)->state==LeaseState::Closed&&f.ledger->Health().draining_slots==0,"trusted local observation releases exact slot");}
void FaultDoesNotBill(){Fixture f;f.Running();f.Meter(1000);auto fault=f.E(Kind::Fault,{{"attempt_id",Hex(f.attempt)},{"fault_code","PROVIDER_FAILURE"},{"job_id",Hex(f.job)},{"last_receipt_id",Hex(f.Rid(f.usage))},{"lease_id",Hex(f.lid)}},f.signing,f.bid);f.Apply(fault);auto before=f.ledger->GetLease(f.lid)->charged_atoms;f.now+=10000;auto later=f.Usage(11000,2,f.Rid(f.usage),1000000000);Refuses(ErrorCode::InvalidState,[&]{f.Apply(later);});Check(f.ledger->GetLease(f.lid)->charged_atoms==before,"fault downtime excluded");}
void RevocationAndDrain(){Fixture f;f.Held();auto revoke=f.E(Kind::Revoke,{{"mandate_id",Hex(f.Rid(f.mandate))},{"revocation_epoch","1"}},f.owner,f.pid);f.Apply(revoke);Check(f.ledger->GetLease(f.lid)->state==LeaseState::Closed&&f.ledger->GetLease(f.lid)->no_execution_confirmed&&f.ledger->Health().held_slots==0,"owner revocation releases only never-admitted holds");auto ack=f.E(Kind::LeaseAck,{{"attempt_id",Hex(f.attempt)},{"lease_id",Hex(f.lid)},{"max_active_ms","3600000"},{"profile_id",f.ledger->GetPolicy().profile},{"quote_id",Hex(f.Rid(f.quote))}},f.signing,f.bid);Refuses(ErrorCode::InvalidState,[&]{f.Apply(ack);});auto stale=f.MakeMandate(f.quote);stale.fields["revocation_epoch"]="0";f.Resign(stale,f.owner);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(stale);});auto p=f.ledger->GetPolicy();p.revision++;p.digest={};p.draining=true;f.ledger->SetPolicy(p);auto offer=f.MakeOffer();Refuses(ErrorCode::HostingDisabled,[&]{f.Apply(offer);});}
void ReplayAndClock(){Fixture f;f.Hosting();auto offer=f.MakeOffer();f.Apply(offer);auto replay=offer;replay.nonce=f.Named("changed nonce");f.Resign(replay,f.signing);Refuses(ErrorCode::Replay,[&]{f.Apply(replay);});auto next=f.MakeOffer();Refuses(ErrorCode::ClockRollback,[&]{f.ledger->Apply(next,f.now-1);});auto expired=f.MakeOffer();f.now=expired.expires_ms;Refuses(ErrorCode::Expired,[&]{f.Apply(expired);});Check(f.Apply(offer).duplicate,"known record remains query-idempotent after expiry");}
void PersistenceAndRecovery(){Fixture f;f.Running();f.Meter(1000);auto accepted=f.Accept(f.usage);f.Apply(accepted);const auto next=f.ledger->NextSequence(f.pid);f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(f.ledger->Health().recovery_required&&f.ledger->GetLease(f.lid)->active_ms==1000,"restart retains meter and fences active lease");Check(f.ledger->NextSequence(f.pid)==next&&f.ledger->GetObligations().size()==1,"identity sequence and liability durable");Check(f.Apply(f.usage).duplicate,"exact receipt remains idempotent after restart");f.now+=1000;auto more=f.Usage(2000,2,f.Rid(f.usage),1000000000);Refuses(ErrorCode::RecoveryRequired,[&]{f.Apply(more);});auto stop=f.Stop();f.Apply(stop);f.ledger->ObservePhysicalStop(f.lid,f.attempt,f.Rid(stop));f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(!f.ledger->Health().recovery_required&&f.ledger->GetLease(f.lid)->state==LeaseState::Closed,"closed replay does not restart old work");}
void CorruptJournal(){Fixture f;f.Held();f.ledger.reset();auto path=f.config.journal_path;std::fstream file(path,std::ios::binary|std::ios::in|std::ios::out);file.seekg(-1,std::ios::end);char b;file.read(&b,1);b^=1;file.seekp(-1,std::ios::end);file.write(&b,1);file.close();const auto size=std::filesystem::file_size(path);Refuses(ErrorCode::RecoveryRequired,[&]{Ledger broken(f.crypto,f.config);});Check(std::filesystem::file_size(path)==size,"corruption never discarded");}
void TornJournalAndLock(){Fixture f;Refuses(ErrorCode::Conflict,[&]{Ledger duplicate(f.crypto,f.config);});f.Held();f.ledger.reset();std::ofstream file(f.config.journal_path,std::ios::binary|std::ios::app);file.put(0);file.close();Refuses(ErrorCode::RecoveryRequired,[&]{Ledger torn(f.crypto,f.config);});}
void GenesisAndPath(){Fixture f;f.ledger.reset();auto wrong=f.config;wrong.genesis=f.Named("other chain");Refuses(ErrorCode::WrongGenesis,[&]{Ledger mismatch(f.crypto,wrong);});
#ifndef _WIN32
    auto symlink_path=(f.directory/"link.bin").string();Check(symlink(f.config.journal_path.c_str(),symlink_path.c_str())==0,"create symlink test");auto bad=f.config;bad.journal_path=symlink_path;Refuses(ErrorCode::UnsafePath,[&]{Ledger unsafe(f.crypto,bad);});
#endif
}
void BoundedPagination(){Fixture f;f.Hosting();for(int i=0;i<3;++i){auto offer=f.MakeOffer();f.Apply(offer);}auto first=f.ledger->ListOffers(f.now,2);Check(first.records.size()==2&&!first.next_cursor.empty()&&!first.complete,"bounded incomplete catalog");auto next=f.ledger->ListOffers(f.now,2,first.next_cursor);Check(next.records.size()==1&&next.next_cursor.empty()&&!next.complete,"stable sorted continuation");Refuses(ErrorCode::InvalidArgument,[&]{f.ledger->ListOffers(f.now,101);});Refuses(ErrorCode::InvalidArgument,[&]{f.ledger->ListOffers(f.now,1,"../wallet");});}
void JournalQuotaAtomicity(){Fixture f;f.ledger.reset();std::filesystem::remove(f.config.journal_path);f.config.max_journal_bytes=1024;f.ledger=std::make_unique<Ledger>(f.crypto,f.config);f.Hosting();auto offer=f.MakeOffer();Refuses(ErrorCode::ResourceExhausted,[&]{f.Apply(offer);});Check(f.ledger->Health().records==0,"failed durability leaves no acknowledged memory mutation");}
void RefusedChangesKeepTheRecords(){
    Fixture f;f.ledger.reset();std::filesystem::remove(f.config.journal_path);
    f.config.max_journal_bytes=2*LEASE_START_ENTRIES*JOURNAL_ENTRY_BYTES;f.ledger=std::make_unique<Ledger>(f.crypto,f.config);f.Running();
    std::vector<Id> kept{f.Rid(f.offer),f.Rid(f.quote),f.Rid(f.mandate),f.Rid(f.reservation),f.Rid(f.ack),f.Rid(f.jobrec),f.Rid(f.ready),f.Rid(f.start)};
    std::uint64_t receipts{0};Id last{};
    const auto unchanged=[&]{
        for(const auto& id:kept)Check(f.ledger->GetRecord(id).has_value(),"a refused change keeps every earlier record");
        const auto lease=*f.ledger->GetLease(f.lid);
        Check(f.ledger->Health().records==kept.size()&&lease.receipt_sequence==receipts&&lease.last_receipt_id==last,"a refused change adds nothing");
    };
    const auto next=[&]{f.now+=1000;return f.Usage((receipts+1)*1000,receipts+1,last,receipts*1000000000);};
    Envelope receipt;
    Refuses(ErrorCode::ResourceExhausted,[&]{for(;;){receipt=next();f.Apply(receipt);last=f.Rid(receipt);kept.push_back(last);++receipts;}});
    Check(receipts>0&&!f.ledger->GetRecord(f.Rid(receipt)),"a receipt that is not in the journal is not retained");unchanged();
    auto substituted=receipt;substituted.fields["attempt_id"]=Hex(f.Named("other-attempt"));f.Resign(substituted,f.signing);
    Refuses(ErrorCode::Conflict,[&]{f.Apply(substituted);});unchanged();
    Check(f.Apply(f.start).duplicate,"a retry is still a duplicate");unchanged();
    Refuses(ErrorCode::ResourceExhausted,[&]{for(;;){
        const auto pause=f.ApplyControl(f.SignControl(NoteKind::Pause,f.buyer,f.pid,last)).record_id;
        f.ApplyControl(f.SignControl(NoteKind::Resume,f.buyer,f.pid,last,pause));
    }});unchanged();
    const auto cancel=f.E(Kind::Cancel,{{"attempt_id",Hex(f.attempt)},{"lease_id",Hex(f.lid)},{"reason","REQUESTED"}},f.buyer,f.pid);
    f.Apply(cancel);kept.push_back(f.Rid(cancel));unchanged();
    f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);unchanged();
}
#ifndef _WIN32
// Stops the next journal write part way, as a full disk would.
struct CutWrite {
    rlimit before{};
    void (*handler)(int);
    CutWrite(const std::string& journal,std::uint64_t kept):handler(std::signal(SIGXFSZ,SIG_IGN)){
        Check(getrlimit(RLIMIT_FSIZE,&before)==0,"read the file size limit");auto cut=before;cut.rlim_cur=std::filesystem::file_size(journal)+kept;
        Check(setrlimit(RLIMIT_FSIZE,&cut)==0,"lower the file size limit");
    }
    ~CutWrite(){setrlimit(RLIMIT_FSIZE,&before);std::signal(SIGXFSZ,handler);}
};
void CutWriteLeavesTheLeaseAlone(){
    const auto refused=[](Fixture& f,const std::function<void()>& change){
        const auto& path=f.config.journal_path;const auto size=std::filesystem::file_size(path);const auto records=f.ledger->Health().records;const auto before=*f.ledger->GetLease(f.lid);
        const auto unchanged=[&]{
            const auto lease=*f.ledger->GetLease(f.lid);
            Check(lease.state==before.state&&lease.pause_note_id==before.pause_note_id&&lease.pause_started_ms==before.pause_started_ms&&lease.last_receipt_id==before.last_receipt_id&&lease.ended_by==before.ended_by,"a change that did not reach the journal leaves the lease alone");
            Check(f.ledger->Health().records==records,"a change that did not reach the journal adds no record");
        };
        {CutWrite cut(path,64);Refuses(ErrorCode::PersistenceFailure,change);}
        Check(std::filesystem::file_size(path)==size+64,"the write stopped part way");unchanged();
        Check(f.ledger->Health().recovery_required,"a cut write fences the ledger");Refuses(ErrorCode::RecoveryRequired,change);unchanged();
        f.ledger.reset();Refuses(ErrorCode::RecoveryRequired,[&]{Ledger torn(f.crypto,f.config);});
        std::filesystem::resize_file(path,size);f.ledger=std::make_unique<Ledger>(f.crypto,f.config);unchanged();
    };
    {Fixture f;f.Running();f.Meter(1000);const auto pause=f.SignControl(NoteKind::Pause,f.buyer,f.pid,f.Rid(f.usage));refused(f,[&]{f.ApplyControl(pause);});}
    {Fixture f;f.Running();f.Meter(1000);const auto pause=f.ApplyControl(f.SignControl(NoteKind::Pause,f.buyer,f.pid,f.Rid(f.usage))).record_id;const auto resume=f.SignControl(NoteKind::Resume,f.buyer,f.pid,f.Rid(f.usage),pause);refused(f,[&]{f.ApplyControl(resume);});}
    {Fixture f;f.Running();f.Meter(1000);const auto cancel=f.E(Kind::Cancel,{{"attempt_id",Hex(f.attempt)},{"lease_id",Hex(f.lid)},{"reason","REQUESTED"}},f.buyer,f.pid);refused(f,[&]{f.Apply(cancel);});}
}
#endif
void ReservationNeedsJournalRoom(){
    Fixture f;const auto reopen=[&](std::uint64_t bytes){f.ledger.reset();f.config.max_journal_bytes=bytes;f.ledger=std::make_unique<Ledger>(f.crypto,f.config);};
    reopen(LEASE_START_ENTRIES*JOURNAL_ENTRY_BYTES);
    Refuses(ErrorCode::ResourceExhausted,[&]{f.Held();});
    Check(f.ledger->Health().held_slots==0&&!f.ledger->GetLease(f.lid),"refused reservation holds nothing");
    // The quoted time is an upper limit and does not reserve room.
    reopen(4*LEASE_START_ENTRIES*JOURNAL_ENTRY_BYTES);
    Check(!f.Apply(f.reservation).duplicate&&f.ledger->HasMeterRoom(),"the same reservation fits a larger journal");
    Fixture g;g.Running();const auto before=std::filesystem::file_size(g.config.journal_path);
    g.now+=3600000;g.Apply(g.Usage(3600000,1,{}));
    Check(std::filesystem::file_size(g.config.journal_path)-before<=JOURNAL_ENTRY_BYTES,"a usage receipt fits one entry");
}
void ExpiryDurableAndIdempotent(){Fixture f;f.Held();Check(f.ledger->ExpireReservations(f.now)==0,"unexpired held capacity retained");f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(!f.ledger->Health().recovery_required,"unlaunched reservation needs no physical stop proof");f.now+=300000;Check(f.ledger->ExpireReservations(f.now)==1,"unstarted reservation expires");Check(f.ledger->GetLease(f.lid)->state==LeaseState::Expired&&f.ledger->Health().held_slots==0,"expired hold releases slot");Check(f.ledger->ExpireReservations(f.now)==0,"expiry idempotent");Check(f.Apply(f.reservation).duplicate&&f.ledger->GetLease(f.lid)->state==LeaseState::Expired,"lost reply retry does not revive expired hold");Check(f.ledger->ExpireReservations(f.now-1)==0,"a backward clock with nothing newly expired stays idle");f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(f.ledger->GetLease(f.lid)->state==LeaseState::Expired&&f.ledger->Health().held_slots==0,"expiry replays durably");Fixture held;held.Held();const auto deadline=held.ledger->GetLease(held.lid)->deadline_ms;held.now=deadline+100000;auto request=held.E(Kind::QuoteRequest,{{"artifact_digest",Hex(held.artifact)},{"input_digest",Hex(held.input)},{"max_active_ms","3600000"},{"max_atoms","250000"},{"offer_id",Hex(held.Rid(held.offer))},{"slots","1"}},held.buyer,held.pid);held.Apply(request);Refuses(ErrorCode::ClockRollback,[&]{held.ledger->ExpireReservations(deadline);});Check(held.ledger->GetLease(held.lid)->state==LeaseState::Held&&held.ledger->Health().held_slots==1,"a backward clock does not expire a hold");}
void RunningNeverReleasedByClock(){Fixture f;f.Running();f.now+=3600001;Check(f.ledger->ExpireReservations(f.now)==0&&f.ledger->GetLease(f.lid)->state==LeaseState::Running&&f.ledger->Health().active_slots==1,"wall clock never proves process termination");}
void HeldCancellation(){Fixture f;f.Held();auto cancel=f.E(Kind::Cancel,{{"attempt_id",Hex(f.attempt)},{"lease_id",Hex(f.lid)},{"reason","CANCEL_BEFORE_JOB"}},f.buyer,f.pid);f.Apply(cancel);Check(f.ledger->GetLease(f.lid)->state==LeaseState::Closed&&f.ledger->Health().held_slots==0,"pre-job cancellation has no worker to stop");}
void QuoteRequestBindingAndReplay(){Fixture f;f.Hosting();f.offer=f.MakeOffer();f.Apply(f.offer);auto request=f.E(Kind::QuoteRequest,{{"artifact_digest",Hex(f.artifact)},{"input_digest",Hex(f.input)},{"max_active_ms","3600000"},{"max_atoms","250000"},{"offer_id",Hex(f.Rid(f.offer))},{"slots","1"}},f.buyer,f.pid);const auto rid=f.Rid(request);f.Apply(request);Check(f.Apply(request).duplicate&&!f.ledger->FindQuoteForRequest(rid)&&f.ledger->Health().held_slots==0,"quote request is durable evidence without capacity or spending");auto quote=f.MakeQuote(f.bid);quote.fields["request_id"]=Hex(rid);f.Resign(quote,f.signing);auto changed=quote;changed.fields["input_digest"]=Hex(f.Named("substituted-input"));f.Resign(changed,f.signing);Refuses(ErrorCode::Conflict,[&]{f.Apply(changed);});f.Apply(quote);Check(f.Rid(*f.ledger->FindQuoteForRequest(rid))==f.Rid(quote),"quote resolves to original immutable request");auto second=quote;second.sequence++;second.nonce=f.Named("second-response");f.Resign(second,f.signing);Refuses(ErrorCode::Conflict,[&]{f.Apply(second);});f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(f.Rid(*f.ledger->FindQuoteForRequest(rid))==f.Rid(quote)&&f.Apply(request).duplicate,"request response pair survives restart without reissue");}
void QuoteRequestRejectsBudgetAndRecipient(){Fixture f;f.Hosting();f.offer=f.MakeOffer();f.Apply(f.offer);auto request=f.E(Kind::QuoteRequest,{{"artifact_digest",Hex(f.artifact)},{"input_digest",Hex(f.input)},{"max_active_ms","3600000"},{"max_atoms","249999"},{"offer_id",Hex(f.Rid(f.offer))},{"slots","1"}},f.buyer,f.pid);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(request);});request.fields["max_atoms"]="250000";request.recipient=f.xid;f.Resign(request,f.buyer);Refuses(ErrorCode::WrongRecipient,[&]{f.Apply(request);});Check(f.ledger->Health().records==1&&f.ledger->Health().held_slots==0,"rejected requests cannot hold capacity");}
void PublicResultBytesBinding(){Fixture f;f.Running();const auto output=f.Named("synthetic-result-bytes");auto result=f.E(Kind::Result,{{"attempt_id",Hex(f.attempt)},{"evidence_digest",Hex(f.Named("result-evidence"))},{"job_id",Hex(f.job)},{"lease_id",Hex(f.lid)},{"output_digest",Hex(f.crypto->Hash(output))},{"output_hex",Hex(output)},{"output_size_bytes","32"},{"result_class","BATCH_CPU"}},f.signing,f.bid);auto bad=result;bad.fields["output_digest"]=Hex(f.Named("wrong-output-digest"));f.Resign(bad,f.signing);Refuses(ErrorCode::Conflict,[&]{f.Apply(bad);});f.Apply(result);Check(f.ledger->GetLease(f.lid)->result_id==f.Rid(result)&&f.Apply(result).duplicate,"authenticated public output stored exactly once");auto narrow=f.jobrec;narrow.fields["max_output_bytes"]="31";Refuses(ErrorCode::InvalidArgument,[&]{SigningBytes(narrow);});}
void ReadyDeadlineAndNoStartObservation(){Fixture f;f.Ready();f.now=f.ledger->GetLease(f.lid)->deadline_ms;auto late=f.E(Kind::Start,{{"attempt_id",Hex(f.attempt)},{"job_id",Hex(f.job)},{"lease_id",Hex(f.lid)},{"meter_epoch",Hex(f.epoch)},{"ready_id",Hex(f.Rid(f.ready))}},f.buyer,f.pid);Refuses(ErrorCode::Expired,[&]{f.Apply(late);});Check(f.ledger->GetLease(f.lid)->active_ms==0&&!f.ledger->GetLease(f.lid)->execution_started,"expired readiness cannot authorize billable execution");Refuses(ErrorCode::InvalidState,[&]{f.ledger->ObserveNoExecution(f.lid,f.attempt,f.job);});}
void NoExecutionObservationDurable(){Fixture f;f.Admitted();Refuses(ErrorCode::NotFound,[&]{f.ledger->ObserveNoExecution(f.lid,f.attempt,f.Named("wrong-job"));});auto fault=f.E(Kind::Fault,{{"attempt_id",Hex(f.attempt)},{"fault_code","ADMISSION_FAILED"},{"job_id",Hex(f.job)},{"last_receipt_id",Hex(Id{})},{"lease_id",Hex(f.lid)}},f.signing,f.bid);f.Apply(fault);Check(f.ledger->Health().draining_slots==1,"provider fault alone cannot prove no execution");f.ledger->ObserveNoExecution(f.lid,f.attempt,f.job);f.ledger->ObserveNoExecution(f.lid,f.attempt,f.job);const auto lease=*f.ledger->GetLease(f.lid);Check(lease.state==LeaseState::Closed&&lease.no_execution_confirmed&&!lease.process_stop_observed&&f.ledger->Health().draining_slots==0,"trusted never-created observation is distinct from reaping a child");f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(f.ledger->GetLease(f.lid)->no_execution_confirmed&&!f.ledger->Health().recovery_required,"no-execution observation replays durably");Fixture running;running.Running();Refuses(ErrorCode::InvalidState,[&]{running.ledger->ObserveNoExecution(running.lid,running.attempt,running.job);});}
void RevocationImmediateBillingCutoff(){Fixture f;f.Running();f.Meter(1000);auto revoke=f.E(Kind::Revoke,{{"mandate_id",Hex(f.Rid(f.mandate))},{"revocation_epoch","1"}},f.owner,f.pid);f.Apply(revoke);Check(f.ledger->GetLease(f.lid)->state==LeaseState::Draining&&f.ledger->Health().draining_slots==1,"revoked live work retains physical resource hold");f.now+=1000;auto more=f.Usage(2000,2,f.Rid(f.usage),1000000000);Refuses(ErrorCode::InvalidState,[&]{f.Apply(more);});Check(f.ledger->GetLease(f.lid)->active_ms==1000,"revocation immediately ends billable accumulation");f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(f.ledger->GetLease(f.lid)->state==LeaseState::Draining&&f.ledger->Health().draining_slots==1,"revoked physical hold remains durable until independently reaped");}
void RevokedUnstartedTombstone(){Fixture f;f.Admitted();auto revoke=f.E(Kind::Revoke,{{"mandate_id",Hex(f.Rid(f.mandate))},{"revocation_epoch","1"}},f.owner,f.pid);f.Apply(revoke);Check(f.ledger->GetLease(f.lid)->state==LeaseState::Draining&&f.ledger->Health().draining_slots==1,"revocation retains an admitted but unstarted hold");f.ledger->ObserveNoExecution(f.lid,f.attempt,f.job);Check(f.ledger->GetLease(f.lid)->no_execution_confirmed&&f.ledger->GetLease(f.lid)->state==LeaseState::Closed&&f.ledger->Health().draining_slots==0,"exact trusted no-start tombstone releases revoked unstarted hold");f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);Check(f.ledger->GetLease(f.lid)->no_execution_confirmed&&!f.ledger->GetLease(f.lid)->process_stop_observed&&!f.ledger->Health().recovery_required,"revoked no-start observation replays without a false reap");Fixture started;started.Running();auto later=started.E(Kind::Revoke,{{"mandate_id",Hex(started.Rid(started.mandate))},{"revocation_epoch","1"}},started.owner,started.pid);started.Apply(later);Refuses(ErrorCode::InvalidState,[&]{started.ledger->ObserveNoExecution(started.lid,started.attempt,started.job);});Check(started.ledger->Health().draining_slots==1,"started revoked work still requires actual physical termination");}
void PauseDoesNotBillTheGap(){
    Fixture f;f.Running();f.Meter(1000);const auto charged=f.ledger->GetLease(f.lid)->charged_atoms;const auto active=f.ledger->GetLease(f.lid)->active_ms;const auto receipt=f.ledger->GetLease(f.lid)->last_receipt_id;
    auto stranger=f.SignControl(NoteKind::Pause,f.other,f.pid,receipt);Refuses(ErrorCode::WrongRole,[&]{f.ApplyControl(stranger);});
    auto pause=f.SignControl(NoteKind::Pause,f.signing,f.bid,receipt);const auto paused_at=f.now;f.ApplyControl(pause);Check(f.ApplyControl(pause).duplicate,"pause retry is idempotent");
    const auto held=*f.ledger->GetLease(f.lid);Check(held.state==LeaseState::Paused&&held.execution_started&&held.active_ms==active&&held.charged_atoms==charged&&held.pause_started_ms==paused_at,"pause freezes the same started hold");
    Check(f.ledger->Health().paused_slots==1&&f.ledger->Health().active_slots==0&&f.ledger->Health().held_slots==0&&f.ledger->Health().draining_slots==0,"paused hold is not released");
    f.now+=120000;auto gap=f.Usage(active+120000,2,receipt,active*1000000);Refuses(ErrorCode::InvalidState,[&]{f.Apply(gap);});Check(f.ledger->GetLease(f.lid)->charged_atoms==charged&&f.ledger->GetLease(f.lid)->active_ms==active,"pause gap creates no charge");
    Check(f.ledger->ExpireReservations(f.now)==0&&f.ledger->GetLease(f.lid)->state==LeaseState::Paused&&f.ledger->Health().paused_slots==1,"elapsed pause does not free the hold");
    f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);const auto restored=*f.ledger->GetLease(f.lid);
    Check(restored.state==LeaseState::Paused&&restored.recovery_required&&restored.execution_started&&restored.active_ms==active&&restored.charged_atoms==charged&&f.ledger->Health().paused_slots==1,"restart keeps the ambiguous paused hold");
    auto resume=f.SignControl(NoteKind::Resume,f.signing,f.bid,receipt,restored.pause_note_id);Refuses(ErrorCode::RecoveryRequired,[&]{f.ApplyControl(resume);});
    Check(f.ledger->GetLease(f.lid)->state==LeaseState::Paused&&f.ledger->Health().paused_slots==1,"failed resume does not free the restarted hold");
    Fixture never;never.Admitted();auto early=never.SignControl(NoteKind::Pause,never.signing,never.bid,Id{});Refuses(ErrorCode::InvalidState,[&]{never.ApplyControl(early);});
    Check(!never.ledger->GetLease(never.lid)->execution_started&&never.ledger->GetLease(never.lid)->state==LeaseState::JobAdmitted,"a never-started job is not paused into execution");
    never.ledger->ObserveNoExecution(never.lid,never.attempt,never.job);const auto tomb=*never.ledger->GetLease(never.lid);
    Check(tomb.state==LeaseState::Closed&&tomb.no_execution_confirmed&&!tomb.process_stop_observed&&!tomb.execution_started,"never-started job stays a never-started tombstone");
}
void ResumeContinuesTheSameHold(){
    Fixture f;f.Running();f.Meter(1000);const auto before=*f.ledger->GetLease(f.lid);const auto charged=before.charged_atoms;const auto receipt=before.last_receipt_id;
    auto pause=f.SignControl(NoteKind::Pause,f.signing,f.bid,receipt);const auto pause_id=f.ApplyControl(pause).record_id;f.now+=120000;
    auto resume=f.SignControl(NoteKind::Resume,f.signing,f.bid,receipt,pause_id);f.ApplyControl(resume);Check(f.ApplyControl(resume).duplicate,"resume retry does not add the gap twice");
    const auto same=*f.ledger->GetLease(f.lid);
    Check(same.id==before.id&&same.attempt_id==before.attempt_id&&same.job_id==before.job_id&&same.slots==before.slots&&same.meter_epoch==before.meter_epoch&&same.state==LeaseState::Running,"resume continues the same hold");
    Check(same.active_ms==before.active_ms&&same.charged_atoms==charged&&same.paused_wall_ms==120000&&same.execution_started&&f.ledger->Health().active_slots==1&&f.ledger->Health().paused_slots==0&&f.ledger->Health().leases==1,"resume restores the same slot without billing the pause");
    auto inflated=f.Usage(before.active_ms+120000,2,receipt,before.active_ms*1000000);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(inflated);});Check(f.ledger->GetLease(f.lid)->charged_atoms==charged,"resumed wall gap is not billable");
    f.now+=1000;auto continued=f.Usage(before.active_ms+1000,2,receipt,before.active_ms*1000000);f.Apply(continued);
    Check(f.ledger->GetLease(f.lid)->id==before.id&&f.ledger->GetLease(f.lid)->charged_atoms==CumulativeCharge(250000,before.active_ms+1000)&&f.ledger->GetLease(f.lid)->charged_atoms!=CumulativeCharge(250000,before.active_ms+120000),"post-resume usage bills only active time on the same hold");
}
void CheckpointRetainsAcceptedLiability(){
    Fixture f;f.Running();f.Meter(1000);auto first=f.usage;f.now+=1000;auto second=f.Usage(2000,2,f.Rid(first),1000000000);f.Apply(second);auto accepted=f.Accept(second);f.Apply(accepted);
    auto revoke=f.E(Kind::Revoke,{{"mandate_id",Hex(f.Rid(f.mandate))},{"revocation_epoch","1"}},f.owner,f.pid);f.Apply(revoke);Check(f.ledger->OwnerEpoch()==1,"revocation high-water advanced before checkpoint");
    const auto atoms=f.ledger->GetObligations()[0].amount_atoms;const auto next=f.ledger->NextSequence(f.pid);const auto charged=f.ledger->GetLease(f.lid)->charged_atoms;
    auto cp=f.ledger->Checkpoint(f.now);Check(cp.dropped_records>=1&&cp.owner_epoch==1&&cp.obligations==1&&cp.outstanding_atoms==atoms&&cp.revoked==1,"checkpoint drops only superseded bodies");
    Check(!f.ledger->GetRecord(f.Rid(first))&&f.ledger->GetRecord(f.Rid(second))&&f.ledger->GetRecord(f.Rid(accepted)),"accepted receipt and acceptance remain");
    Check(f.ledger->GetObligations().size()==1&&f.ledger->GetObligations()[0].status=="ACCRUED_UNSETTLED"&&f.ledger->GetObligations()[0].amount_atoms==atoms&&f.ledger->OwnerEpoch()==1,"checkpoint retains the accepted liability and owner epoch");
    Check(f.ledger->NextSequence(f.pid)==next&&f.Apply(first).duplicate&&f.ledger->GetLease(f.lid)->charged_atoms==charged&&f.ledger->GetObligations().size()==1,"replay bounds remain and a dropped receipt cannot recreate debt");
    auto stale=f.MakeMandate(f.quote);stale.fields["revocation_epoch"]="0";f.Resign(stale,f.owner);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(stale);});
    Check(f.ledger->Health().automatic_spend_atoms==0&&!f.ledger->Health().settlement_qualified,"checkpoint grants no spend authority");
    f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);
    Check(f.ledger->OwnerEpoch()==1&&f.ledger->GetObligations().size()==1&&f.ledger->GetObligations()[0].amount_atoms==atoms&&f.ledger->GetObligations()[0].status=="ACCRUED_UNSETTLED","restart retains the checkpointed liability and epoch");
    Check(!f.ledger->GetRecord(f.Rid(first))&&static_cast<bool>(f.ledger->GetRecord(f.Rid(second)))&&f.Apply(first).duplicate&&f.ledger->Health().automatic_spend_atoms==0,"compacted replay stays idempotent without spend");
}
void PayoutRequestDoesNotInventTransaction(){
    Fixture f;f.Running();f.Meter();auto premature=f.SignControl(NoteKind::Payout,f.owner,f.pid,f.Rid(f.usage),f.Named("missing-acceptance"),f.oid,f.pid,f.Named("early-pay"),f.ledger->GetLease(f.lid)->charged_atoms);
    Refuses(ErrorCode::NotFound,[&]{f.ApplyControl(premature);});Check(f.ledger->GetPayouts().empty()&&f.ledger->GetObligations().empty()&&f.ledger->Health().automatic_spend_atoms==0,"unaccepted usage cannot become a payout or a transaction");
    auto accepted=f.Accept(f.usage);f.Apply(accepted);auto debt=f.ledger->GetObligations()[0];const auto idem=f.Named("pay-once");
    auto note=f.SignControl(NoteKind::Payout,f.owner,f.pid,debt.receipt_id,debt.acceptance_id,debt.payer,debt.beneficiary,idem,debt.amount_atoms);auto applied=f.ApplyControl(note);Check(!applied.duplicate&&f.ApplyControl(note).duplicate,"payout request retry is idempotent");
    auto payouts=f.ledger->GetPayouts();Check(payouts.size()==1&&payouts[0].status=="PAYMENT_UNQUALIFIED"&&payouts[0].lease_id==f.lid&&payouts[0].receipt_id==debt.receipt_id&&payouts[0].acceptance_id==debt.acceptance_id&&payouts[0].payer==debt.payer&&payouts[0].beneficiary==debt.beneficiary&&payouts[0].amount_atoms==debt.amount_atoms&&payouts[0].idempotency_id==idem,"payout request records the exact unpaid obligation");
    Check(f.ledger->GetObligations().size()==1&&f.ledger->GetObligations()[0].status=="ACCRUED_UNSETTLED"&&f.ledger->GetObligations()[0].amount_atoms==debt.amount_atoms,"accepted usage stays accrued and unsettled");
    Check(f.ledger->Health().automatic_spend_atoms==0&&!f.ledger->Health().settlement_qualified,"payout request does not invent spend or a transaction");
    auto again=f.SignControl(NoteKind::Payout,f.owner,f.pid,debt.receipt_id,debt.acceptance_id,debt.payer,debt.beneficiary,f.Named("pay-twice"),debt.amount_atoms);Refuses(ErrorCode::Conflict,[&]{f.ApplyControl(again);});
    auto buyer=f.SignControl(NoteKind::Payout,f.buyer,f.pid,debt.receipt_id,debt.acceptance_id,debt.payer,debt.beneficiary,f.Named("pay-buyer"),debt.amount_atoms);Refuses(ErrorCode::SpendNotAuthorized,[&]{f.ApplyControl(buyer);});
    Check(f.ledger->GetPayouts().size()==1&&f.ledger->GetObligations()[0].status=="ACCRUED_UNSETTLED","rejected payout attempts leave one unpaid request");
    f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);auto restored=f.ledger->GetPayouts();
    Check(restored.size()==1&&restored[0].status=="PAYMENT_UNQUALIFIED"&&restored[0].amount_atoms==debt.amount_atoms&&restored[0].idempotency_id==idem&&restored[0].lease_id==f.lid&&restored[0].receipt_id==debt.receipt_id&&restored[0].acceptance_id==debt.acceptance_id,"restart retains the unpaid payout request");
    Check(f.ledger->GetObligations()[0].status=="ACCRUED_UNSETTLED"&&f.ledger->Health().automatic_spend_atoms==0&&!f.ledger->Health().settlement_qualified,"restart still has no transaction");
}
void CommercialTermsStayOffTheMeter(){
    Fixture f;f.Hosting();auto offer=f.MakeOffer();f.Apply(offer);
    const auto account=f.Named("usd-book");
    Refuses(ErrorCode::InvalidArgument,[&]{f.E(Kind::CommercialTerms,{{"native_asset","BTX"},{"native_price_atoms_per_hour","250000"},{"offer_id",Hex(f.Rid(offer))},{"operator_name","LOCAL"},{"price_per_hour","1"},{"quote_id",Hex(Id{})},{"swapnet_operator_id",Hex(Id{})},{"unit_account_id",Hex(account)},{"unit_code","BTX"}},f.buyer,f.pid);});
    Refuses(ErrorCode::InvalidArgument,[&]{f.E(Kind::CommercialTerms,{{"native_asset","BTX"},{"native_price_atoms_per_hour","250000"},{"offer_id",Hex(f.Rid(offer))},{"operator_name","desk"},{"price_per_hour","1500"},{"quote_id",Hex(Id{})},{"swapnet_operator_id",Hex(Id{})},{"unit_account_id",Hex(account)},{"unit_code","USD"}},f.buyer,f.pid);});
    Refuses(ErrorCode::InvalidArgument,[&]{f.E(Kind::CommercialTerms,{{"native_asset","USD"},{"native_price_atoms_per_hour","250000"},{"offer_id",Hex(f.Rid(offer))},{"operator_name","desk"},{"price_per_hour","1500"},{"quote_id",Hex(Id{})},{"swapnet_operator_id",Hex(f.xid)},{"unit_account_id",Hex(account)},{"unit_code","USD"}},f.buyer,f.pid);});
    Refuses(ErrorCode::InvalidArgument,[&]{f.E(Kind::CommercialTerms,{{"native_asset","BTX"},{"native_price_atoms_per_hour","250000"},{"offer_id",Hex(f.Rid(offer))},{"price_per_hour","1500"},{"quote_id",Hex(Id{})},{"swapnet_operator_id",Hex(f.xid)},{"unit_account_id",Hex(account)},{"unit_code","USD"}},f.buyer,f.pid);});
    auto terms=f.E(Kind::CommercialTerms,{{"native_asset","BTX"},{"native_price_atoms_per_hour","250000"},{"offer_id",Hex(f.Rid(offer))},{"operator_name","desk"},{"price_per_hour","1500"},{"quote_id",Hex(Id{})},{"swapnet_operator_id",Hex(f.xid)},{"unit_account_id",Hex(account)},{"unit_code","USD"}},f.buyer,f.pid);
    f.Apply(terms);
    auto statement=f.E(Kind::ReputationStatement,{{"cancelled","0"},{"completed","9"},{"faulted","1"},{"observed_through_ms","1000000"},{"service_id","3"},{"subject_identity",Hex(f.pid)}},f.buyer,f.pid);
    f.Apply(statement);
    Check(f.ledger->GetObligations().empty()&&f.ledger->GetPayouts().empty()&&f.ledger->Health().outstanding_atoms==0&&f.ledger->Health().automatic_spend_atoms==0&&f.ledger->GetPolicy().price_atoms_per_hour==250000,"a dollar price stays an off-chain unit and commercial evidence does not spend");
    Check(static_cast<bool>(f.ledger->GetRecord(f.Rid(terms)))&&static_cast<bool>(f.ledger->GetRecord(f.Rid(statement))),"commercial records are retained");
}
void EpochRollsUnstartedInterruption(){
    Fixture f;f.Admitted();
    auto fault=f.E(Kind::Fault,{{"attempt_id",Hex(f.attempt)},{"fault_code","ADMISSION_FAILED"},{"job_id",Hex(f.job)},{"last_receipt_id",Hex(Id{})},{"lease_id",Hex(f.lid)}},f.signing,f.bid);
    f.Apply(fault);const auto before=*f.ledger->GetLease(f.lid);
    Check(before.state==LeaseState::Interrupted&&before.active_ms==0&&before.charged_atoms==0&&f.ledger->Health().draining_slots==1,"interrupted unstarted hold stays occupied");
    Fixture running;running.Running();auto billed=running.SignControl(NoteKind::Epoch,running.owner,running.pid,Id{},running.Named("other-attempt"));
    Refuses(ErrorCode::InvalidState,[&]{running.ApplyControl(billed);});
    auto epoch=f.SignControl(NoteKind::Epoch,f.owner,f.pid,before.last_receipt_id,f.Named("next-attempt"));
    f.ApplyControl(epoch);Check(f.ApplyControl(epoch).duplicate,"epoch retry is idempotent");
    const auto after=*f.ledger->GetLease(f.lid);
    Check(after.state==LeaseState::Acknowledged&&after.attempt_id==f.Named("next-attempt")&&after.active_ms==0&&after.charged_atoms==0&&IsZero(after.job_id)&&f.ledger->Health().held_slots==1&&f.ledger->Health().draining_slots==0,"new attempt keeps the same unpaid hold");
    f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);
    const auto restored=*f.ledger->GetLease(f.lid);
    Check(restored.attempt_id==after.attempt_id&&restored.state==LeaseState::Acknowledged&&restored.charged_atoms==0,"epoch rollover survives restart without a charge");
}
void AdvisoryQuotaAndOwnerSafetyHeadroom(){
    Fixture f;f.ledger.reset();std::filesystem::remove(f.config.journal_path);
    f.config.max_records=16;f.ledger=std::make_unique<Ledger>(f.crypto,f.config);
    f.Hosting();f.offer=f.MakeOffer();f.Apply(f.offer);
    const auto account=f.Named("usd-book");
    // Unbound offer_id and wrong recipient are rejected before consuming quota.
    auto unbound=f.E(Kind::CommercialTerms,{{"native_asset","BTX"},{"native_price_atoms_per_hour","250000"},{"offer_id",Hex(f.Named("missing-offer"))},{"operator_name","desk"},{"price_per_hour","1500"},{"quote_id",Hex(Id{})},{"swapnet_operator_id",Hex(f.xid)},{"unit_account_id",Hex(account)},{"unit_code","USD"}},f.buyer,f.pid);
    Refuses(ErrorCode::NotFound,[&]{f.Apply(unbound);});
    auto wrong_rep=f.E(Kind::ReputationStatement,{{"cancelled","0"},{"completed","1"},{"faulted","0"},{"observed_through_ms","1000000"},{"service_id","3"},{"subject_identity",Hex(f.pid)}},f.buyer,f.xid);
    Refuses(ErrorCode::WrongRecipient,[&]{f.Apply(wrong_rep);});
    // Advisory sub-quota (max_records/4 = 4) caps CommercialTerms/ReputationStatement flood
    // without blocking lease lifecycle or emergency owner revocation/checkpointing.
    for(int i=0;i<4;++i){
        auto rep=f.E(Kind::ReputationStatement,{{"cancelled","0"},{"completed",std::to_string(i+1)},{"faulted","0"},{"observed_through_ms",std::to_string(1000000+i)},{"service_id","3"},{"subject_identity",Hex(f.pid)}},f.buyer,f.pid);
        f.Apply(rep);
    }
    auto overflow_rep=f.E(Kind::ReputationStatement,{{"cancelled","0"},{"completed","99"},{"faulted","0"},{"observed_through_ms","1000099"},{"service_id","3"},{"subject_identity",Hex(f.pid)}},f.buyer,f.pid);
    Refuses(ErrorCode::ResourceExhausted,[&]{f.Apply(overflow_rep);});
    // Superseded advisory records are reclaimed by Checkpoint(), unblocking fresh updates.
    auto cp=f.ledger->Checkpoint(f.now);
    Check(cp.dropped_records==3,"checkpoint drops superseded reputation statements while retaining latest");
    f.Apply(overflow_rep);
    // Owner Revoke succeeds even when non-safety record quota is saturated.
    f.quote=f.MakeQuote(f.bid);f.Apply(f.quote);f.mandate=f.MakeMandate(f.quote);f.Apply(f.mandate);
    f.reservation=f.MakeReservation(f.quote,f.mandate,f.lid,f.buyer);f.Apply(f.reservation);
    while(f.ledger->Health().records<14){
        auto extra=f.MakeOffer();
        f.Apply(extra);
    }
    auto blocked_offer=f.MakeOffer();
    Refuses(ErrorCode::ResourceExhausted,[&]{f.Apply(blocked_offer);});
    auto revoke=f.E(Kind::Revoke,{{"mandate_id",Hex(f.Rid(f.mandate))},{"revocation_epoch","2"}},f.owner,f.pid);
    f.Apply(revoke);
    Check(f.ledger->OwnerEpoch()==2,"owner revoke succeeds using reserved safety headroom");
}
void BackdatedUsageCannotBypassMandateExpiry(){
    Fixture f;f.Running();
    const auto lease=*f.ledger->GetLease(f.lid);
    // Advance wall clock past mandate expiry, then submit a Usage receipt with
    // backdated created_ms == mandate_expires_ms (valid envelope expires_ms > now).
    f.now=lease.mandate_expires_ms+1000;
    Envelope e;e.kind=Kind::Usage;e.role=Role::Provider;e.genesis=f.config.genesis;
    e.sender=f.pid;e.recipient=f.bid;e.sequence=++f.seq[f.pid];
    e.created_ms=lease.mandate_expires_ms;e.expires_ms=f.now+60000;
    e.nonce=f.Named("backdated-usage");
    e.fields={{"attempt_id",Hex(f.attempt)},{"cumulative_active_ms","60000"},{"cumulative_charge_atoms",std::to_string(CumulativeCharge(lease.price_atoms_per_hour,60000))},{"evidence_digest",Hex(f.Named("ev-backdated"))},{"job_id",Hex(f.job)},{"lease_id",Hex(f.lid)},{"meter_epoch",Hex(lease.meter_epoch)},{"prev_receipt_id",Hex(Id{})},{"profile_id",lease.profile},{"quote_id",Hex(lease.quote_id)},{"receipt_sequence","1"},{"window_end_ns","60000000000"},{"window_start_ns","0"}};
    f.crypto->Sign(e,f.signing);
    Refuses(ErrorCode::SpendNotAuthorized,[&]{f.Apply(e);});
    Check(f.ledger->GetLease(f.lid)->charged_atoms==0,"backdated usage after mandate expiry cannot bill");
}
void ResumeReapEpochAndNoteQuotaInvariants(){
    // 1. Only the party that paused a lease may resume it.
    {
        Fixture f;f.Running();f.Meter(1000);const auto receipt=f.ledger->GetLease(f.lid)->last_receipt_id;
        auto pause=f.SignControl(NoteKind::Pause,f.signing,f.bid,receipt);
        const auto pause_id=f.ApplyControl(pause).record_id;
        f.now+=1000;
        auto buyer_resume=f.SignControl(NoteKind::Resume,f.buyer,f.pid,receipt,pause_id);
        Refuses(ErrorCode::WrongRole,[&]{f.ApplyControl(buyer_resume);});
        auto provider_resume=f.SignControl(NoteKind::Resume,f.signing,f.bid,receipt,pause_id);
        f.ApplyControl(provider_resume);
        Check(f.ledger->GetLease(f.lid)->state==LeaseState::Running,"original pause sender resumes lease");
    }
    // 2. Kind::Fault cannot overwrite StopAttested state.
    {
        Fixture f;f.Running();f.Meter(1000);const auto stop=f.Stop();f.Apply(stop);
        Check(f.ledger->GetLease(f.lid)->state==LeaseState::StopAttested,"stop attested before fault check");
        auto fault=f.E(Kind::Fault,{{"attempt_id",Hex(f.attempt)},{"fault_code","LATE_FAULT"},{"job_id",Hex(f.job)},{"last_receipt_id",Hex(f.Rid(f.usage))},{"lease_id",Hex(f.lid)}},f.signing,f.bid);
        Refuses(ErrorCode::InvalidState,[&]{f.Apply(fault);});
        Check(f.ledger->GetLease(f.lid)->state==LeaseState::StopAttested,"stop-attested lease remains stop-attested");
    }
    // 3. ObserveNoExecution is refused once Ready has been recorded (even after Fault -> Interrupted).
    {
        Fixture f;f.Ready();
        auto fault=f.E(Kind::Fault,{{"attempt_id",Hex(f.attempt)},{"fault_code","READY_FAILED"},{"job_id",Hex(f.job)},{"last_receipt_id",Hex(Id{})},{"lease_id",Hex(f.lid)}},f.signing,f.bid);
        f.Apply(fault);
        Refuses(ErrorCode::InvalidState,[&]{f.ledger->ObserveNoExecution(f.lid,f.attempt,f.job);});
    }
    // 4. Epoch rollover rejects recovery_required and post-Ready leases, and keeps prior job_id retired.
    {
        Fixture f;f.Admitted();
        auto fault=f.E(Kind::Fault,{{"attempt_id",Hex(f.attempt)},{"fault_code","ADMISSION_FAILED"},{"job_id",Hex(f.job)},{"last_receipt_id",Hex(Id{})},{"lease_id",Hex(f.lid)}},f.signing,f.bid);
        f.Apply(fault);
        f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);
        auto blocked_epoch=f.SignControl(NoteKind::Epoch,f.owner,f.pid,Id{},f.Named("next-attempt-rec"));
        Refuses(ErrorCode::RecoveryRequired,[&]{f.ApplyControl(blocked_epoch);});

        Fixture ready_f;ready_f.Ready();
        auto ready_fault=ready_f.E(Kind::Fault,{{"attempt_id",Hex(ready_f.attempt)},{"fault_code","READY_FAULT"},{"job_id",Hex(ready_f.job)},{"last_receipt_id",Hex(Id{})},{"lease_id",Hex(ready_f.lid)}},ready_f.signing,ready_f.bid);
        ready_f.Apply(ready_fault);
        auto ready_epoch=ready_f.SignControl(NoteKind::Epoch,ready_f.owner,ready_f.pid,Id{},ready_f.Named("next-attempt-ready"));
        Refuses(ErrorCode::InvalidState,[&]{ready_f.ApplyControl(ready_epoch);});

        Fixture clean_f;clean_f.Admitted();
        auto cfault=clean_f.E(Kind::Fault,{{"attempt_id",Hex(clean_f.attempt)},{"fault_code","ADMISSION_FAILED"},{"job_id",Hex(clean_f.job)},{"last_receipt_id",Hex(Id{})},{"lease_id",Hex(clean_f.lid)}},clean_f.signing,clean_f.bid);
        clean_f.Apply(cfault);
        const auto next_attempt=clean_f.Named("next-attempt-clean");
        auto cep=clean_f.SignControl(NoteKind::Epoch,clean_f.owner,clean_f.pid,Id{},next_attempt);
        clean_f.ApplyControl(cep);
        const auto p=clean_f.ledger->GetPolicy();
        auto reused_job=clean_f.E(Kind::Job,{{"artifact_digest",Hex(clean_f.artifact)},{"attempt_id",Hex(next_attempt)},{"data_class","PUBLIC"},{"input_digest",Hex(clean_f.input)},{"job_id",Hex(clean_f.job)},{"lease_id",Hex(clean_f.lid)},{"max_output_bytes","4096"},{"policy_digest",Hex(p.digest)},{"quote_id",Hex(clean_f.Rid(clean_f.quote))},{"runtime_profile",p.runtime},{"workload_seed","42"},{"workload_dimension","16"},{"workload_iterations","1000"}},clean_f.buyer,clean_f.pid);
        Refuses(ErrorCode::Conflict,[&]{clean_f.Apply(reused_job);});
    }
    // 5. Control notes obey max_records quota while reserving headroom for provider pause.
    {
        Fixture f;f.ledger.reset();std::filesystem::remove(f.config.journal_path);
        f.config.max_records=16;f.ledger=std::make_unique<Ledger>(f.crypto,f.config);
        f.Running();f.Meter(1000);const auto receipt=f.ledger->GetLease(f.lid)->last_receipt_id;
        // max_records=16 -> safety_reserve=2 -> non-safety note limit=14 (7 pause/resume pairs).
        for(int i=0;i<7;++i){
            auto pause=f.SignControl(NoteKind::Pause,f.buyer,f.pid,receipt);
            const auto pause_id=f.ApplyControl(pause).record_id;
            f.now+=1000;
            auto resume=f.SignControl(NoteKind::Resume,f.buyer,f.pid,receipt,pause_id);
            f.ApplyControl(resume);
        }
        auto overflow_pause=f.SignControl(NoteKind::Pause,f.buyer,f.pid,receipt);
        Refuses(ErrorCode::ResourceExhausted,[&]{f.ApplyControl(overflow_pause);});
        auto provider_pause=f.SignControl(NoteKind::Pause,f.signing,f.bid,receipt);
        f.ApplyControl(provider_pause);
        Check(f.ledger->GetLease(f.lid)->state==LeaseState::Paused,"provider pause uses reserved safety headroom");
    }
}
void OlderFaultAfterStopStillReplays(){
    // Before the ledger refused it, a restart between the signed stop and the
    // physical stop observation could record a fault for a stopped lease.
    Fixture f;f.Running();f.Meter(1000);f.Apply(f.Stop());
    const auto fault=f.E(Kind::Fault,{{"attempt_id",Hex(f.attempt)},{"fault_code","ACTIVE_LIMIT_REACHED"},{"job_id",Hex(f.job)},{"last_receipt_id",Hex(f.Rid(f.usage))},{"lease_id",Hex(f.lid)}},f.signing,f.bid);
    Refuses(ErrorCode::InvalidState,[&]{f.Apply(fault);});
    f.ledger.reset();f.AppendRecord(fault);f.ledger=std::make_unique<Ledger>(f.crypto,f.config);
    Check(f.ledger->GetLease(f.lid)->state==LeaseState::Interrupted&&f.ledger->Health().recovery_required,"journal with a fault after the stop still opens");
    const auto stop=f.Stop();f.Apply(stop);f.ledger->ObservePhysicalStop(f.lid,f.attempt,f.Rid(stop));
    f.ledger.reset();f.ledger=std::make_unique<Ledger>(f.crypto,f.config);
    Check(f.ledger->GetLease(f.lid)->state==LeaseState::Closed&&!f.ledger->Health().recovery_required,"recovered lease closes and stays closed");
}
} // namespace
int main(){
    const std::vector<std::pair<const char*,std::function<void()>>> tests{
#ifndef _WIN32
        {"cut_write_leaves_the_lease_alone",CutWriteLeavesTheLeaseAlone},
#endif
        {"canonical_codec_and_real_cryptocore",CodecAndCrypto},{"refused_changes_keep_the_records",RefusedChangesKeepTheRecords},{"reservation_needs_journal_room",ReservationNeedsJournalRoom},{"signature_domain_and_sender_binding",SignatureContext},{"cumulative_rounding_vectors",GoldenCharge},{"default_zero_spend_owner_authority",DefaultsAndAuthority},{"immutable_quote_policy_revision",ImmutableQuoteAndPolicy},{"reservation_idempotency",ReservationIdempotency},{"concurrent_capacity_reservation",ConcurrentCapacity},{"usage_acceptance_obligation_separation",UsageChainAndAccounting},{"meter_bound_epoch_overlap",MeterBoundsAndEpoch},{"cancel_attestation_physical_observation",CancellationAndPhysicalStop},{"provider_fault_no_charge",FaultDoesNotBill},{"mandate_revocation_drain",RevocationAndDrain},{"replay_clock_expiry",ReplayAndClock},{"durable_restart_fence",PersistenceAndRecovery},{"corrupt_journal_fail_closed",CorruptJournal},{"torn_journal_exclusive_lock",TornJournalAndLock},{"journal_genesis_symlink_protection",GenesisAndPath},{"bounded_catalog_pagination",BoundedPagination},{"quota_failure_atomicity",JournalQuotaAtomicity},{"held_cancel_without_worker",HeldCancellation},{"unstarted_expiry_durable_idempotent",ExpiryDurableAndIdempotent},{"running_not_released_by_clock",RunningNeverReleasedByClock},{"quote_request_exact_response_restart",QuoteRequestBindingAndReplay},{"quote_request_budget_recipient",QuoteRequestRejectsBudgetAndRecipient},{"public_result_bytes_digest_binding",PublicResultBytesBinding},{"ready_deadline_no_false_never_created",ReadyDeadlineAndNoStartObservation},{"no_execution_observation_durable",NoExecutionObservationDurable},{"revocation_immediate_billing_cutoff",RevocationImmediateBillingCutoff},{"revoked_unstarted_tombstone_safe_release",RevokedUnstartedTombstone},{"pause_does_not_bill_the_gap",PauseDoesNotBillTheGap},{"resume_continues_the_same_hold",ResumeContinuesTheSameHold},{"checkpoint_retains_accepted_liability",CheckpointRetainsAcceptedLiability},{"payout_request_does_not_invent_a_transaction",PayoutRequestDoesNotInventTransaction},{"commercial_terms_stay_off_the_meter",CommercialTermsStayOffTheMeter},{"epoch_rolls_unstarted_interruption",EpochRollsUnstartedInterruption},{"advisory_quota_and_owner_safety_headroom",AdvisoryQuotaAndOwnerSafetyHeadroom},{"backdated_usage_cannot_bypass_mandate_expiry",BackdatedUsageCannotBypassMandateExpiry},{"resume_reap_epoch_and_note_quota_invariants",ResumeReapEpochAndNoteQuotaInvariants},{"older_fault_after_stop_still_replays",OlderFaultAfterStopStillReplays}};
    unsigned failed=0;for(const auto& [name,fn]:tests){try{fn();std::cout<<"PASS "<<name<<'\n';}catch(const std::exception& e){++failed;std::cout<<"FAIL "<<name<<": "<<e.what()<<'\n';}}
    std::cout<<"{\"suite\":\"computenet_core_native\",\"cryptocore_mode\":\"public_test\",\"tests\":"<<tests.size()<<",\"passed\":"<<tests.size()-failed<<",\"failed\":"<<failed<<",\"synthetic_meter_vectors\":true,\"physical_worker_qualified_by_this_suite\":false}\n";return failed?1:0;
}
