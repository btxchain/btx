// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#ifndef BTX_SHARED_P2P_CORE_H
#define BTX_SHARED_P2P_CORE_H
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace btx::p2p {
enum class Service : unsigned char { SwapNet=1, ModelNet=2, ComputeNet=3 };
inline bool KnownService(Service s) {
    return s==Service::SwapNet || s==Service::ModelNet || s==Service::ComputeNet;
}
inline const char* Name(Service s) {
    switch(s) {
    case Service::SwapNet: return "swapnet";
    case Service::ModelNet: return "modelnet";
    case Service::ComputeNet: return "computenet";
    }
    return "unknown";
}
inline std::int64_t NowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
struct Metrics {
    std::uint64_t admitted{0}, rejected{0}, ingress_bytes{0}, egress_bytes{0};
    std::size_t sessions{0}, records{0};
};
struct Record { std::string key, payload; std::uint64_t sequence; std::int64_t expires; };
struct Session {
    Service service; std::string identity, netgroup, assurance;
    std::int64_t touched_ms; std::uint64_t ingress{0},egress{0};
};
struct Bucket {
    std::uint64_t tokens{0}, capacity{0}, rate{0}; std::int64_t updated{0};
    void Refill(std::int64_t now) {
        if(now>updated) {
            const auto elapsed=static_cast<std::uint64_t>(std::min<std::int64_t>(now-updated,60000));
            tokens=std::min(capacity,tokens+elapsed*rate/1000);updated=now;
        }
    }
    bool Charge(std::uint64_t bytes,std::int64_t now) {
        Refill(now);
        if(bytes>tokens)return false;tokens-=bytes;return true;
    }
};

/** One instance in btxd. A supervised ModelNet helper uses the typed broker;
 * it does not create a second authoritative singleton. No wallet/RPC callbacks
 * exist in this class. Signed-record verification belongs to service adapters.
 */
class Core {
    mutable std::mutex mutex_;
    // Serializes catalog writes after mutex_ is released so a later snapshot
    // cannot be overwritten by an earlier save, and a failed save cannot be
    // reported as success by a concurrent publish.
    std::mutex save_mutex_;
    std::string network_;
    std::filesystem::path directory_;
    std::map<std::string,Session> sessions_;
    std::map<Service,Metrics> metrics_;
    std::map<Service,Bucket> buckets_;
    std::map<Service,std::map<std::string,Record>> records_;
    std::uint64_t next_{0};
    bool running_{false};
    bool storage_failed_{false};
    // Compute failures fence only this optional service. Existing service files,
    // byte budgets and startup semantics retain their original encodings.
    bool compute_enabled_{false};
    bool compute_storage_failed_{false};
    std::map<std::string,Bucket> compute_peer_buckets_;
    struct Route {std::string hop;std::int64_t expires;};
    std::map<Service,std::map<std::string,std::vector<Route>>> routes_;
    static void Put32(std::ostream& s,std::uint32_t n) {
        for(int i=3;i>=0;--i)s.put(static_cast<char>((n>>(i*8))&255));
    }
    static std::uint32_t Get32(std::istream& s) {
        std::uint32_t n=0;for(int i=0;i<4;++i){int c=s.get();if(c<0)throw std::runtime_error("truncated cache");n=(n<<8)|static_cast<unsigned>(c);}return n;
    }
    static void PutString(std::ostream& s,const std::string& v) {Put32(s,static_cast<std::uint32_t>(v.size()));s.write(v.data(),v.size());}
    static std::string GetString(std::istream& s,std::size_t max) {
        auto n=Get32(s);if(n>max)throw std::runtime_error("cache field limit");std::string r(n,'\0');s.read(r.data(),n);if(!s)throw std::runtime_error("truncated cache");return r;
    }
    // A crash between create and rename leaves <service>.catalog.new. O_EXCL
    // would then fail on every later publish, and that failure latches the
    // catalog off. Drop only a regular leftover. A symlink stays an error.
    // The committed catalog is replaced only by the rename below.
    bool DropStaleCatalogTemp(const std::filesystem::path& temporary) {
        std::error_code ec;
        if(std::filesystem::symlink_status(temporary,ec).type()!=std::filesystem::file_type::regular)return true;
#ifndef _WIN32
        return ::unlink(temporary.c_str())==0||errno==ENOENT;
#else
        std::filesystem::remove(temporary,ec);return !ec;
#endif
    }
    // Disk write only. Caller holds save_mutex_ and must not hold mutex_.
    void SaveCatalog(Service service,const std::map<std::string,Record>& records,const std::filesystem::path& directory,const std::string& network) {
        if(directory.empty())return;
        const auto final=directory/(std::string(Name(service))+".catalog");
        const auto temporary=directory/(std::string(Name(service))+".catalog.new");
        if(std::filesystem::is_symlink(final)||std::filesystem::is_symlink(temporary))throw std::runtime_error("unsafe catalog path");
        if(!DropStaleCatalogTemp(temporary))throw std::runtime_error("catalog temporary path unavailable");
        try {
#ifndef _WIN32
            int fd=::open(temporary.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
            if(fd<0)throw std::runtime_error("catalog temporary path unavailable");::close(fd);
#endif
            std::ofstream file(temporary,std::ios::binary|std::ios::trunc);
            if(!file)throw std::runtime_error("catalog open failed");
            PutString(file,"BTX-SHARED-CATALOG-1");PutString(file,network);Put32(file,static_cast<unsigned>(service));Put32(file,records.size());
            for(const auto& [key,r]:records) {PutString(file,key);PutString(file,std::to_string(r.sequence));PutString(file,std::to_string(r.expires));PutString(file,r.payload);}
            file.flush();if(!file)throw std::runtime_error("catalog write failed");file.close();
#ifndef _WIN32
            fd=::open(temporary.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)throw std::runtime_error("catalog fsync open failed");
            int rc=::fsync(fd);::close(fd);if(rc)throw std::runtime_error("catalog fsync failed");
#endif
            std::filesystem::rename(temporary,final);
#ifndef _WIN32
            fd=::open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
            if(fd<0)throw std::runtime_error("catalog directory unavailable");int rc2=::fsync(fd);::close(fd);if(rc2)throw std::runtime_error("directory fsync failed");
#endif
        } catch(...) {std::error_code ec;std::filesystem::remove(temporary,ec);throw;}
    }
    void LoadLocked(Service service) {
        const auto path=directory_/(std::string(Name(service))+".catalog");
        // Best effort. SaveCatalog repeats the same removal and is what
        // unlatches publishing. A leftover here must not hide the last
        // committed catalog.
        (void)DropStaleCatalogTemp(directory_/(std::string(Name(service))+".catalog.new"));
        if(!std::filesystem::exists(path))return;
        if(std::filesystem::is_symlink(path)||std::filesystem::file_size(path)>64*1024*1024)throw std::runtime_error("unsafe catalog file");
        std::ifstream file(path,std::ios::binary);
        if(GetString(file,32)!="BTX-SHARED-CATALOG-1"||GetString(file,64)!=network_||Get32(file)!=static_cast<unsigned>(service))throw std::runtime_error("catalog network or version mismatch");
        auto n=Get32(file);if(n>2048)throw std::runtime_error("catalog count limit");
        std::map<std::string,Record> loaded;
        while(n--) {
            auto key=GetString(file,512),seq=GetString(file,20),exp=GetString(file,20),payload=GetString(file,service==Service::ComputeNet?32768:24576);
            if(seq.empty()||exp.empty()||seq.find_first_not_of("0123456789")!=std::string::npos||exp.find_first_not_of("0123456789")!=std::string::npos)throw std::runtime_error("invalid catalog integer");
            Record r{key,payload,std::stoull(seq),std::stoll(exp)};
            if(!loaded.emplace(key,std::move(r)).second)throw std::runtime_error("duplicate catalog key");
        }
        if(file.peek()!=EOF)throw std::runtime_error("trailing catalog bytes");
        records_[service]=std::move(loaded);
    }
public:
    void Start(const std::string& network,const std::filesystem::path& directory={}) {
        std::lock_guard<std::mutex> l(mutex_);
        if(network.size()!=64||network.find_first_not_of("0123456789abcdef")!=std::string::npos)throw std::invalid_argument("exact chain genesis required");
        if(running_) {if(network_!=network)throw std::runtime_error("shared core already bound to another network");return;}
        network_=network;directory_=directory;
        if(!directory_.empty()) {
            if(std::filesystem::is_symlink(directory_))throw std::runtime_error("unsafe shared core directory");
            std::filesystem::create_directories(directory_);
#ifndef _WIN32
            struct stat st{};if(::lstat(directory_.c_str(),&st)||!S_ISDIR(st.st_mode)||st.st_uid!=::getuid())throw std::runtime_error("shared directory owner mismatch");
            if(::chmod(directory_.c_str(),0700))throw std::runtime_error("shared directory permission failure");
#endif
            LoadLocked(Service::SwapNet);LoadLocked(Service::ModelNet);
        }
        const auto now=NowMs();
        buckets_[Service::SwapNet]={1024*1024,1024*1024,512*1024,now};
        buckets_[Service::ModelNet]={32*1024*1024,32*1024*1024,16*1024*1024,now};
        running_=true;
    }
    bool EnableComputeNet() {
        std::lock_guard<std::mutex> l(mutex_);
        if(!running_ || compute_storage_failed_)return false;
        if(compute_enabled_)return true;
        try {if(!directory_.empty())LoadLocked(Service::ComputeNet);}
        catch(...) {compute_storage_failed_=true;return false;}
        const auto now=NowMs();
        buckets_[Service::ComputeNet]={512*1024,512*1024,128*1024,now};
        compute_enabled_=true;return true;
    }
    void DisableComputeNet() {
        std::lock_guard<std::mutex> l(mutex_);compute_enabled_=false;
        for(auto i=sessions_.begin();i!=sessions_.end();) {
            if(i->second.service==Service::ComputeNet)i=sessions_.erase(i);else ++i;
        }
        compute_peer_buckets_.clear();
    }
    bool ComputeNetAvailable()const {std::lock_guard<std::mutex> l(mutex_);return running_&&compute_enabled_&&!compute_storage_failed_;}
    bool Running()const {std::lock_guard<std::mutex> l(mutex_);return running_;}
    std::string Network()const {std::lock_guard<std::mutex> l(mutex_);return network_;}
    std::string Admit(Service service,const std::string& identity,const std::string& netgroup,const std::string& assurance,std::int64_t now=NowMs()) {
        std::lock_guard<std::mutex> l(mutex_);
        auto& m=metrics_[service];
        // ComputeNet sessions are bound to a live native connection and its
        // fresh challenge proof. PeerClosed/Stop removes them. Expiring only
        // the shared-core half would leave a connected transport with a stale
        // session ID that could never receive the proof needed to reconnect.
        for(auto i=sessions_.begin();i!=sessions_.end();) {if(i->second.service==Service::ModelNet && now-i->second.touched_ms>180000){i=sessions_.erase(i);}else ++i;}
        std::size_t count=0,group_count=0;
        for(const auto& [id,s]:sessions_)if(s.service==service){++count;if(s.netgroup==netgroup)++group_count;}
        if(!running_||!KnownService(service)||(service==Service::ComputeNet&&(!compute_enabled_||compute_storage_failed_))||identity.empty()||identity.size()>256||netgroup.size()>256||count>=128||group_count>=32||
           (service==Service::ModelNet&&assurance!="PQ1/TLS1.3/MLKEM768/MLDSA44")||
           (service==Service::SwapNet&&assurance!="BTX_VERSION_HANDSHAKE")||
           (service==Service::ComputeNet&&assurance!="CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024")) {++m.rejected;return {};}
        std::string id=std::string(Name(service))+":"+std::to_string(++next_);
        sessions_.emplace(id,Session{service,identity,netgroup,assurance,now});
        if(service==Service::ComputeNet)compute_peer_buckets_[id]={65536,65536,16384,now};
        ++m.admitted;return id;
    }
    bool Charge(Service service,const std::string& id,std::uint64_t bytes,bool outbound,std::int64_t now=NowMs()) {
        std::lock_guard<std::mutex> l(mutex_);auto& m=metrics_[service];auto i=sessions_.find(id);
        if(!running_||!KnownService(service)||i==sessions_.end()||i->second.service!=service||bytes>32*1024*1024||
           (service==Service::ComputeNet&&(!compute_enabled_||compute_storage_failed_||bytes>65536||!compute_peer_buckets_[id].Charge(bytes,now)))||!buckets_[service].Charge(bytes,now)) {++m.rejected;return false;}
        i->second.touched_ms=std::max(i->second.touched_ms,now);
        if(outbound){m.egress_bytes+=bytes;i->second.egress+=bytes;}else{m.ingress_bytes+=bytes;i->second.ingress+=bytes;}
        return true;
    }
    void SetComputePeerLeaseCount(const std::string& id,std::size_t active_leases,std::int64_t now=NowMs()) {
        std::lock_guard<std::mutex> l(mutex_);
        auto i=sessions_.find(id);
        if(!running_||!compute_enabled_||compute_storage_failed_||i==sessions_.end()||i->second.service!=Service::ComputeNet)return;
        auto b=compute_peer_buckets_.find(id);
        if(b==compute_peer_buckets_.end())return;
        b->second.Refill(now);
        const std::uint64_t scale=std::clamp<std::size_t>(active_leases,1,4);
        b->second.rate=16384ULL*scale;
    }
    void Close(Service service,const std::string& id) {
        std::lock_guard<std::mutex> l(mutex_);auto i=sessions_.find(id);if(i!=sessions_.end()&&i->second.service==service){compute_peer_buckets_.erase(id);sessions_.erase(i);}
    }
    bool PublishVerified(Service service,Record record,std::int64_t now_epoch) {
        bool persist=false;
        {
            std::lock_guard<std::mutex> l(mutex_);
            if(!running_||!KnownService(service)||(service==Service::ComputeNet?(!compute_enabled_||compute_storage_failed_):storage_failed_)||record.key.empty()||record.key.size()>512||record.payload.size()>(service==Service::ComputeNet?32768:24576)||record.sequence==0||record.expires<=now_epoch||record.expires>now_epoch+86400)return false;
            auto next=records_[service];
            for(auto i=next.begin();i!=next.end();) {if(service!=Service::ComputeNet&&i->second.expires<=now_epoch)i=next.erase(i);else ++i;}
            auto old=next.find(record.key);
            if(old!=next.end()) {
                if(record.sequence<old->second.sequence)return false;
                if(record.sequence==old->second.sequence)return record.payload==old->second.payload;
            } else if(next.size()>=2048) {
                if(service!=Service::ComputeNet)return false;
                auto oldest=next.end();
                for(auto i=next.begin();i!=next.end();++i) {
                    if(i->second.expires<=now_epoch&&(oldest==next.end()||i->second.expires<oldest->second.expires))oldest=i;
                }
                if(oldest==next.end())return false;
                next.erase(oldest);
            }
            next[record.key]=std::move(record);
            records_[service]=std::move(next);
            persist=!directory_.empty();
        }
        if(!persist)return true;
        // Drop mutex_ before rewrite/fsync so Charge/Receive are not stalled.
        // save_mutex_ keeps writers ordered; each writer snapshots the latest
        // in-memory catalog so a concurrent later sequence is not lost.
        std::lock_guard<std::mutex> save_lock(save_mutex_);
        std::map<std::string,Record> snapshot;
        std::filesystem::path directory;
        std::string network;
        {
            std::lock_guard<std::mutex> l(mutex_);
            if(!running_||(service==Service::ComputeNet?(!compute_enabled_||compute_storage_failed_):storage_failed_))return false;
            snapshot=records_[service];
            directory=directory_;
            network=network_;
        }
        try {SaveCatalog(service,snapshot,directory,network);}
        catch(...) {
            std::lock_guard<std::mutex> l(mutex_);
            if(service==Service::ComputeNet)compute_storage_failed_=true;else storage_failed_=true;
            throw;
        }
        std::lock_guard<std::mutex> l(mutex_);
        if(service==Service::ComputeNet?compute_storage_failed_:storage_failed_)return false;
        return true;
    }
    std::vector<Record> Page(Service service,const std::string& after,std::size_t limit,std::int64_t now_epoch)const {
        std::lock_guard<std::mutex> l(mutex_);std::vector<Record> out;if(!KnownService(service)||limit>64||(service==Service::ComputeNet&&!compute_enabled_))return out;
        auto m=records_.find(service);if(m==records_.end())return out;
        for(auto i=m->second.upper_bound(after);i!=m->second.end()&&out.size()<limit;++i)if(i->second.expires>now_epoch)out.push_back(i->second);return out;
    }
    bool LearnRoute(Service service,const std::string& identity,const std::string& hop,std::int64_t expires,std::int64_t now_epoch) {
        std::lock_guard<std::mutex> l(mutex_);
        if(!running_||!KnownService(service)||(service==Service::ComputeNet&&!compute_enabled_)||identity.empty()||identity.size()>512||hop.empty()||hop.size()>300||expires<=now_epoch||expires>now_epoch+3600)return false;
        auto& table=routes_[service];
        if(!table.count(identity)&&table.size()>=8192) {
            for(auto i=table.begin();i!=table.end();) {
                auto& entry_hops=i->second;
                entry_hops.erase(std::remove_if(entry_hops.begin(),entry_hops.end(),[&](const Route& r){return r.expires<=now_epoch;}),entry_hops.end());
                if(entry_hops.empty())i=table.erase(i);else ++i;
            }
            if(table.size()>=8192)return false;
        }
        auto& hops=table[identity];hops.erase(std::remove_if(hops.begin(),hops.end(),[&](const Route& r){return r.expires<=now_epoch;}),hops.end());
        for(auto& r:hops)if(r.hop==hop){r.expires=std::max(r.expires,expires);return true;}
        if(hops.size()>=4)return false;hops.push_back({hop,expires});return true;
    }
    std::vector<std::string> Routes(Service service,const std::string& identity,std::int64_t now_epoch)const {
        std::lock_guard<std::mutex> l(mutex_);std::vector<std::string> result;
        auto module=routes_.find(service);if(module==routes_.end())return result;
        auto item=module->second.find(identity);if(item==module->second.end())return result;
        for(const auto& route:item->second)if(route.expires>now_epoch)result.push_back(route.hop);
        return result;
    }
    Metrics Status(Service service)const {
        std::lock_guard<std::mutex> l(mutex_);Metrics m{};auto i=metrics_.find(service);if(i!=metrics_.end())m=i->second;
        for(const auto& [id,s]:sessions_)if(s.service==service)++m.sessions;
        auto r=records_.find(service);if(r!=records_.end())m.records=r->second.size();return m;
    }
};
inline Core& AuthoritativeCore(){static Core instance;return instance;}
}
#endif
