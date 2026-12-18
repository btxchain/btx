#include <shared_p2p/core.h>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#ifndef _WIN32
#include <unistd.h>
#endif

namespace {

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag) {
        const auto base = std::filesystem::temp_directory_path();
#ifndef _WIN32
        path = base / ("btx-shared-p2p-core-test-" + tag + "-" + std::to_string(::getpid()));
#else
        path = base / ("btx-shared-p2p-core-test-" + tag);
#endif
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

void WriteRegularFile(const std::filesystem::path& p, const std::string& data) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    assert(out.good());
    out << data;
    out.close();
    assert(out.good());
}

void TestStaleTempRecoveryAndSafety() {
    using namespace btx::p2p;
    const std::string net(64, 'b');

    // 1. Stale regular swapnet.catalog.new left by an interrupted save before restart.
    {
        TempDir td("stale-restart");
        const auto dir = td.path / "shared-p2p";
        {
            Core c1;
            c1.Start(net, dir);
            assert(c1.PublishVerified(Service::SwapNet, {"offer-1", "payload-1", 1, 500}, 100));
            assert(c1.PublishVerified(Service::ModelNet, {"model-1", "mpayload-1", 1, 500}, 100));
        }
        const auto stale = dir / "swapnet.catalog.new";
        WriteRegularFile(stale, "partial");
        assert(std::filesystem::exists(stale));

        Core c2;
        c2.Start(net, dir);
        assert(!std::filesystem::exists(stale));
        assert(c2.Page(Service::SwapNet, "", 10, 100).size() == 1);
        assert(c2.Page(Service::ModelNet, "", 10, 100).size() == 1);
        assert(c2.PublishVerified(Service::SwapNet, {"offer-2", "payload-2", 1, 500}, 100));
        assert(c2.PublishVerified(Service::ModelNet, {"model-2", "mpayload-2", 1, 500}, 100));

        // 2. Stale regular modelnet.catalog.new appearing before SaveLocked while running.
        const auto stale_model = dir / "modelnet.catalog.new";
        WriteRegularFile(stale_model, "");
        assert(c2.PublishVerified(Service::ModelNet, {"model-3", "mpayload-3", 1, 500}, 100));
        assert(!std::filesystem::exists(stale_model));

        // Reload confirms all published records survived cleanly.
        Core c3;
        c3.Start(net, dir);
        assert(c3.Page(Service::SwapNet, "", 10, 100).size() == 2);
        assert(c3.Page(Service::ModelNet, "", 10, 100).size() == 3);
    }

#ifndef _WIN32
    // 3. Control: symlink at swapnet.catalog.new must be refused and target left untouched.
    {
        TempDir td("symlink-refuse");
        const auto dir = td.path / "shared-p2p";
        const auto target = td.path / "victim.txt";
        WriteRegularFile(target, "keep-me");
        {
            Core c1;
            c1.Start(net, dir);
        }
        std::filesystem::create_symlink(target, dir / "swapnet.catalog.new");
        bool threw = false;
        try {
            Core c2;
            c2.Start(net, dir);
        } catch (const std::runtime_error& e) {
            threw = std::string(e.what()) == "unsafe catalog path";
        }
        assert(threw);
        assert(std::filesystem::is_symlink(dir / "swapnet.catalog.new"));
        std::ifstream in(target);
        std::string content;
        in >> content;
        assert(content == "keep-me");
    }

    // 4. Control: directory at swapnet.catalog.new must be refused.
    {
        TempDir td("dir-refuse");
        const auto dir = td.path / "shared-p2p";
        {
            Core c1;
            c1.Start(net, dir);
        }
        std::filesystem::create_directory(dir / "swapnet.catalog.new");
        bool threw = false;
        try {
            Core c2;
            c2.Start(net, dir);
        } catch (const std::runtime_error& e) {
            threw = std::string(e.what()) == "unsafe catalog path";
        }
        assert(threw);
        assert(std::filesystem::is_directory(dir / "swapnet.catalog.new"));
    }

    // 5. Control: hard-linked file at swapnet.catalog.new must be refused.
    {
        TempDir td("hardlink-refuse");
        const auto dir = td.path / "shared-p2p";
        const auto other = td.path / "other.txt";
        WriteRegularFile(other, "linked");
        {
            Core c1;
            c1.Start(net, dir);
        }
        std::filesystem::create_hard_link(other, dir / "swapnet.catalog.new");
        bool threw = false;
        try {
            Core c2;
            c2.Start(net, dir);
        } catch (const std::runtime_error& e) {
            threw = std::string(e.what()) == "unsafe catalog path";
        }
        assert(threw);
        assert(std::filesystem::exists(dir / "swapnet.catalog.new"));
    }
#endif
}

} // namespace

int main(){using namespace btx::p2p;Core c;c.Start(std::string(64,'a'));
 assert(c.Admit(Service::ModelNet,"key","group","CLASSICAL").empty());
 auto s=c.Admit(Service::SwapNet,"peer","group","BTX_VERSION_HANDSHAKE");assert(!s.empty());
 assert(!c.Charge(Service::ModelNet,s,1,true));assert(c.Charge(Service::SwapNet,s,100,true));
 auto m=c.Admit(Service::ModelNet,"pin","group","PQ1/TLS1.3/MLKEM768/MLDSA44");assert(!m.empty());
 assert(c.Charge(Service::ModelNet,m,4096,false));assert(c.Status(Service::ModelNet).ingress_bytes==4096);
 assert(c.PublishVerified(Service::SwapNet,{"offer","signed-payload",1,200},100));
 assert(!c.PublishVerified(Service::SwapNet,{"offer","conflict",1,200},100));
 assert(c.PublishVerified(Service::SwapNet,{"offer","revision",2,200},100));
 assert(c.Page(Service::ModelNet,"",10,100).empty());assert(c.Page(Service::SwapNet,"",10,100).size()==1);
 assert(c.Page(Service::SwapNet,"",10,201).empty());c.Close(Service::SwapNet,s);assert(!c.Charge(Service::SwapNet,s,1,true));
 TestStaleTempRecoveryAndSafety();
 std::cout<<"shared-core service isolation, replay, budgets, expiry and stale-temp recovery passed\n";
}
