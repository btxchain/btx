#include <shared_p2p/core.h>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#ifndef _WIN32
#include <unistd.h>
#endif

int main() {
#ifndef _WIN32
    using namespace btx::p2p;
    char name[] = "/tmp/btx-cat-XXXXXX";
    char* made = ::mkdtemp(name);
    assert(made);
    const std::filesystem::path dir(made);
    const std::string net(64, 'a');
    const auto stale = dir / "swapnet.catalog.new";
    {
        Core first;
        first.Start(net, dir);
        assert(first.PublishVerified(Service::SwapNet, {"offer", "one", 1, 200}, 100));
    }
    // A kill during publish leaves this file. The previous catalog must stay
    // readable, and the next publish must not latch the catalog off.
    {
        std::ofstream empty(stale, std::ios::binary);
        assert(empty);
    }
    {
        Core second;
        second.Start(net, dir);
        const auto loaded = second.Page(Service::SwapNet, "", 10, 100);
        assert(loaded.size() == 1);
        assert(loaded[0].payload == "one");
        assert(!std::filesystem::exists(stale));
        assert(second.PublishVerified(Service::SwapNet, {"offer", "two", 2, 200}, 100));
        {
            std::ofstream again(stale, std::ios::binary);
            again << "partial";
            assert(again);
        }
        assert(second.PublishVerified(Service::SwapNet, {"offer", "three", 3, 200}, 100));
        assert(!std::filesystem::exists(stale));
        const auto live = second.Page(Service::SwapNet, "", 10, 100);
        assert(live.size() == 1);
        assert(live[0].payload == "three");
    }
    {
        Core third;
        third.Start(net, dir);
        const auto persisted = third.Page(Service::SwapNet, "", 10, 100);
        assert(persisted.size() == 1);
        assert(persisted[0].payload == "three");
        assert(persisted[0].sequence == 3);
    }
    std::filesystem::remove_all(dir);
    std::cout << "stale swapnet catalog temporary does not disable publishing\n";
    return 0;
#else
    std::cerr << "NOT_RUN: catalog replace is the Unix O_EXCL path\n";
    return 77;
#endif
}
