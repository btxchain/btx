#include <shared_p2p/runtime.h>
#include <cassert>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#ifndef _WIN32
#include <sys/un.h>
#endif

int main() {
#ifndef _WIN32
    using btx::p2p::ModelControlSocket;
    using btx::p2p::SharedControlRuntimeDir;
    const std::filesystem::path short_dir("/tmp/btx-ctl");
    const std::string short_path = ModelControlSocket(short_dir);
    assert(short_path == (short_dir / "model-control.sock").string());
    assert(short_path.size() < sizeof(sockaddr_un::sun_path));

    const std::filesystem::path long_dir(std::string("/tmp/") + std::string(180, 'n') + "/shared-p2p");
    const std::string preferred = (long_dir / "model-control.sock").string();
    assert(preferred.size() >= sizeof(sockaddr_un::sun_path));
    const bool runtime = !SharedControlRuntimeDir().empty();
    bool threw = false;
    std::string mapped;
    try {
        mapped = ModelControlSocket(long_dir);
    } catch (const std::exception& e) {
        threw = true;
        const std::string msg = e.what();
        assert(msg.find("does not fit in sun_path") != std::string::npos);
        assert(msg.find(std::to_string(sizeof(sockaddr_un::sun_path) - 1)) != std::string::npos);
    }
    if (runtime) {
        const std::string probe = (SharedControlRuntimeDir() / (std::string(16, 'a') + ".sock")).string();
        if (probe.size() >= sizeof(sockaddr_un::sun_path)) {
            assert(threw);
        } else {
            assert(!threw);
            assert(mapped.size() < sizeof(sockaddr_un::sun_path));
            assert(mapped != preferred);
            assert(mapped.find(SharedControlRuntimeDir().string()) == 0);
        }
    } else {
        assert(threw);
    }
    std::cout << "shared control socket shortens to sun_path or fails clearly\n";
    return 0;
#else
    std::cerr << "NOT_RUN: sun_path relocation is not used on Windows\n";
    return 77;
#endif
}
