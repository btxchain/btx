// Isolated scheduler policy. It does not open a socket.
// g++ -std=c++20 -I src -o /tmp/directory_candidates_test contrib/swapnet/tests/directory_candidates_test.cpp
#include <swapnet/directory_candidates.h>

#include <iostream>
#include <string>

int main()
{
    swapnet::DirectoryCandidates queue;
    int admitted = 0;
    for (int i = 0; i < 16; ++i) {
        if (queue.Admit("198.51.100." + std::to_string(i) + ":8333", "dest-a", "source-a", 0)) ++admitted;
    }
    if (admitted != 16) return 1;
    if (queue.Admit("198.51.100.20:8333", "dest-a", "source-a", 0)) return 2;
    if (queue.Pending() != 16) return 3;
    if (!queue.Admit("198.51.100.20:8333", "dest-b", "source-b", 0)) return 18;
    if (queue.Admit("198.51.100.20:8333", "dest-a", "source-b", 0)) return 19;
    if (queue.Admit("198.51.100.20:8333", "dest-b", "source-a", 0)) return 20;
    if (!queue.Admit("198.51.100.20:8333", "dest-b", "source-b", 0)) return 21;
    if (!queue.Admit("198.51.100.20:8333", "dest-c", "source-c", 0)) return 22;
    if (!queue.Admit("198.51.100.21:8333", "dest-b", "source-b", 0)) return 23;
    queue.ProbeFinished("198.51.100.20:8333", true, 0);
    queue.ProbeFinished("198.51.100.21:8333", true, 0);
    std::string first;
    if (!queue.ReserveProbe(0, first)) return 4;
    std::string second;
    if (queue.ReserveProbe(0, second)) return 5;
    queue.ProbeFinished(first, false, 0);
    swapnet::DirectoryCandidates one;
    if (!one.Admit("198.51.100.50:8333", "dest-z", "source-z", 0)) return 6;
    std::string only;
    if (!one.ReserveProbe(0, only)) return 7;
    one.ProbeFinished(only, false, 0);
    if (one.ReserveProbe(1, only)) return 8;
    if (!one.ReserveProbe(600, only)) return 9;
    one.ProbeFinished(only, false, 600);
    if (one.ReserveProbe(1799, only)) return 14;
    if (!one.ReserveProbe(1800, only)) return 15;
    one.ProbeFinished(only, true, 1800);
    if (one.Pending() != 0) return 10;
    int probed = 1;
    for (int n = 0; n < 3; ++n) {
        std::string endpoint;
        if (!queue.ReserveProbe(1, endpoint)) return 11;
        queue.ProbeFinished(endpoint, false, 1);
        ++probed;
    }
    std::string blocked;
    if (queue.ReserveProbe(1, blocked)) return 12;
    if (probed != 4) return 13;
    swapnet::DirectoryCandidates full;
    int stored = 0;
    for (int group = 0; group < 16; ++group) {
        for (int i = 0; i < 16; ++i) {
            const std::string endpoint = std::to_string(group) + "." + std::to_string(i) + ".0.1:8333";
            if (full.Admit(endpoint, "d" + std::to_string(group), "s" + std::to_string(group), 0)) ++stored;
        }
    }
    if (stored != 256) return 16;
    if (full.Admit("203.0.113.9:8333", "d-extra", "s-extra", 0)) return 17;
    std::cout << "PASS\n";
    return 0;
}
