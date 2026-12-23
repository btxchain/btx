// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/capability_sdk.h>
#include <util/translation.h>

#include <csignal>
#include <iostream>
#include <string>
#include <vector>

const TranslateFn G_TRANSLATION_FUN{nullptr};

int main(int argc, char* argv[])
{
#ifndef WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif
    std::vector<std::string> args;
    args.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i) args.emplace_back(argv[i]);
    std::string out, err;
    int rc = 1;
    try {
        rc = modelnet::RunCapabilityCli(args, out, err);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    if (!out.empty()) std::cout << out;
    if (!err.empty()) std::cerr << err;
    return rc;
}
