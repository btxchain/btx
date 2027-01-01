// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MODELNET_PARENT_WATCH_H
#define BITCOIN_MODELNET_PARENT_WATCH_H

#ifndef WIN32
#include <cstdlib>
#include <string>
#include <unistd.h>

namespace modelnet {

/** What btxd sets for the btx-modeld that it starts: its own pid. */
inline std::string HelperParentPidEnv()
{
    return "BTX_HELPER_PARENT_PID=" + std::to_string(::getpid());
}

/** True when the btxd that started this helper is gone. An orphan belongs to
 *  pid 1, but so does the helper of a live btxd that is pid 1 itself, as in a
 *  container without an init. That btxd says so. */
inline bool HelperParentGone()
{
    const char* pid = std::getenv("BTX_HELPER_PARENT_PID");
    const bool parent_is_init = pid && std::string{pid} == "1";
    return ::getppid() == 1 && !parent_is_init;
}

} // namespace modelnet
#endif // WIN32

#endif // BITCOIN_MODELNET_PARENT_WATCH_H
