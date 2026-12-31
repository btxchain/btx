// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <init.h>

#include <kernel/checks.h>

#include <addrman.h>
#include <banman.h>
#include <blockfilter.h>
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <common/args.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <cuda/cuda_context.h>
#include <cuda/matmul_accel.h>
#include <cuda/matmul_v4_lt_tensor_gemm.h>
#include <dandelion.h>
#include <consensus/consensus.h>
#include <dbwrapper.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <httprpc.h>
#include <httpserver.h>
#include <index/blockfilterindex.h>
#include <index/coinstatsindex.h>
#include <index/txindex.h>
#include <matmul/matmul_sketch_cache.h>
#include <matmul/matmul_v4_rc_stage3_producer.h>
#include <init/common.h>
#include <interfaces/chain.h>
#include <interfaces/init.h>
#include <interfaces/ipc.h>
#include <interfaces/mining.h>
#include <interfaces/node.h>
#include <kernel/caches.h>
#include <kernel/context.h>
#include <kernel/warning.h>
#include <key.h>
#include <key_io.h>
#include <logging.h>
#include <mapport.h>
#include <matmul/accelerated_solver.h>
#include <matmul/backend_capabilities.h>
#include <matmul/exact_gemm_resolve.h>
#include <matmul/matmul_v4_rc_accelerator_scheduler.h>
#include <matmul/matmul_v4_rc_gkr.h>
#include <matmul/matmul_v4_rc_cpu_confirmation.h>
#include <matmul/matmul_v4_rc_production_canary.h>
#include <net.h>
#include <net_permissions.h>
#include <net_processing.h>
#include <netbase.h>
#include <netgroup.h>
#include <node/blockmanager_args.h>
#include <node/blockstorage.h>
#include <node/caches.h>
#include <node/autoupdate.h>
#include <node/attested_utxo_snapshot.h>
#include <node/attested_utxo_snapshot_p2p.h>
#include <node/chainstate.h>
#include <node/chainstatemanager_args.h>
#include <node/context.h>
#include <node/interface_ui.h>
#include <node/kernel_notifications.h>
#include <node/mempool_args.h>
#include <node/mempool_persist.h>
#include <node/mempool_persist_args.h>
#include <node/mining_guard.h>
#include <node/matmul_trusted_attestations.h>
#include <node/discovery_relay.h>
#include <node/miner.h>
#include <node/peerman_args.h>
#include <node/protocol_version.h>
#include <node/resource_governor.h>
#include <policy/feerate.h>
#include <policy/fees.h>
#include <policy/fees_args.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <protocol.h>
#include <rpc/blockchain.h>
#include <rpc/register.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <scheduler.h>
#include <script/sigcache.h>
#include <stats/stats.h>
#include <support/cleanse.h>
#include <sync.h>
#include <torcontrol.h>
#include <txdb.h>
#include <txmempool.h>
#include <util/asmap.h>
#include <util/batchpriority.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/mempressure.h>
#include <util/moneystr.h>
#include <util/overflow.h>
#include <util/result.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/syserror.h>
#include <util/thread.h>
#include <util/threadnames.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <walletinitinterface.h>
#include <uint256.h>

#ifdef ENABLE_MODELNET
#include <modelnet/auto_storage.h>
#include <modelnet/firstrun.h>
#include <modelnet/model_nat.h>
#include <modelnet/policy.h>
#include <modelnet/profile.h>
#include <modelnet/supervisor.h>
#include <modelnet/swarm_observer.h>
#endif

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifndef WIN32
#include <cerrno>
#include <signal.h>
#include <sys/stat.h>
#endif

#include <boost/signals2/signal.hpp>
#include <commercial/book.h>
#include <swapnet/node.h>
#ifdef BTX_WITH_COMPUTENET
#include <computenet/node.h>
#endif
#include <swapnet/wallet_bridge.h>

#ifdef ENABLE_ZMQ
#include <zmq/zmqabstractnotifier.h>
#include <zmq/zmqnotificationinterface.h>
#include <zmq/zmqrpc.h>
#endif

using common::AmountErrMsg;
using common::InvalidPortErrMsg;
using common::ResolveErrMsg;

using node::ApplyArgsManOptions;
using node::BlockManager;
using node::CalculateCacheSizes;
using node::ChainstateLoadResult;
using node::ChainstateLoadStatus;
using node::DEFAULT_PERSIST_MEMPOOL;
using node::DEFAULT_PRINT_MODIFIED_FEE;
using node::DEFAULT_STOPATHEIGHT;
using node::DumpMempool;
using node::ImportBlocks;
using node::KernelNotifications;
using node::LoadChainstate;
using node::LoadMempool;
using node::MempoolPath;
using node::NodeContext;
using node::ShouldPersistMempool;
using node::VerifyLoadedChainstate;
using util::Join;
using util::ReplaceAll;
using util::ToString;

static constexpr bool DEFAULT_COREPOLICY{false};
//! Default v4.4 ENC-DR sketch-cache capacity, in sketches (~8 MiB each at the
//! production m = 1024). Non-consensus, best-effort (-mmsketchcache=<n>, 0 = off).
//! (The former segregated-proof archive/prune role, design §3.5, was deleted in
//! v4.4 ENC-DR: under ENC-DR the block carries no proof bytes to retain or prune.)
static constexpr int64_t DEFAULT_MMSKETCH_CACHE_ENTRIES{8};
static constexpr bool DEFAULT_PROXYRANDOMIZE{true};
static constexpr bool DEFAULT_REST_ENABLE{false};
static constexpr bool DEFAULT_I2P_ACCEPT_INCOMING{true};
static constexpr bool DEFAULT_STOPAFTERBLOCKIMPORT{false};

//! Check if initial sync is done with no change in block height or queued downloads every 30s
static constexpr auto SYNC_CHECK_INTERVAL{30s};

#ifdef WIN32
// Win32 LevelDB doesn't use filedescriptors, and the ones used for
// accessing block files don't count towards the fd_set size limit
// anyway.
#define MIN_LEVELDB_FDS 0
#else
#define MIN_LEVELDB_FDS 150
#endif

static constexpr int MIN_CORE_FDS = MIN_LEVELDB_FDS + NUM_FDS_MESSAGE_CAPTURE;
static const char* DEFAULT_ASMAP_FILENAME="ip_asn.map";

/**
 * The PID file facilities.
 */
static const char* BITCOIN_PID_FILENAME = "btxd.pid";
/**
 * True if this process has created a PID file.
 * Used to determine whether we should remove the PID file on shutdown.
 */
static bool g_generated_pid{false};

static fs::path GetPidFile(const ArgsManager& args)
{
    return AbsPathForConfigVal(args, args.GetPathArg("-pid", BITCOIN_PID_FILENAME));
}

/** Model store directory. A relative -modeldir is taken from the network data
 * directory, like other path options. It used to depend on the folder btxd was
 * started in, so a store that already exists there is still used. */
static fs::path ModelDirPath(const ArgsManager& args)
{
    const fs::path given{fs::PathFromString(args.GetArg("-modeldir", ""))};
    if (given.empty()) return args.GetDataDirNet() / "modelnet";
    if (given.is_absolute()) return given;
    const fs::path in_start_dir{fs::absolute(given)};
    // catalog.json appears only with the first model or peer. The identity and
    // the transport key are there from the first start of the helper, and an
    // operator profile or a bounty can exist without a catalog. Do not look for
    // governor-permit.json: this start writes it between the two calls.
    for (const char* marker : {"catalog.json", "research_identity.json", "tls/cert.pem", "operator_profile.json", "bounty-store.json"}) {
        std::error_code ec;
        if (std::filesystem::exists(in_start_dir / fs::PathFromString(marker), ec)) return in_start_dir;
    }
    return AbsPathForConfigVal(args, given);
}

[[nodiscard]] static bool CreatePidFile(const ArgsManager& args)
{
    if (args.IsArgNegated("-pid")) return true;

    std::ofstream file{GetPidFile(args)};
    if (file) {
#ifdef WIN32
        tfm::format(file, "%d\n", GetCurrentProcessId());
#else
        tfm::format(file, "%d\n", getpid());
#endif
        g_generated_pid = true;
        return true;
    } else {
        return InitError(strprintf(_("Unable to create the PID file '%s': %s"), fs::PathToString(GetPidFile(args)), SysErrorString(errno)));
    }
}

static void RemovePidFile(const ArgsManager& args)
{
    if (!g_generated_pid) return;
    const auto pid_path{GetPidFile(args)};
    if (std::error_code error; !fs::remove(pid_path, error)) {
        std::string msg{error ? error.message() : "File does not exist"};
        LogPrintf("Unable to remove PID file (%s): %s\n", fs::PathToString(pid_path), msg);
    }
}

static bool IsDangerousNoBanWhitelistRange(const NetWhitelistPermissions& subnet)
{
    if (!NetPermissions::HasFlag(subnet.m_flags, NetPermissionFlags::NoBan)) return false;

    const std::string range = subnet.m_subnet.ToString();
    const size_t slash = range.rfind('/');
    if (slash == std::string::npos) return false;

    uint8_t cidr{0};
    if (!ParseUInt8(std::string_view{range}.substr(slash + 1), &cidr)) return false;

    const bool is_ipv4 = range.find('.') != std::string::npos;
    const bool is_ipv6 = range.find(':') != std::string::npos;
    if (is_ipv4) return cidr < 24;
    if (is_ipv6) return cidr < 120;
    return false;
}

static std::optional<util::SignalInterrupt> g_shutdown;
#ifdef ENABLE_MODELNET
static std::unique_ptr<modelnet::HelperSupervisor> g_model_helper;
#endif

void InitContext(NodeContext& node)
{
    assert(!g_shutdown);
    g_shutdown.emplace();

    node.args = &gArgs;
    node.shutdown_signal = &*g_shutdown;
    node.shutdown_request = [&node] {
        assert(node.shutdown_signal);
        if (!(*node.shutdown_signal)()) return false;
        // Wake any threads that may be waiting for the tip to change.
        if (node.notifications) WITH_LOCK(node.notifications->m_tip_block_mutex, node.notifications->m_tip_block_cv.notify_all());
        return true;
    };
}

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

//
// Thread management and startup/shutdown:
//
// The network-processing threads are all part of a thread group
// created by AppInit() or the Qt main() function.
//
// A clean exit happens when the SignalInterrupt object is triggered, which
// makes the main thread's SignalInterrupt::wait() call return, and join all
// other ongoing threads in the thread group to the main thread.
// Shutdown() is then called to clean up database connections, and stop other
// threads that should only be stopped after the main network-processing
// threads have exited.
//
// Shutdown for Qt is very similar, only it uses a QTimer to detect
// ShutdownRequested() getting set, and then does the normal Qt
// shutdown thing.
//

bool ShutdownRequested(node::NodeContext& node)
{
    return bool{*Assert(node.shutdown_signal)};
}

#if HAVE_SYSTEM
static void ShutdownNotify(const ArgsManager& args)
{
    std::vector<std::thread> threads;
    for (const auto& cmd : args.GetArgs("-shutdownnotify")) {
        threads.emplace_back(runCommand, cmd);
    }
    for (auto& t : threads) {
        t.join();
    }
}
#endif

void Interrupt(NodeContext& node)
{
#if HAVE_SYSTEM
    ShutdownNotify(*node.args);
#endif
    if (node.autoupdate) node.autoupdate->Interrupt();
    // Wake any threads that may be waiting for the tip to change.
    if (node.notifications) WITH_LOCK(node.notifications->m_tip_block_mutex, node.notifications->m_tip_block_cv.notify_all());
    InterruptHTTPServer();
    InterruptHTTPRPC();
    InterruptRPC();
    InterruptREST();
    InterruptTorControl();
    InterruptMapPort();
    if (node.connman)
        node.connman->Interrupt();
    for (auto* index : node.indexes) {
        index->Interrupt();
    }
    // SIGTERM must stop mmrecover and mmverify before Shutdown() joins HTTP
    // workers. Otherwise ActivateBestChain / preciousblock sitting in an HTTP
    // thread waits forever on those workers, StopHTTPServer never returns,
    // and systemd SIGKILLs — skipping PersistShieldedState and forcing a
    // fused rebuild.
    matmul::v4::rc::GetRCCpuConfirmationQueue().Stop();
    if (node.peerman) node.peerman->StopBackgroundWorkers();
}

void Shutdown(NodeContext& node)
{
#ifdef BTX_WITH_COMPUTENET
    computenet::StopNode();
#endif
    // SWAPNET-STOP-BEFORE-WALLET
    swapnet::StopNode();

    static Mutex g_shutdown_mutex;
    TRY_LOCK(g_shutdown_mutex, lock_shutdown);
    if (!lock_shutdown) return;
    LogPrintf("%s: In progress...\n", __func__);
    Assert(node.args);

#ifdef ENABLE_MODELNET
    if (g_model_helper) {
        LogPrintf("Shutdown: stopping owned btx-modeld helper\n");
        g_model_helper->Stop();
        modelnet::SetManagedSupervisor(nullptr);
        g_model_helper.reset();
    }
    modelnet::SetModelHostServiceBitHook(nullptr);
#endif

    /// Note: Shutdown() must be able to handle cases in which initialization failed part of the way,
    /// for example if the data directory was found to be locked.
    /// Be sure that anything that writes files or flushes caches only does this if the respective
    /// module was initialized.
    util::ThreadRename("shutoff");
    if (node.mempool) node.mempool->AddTransactionsUpdated(1);

    // Stop mmrecover and mmverify before joining HTTP/RPC workers.
    // Interrupt() already did this; calling it again is idempotent. Doing it
    // here covers the path where Shutdown() runs without Interrupt()
    // (failed init / Qt). The validation scheduler is still running.
    matmul::v4::rc::GetRCCpuConfirmationQueue().Stop();
    if (node.peerman) node.peerman->StopBackgroundWorkers();

    // Durable chainstate must be recorded BEFORE StopHTTPServer joins RPC
    // workers. A stuck submitblock / ActivateBestChain drain previously made
    // that join unbounded, so the final ForceFlushStateToDisk below was never
    // reached (live 2026-08-15: 17-block reorg, force-kill, in-memory tip not
    // on disk). Do not SyncWithValidationInterfaceQueue here: that is the
    // same unbounded wait. ChainStateFlushed callbacks stay asynchronous.
    auto flush_chainstate_for_shutdown = [&](const char* reason) {
        if (!node.chainman) return;
        LOCK(cs_main);
        for (Chainstate* chainstate : node.chainman->GetAll()) {
            if (chainstate->CanFlushToDisk()) {
                chainstate->CoinsDB().DisableNewCompaction();
                chainstate->ForceFlushStateToDisk();
            }
        }
        if (node.chainman->HasShieldedState()) {
            const CBlockIndex* const tip{node.chainman->ActiveTip()};
            if (node.chainman->HasDurableShieldedSnapshotAt(tip)) {
                LogPrintf("Shutdown: shielded state already sealed at tip height=%d hash=%s (%s)\n",
                          tip ? tip->nHeight : -1,
                          tip ? tip->GetBlockHash().ToString() : uint256{}.ToString(),
                          reason);
            } else if (!node.chainman->PersistShieldedState(tip)) {
                LogPrintf("Shutdown: PersistShieldedState failed while sealing shielded tip (%s); "
                          "next start may rebuild shielded state from chain\n",
                          reason);
            } else {
                LogPrintf("Shutdown: sealed shielded state at tip height=%d hash=%s (%s)\n",
                          tip ? tip->nHeight : -1,
                          tip ? tip->GetBlockHash().ToString() : uint256{}.ToString(),
                          reason);
            }
        }
    };
    flush_chainstate_for_shutdown("before HTTP worker join");
#ifdef ENABLE_MODELNET
    // The observer can block in a pass. Seal chainstate before joining it.
    modelnet::StopSwarmObserver();
#endif

    StopHTTPRPC();
    StopREST();
    StopRPC();
    StopHTTPServer();
    for (const auto& client : node.chain_clients) {
        client->flush();
    }
    // Wallet unload drains the validation interface queue, so chain clients
    // must stop before the scheduler that services that queue is stopped.
    for (const auto& client : node.chain_clients) {
        client->stop();
    }
    StopMapPort();

    // Because these depend on each-other, we make sure that neither can be
    // using the other before destroying them.
    if (node.peerman && node.validation_signals) node.validation_signals->UnregisterValidationInterface(node.peerman.get());
    // The observer captures &node; drop it before connman is torn down.
    matmul::v4::rc::ClearRCValidatorReadinessLossNotifier();
    matmul::v4::rc::ClearRCValidatorReadinessRestoredNotifier();
    if (node.connman) node.connman->Stop();

    StopTorControl();

    if (node.background_init_thread.joinable()) node.background_init_thread.join();
    if (node.autoupdate) node.autoupdate->Stop();
    // Join mmrecover and MatMul verify workers while the scheduler is still
    // running. Both can call ProcessBlockSync → ActivateBestChain →
    // TrySyncWithValidationInterfaceQueue. Stopping the scheduler first
    // deadlocks shutdown against those workers and skips PersistShieldedState.
    if (node.peerman) node.peerman->StopBackgroundWorkers();
    // After everything has been shut down, but before things get flushed, stop the
    // the scheduler. After this point, SyncWithValidationInterfaceQueue() should not be called anymore
    // as this would prevent the shutdown from completing.
    if (node.scheduler) node.scheduler->stop();

    // After the threads that potentially access these pointers have been stopped,
    // destruct and reset all to nullptr.
    node.peerman.reset();
    // Dandelion holds a raw CConnman* pointer; destroy it before connman to
    // prevent use-after-free if any callback fires during teardown.
    node.dandelion.reset();
    node.connman.reset();
    node.banman.reset();
    node.addrman.reset();
    node.netgroupman.reset();

    if (node.mempool && node.mempool->GetLoadTried() && ShouldPersistMempool(*node.args)) {
        DumpMempool(*node.mempool, MempoolPath(*node.args));
    }

    // Drop transactions we were still watching, record fee estimations and unregister
    // fee estimator from validation interface.
    node.autoupdate.reset();
    if (node.fee_estimator) {
        node.fee_estimator->Flush();
        if (node.validation_signals) {
            node.validation_signals->UnregisterValidationInterface(node.fee_estimator.get());
        }
    }

    // FlushStateToDisk generates a ChainStateFlushed callback, which we should avoid missing
    flush_chainstate_for_shutdown("after scheduler stop");

    // After there are no more peers/RPC left to give us new data which may generate
    // CValidationInterface callbacks, flush them...
    if (node.validation_signals) node.validation_signals->FlushBackgroundCallbacks();

    // Stop and delete all indexes only after flushing background callbacks.
    for (auto* index : node.indexes) index->Stop();
    if (g_txindex) g_txindex.reset();
    if (g_coin_stats_index) g_coin_stats_index.reset();
    DestroyAllBlockFilterIndexes();
    node.indexes.clear(); // all instances are nullptr now

    // Any future callbacks will be dropped. This should absolutely be safe - if
    // missing a callback results in an unrecoverable situation, unclean shutdown
    // would too. The only reason to do the above flushes is to let the wallet catch
    // up with our current chain to avoid any strange pruning edge cases and make
    // next startup faster by avoiding rescan.

    if (node.chainman) {
        std::vector<CCoinsViewDB*> coins_dbs;
        {
            LOCK(cs_main);
            for (Chainstate* chainstate : node.chainman->GetAll()) {
                if (chainstate->CanFlushToDisk()) {
                    chainstate->CoinsDB().DisableNewCompaction();
                    chainstate->ForceFlushStateToDisk();
                    coins_dbs.push_back(&chainstate->CoinsDB());
                }
            }
        }
        // Wait for any in-flight CompactFull without cs_main. Holding cs_main
        // across CCoinsViewDB destruction previously blocked the node until
        // LevelDB Compact() finished (systemd SIGKILL / skipped seal).
        for (CCoinsViewDB* coins_db : coins_dbs) {
            coins_db->WaitForCompaction();
        }
        {
            LOCK(cs_main);
            for (Chainstate* chainstate : node.chainman->GetAll()) {
                if (chainstate->CanFlushToDisk()) {
                    chainstate->ResetCoinsViews();
                }
            }
        }
    }
#ifdef ENABLE_ZMQ
    if (g_zmq_notification_interface) {
        if (node.validation_signals) node.validation_signals->UnregisterValidationInterface(g_zmq_notification_interface.get());
        g_zmq_notification_interface.reset();
    }
#endif

    node.chain_clients.clear();
    if (node.validation_signals) {
        node.validation_signals->UnregisterAllValidationInterfaces();
    }
    node.mempool.reset();
    node.fee_estimator.reset();
    node.chainman.reset();
    node.validation_signals.reset();
    node.scheduler.reset();
    // Release and cleanse the online attestation signing key while the
    // process ECC and locked-memory runtimes are still alive.
    node::matmul_trusted::Reset();
    node.ecc_context.reset();
    node.kernel.reset();

    RemovePidFile(*node.args);

    LogPrintf("%s: done\n", __func__);
}

/**
 * Signal handlers are very limited in what they are allowed to do.
 * The execution context the handler is invoked in is not guaranteed,
 * so we restrict handler operations to just touching variables:
 */
#ifndef WIN32
static void HandleSIGTERM(int)
{
    // Return value is intentionally ignored because there is not a better way
    // of handling this failure in a signal handler.
    (void)(*Assert(g_shutdown))();
}

static void HandleSIGHUP(int)
{
    LogInstance().m_reopen_file = true;
}
#else
static BOOL WINAPI consoleCtrlHandler(DWORD dwCtrlType)
{
    if (!(*Assert(g_shutdown))()) {
        LogError("Failed to send shutdown signal on Ctrl-C\n");
        return false;
    }
    Sleep(INFINITE);
    return true;
}
#endif

#ifndef WIN32
static void registerSignalHandler(int signal, void(*handler)(int))
{
    struct sigaction sa;
    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(signal, &sa, nullptr);
}
#endif

static constexpr std::string_view BIP14_EXAMPLE_UA{"/Name:Version/Name:Version/.../"};

void SetupServerArgs(ArgsManager& argsman, bool can_listen_ipc)
{
    // SWAPNET-ARGUMENTS
    swapnet::SetupArgs(argsman);
#ifdef BTX_WITH_COMPUTENET
    computenet::SetupArgs(argsman);
#endif

    SetupHelpOptions(argsman);
    argsman.AddArg("-help-debug", "Print help message with debugging options and exit", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST); // server-only for now

    init::AddLoggingArgs(argsman);

    const auto defaultBaseParams = CreateBaseChainParams(ChainType::MAIN);
    const auto testnetBaseParams = CreateBaseChainParams(ChainType::TESTNET);
    const auto testnet4BaseParams = CreateBaseChainParams(ChainType::TESTNET4);
    const auto signetBaseParams = CreateBaseChainParams(ChainType::SIGNET);
    const auto regtestBaseParams = CreateBaseChainParams(ChainType::REGTEST);
    const auto shieldedv2devBaseParams = CreateBaseChainParams(ChainType::SHIELDEDV2DEV);
    const auto defaultChainParams = CreateChainParams(argsman, ChainType::MAIN);
    const auto testnetChainParams = CreateChainParams(argsman, ChainType::TESTNET);
    const auto testnet4ChainParams = CreateChainParams(argsman, ChainType::TESTNET4);
    const auto signetChainParams = CreateChainParams(argsman, ChainType::SIGNET);
    const auto regtestChainParams = CreateChainParams(argsman, ChainType::REGTEST);
    const auto shieldedv2devChainParams = CreateChainParams(argsman, ChainType::SHIELDEDV2DEV);

    // Hidden Options
    std::vector<std::string> hidden_args = {
        "-dbcrashratio", "-forcecompactdb",
        // GUI args. These will be overwritten by SetupUIArgs for the GUI
        "-choosedatadir", "-lang=<lang>", "-min", "-resetguisettings", "-splash", "-uiplatform"};

    argsman.AddArg("-version", "Print version and exit", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#if HAVE_SYSTEM
    argsman.AddArg("-alertnotify=<cmd>", "Execute command when an alert is raised (%s in cmd is replaced by message)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-assumevalid=<hex>", strprintf("If this block is in the chain assume that it and its ancestors are valid and potentially skip script verification for their transactions while still checking other consensus rules (0 to verify all, default: %s, testnet3: %s, testnet4: %s, signet: %s, shieldedv2dev: %s)", defaultChainParams->GetConsensus().defaultAssumeValid.GetHex(), testnetChainParams->GetConsensus().defaultAssumeValid.GetHex(), testnet4ChainParams->GetConsensus().defaultAssumeValid.GetHex(), signetChainParams->GetConsensus().defaultAssumeValid.GetHex(), shieldedv2devChainParams->GetConsensus().defaultAssumeValid.GetHex()), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulvalidation=<mode>", "Select MatMul transcript verification mode: consensus (default), trusted, relay, economic, or spv. trusted performs ordinary block/body/script validation but replaces local Profile-1 ExactReplay with an explicitly configured M-of-N signed archive-validator quorum; it is an operator-trusted mirror, not an independently validating full node. relay is the 0.34 public discovery node: ADDR only, not MatMul authority, not a chain-tip oracle, and it never requests or serves GETMMATTEST. Mainnet allows consensus, trusted, and relay. Economic/SPV still skip MatMul authority and remain forbidden on mainnet.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#ifdef ENABLE_MODELNET
    argsman.AddArg("-modelnet", "Enable the Native Model Network (default: 1 when compiled WITH_MODELNET). btxd starts a supervised btx-modeld helper. Model failure never stops monetary consensus. Disable with -modelnet=0 / -nomodelnet.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelnetrequired", "Fail btxd startup if the model helper cannot initialize (default: 0). Leave off so money keeps working when the helper is missing.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelrelay", "Advertise NODE_MODEL_RELAY as an unauthenticated discovery hint (default: 0). Enable with -modelrelay=1. Never MatMul authority, never a chain source, never a wallet. Artifact endpoints are not inserted into monetary AddrMan.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelhost=auto|1|0|true|false", "Serve seeded artifacts. auto (and explicit 1/true) wait for proven reachability before NODE_MODEL_HOST. Never advertised merely because the helper is running. Default: 0.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelprofile=personal|infrastructure|mirror|custom", "Operator config preset for storage/seed/follow/preserve/relay/index/host-auto. Ordinary args only; no monetary, search, consensus, or bounty privilege. Persisted under modeldir/operator_profile.json.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelrpcsocket=<path>", "Unix socket for btx-modeld JSON-RPC (default: <datadir>/modelnet/modeld.sock). If set explicitly, btxd connects and does not spawn or kill that helper. Otherwise btxd owns a child btx-modeld.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modeld=<path>", "Path to packaged btx-modeld. Alias of -modelhelper. Default: next to the running btxd / libexec/btx-modeld. A missing explicit path does not spawn a substitute.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelhelper=<path>", "Path to packaged btx-modeld. Default: next to the running btxd / libexec/btx-modeld.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modeldir=<dir>", "Isolated model store (default: <datadir>/modelnet). Never wallet/chainstate. Relative paths will be prefixed by a net-specific datadir location.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelcryptomanifest=<file>", "Explicit enrolled CryptoCore manifest for ModelNet. Empty uses the in-process public provider for new release artifacts and keeps public PQ1 transport.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelbind=<ip:port>", "PQ1 peer listen address passed to the owned helper (default: 0.0.0.0:29447, or off with -listen=0). Empty/0/off = unix RPC only. This is not an unauthenticated model upload or inference API. The helper maps it with PCP/NAT-PMP only when -natpmp is on. Does not advertise NODE_MODEL_HOST.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelstorage=<size>", "Model payload budget: auto (packaged default), 0, or 80GiB. AUTO sizes against the model-store filesystem.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelstorageautocap=<size>", "AUTO hard cap (default: 512GiB).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelfreespacereserve=<size>", "AUTO free-space reserve override (default: about 10% of filesystem capacity; not raised to 32GiB).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelseed=auto|manual|off", "Demand-seed after intentional import/getmodel (default: auto).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelpreserverare", "Fetch qualified under-replicated public models into spare quota (default: 0).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelfollowpeers", "Follow FREE models announced by -modelpeer / addmodelnode / TTL'd PEX into spare quota (default: 1).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modellandiscovery", "Discover model transport peers on private LAN interfaces using bounded multicast hints (default: 1 when the model helper listens). Every peer still requires strict PQ1. Never modifies monetary AddrMan.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelpeer=<host:port>", "Model-plane bootstrap contact passed to the owned helper (repeatable). When unset, resolve chainparams ModelDNSSeeds() (empty until a crawl publishes DNS names; no compiled-in host or address). Alias: -modelseednode. Monetary DNS seeds and MDPEERS hints are not dialed.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelseednode=<host:port>", "Alias of -modelpeer.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modeluploadlimit=<bps>", "Aggregate model upload cap. auto = governor ceiling. 0 = connection ceilings only.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-modelwatch=<dir>", "Auto-host GGUF/SafeTensors/EXL3 dropped in this directory (watch-folder analog). Empty = off.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-resourcegovernor=<mode>", "Local resource governor: auto, performance, balanced, eco, manual, or off to deny all governed work including mining (default: auto). There is no ungoverned mining mode. Never consensus.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-automining", "When mining is enabled, only run it while the governor reports spare accelerator capacity (default: 0). Does not enable mining by itself except together with -gen or an explicit miner.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-miningmaxintensity=<percent>", "Governor mining intensity cap 0-100 (default: 100).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-backgroundonbattery", "Allow background mining/preservation on battery (default: 0).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-backgroundonmetered", "Allow background seeding/preservation on metered networks (default: 0).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-governoridleseconds=<n>", "Seconds of low GPU utilization before opportunistic mining resumes (default: 30).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-governorcooldownseconds=<n>", "Seconds after a mining pause before resume is considered (default: 10).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-discoveryrelayhideaddr=<ip>", "Do not learn, GETADDR, or getnodeaddresses this IP. Repeatable. Use on discovery relays and trusted archives to hide GPU attestor addresses that advertise CONSENSUS without ARCHIVE (serve=0). Relays InitError if -addnode/-connect/-seednode targets a hidden address.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-matmulrcexecution=<mode>", "Select local MatMul RC ExactReplay execution: strict-device requires a production-qualified device and forbids CPU fallback; auto-fallback permits device-to-CPU fallback for pre-activation/testing; cpu-diagnostic explicitly runs the portable oracle (default: strict-device on a chain with a finite RC activation height, auto-fallback while RC activation is disabled). Only strict-device with a currently qualified production provider advertises NODE_MATMUL_CONSENSUS.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulrcconfirmcpu", "Diagnostic only (default: 0). A qualified device digest mismatch stays a retryable local failure and is not a consensus rejection, so a faulty GPU cannot permanently reject an honest block. With 1, that mismatch may queue a background portable CPU ExactReplay off the accelerator lease. Execution failures remain retryable. Does not disable explicit cpu-diagnostic or auto-fallback execution.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-allowunverifiablematmulconsensus", "Allow consensus-mode catch-up ExactReplay when the local device did not self-qualify (startup canary / production goldens miss). Startup still warns and withholds NODE_MATMUL_CONSENSUS. Mining stays fail-closed. Catch-up still fully ExactReplays every body before ConnectTip, on the available CUDA/Metal GEMM if present, otherwise on CPU. Without this flag a canary miss zeros the GEMM and digest_requests stays 0 (a live consensus-archive node: buffer_pool_uninitialized). Do not treat this as skipping ExactReplay.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmultrustedpubkey=<hex>", "Compressed secp256k1 public key trusted to attest successful Profile-1 ExactReplay. Repeat for N signers; each must be distinct. Required with -matmulvalidation=trusted unless -matmultrustedpqpubkey is set. Mainnet trusted mirrors require at least 2 independent signers and M=2 (a 1-of-1 quorum is ExactReplay skip authority). Pass -allowsinglekeytrustedmirror=1 only as an explicit transition override. ML-DSA-44 pin members from -matmultrustedpqpubkey count toward N independently.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmultrustedpqpubkey=<hex>", "ML-DSA-44 (1312-byte) public key trusted to attest successful Profile-1 ExactReplay. Repeat for additional independent pin members; each must be distinct. Counted in N alongside -matmultrustedpubkey. Does not change consensus ExactReplay: only trusted mirrors skip GPU on pin quorum. Empty keeps the live secp pin.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmultrustedthreshold=<n>", "Required distinct trusted signatures (M) for one block, 1..N (default: 1). On mainnet with -matmulvalidation=trusted, M<2 or N<2 is refused: above the Profile-1 activation height the quorum replaces the MatMul proof-of-work check, so a 1-of-1 quorum makes one key the node's sole proof-of-work authority. Override with -allowsinglekeytrustedmirror=1. On -matmulvalidation=consensus the pin is telemetry and never skips ExactReplay. Configure 2 independent signers with M=2.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-allowsinglekeytrustedmirror", "Allow a mainnet trusted mirror to start with N<2 or M<2 (default: 0). That topology is a single stolen WIF hijacking ExactReplay skip. Transition override only; logged and alarming. Consensus+pin is never refused for 1-of-1 (the pin is telemetry).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulattestationblocklist=<hex>", "Compressed secp256k1 or ML-DSA-44 ExactReplay pin public key whose attestations are never counted, even if the key is also in -matmultrustedpubkey / -matmultrustedpqpubkey. Repeat for multiple keys. Manual emergency hijack control only; never auto-populated from peer counts or open-attestor majority. Starting or adding a block that leaves fewer than -matmultrustedthreshold unblocked pin members is refused (fail-closed). Runtime adds persist; unblocking a persisted key requires editing the durable record. Restart without this flag unblocks config-only keys.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulopenattestors", "Hear cryptographically valid ExactReplay attestations from keys outside -matmultrustedpubkey (default: 0). Off until the open-speak directory is rate-limited. A new key is listed as admitted after it co-signs a hash that already has pin quorum; that directory is not MatMul authority. A serving node also answers GETMMATTEST with up to 4 heard statements, after its pinned ones. Only trusted mirrors skip ExactReplay on pin M-of-N; consensus miners never skip because a pin signed, and the pin is not FindMostWorkChain or getblocktemplate fork choice on consensus. Set to 1 to enable the directory.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulopenthreshold=<n>", "Directory open-quorum signal: distinct pinned-or-admitted unfrozen keys (default: max(M, 2)). Reported by getmatmulattestors; never replaces -matmultrustedthreshold and never skips ExactReplay.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmultrustedwaitms=<n>", "Maximum time a trusted-mirror block may remain parked awaiting an M-of-N attestation quorum before the attempt is left retryable (non-punitive), in milliseconds (default: 60000, maximum: 600000). Does not block the verify worker: many blocks may await quorum concurrently.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulattestationsignerkeyfile=<file>", "Archive-validator file containing exactly one WIF signing key. Relative paths resolve under the network datadir. The corresponding public key is added to the configured signer set. Protect this file as an online validation key.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulattestationsignerpqfile=<file>", "Archive-validator file containing an ML-DSA-44 ExactReplay signing key: two hex lines (1312-byte public key, then 2560-byte secret key), or one hex line of public||secret (3872 bytes). Relative paths resolve under the network datadir. The public key is added to the PQ pin when it is not already listed. Protect this file as an online validation key.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulattestationsignerkey=<wif>", "UNSAFE/deprecated convenience form for the archive-validator WIF key; command lines may leak through process listings. Prefer -matmulattestationsignerkeyfile.", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulattestationserve", "Serve GETMMATTEST from the local attestation store (default: 1 when a local signing key is configured or when -matmulvalidation=trusted, otherwise 0). Trusted mirrors cache-and-forward signatures they have already accepted; they never SignAuthoritative. A local signer serves the live tip window to any peer. Archive / trusted-mirror catch-up peers may also receive cached or SignAuthoritative signatures for the active chain inside a short catch-up window; IBD historical scans stay ignored so they cannot saturate the signer uplink. Consensus signers may set this to 0 to isolate signing from public GETMMATTEST fan-in; newly signed attestations are still pushed to connected peers. Aggressive GETMMATTEST / MMATTEST (rate-limit exhaustion or historical scans of a signer) is penalized: the peer is disconnected and banned for 24h. When no signature is cached, a serving consensus signer with a local ExactReplay-success bit may regenerate its own statement; otherwise a rate-limited background ExactReplay may be queued for canonical Profile-1 blocks.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulservicechallengefile=<file>", "Path to the persistent MatMul service challenge registry. Relative paths are resolved under the network datadir. Point multiple service nodes at the same shared file to let getmatmulservicechallenge issuance and redeemmatmulserviceproof redemption work across the cluster. (default: <netdir>/matmul_service_challenges.dat)", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-computequalificationfile=<file>", "Path to the Pay With Compute qualification registry (default: <netdir>/compute_qualifications.dat). Relative paths resolve under the network datadir.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-enablecomputetestprofiles", "Expose the regtest-only toy compute profile btx-rc-p1e-toy-v1 (default: 0). Refused outside regtest. Toy units cannot settle mainnet agreements.", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-enablecomputeproductionwork", "Allow solvecomputequalification to execute the production Profile-1 workload locally (default: 0). The workload is large; leave this off unless a campaign is intended.", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-matmulasyncverify", "Run the MatMul v4.4 ENC-DR reference recompute for P2P block deliveries on a bounded background worker pool instead of the network message thread (default: 1). Only effective on networks where the v4 fork height is set; verdicts are identical either way (the recompute is a pure function of the header) — this only changes WHICH thread computes them. Set to 0 to force the historical fully-synchronous path.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulrcheaderfirst", "Begin admitted near-tip RC ExactReplay from the immutable block header while compact/full block transactions transfer and validate (default: 1). The early verdict grants no chainwork; complete block validation remains authoritative.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulrcadmission", "Require a P2P-only Poseidon2 rcadmit ticket before an untrusted peer may consume an RC ExactReplay slot (default: 1). Local RPC and NoBan peers bypass this policy; no blockchain bytes are added.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-matmulrcprovisionalrelay", "Relay a tightly bounded admitted direct child of the authenticated tip to high-bandwidth peers while ExactReplay runs (default: 1). Provisional headers receive no chainwork credit and cannot be mined on.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-mmsketchcache=<n>", strprintf("Number of MatMul v4.4 ENC-DR sketch-cache entries to retain in memory (~8 MiB each; default: %u, 0 to disable). STRICTLY non-consensus and best-effort: the cache only lets this node verify blocks via the cheap Freivalds path and serve getmmsketch to peers; validation always falls back to the exact digest recompute when it is empty.", DEFAULT_MMSKETCH_CACHE_ENTRIES), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-retainshieldedcommitmentindex", "Keep the shielded commitment-position index in the local LevelDB store across restart and snapshot recovery (default: 1). Set this to 0 only if you explicitly want the slower externalized-retention posture that rebuilds the index in memory after restart in exchange for lower retained shielded-state growth.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-fastshieldedstartup", "Zero-downtime restart: when matching persisted shielded state is available at startup, restore it without forcing the full cross-chain shielded audit (default: 1). The persisted state reaching the restore path already had its frontier root/size matched to the tip and its commitment index/anchor windows validated; settlement/netting metadata may still be synchronized from available blocks, and per-block consensus still runs on newly connected blocks. Set to 0 to force the thorough full-chain drift sync + audit on every restart.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-shieldedstartupaudit", "Audit restored shielded state against historical block data during startup (default: 1). Applies when -fastshieldedstartup is disabled or cannot be taken: set to 0 to keep the persisted-state drift sync but skip the cross-chain audit. Consensus checks still run for newly connected blocks.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-resetshieldedstate", "One-shot repair: wipe the on-disk shielded_state directory at startup and force a single clean rebuild of shielded validation state from local block data (default: 0). Supported replacement for manually moving shielded_state aside when a prior shielded rebuild was interrupted/corrupted; block files and wallets are untouched. Pass once, let the rebuild finish (watch the 'RebuildShieldedState: replaying ...' progress lines), then remove it. Requires intact local block data; if blocks are pruned/corrupt use a snapshot or -reindex instead.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-shieldedstate", "Open the shielded LevelDB stores (nullifiers, commitments, account_registry) even after nShieldedPoolDisableHeight (default: 0, auto). Past the pool-disable flag-day those stores are not required for consensus: spends are invalid, so nullifiers and membership proofs cannot be presented. Explorers and indexers that still want the historical view pass -shieldedstate=1.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-allowunpinnedshieldedsnapshot", "Allow loadtxoutset to load an assumeutxo snapshot whose shielded section (pool balance + nullifier set + commitment tree) has no consensus pin for its height (default: 0). An unpinned shielded section is trusted from the snapshot source and not validated against a consensus pin; set to 1 only for explicitly trusted repair/bootstrap material.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reorgprotectionprofile=<mode>", "Per-node reorg/finality profile: emergency (default), standard, miner (alias for standard), archive, balanced, or strict. Emergency parks rewrites deeper than 6 blocks; standard/strict warn after 3-block rewrites, balanced warns after 12, and archive alarms after 72. Use -parkdeepreorg=0 to disable emergency parking. This is local fork-choice policy, not block validity.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-parkdeepreorg", "Per-node deep-reorg parking action override (NON-CONSENSUS). When 1 and -maxreorgdepthpark/profile park depth is set, the node refuses to auto-switch to a branch deeper than that depth and stays on its current tip pending operator action. When 0, it follows the automated fork-choice policy and only alarms/defers by hysteresis. When unset, the selected profile decides (the default emergency profile parks beyond depth 6). Explicit 0 conflicts with -reorgpolicy=bounded.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reorgpolicy=<mode>", "Local automatic-reorg policy (NON-CONSENSUS): legacy (default), observe, or bounded. Legacy keeps park and deep-fork auto-resolve, so an ExactReplay-verified deeper fork can still activate. Bounded is an explicit opt-in: it keeps ordinary reorgs within -reorgnormaldepth (default 6) and, only after a local stall, within -reorgrecoverymaxdepth (default 72), and a heavier valid chain beyond that ceiling stays parked until an explicit one-transition repair. Observe reports the bounded decision and still uses legacy activation. BTX has no finality gadget, so the hard recovery ceiling is not the unattended default. This does not change block validity and does not require a signer or trusted peer.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reorgnormaldepth=<n>", "Bounded-policy ordinary automatic reorg depth (default: 6, range 1..999, must be <= -reorgrecoverymaxdepth).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reorgrecoverymaxdepth=<n>", "Bounded-policy hard automatic recovery ceiling (default: 72, range 1..999). ExactReplay, attestations, and a one-time repair do not raise it.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reorgstallseconds=<n>", "Seconds without a forward connection before bounded stall recovery may arm (default: 900).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxreorgdepthwarn=<n>", "Warn/alarm when a candidate branch would reorganize more than this many blocks (default: active -reorgprotectionprofile warn depth, standard=3). Must be >= 1.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxreorgdepthpark=<n>", "Park/refuse automatic switch when a candidate branch would reorganize more than this many blocks and parking is enabled (default: 6 for emergency; disabled for other built-in profiles). Must be >= 1.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-acquisitionstallseconds=<n>", "TEST-ONLY. Override the RB-16 acquisition-escape staleness window in seconds (default: 600). Ignored on mainnet. Only changes how long a frozen node waits before the escape valve may arm -- never any validation, ExactReplay, or migration gate. Intended solely to speed up regtest/testnet convergence tests; do NOT use in production. Must be >= 1.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-cadenceburstmax=<n>", strprintf("While this node's validated tip is live, hold ConnectTip/GETDATA so a dumped burst cannot jump more than this many blocks ahead of wall-clock 90s cadence (default: %u on mainnet emergency, 0 elsewhere; 0 disables). Local policy, not consensus. See doc/design/0.34-dump-and-run-reorg.md.", kernel::DEFAULT_CADENCE_BURST_MAX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-deepforkautoresolve", "Default-on LOCAL POLICY (non-consensus): auto-migrate this node to an HONEST deep (> park depth) strictly-heavier competing fork using network observation (seen live block-by-block as our tip climbed, sustained, still fresh, no attestation quorum on either fork; on a consensus node a quorum on its own tip counts only with a vote from another signer), instead of parking and requiring manual invalidateblock. Refuses a flash-revealed or paced dump-and-run and fails safe to PARK + the deep-reorg warning when signals are ambiguous. Fork-choice preference only; block validity and ExactReplay-before-ConnectTip are unchanged. Set 0 to disable (proactive miners who intervene manually). Only effective under the PARK deep-reorg action.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-deepforkautoresolvesustain=<s>", "Deep-fork auto-resolve: minimum wall-clock seconds the competing suffix must have been observed extending before it may be auto-followed (default 1800).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-deepforkautoresolvefreshness=<s>", "Deep-fork auto-resolve: maximum age in seconds of the newest suffix block's first-seen; older means not live, so park (default 180).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-deepforkautoresolveheightslack=<n>", "Deep-fork auto-resolve: max blocks this node's tip may have already led a suffix block's height when the block was first seen and still count it as seen-live (default 2). The unforgeable dump discriminator.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-localfinalitydepth=<n>", "Report practical local finality after this many confirmations in mining/difficulty RPCs (default: active -reorgprotectionprofile finality depth, emergency=72, standard=12). This is not consensus finality. Must be >= 1.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reorghysteresisdepth=<n>", "Require extra work before auto-switching to a late branch that would reorganize more than this many blocks (default: active -reorgprotectionprofile hysteresis depth; built-in profiles use 0, so any depth-1-or-deeper rewrite needs extra work). Set to 0 to protect every active-chain rewrite; use -reorghysteresisworkmargin=0 to disable. Must be >= 0.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reorghysteresisworkmargin=<n>", "Extra work margin, in current-tip block equivalents, required for shallow reorg hysteresis (default: active -reorgprotectionprofile margin; standard/emergency=2). Set to 0 to disable hysteresis while keeping warnings/optional parking.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blocksdir=<dir>", "Specify directory to hold blocks subdirectory for *.dat files (default: <datadir>)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blocksxor",
                   strprintf("Whether an XOR-key applies to blocksdir *.dat files. "
                             "The created XOR-key will be zeros for an existing blocksdir or when `-blocksxor=0` is "
                             "set, and random for a freshly initialized blocksdir. "
                             "(default: %u)",
                             kernel::DEFAULT_XOR_BLOCKSDIR),
                   ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-fastprune", "Use smaller block files and lower minimum prune height for testing purposes", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
#if HAVE_SYSTEM
    argsman.AddArg("-blocknotify=<cmd>", "Execute command when the best block changes (%s in cmd is replaced by block hash)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-blockreconstructionextratxn=<n>", strprintf("Extra transactions to keep in memory for compact block reconstructions (default: %u)", DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blockreconstructionextratxnsize=<n>",
                   strprintf("Upper limit of memory usage (in megabytes) for keeping extra transactions in memory for compact block reconstructions (default: %s)",
                             DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN_SIZE / 1000000),
                   ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blocksonly", strprintf("Whether to reject transactions from network peers. Disables automatic broadcast and rebroadcast of transactions, unless the source peer has the 'forcerelay' permission. RPC transactions are not affected. Do not use this on a mining or submit node: the signer will not see your winning blocks promptly (default: %u)", DEFAULT_BLOCKSONLY), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-coinstatsindex", strprintf("Maintain coinstats index used by the gettxoutsetinfo RPC (default: %u). "
        "Unsupported in this release: shielded value flows break the transparent unclaimed-rewards identity and previously crash-looped the node. Enabling this option is rejected at startup.",
        DEFAULT_COINSTATSINDEX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-conf=<file>", strprintf("Specify path to read-only configuration file. Relative paths will be prefixed by datadir location (only useable from command line, not configuration file) (default: %s)", BITCOIN_CONF_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-confrw=<file>", strprintf("Specify read/write configuration file. Relative paths will be prefixed by the network-specific datadir location (default: %s)", BITCOIN_RW_CONF_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-corepolicy", strprintf("Use BTX policy defaults (default: %u)", DEFAULT_COREPOLICY), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-datadir=<dir>", "Specify data directory", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    argsman.AddArg("-dbbatchsize", strprintf("Maximum database write batch size in bytes (default: %u)", nDefaultDbBatchSize), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-dbcache=<n>", strprintf("Maximum database cache size <n> MiB (minimum %d, default: %d). Make sure you have enough RAM. In addition, unused memory allocated to the mempool is shared with this cache (see -maxmempool).", MIN_DB_CACHE >> 20, DEFAULT_DB_CACHE >> 20), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-dbfilesize",
                   strprintf("Target size of files within databases, in MiB (%u to %u, default: %u).",
                             1, 1024,
                             DEFAULT_DB_FILE_SIZE),
                   ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-includeconf=<file>", "Specify additional configuration file, relative to the -datadir path (only useable from configuration file, not command line)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-allowignoredconf", strprintf("For backwards compatibility, treat an unused %s file in the datadir as a warning, not an error.", BITCOIN_CONF_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-loadblock=<file>", "Imports blocks from external file on startup", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-offerattestedutxosnapshot=<file>", "Offer this attested UTXO snapshot over P2P from startup, as the offerattestedutxosnapshot RPC does at runtime (an RPC offer is held in memory and is gone after a restart). Use with -offerattestedutxosnapshotmanifest. Relative paths resolve under the network datadir. The files get the same checks as the RPC; if a check fails the node starts without an offer and logs the reason.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-offerattestedutxosnapshotmanifest=<file>", "Signed manifest for -offerattestedutxosnapshot. Relative paths resolve under the network datadir.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-lowmem=<n>", strprintf("If system available memory falls below <n> MiB, flush caches (0 to disable, default: %s)", g_low_memory_threshold / 1024 / 1024), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxmempool=<n>", strprintf("Keep the transaction memory pool below <n> megabytes (default: %u)", DEFAULT_MAX_MEMPOOL_SIZE_MB), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxorphantx=<n>", strprintf("Keep at most <n> unconnectable transactions in memory (default: %u)", DEFAULT_MAX_ORPHAN_TRANSACTIONS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-mempoolexpiry=<n>", strprintf("Do not keep transactions in the mempool longer than <n> hours (default: %u)", DEFAULT_MEMPOOL_EXPIRY_HOURS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-minimumchainwork=<hex>", strprintf("Minimum work assumed to exist on a valid chain in hex (default: %s, testnet3: %s, testnet4: %s, signet: %s, shieldedv2dev: %s)", defaultChainParams->GetConsensus().nMinimumChainWork.GetHex(), testnetChainParams->GetConsensus().nMinimumChainWork.GetHex(), testnet4ChainParams->GetConsensus().nMinimumChainWork.GetHex(), signetChainParams->GetConsensus().nMinimumChainWork.GetHex(), shieldedv2devChainParams->GetConsensus().nMinimumChainWork.GetHex()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-par=<n>", strprintf("Set the number of script verification threads (0 = auto, up to %d, <0 = leave that many cores free, default: %d)",
        MAX_SCRIPTCHECK_THREADS, DEFAULT_SCRIPTCHECK_THREADS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-prevoutfetchthreads=<n>", strprintf("Set the number of threads used to prefetch block input prevouts from the chainstate database (0 disables, up to %d, default: %d). Negative values are rejected.", MAX_PREVOUTFETCH_THREADS, DEFAULT_PREVOUTFETCH_THREADS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-persistmempool", strprintf("Whether to save the mempool on shutdown and load on restart (default: %u)", DEFAULT_PERSIST_MEMPOOL), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-persistmempoolv1",
                   strprintf("Whether a mempool.dat file created by -persistmempool or the savemempool RPC will be written in the legacy format "
                             "(version 1) or the current format (version 2). This temporary option will be removed in the future. (default: %u)",
                             DEFAULT_PERSIST_V1_DAT),
                   ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-pid=<file>", strprintf("Specify pid file. Relative paths will be prefixed by a net-specific datadir location. (default: %s)", BITCOIN_PID_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-prune=<n>", strprintf("Reduce storage requirements by enabling pruning (deleting) of old blocks. This allows the pruneblockchain RPC to be called to delete specific blocks and enables automatic pruning of old blocks if a target size in MiB is provided. This mode is incompatible with -txindex. "
            "Warning: Reverting this setting requires re-downloading the entire blockchain. "
            "(default: 0 = disable pruning blocks, 1 = allow manual pruning via RPC, >=%u = automatically prune block files to stay under the specified target size in MiB)", MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-pruneduringinit=<n>", "Temporarily adjusts the -prune setting until initial sync completes."
        " Ignored if pruning is disabled."
        " (default: -1 = same value as -prune)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reindex", "If enabled, wipe chain state and block index, and rebuild them from blk*.dat files on disk. Also wipe and rebuild other optional indexes that are active. If an assumeutxo snapshot was loaded, its chainstate will be wiped as well. The snapshot can then be reloaded via RPC. Setting this to auto automatically reindexes the block database if it is corrupted.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reindex-chainstate", "If enabled, wipe chain state, and rebuild it from blk*.dat files on disk. If an assumeutxo snapshot was loaded, its chainstate will be wiped as well. The snapshot can then be reloaded via RPC. Note: this does not rerun all contextual block checks; use -reindex for full historical re-validation after changing MatMul validation mode.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-settings=<file>", strprintf("Specify path to dynamic settings data file. Can be disabled with -nosettings. File is written at runtime and not meant to be edited by users (use %s instead for custom settings). Relative paths will be prefixed by datadir location. (default: %s)", BITCOIN_CONF_FILENAME, BITCOIN_SETTINGS_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-softwareexpiry", strprintf("Stop working after this POSIX timestamp (default: %s)", DEFAULT_SOFTWARE_EXPIRY), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdate", "Enable signed source auto-update polling (default: 1 on mainnet, 0 on test chains, and 0 when -proxy is set or -onlynet excludes ipv4 and ipv6). Checks are direct HTTPS connections from this host and do not use -proxy, -onion or -onlynet. The updater silently no-ops unless the manifest signature and installer script hash verify.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatemanifesturl=<url>", strprintf("Signed auto-update manifest URL (default: %s)", node::DEFAULT_AUTOUPDATE_MANIFEST_URL), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatetrustedorigin=<origin>", strprintf("Trusted auto-update origin. Manifest, signature, and installer URLs must all stay on this origin (default: %s)", node::DEFAULT_AUTOUPDATE_TRUSTED_ORIGIN), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatepubkey=<hex>", "Release public key (hex) for version.txt signatures, in the scheme set by -autoupdatepubkeyalgo. Set to 0 to make auto-update inert.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatepubkeyalgo=<scheme>", strprintf("Release signature scheme: ml-dsa-44 or slh-dsa-128s (default: %s). Classical secp256k1 is not accepted.", node::DEFAULT_AUTOUPDATE_RELEASE_PUBKEY_ALGO), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdateinterval=<n>", strprintf("Seconds between auto-update checks (default: %d)", node::DEFAULT_AUTOUPDATE_INTERVAL_SECONDS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdateinitialdelay=<n>", strprintf("Seconds to wait after startup before the first auto-update check (default: %d)", node::DEFAULT_AUTOUPDATE_INITIAL_DELAY_SECONDS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdateinitialjitter=<n>", strprintf("Maximum extra random seconds added to the startup auto-update check, to prevent fleet stampedes without delaying urgent releases by a full poll interval (default: %d)", node::DEFAULT_AUTOUPDATE_INITIAL_JITTER_SECONDS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdateretryinterval=<n>", strprintf("Initial seconds before retrying transient auto-update fetch, signature-download, script-download, or launch failures. Retries back off from this value (default: %d)", node::DEFAULT_AUTOUPDATE_RETRY_SECONDS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatecohort=<n>", "Pin this node's staged-rollout cohort to n in [0,99] (e.g. 0 for an early canary). A signed release with rollout_percent P is applied only when the cohort is < P. Default: derived stably from the datadir.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdateseamless", "If enabled, launch the verified installer script for a newer signed release (default: 1). If disabled, only log that a verified update exists.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdaterequirescripthash", "Require the signed manifest to include script_sha256/install_sha256 matching the downloaded installer before execution (default: 1).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatetelemetry", "Attach privacy-minimized auto-update request metrics query parameters: update-flow marker, client version, platform, architecture, and rollout cohort. No wallet data, addresses, peer IPs, txids, or persistent client ID are sent by default (default: 1).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatetelemetryclientid", "Also attach a persistent random auto-update client UUID stored under the datadir. This is useful for controlled release cohorts but is off by default for privacy/GDPR minimization.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatepython=<path>", "Python interpreter used only for HTTPS manifest/signature/script fetching. It is started with -I (isolated mode) (default: python3).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-autoupdatedevorigin", "Allow non-HTTPS auto-update origins for local testing only.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
#if HAVE_SYSTEM
    argsman.AddArg("-startupnotify=<cmd>", "Execute command on startup.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-shutdownnotify=<cmd>", "Execute command immediately before beginning shutdown. The need for shutdown may be urgent, so be careful not to delay it long (if the command doesn't require interaction with the server, consider having it fork into the background).", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-txindex", strprintf("Maintain a full transaction index, used by the getrawtransaction rpc call (default: %u)", DEFAULT_TXINDEX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blockfilterindex=<type>",
                 strprintf("Maintain an index of compact filters by block (default: %s, values: %s).", DEFAULT_BLOCKFILTERINDEX, ListBlockFilterTypes()) +
                 " If <type> is not supplied or if <type> = 1, certain indexes are enabled (currently just basic).",
                 ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);

    argsman.AddArg("-dandelion", strprintf("Enable Dandelion++ privacy relay (default: %d)", 1),
                   ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-addnode=<ip>", strprintf("Add a node to connect to and attempt to keep the connection open (see the addnode RPC help for more info). This option can be specified multiple times to add multiple nodes; connections are limited to %u at a time and are counted separately from the -maxconnections limit.", MAX_ADDNODE_CONNECTIONS), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-asmap=<file>", strprintf("Specify asn mapping used for bucketing of the peers (default: %s). Relative paths will be prefixed by the net-specific datadir location. No map ships in the tree (same as Bitcoin Core); enable once the reachable peer set spans more than one ASN. A stale map can make eclipse easier.", DEFAULT_ASMAP_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-bantime=<n>", strprintf("Default duration (in seconds) of manually configured bans (default: %u)", DEFAULT_MISBEHAVING_BANTIME), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-bind=<addr>[:<port>][=onion]", strprintf("Bind to given address and always listen on it (default: 0.0.0.0). Use [host]:port notation for IPv6. Append =onion to tag any incoming connections to that address and port as incoming Tor connections (default: 127.0.0.1:%u=onion, testnet3: 127.0.0.1:%u=onion, testnet4: 127.0.0.1:%u=onion, signet: 127.0.0.1:%u=onion, regtest: 127.0.0.1:%u=onion, shieldedv2dev: 127.0.0.1:%u=onion)", defaultChainParams->GetDefaultPort() + 1, testnetChainParams->GetDefaultPort() + 1, testnet4ChainParams->GetDefaultPort() + 1, signetChainParams->GetDefaultPort() + 1, regtestChainParams->GetDefaultPort() + 1, shieldedv2devChainParams->GetDefaultPort() + 1), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-cjdnsreachable", "If set, then this host is configured for CJDNS (connecting to fc00::/8 addresses would lead us to the CJDNS network, see doc/cjdns.md) (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-connect=<ip>", "Connect only to the specified node; -noconnect disables automatic connections (the rules for this peer are the same as for -addnode). This option can be specified multiple times to connect to multiple nodes.", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-discover", "Discover own IP addresses (default: 1 when listening and no -externalip or -proxy)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-dns", strprintf("Allow DNS lookups for -addnode, -seednode and -connect (default: %u)", DEFAULT_NAME_LOOKUP), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-dnsseed", strprintf("Query for peer addresses via DNS lookup, if low on addresses (default: %u unless -connect used or -maxconnections=0)", DEFAULT_DNSSEED), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-externalip=<ip>", "Specify your own public address", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-feefilter", strprintf("Tell other nodes to filter invs to us by our mempool min fee (default: %u)", DEFAULT_FEEFILTER), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-fixedseeds", strprintf("Allow fixed seeds if DNS seeds don't provide peers (default: %u)", DEFAULT_FIXEDSEEDS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-forcednsseed", strprintf("Always query for peer addresses via DNS lookup (default: %u)", DEFAULT_FORCEDNSSEED), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-listen", strprintf("Accept connections from outside (default: %u if no -proxy, -connect or -maxconnections=0)", DEFAULT_LISTEN), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-listenonion", strprintf("Automatically create Tor onion service (default: %d)", DEFAULT_LISTEN_ONION), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxconnections=<n>", strprintf("Maintain at most <n> automatic connections to peers (default: %u). This limit does not apply to connections manually added via -addnode or the addnode RPC, which have a separate limit of %u.", DEFAULT_MAX_PEER_CONNECTIONS, MAX_ADDNODE_CONNECTIONS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxreceivebuffer=<n>", strprintf("Maximum per-connection receive buffer, <n>*1000 bytes (default: %u)", DEFAULT_MAXRECEIVEBUFFER), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxsendbuffer=<n>", strprintf("Maximum per-connection memory usage for the send buffer, <n>*1000 bytes (default: %u)", DEFAULT_MAXSENDBUFFER), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxuploadtarget=<n>", strprintf("Tries to keep outbound traffic under the given target per 24h. Limit does not apply to peers with 'download' permission or blocks created within past week. 0 = no limit (default: %s). Optional suffix units [k|K|m|M|g|G|t|T] (default: M). Lowercase is 1000 base while uppercase is 1024 base", DEFAULT_MAX_UPLOAD_TARGET), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#ifdef HAVE_SOCKADDR_UN
    argsman.AddArg("-onion=<ip:port|path>", "Use separate SOCKS5 proxy to reach peers via Tor onion services, set -noonion to disable (default: -proxy). May be a local file path prefixed with 'unix:'.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#else
    argsman.AddArg("-onion=<ip:port>", "Use separate SOCKS5 proxy to reach peers via Tor onion services, set -noonion to disable (default: -proxy)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#endif
    argsman.AddArg("-i2psam=<ip:port>", "I2P SAM proxy to reach I2P peers and accept I2P connections (default: none)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-i2pacceptincoming", strprintf("Whether to accept inbound I2P connections (default: %i). Ignored if -i2psam is not set. Listening for inbound I2P connections is done through the SAM proxy, not by binding to a local address and port.", DEFAULT_I2P_ACCEPT_INCOMING), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-onlynet=<net>", "Make automatic outbound connections only to network <net> (" + Join(GetNetworkNames(), ", ") + "). Inbound and manual connections are not affected by this option. It can be specified multiple times to allow multiple networks.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-v2transport", strprintf("Support v2 transport (default: %u)", DEFAULT_V2_TRANSPORT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-v2onlyclearnet", strprintf("Disallow outbound v1 connections on IPV4/IPV6 (default: %u). Enable this option only if you really need it. Use -listen=0 to disable inbound connections since they can be unencrypted.", false), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-v2pqhybrid", strprintf("On v2 (BIP324) connections, advertise and use the post-quantum hybrid secp256k1 ElligatorSwift+ML-KEM-768 key upgrade with peers that also support it (default: %u). Disabling makes this node behave as a stock-BIP324 v2 peer; peers that do support it still fall back gracefully.", true), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-v2pqonly", strprintf("Require the post-quantum hybrid secp256k1 ElligatorSwift+ML-KEM-768 upgrade on every connection (default: %u). Peers that do not complete the hybrid handshake (legacy v2, or v1) are disconnected instead of served over an secp256k1 ElligatorSwift-only/unencrypted link. The key derivation is unchanged (still hybrid); enable only once your peers support it, as it can partition you from non-upgraded nodes. Implies -v2pqhybrid.", false), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peerbloomfilters", strprintf("Support filtering of blocks and transactions with bloom filters (default: %s)", DEFAULT_PEERBLOOMFILTERS ? "1" : "localhost only"), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peerblockfilters", strprintf("Serve compact block filters to peers per BIP 157 (default: %u)", DEFAULT_PEERBLOCKFILTERS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-minsmilev2version=<n>", strprintf("Minimum peer protocol version required for SMILE v2 shielded transactions. "
        "Peers below this version are disconnected once the chain tip passes the enforcement height. "
        "(default: %d)", MIN_SMILE_V2_PROTOCOL_VERSION), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-minmatmulrcversion=<n>", strprintf("Minimum peer protocol version required to follow the MatMul v4.7 Epoch-A chain. "
        "Peers below this version are disconnected once the chain tip passes the enforcement height. "
        "(default: %d)", MIN_MATMUL_RC_PROTOCOL_VERSION), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-matmulrcenforcementheight=<n>", strprintf("Chain height at which MatMul v4.7 Epoch-A peer protocol version enforcement activates. "
        "Default %d (INT32_MAX) leaves enforcement disabled so upgraded nodes do not self-partition from 800001 peers. "
        "Lower only when the network has coordinated an upgrade.", MATMUL_RC_ENFORCEMENT_HEIGHT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-txreconciliation", strprintf("Enable transaction reconciliations per BIP 330 (default: %d)", DEFAULT_TXRECONCILIATION_ENABLE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-port=<port>", strprintf("Listen for connections on <port> (default: %u, testnet3: %u, testnet4: %u, signet: %u, regtest: %u, shieldedv2dev: %u). Not relevant for I2P (see doc/i2p.md). If set to a value x, the default onion listening port will be set to x+1.", defaultChainParams->GetDefaultPort(), testnetChainParams->GetDefaultPort(), testnet4ChainParams->GetDefaultPort(), signetChainParams->GetDefaultPort(), regtestChainParams->GetDefaultPort(), shieldedv2devChainParams->GetDefaultPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    const std::string proxy_doc_for_value =
#ifdef HAVE_SOCKADDR_UN
        "<ip>[:<port>]|unix:<path>";
#else
        "<ip>[:<port>]";
#endif
    const std::string proxy_doc_for_unix_socket =
#ifdef HAVE_SOCKADDR_UN
        "May be a local file path prefixed with 'unix:' if the proxy supports it. ";
#else
        "";
#endif
    argsman.AddArg("-proxy=" + proxy_doc_for_value + "[=<network>]",
                   "Connect through SOCKS5 proxy, set -noproxy to disable. " +
                   proxy_doc_for_unix_socket +
                   "Could end in =network to set the proxy only for that network. " +
                   "The network can be any of ipv4, ipv6, tor or cjdns. " +
                   "(default: disabled)",
                   ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_ELISION,
                   OptionsCategory::CONNECTION);
    argsman.AddArg("-proxyrandomize", strprintf("Randomize credentials for every proxy connection. This enables Tor stream isolation (default: %u)", DEFAULT_PROXYRANDOMIZE), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-seednode=<ip>", "Connect to a node to retrieve peer addresses, and disconnect. This option can be specified multiple times to connect to multiple nodes. During startup, seednodes will be tried before dnsseeds.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-networkactive", "Enable all P2P network activity (default: 1). Can be changed by the setnetworkactive RPC command", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-timeout=<n>", strprintf("Specify socket connection timeout in milliseconds. If an initial attempt to connect is unsuccessful after this amount of time, drop it (minimum: 1, default: %d)", DEFAULT_CONNECT_TIMEOUT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peertimeout=<n>", strprintf("Specify a p2p connection timeout delay in seconds. After connecting to a peer, wait this amount of time before considering disconnection based on inactivity (minimum: 1, default: %d)", DEFAULT_PEER_CONNECT_TIMEOUT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-torcontrol=<ip>:<port>", strprintf("Tor control host and port to use if onion listening enabled (default: %s). If no port is specified, the default port of %i will be used.", DEFAULT_TOR_CONTROL, DEFAULT_TOR_CONTROL_PORT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#ifdef ENABLE_TOR_SUBPROCESS
    argsman.AddArg("-torexecute=<command>", strprintf("Tor command to use if not already running (default: %s)", DEFAULT_TOR_EXECUTE), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#else
    hidden_args.emplace_back("-torexecute=<command>");
#endif
    argsman.AddArg("-torpassword=<pass>", "Tor control port password (default: empty)", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::CONNECTION);
#ifdef USE_UPNP
    argsman.AddArg("-upnp", strprintf("Use UPnP to map the listening port (default: %u)", DEFAULT_UPNP), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#else
    hidden_args.emplace_back("-upnp");
#endif
    argsman.AddArg("-natpmp", strprintf("Use PCP or NAT-PMP to map the listening port (default: %u)", DEFAULT_NATPMP), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-whitebind=<[permissions@]addr>", "Bind to the given address and add permission flags to the peers connecting to it. "
        "Use [host]:port notation for IPv6. Allowed permissions: " + Join(NET_PERMISSIONS_DOC, ", ") + ". "
        "Specify multiple permissions separated by commas (default: download,noban,mempool,relay). Can be specified multiple times.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    argsman.AddArg("-whitelist=<[permissions@]IP address or network>", "Add permission flags to the peers using the given IP address (e.g. 1.2.3.4) or "
        "CIDR-notated network (e.g. 1.2.3.0/24). Uses the same permissions as "
        "-whitebind. "
        "Implicit whitelist permissions are download,mempool,addr plus relay/forcerelay knobs; noban must be explicit. "
        "Additional flags \"in\" and \"out\" control whether permissions apply to incoming connections and/or outgoing (default: incoming only). "
        "Specifying \"out\" without \"in\" replaces that inbound default rather than adding to it; noban without inbound will not protect inbound peers from MatMul near-tip disconnects. "
        "Can be specified multiple times.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-allowdangerousnoban", strprintf("Allow broad -whitelist=noban ranges (default: %u)", false), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    g_wallet_init_interface.AddWalletOptions(argsman);

#ifdef ENABLE_ZMQ
    argsman.AddArg("-zmqpubhashblock=<address>", "Enable publish hash block in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashtx=<address>", "Enable publish hash transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashwallettx=<address>", "Enable publish hash wallet transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawblock=<address>", "Enable publish raw block in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawtx=<address>", "Enable publish raw transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawwallettx=<address>", "Enable publish raw wallet transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubsequence=<address>", "Enable publish hash block and tx sequence in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashblockhwm=<n>", strprintf("Set publish hash block outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashtxhwm=<n>", strprintf("Set publish hash transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashwallettxhwm=<n>", strprintf("Set publish hash wallet transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawblockhwm=<n>", strprintf("Set publish raw block outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawtxhwm=<n>", strprintf("Set publish raw transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawwallettxhwm=<n>", strprintf("Set publish raw wallet transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubsequencehwm=<n>", strprintf("Set publish hash sequence message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
#else
    hidden_args.emplace_back("-zmqpubhashblock=<address>");
    hidden_args.emplace_back("-zmqpubhashtx=<address>");
    hidden_args.emplace_back("-zmqpubhashwallettx=<address>");
    hidden_args.emplace_back("-zmqpubrawblock=<address>");
    hidden_args.emplace_back("-zmqpubrawtx=<address>");
    hidden_args.emplace_back("-zmqpubrawwallettx=<address>");
    hidden_args.emplace_back("-zmqpubsequence=<n>");
    hidden_args.emplace_back("-zmqpubhashblockhwm=<n>");
    hidden_args.emplace_back("-zmqpubhashtxhwm=<n>");
    hidden_args.emplace_back("-zmqpubhashwallettxhwm=<n>");
    hidden_args.emplace_back("-zmqpubrawblockhwm=<n>");
    hidden_args.emplace_back("-zmqpubrawtxhwm=<n>");
    hidden_args.emplace_back("-zmqpubrawwallettxhwm=<n>");
    hidden_args.emplace_back("-zmqpubsequencehwm=<n>");
#endif

    argsman.AddArg("-checkblocks=<n>", strprintf("How many blocks to check at startup (default: %u, 0 = all)", DEFAULT_CHECKBLOCKS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checklevel=<n>", strprintf("How thorough the block verification of -checkblocks is: %s (0-4, default: %u)", Join(CHECKLEVEL_DOC, ", "), DEFAULT_CHECKLEVEL), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkblockindex", strprintf("Do a consistency check for the block tree, chainstate, and other validation data structures every <n> operations. Use 0 to disable. (default: %u, regtest: %u)", defaultChainParams->DefaultConsistencyChecks(), regtestChainParams->DefaultConsistencyChecks()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkaddrman=<n>", strprintf("Run addrman consistency checks every <n> operations. Use 0 to disable. (default: %u)", DEFAULT_ADDRMAN_CONSISTENCY_CHECKS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkmempool=<n>", strprintf("Run mempool consistency checks every <n> transactions. Use 0 to disable. (default: %u, regtest: %u)", defaultChainParams->DefaultConsistencyChecks(), regtestChainParams->DefaultConsistencyChecks()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkpoints", strprintf("Enable rejection of any forks from the known historical chain until block %s (default: %u)", defaultChainParams->Checkpoints().GetHeight(), DEFAULT_CHECKPOINTS_ENABLED), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-deprecatedrpc=<method>", "Allows deprecated RPC method(s) to be used", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-stopafterblockimport", strprintf("Stop running after importing blocks from disk (default: %u)", DEFAULT_STOPAFTERBLOCKIMPORT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-stopatheight", strprintf("Stop running after reaching the given height in the main chain (default: %u)", DEFAULT_STOPATHEIGHT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitancestorcount=<n>", strprintf("Do not accept transactions if number of in-mempool ancestors is <n> or more (default: %u)", DEFAULT_ANCESTOR_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitancestorsize=<n>", strprintf("Do not accept transactions whose size with all in-mempool ancestors exceeds <n> kilobytes (default: %u)", DEFAULT_ANCESTOR_SIZE_LIMIT_KVB), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitdescendantcount=<n>", strprintf("Do not accept transactions if any ancestor would have <n> or more in-mempool descendants (default: %u)", DEFAULT_DESCENDANT_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitdescendantsize=<n>", strprintf("Do not accept transactions if any ancestor would have more than <n> kilobytes of in-mempool descendants (default: %u).", DEFAULT_DESCENDANT_SIZE_LIMIT_KVB), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-test=<option>", "Pass a test-only option. Options include : " + Join(TEST_OPTIONS_DOC, ", ") + ".", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-capturemessages", "Capture all P2P messages to disk", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-mocktime=<n>", "Replace actual time with " + UNIX_EPOCH_TIME + " (default: 0)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-maxsigcachesize=<n>", strprintf("Limit sum of signature cache and script execution cache sizes to <n> MiB (default: %u)", DEFAULT_VALIDATION_CACHE_BYTES >> 20), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-maxtipage=<n>",
                   strprintf("Maximum tip age in seconds to consider node in initial block download (default: %u). "
                             "A stalled chain whose tip is older than this looks like IBD after restart. "
                             "Historical catch-up still suppresses INV floods; age-only IBD still announces "
                             "the tip. Miners on a stalled chain should raise this until "
                             "getblockchaininfo.initialblockdownload is false.",
                             Ticks<std::chrono::seconds>(DEFAULT_MAX_TIP_AGE)),
                   ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-printpriority", strprintf("Log transaction priority and fee rate in %s/kvB when mining blocks (default: %u)", CURRENCY_UNIT, DEFAULT_PRINT_MODIFIED_FEE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-randomtiebreak", "Selfish-mining mitigation: when two blocks tie at equal total work, choose between them using a per-node random key (Hash(secret-seed || blockhash)) instead of first-seen-wins. Node-local policy on equal-work tips only; does not change consensus, needs no fork activation, and cannot stop a true >50%% attacker. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-uaappend=<uafragment>", "Append literal string to the user agent string (should only be used for software embedding)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-uacomment=<cmt>", "Append comment to the user agent string", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-uaspoof=<ua>", strprintf("Replace entire user agent string with custom identifier (should be formatted '%s' as specified in BIP 14)", BIP14_EXAMPLE_UA), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);

    SetupChainParamsBaseOptions(argsman);

    argsman.AddArg("-acceptnonstddatacarrier",
                   strprintf("Relay and mine non-OP_RETURN datacarrier injection (default: %u)",
                             DEFAULT_ACCEPT_NON_STD_DATACARRIER),
                   ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-acceptnonstdtxn", strprintf("Relay and mine \"non-standard\" transactions (default: %u)", DEFAULT_ACCEPT_NON_STD_TXN), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-acceptunknownwitness",
                   strprintf("Relay transactions sending to unknown/future witness script versions (default: %u)", DEFAULT_ACCEPTUNKNOWNWITNESS),
                   ArgsManager::ALLOW_ANY,
                   OptionsCategory::NODE_RELAY);
    argsman.AddArg("-incrementalrelayfee=<amt>", strprintf("Fee rate (in %s/kvB) used to define cost of relay, used for mempool limiting and replacement policy. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_INCREMENTAL_RELAY_FEE)), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-dustrelayfee=<amt>", strprintf("Fee rate (in %s/kvB) used to define dust, the value of an output such that it will cost more than its value in fees at this fee rate to spend it. (default: %s)", CURRENCY_UNIT, FormatMoney(DUST_RELAY_TX_FEE)), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-dustdynamic=off|[<multiplier>*]target:<blocks>|[<multiplier>*]mempool:<kvB>",
                   strprintf("Automatically raise dustrelayfee based on either the expected fee to be mined within <blocks> blocks, or to be within the best <kvB> kvB of this node's mempool. If unspecified, multiplier is %s. (default: %s)",
                             DEFAULT_DUST_RELAY_MULTIPLIER / 1000.,
                             DEFAULT_DUST_DYNAMIC), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-acceptstalefeeestimates", strprintf("Read fee estimates even if they are stale (%sdefault: %u) fee estimates are considered stale if they are %s hours old", "regtest only; ", DEFAULT_ACCEPT_STALE_FEE_ESTIMATES, Ticks<std::chrono::hours>(MAX_FILE_AGE)), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-bytespersigop", strprintf("Equivalent bytes per sigop in transactions for relay and mining (default: %u)", DEFAULT_BYTES_PER_SIGOP), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-bytespersigopstrict", strprintf("Minimum bytes per sigop in transactions we relay and mine (default: %u)", DEFAULT_BYTES_PER_SIGOP_STRICT), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarrier", strprintf("Relay and mine data carrier (OP_RETURN) transactions. BTX is a financial-only chain and rejects non-coinbase data-carrier outputs at relay by default (default: %u)", DEFAULT_ACCEPT_DATACARRIER), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarriercost", strprintf("Treat extra data in transactions as at least N vbytes per actual byte (default: %s)", DEFAULT_WEIGHT_PER_DATA_BYTE / double(WITNESS_SCALE_FACTOR)), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarrierfullcount", strprintf("Apply datacarriersize limit to all known datacarrier methods (default: %u)", DEFAULT_DATACARRIER_FULLCOUNT), ArgsManager::ALLOW_ANY | (DEFAULT_DATACARRIER_FULLCOUNT ? uint32_t{ArgsManager::DEBUG_ONLY} : 0), OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarriersize",
                   strprintf("Maximum size of data in data carrier transactions we relay and mine, in bytes (default: %u)",
                             MAX_OP_RETURN_RELAY),
                   ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-maxscriptsize", strprintf("Maximum size of scripts (including the entire witness stack) we relay and mine, in bytes (default: %s)", DEFAULT_SCRIPT_SIZE_POLICY_LIMIT), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-maxtxlegacysigops",
                   strprintf("Maximum number of legacy sigops allowed in transactions we relay and mine, as measured by BIP54 (default: %s)",
                             MAX_TX_LEGACY_SIGOPS),
                   ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-mempoolfullrbf", strprintf("Accept transaction replace-by-fee without requiring replaceability signaling (default: %u)", (DEFAULT_MEMPOOL_RBF_POLICY == RBFPolicy::Always)), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-mempoolreplacement", strprintf("Set to 0 to disable RBF entirely, \"fee,optin\" to honour RBF opt-out signal, or \"fee,-optin\" to always RBF aka full RBF (default: %s)", "fee,-optin"), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-mempooltruc", strprintf("Behaviour for transactions requesting TRUC limits: \"reject\" the transactions entirely, \"accept\" them just like any other, or \"enforce\" to impose their requested restrictions (default: %s)", "accept"), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-permitbareanchor",
                   strprintf("Relay transactions that only have ephemeral anchor outputs (default: %u)", DEFAULT_PERMITBAREANCHOR),
                   ArgsManager::ALLOW_ANY,
                   OptionsCategory::NODE_RELAY);
    argsman.AddArg("-permitbaredatacarrier",
                   strprintf("Relay transactions that only have data carrier outputs (default: %u)", DEFAULT_PERMITBAREDATACARRIER),
                   ArgsManager::ALLOW_ANY,
                   OptionsCategory::NODE_RELAY);
    argsman.AddArg("-permitbarepubkey", strprintf("Relay legacy pubkey outputs (default: %u)", DEFAULT_PERMIT_BAREPUBKEY), ArgsManager::ALLOW_ANY,
                   OptionsCategory::NODE_RELAY);
    argsman.AddArg("-permitbaremultisig", strprintf("Relay transactions creating non-P2SH multisig outputs (default: %u)", DEFAULT_PERMIT_BAREMULTISIG), ArgsManager::ALLOW_ANY,
                   OptionsCategory::NODE_RELAY);
    argsman.AddArg("-permitephemeral=<options>",
                   strprintf("Relay transaction packages that include ephemeral outputs defined by comma-separated options (prefix each by '-' to force off): \"anchor\" to allow minimal anyone-can-spend anchors, \"send\" to allow ordinary output types to be considered ephemeral, and \"dust\" to allow for dust-amount outputs rather than strictly zero-value (default: %s)", "anchor,-send,-dust"),
                   ArgsManager::ALLOW_ANY,
                   OptionsCategory::NODE_RELAY);
    argsman.AddArg("-minrelaycoinblocks=<n>",
                   strprintf("Minimum \"coin blocks\" (measured in %s per block) that a transaction must be spending to be relayed (default: %s)",
                             CURRENCY_ATOM,
                             DEFAULT_MINRELAYCOINBLOCKS),
                   ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-minrelaymaturity=<n>",
                   strprintf("Minimum number of blocks that inputs must mature before being spent in transactions we relay (default: %s)",
                             DEFAULT_MINRELAYMATURITY),
                   ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-minrelaytxfee=<amt>", strprintf("Fees (in %s/kvB) smaller than this are considered zero fee for relaying, mining and transaction creation (default: %s)",
        CURRENCY_UNIT, FormatMoney(DEFAULT_MIN_RELAY_TX_FEE)), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-rejectparasites", strprintf("Refuse to relay or mine parasitic overlay protocols (default: %u)", DEFAULT_REJECT_PARASITES), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-rejecttokens",
                   strprintf("Refuse to relay or mine transactions involving non-BTX tokens (runes/OLGA overlays). BTX is a financial-only chain and rejects these by default (default: %u)",
                             DEFAULT_REJECT_TOKENS),
                   ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-spkreuse=<policy>", strprintf("Either \"allow\" to relay/mine transactions reusing addresses or other pubkey scripts, or \"conflict\" to treat them as exclusive prior to being mined (default: %s)", DEFAULT_SPKREUSE), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-whitelistforcerelay", strprintf("Add 'forcerelay' permission to whitelisted peers with default permissions. This will relay transactions even if the transactions were already in the mempool. (default: %d)", DEFAULT_WHITELISTFORCERELAY), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-whitelistrelay", strprintf("Add 'relay' permission to whitelisted peers with default permissions. This will accept relayed transactions even when not relaying transactions (default: %d)", DEFAULT_WHITELISTRELAY), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);


    argsman.AddArg("-blockmaxsize=<n>", strprintf("Set maximum block size in bytes (default: %d)", DEFAULT_BLOCK_MAX_SIZE), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockmaxweight=<n>", strprintf("Set maximum BIP141 block weight (default: %d)", DEFAULT_BLOCK_MAX_WEIGHT), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockreservedweight=<n>", strprintf("Reserve space for the fixed-size block header plus the largest coinbase transaction the mining software may add to the block. (default: %d).", DEFAULT_BLOCK_RESERVED_WEIGHT), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockmintxfee=<amt>", strprintf("Set lowest fee rate (in %s/kvB) for transactions to be included in block creation. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_BLOCK_MIN_TX_FEE)), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockmaxtemplatetxs=<n>", strprintf("Maximum number of mempool transactions to select into locally-created block templates before returning work. Use 0 for unlimited selection. (default: %u)", DEFAULT_BLOCK_MAX_TEMPLATE_TXS), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockprioritysize=<n>", strprintf("Set maximum size of high-priority/low-fee transactions in bytes (default: %d)", DEFAULT_BLOCK_PRIORITY_SIZE), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockversion=<n>", "Override block version to test forking scenarios", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningminoutboundpeers=<n>", "Outbound-peer advisory threshold reported in mining diagnostics; peer count no longer blocks getblocktemplate by itself (default: 3 on mainnet and 0 on other chains).", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningminsyncedoutboundpeers=<n>", "Synced-outbound-peer advisory threshold reported in mining diagnostics; peer lag no longer blocks getblocktemplate by itself (default: 2 on mainnet and 0 on other chains).", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningmaxpeersyncheightlag=<n>", "Maximum sync-height lag, in blocks, used for mining peer diagnostics (default: 1 on mainnet and 0 on other chains).", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningmaxheaderlag=<n>", "Best-header lag advisory threshold reported in mining diagnostics; header lag no longer blocks getblocktemplate by itself (default: 3 on mainnet and 0 on other chains).", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguard", "Report local mining stale-tip and reorg-hysteresis risk using outbound peer signals, and request peer recovery when unhealthy; this guard no longer blocks getblocktemplate or local block generation (default: 1 on mainnet, 0 on test chains)", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguardminpeers=<n>", strprintf("Outbound peers with usable tip heights expected before local mining chain_guard reports healthy (default: %d)", node::DEFAULT_MINING_CHAIN_GUARD_MIN_PEERS), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguardminneartippeers=<n>", strprintf("Outbound peers that should be within -miningchainguardneartipwindow blocks of the local tip before local mining chain_guard reports healthy (default: %d)", node::DEFAULT_MINING_CHAIN_GUARD_MIN_NEAR_TIP_PEERS), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguardmaxmediangap=<n>", strprintf("Maximum block gap between the local tip and the median outbound peer tip before local-behind or local-ahead warnings trigger (default: %d)", node::DEFAULT_MINING_CHAIN_GUARD_MAX_MEDIAN_GAP), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguardneartipwindow=<n>", strprintf("Block window used to count near-tip outbound peers for local mining chain-alignment status (default: %d)", node::DEFAULT_MINING_CHAIN_GUARD_NEAR_TIP_WINDOW), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguardstalepeerseconds=<n>", strprintf("Seconds after which lagging peers without fresh block signals are ignored by local mining chain-alignment status (default: %d)", node::DEFAULT_MINING_CHAIN_GUARD_STALE_PEER_SECONDS), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguarddeferredreorgwatchseconds=<n>", strprintf("Seconds to keep local mining chain_guard in warning state after reorg hysteresis defers a competing branch and no later reorg/rejection has resolved it; 0 disables this warning (default: %d)", node::DEFAULT_MINING_CHAIN_GUARD_DEFERRED_REORG_WATCH_SECONDS), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguarddefaultmesh", "When local mining chain_guard is unhealthy, periodically enroll the configured mining peer mesh (-miningpeermesh, or the compiled defaults when unset) into the runtime addnode set so daemon-only mining nodes converge without an external supervisor (default: 1 on mainnet when -miningchainguard is enabled; 0 with -connect, -maxconnections=0 or an -onlynet that excludes ipv4 and ipv6, unless -miningpeermesh is set)", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningpeermesh=<host:port>", "Peers the mining chain guard will manually connect to when the miner mesh degrades (repeatable). When set, replaces the compiled default mesh entirely so a fork can point this at its own hosts and operators can opt out of the bundled domains. Manual connections receive inbound-authority exemptions (IsManualConn / NoBan) that ordinary peers do not. Default when unset: node.btx.dev:19335, node.btxchain.org:19335, node.btx.tools:19335. Does not change DNS seeds or trusted-mode pin keys.", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-miningchainguardmeshrefreshseconds=<n>", strprintf("Minimum seconds between automatic default mining peer mesh enrollment attempts while local mining chain_guard is unhealthy; 0 disables daemon-side mesh refresh (default: %d)", node::DEFAULT_MINING_CHAIN_GUARD_MESH_REFRESH_SECONDS), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);

    argsman.AddArg("-rest", strprintf("Accept public REST requests (default: %u)", DEFAULT_REST_ENABLE), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcallowip=<ip>", "Allow JSON-RPC connections from specified source. Valid values for <ip> are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). RFC4193 is allowed only if -cjdnsreachable=0. This option can be specified multiple times", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcauth=<userpw>[:wallet]",
                   "Username and HMAC-SHA-256 hashed password for JSON-RPC connections. "
                   "The field <userpw> comes in the format: <USERNAME>:<SALT>$<HASH>. "
                   "A canonical python script is included in share/rpcauth. "
                   "The client then connects normally using the rpcuser=<USERNAME>/rpcpassword=<PASSWORD> pair of arguments. "
                   "A single wallet name can also be specified to restrict access to only that wallet, or '-' to deny all wallet access. "
                   "This option can be specified multiple times",
                   ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcauthfile=<userpw>", "A file with a single lines with same format as rpcauth. This option can be specified multiple times", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcbind=<addr>[:port]", "Bind to given address to listen for JSON-RPC connections. Do not expose the RPC server to untrusted networks such as the public internet! This option is ignored unless -rpcallowip is also passed. Port is optional and overrides -rpcport. Use [host]:port notation for IPv6. This option can be specified multiple times (default: 127.0.0.1 and ::1 i.e., localhost)", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpcdoccheck", strprintf("Throw a non-fatal error at runtime if the documentation for an RPC is incorrect (default: %u)", DEFAULT_RPC_DOC_CHECK), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpccookiefile=<loc>", "Location of the auth cookie. Relative paths will be prefixed by a net-specific datadir location. (default: data dir)", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpccookieperms=<readable-by>", strprintf("Set permissions on the RPC auth cookie file so that it is readable by [owner|group|all] (default: owner [via umask 0077])"), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcpassword=<pw>", "Password for JSON-RPC connections. UNSAFE on the command line; process listings leak it. Prefer cookie authentication or hashed -rpcauth.", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcport=<port>", strprintf("Listen for JSON-RPC connections on <port> (default: %u, testnet3: %u, testnet4: %u, signet: %u, regtest: %u, shieldedv2dev: %u)", defaultBaseParams->RPCPort(), testnetBaseParams->RPCPort(), testnet4BaseParams->RPCPort(), signetBaseParams->RPCPort(), regtestBaseParams->RPCPort(), shieldedv2devBaseParams->RPCPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpcservertimeout=<n>", strprintf("Timeout during HTTP requests (default: %d)", DEFAULT_HTTP_SERVER_TIMEOUT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-walletcryptocoremanifest=<file>", "Explicit approved provider manifest for optional versioned wallet protection", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-walletcryptocoretest", "Allow an explicitly unqualified wallet provider on regtest only", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-custodynodeid=<hex>", "Operator-provisioned nonzero 32-byte lowercase hexadecimal identity for independently checked custody nodes (no consensus effect)", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcthreads=<n>", strprintf("Set the number of threads to service RPC calls (default: %d). stop/uptime/getrpcinfo/help/getmemoryinfo run on one extra dedicated control thread so they complete if the ordinary workers are blocked.", DEFAULT_HTTP_THREADS), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcuser=<user>", "Username for JSON-RPC connections", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcwhitelist=<whitelist>", "Set a whitelist to filter incoming RPC calls for a specific user. The field <whitelist> comes in the format: <USERNAME>:<rpc 1>,<rpc 2>,...,<rpc n>. If multiple whitelists are set for a given user, they are set-intersected. See -rpcwhitelistdefault documentation for information on default whitelist behavior.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcwhitelistdefault", "Sets default behavior for rpc whitelisting. Unless rpcwhitelistdefault is set to 0, if any -rpcwhitelist is set, the rpc server acts as if all rpc users are subject to empty-unless-otherwise-specified whitelists. If rpcwhitelistdefault is set to 1 and no -rpcwhitelist is set, rpc server acts as if all rpc users are subject to empty whitelists.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcworkqueue=<n>", strprintf("Set the maximum depth of the work queue to service RPC calls (default: %d)", DEFAULT_HTTP_WORKQUEUE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-server", "Accept command line and JSON-RPC commands", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    if (can_listen_ipc) {
        argsman.AddArg("-ipcbind=<address>", "Bind to Unix socket address and listen for incoming connections. Valid address values are \"unix\" to listen on the default path, <datadir>/node.sock, or \"unix:/custom/path\" to specify a custom path. Can be specified multiple times to listen on multiple paths. Default behavior is not to listen on any path. If relative paths are specified, they are interpreted relative to the network data directory. If paths include any parent directory components and the parent directories do not exist, they will be created.", ArgsManager::ALLOW_ANY, OptionsCategory::IPC);
    }

#if HAVE_DECL_FORK
    argsman.AddArg("-daemon", strprintf("Run in the background as a daemon and accept commands (default: %d)", DEFAULT_DAEMON), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-daemonwait", strprintf("Wait for initialization to be finished before exiting. This implies -daemon (default: %d)", DEFAULT_DAEMONWAIT), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#else
    hidden_args.emplace_back("-daemon");
    hidden_args.emplace_back("-daemonwait");
#endif

    CStats::AddStatsOptions();

    // Add the hidden options
    argsman.AddHiddenArgs(hidden_args);
}

#if HAVE_SYSTEM
static void StartupNotify(const ArgsManager& args)
{
    for (const std::string& command : args.GetArgs("-startupnotify")) {
        std::thread t(runCommand, command);
        t.detach(); // thread runs free
    }
}
#endif

static bool AppInitServers(NodeContext& node)
{
    const ArgsManager& args = *Assert(node.args);
    if (!InitHTTPServer(*Assert(node.shutdown_signal))) {
        return false;
    }
    StartRPC();
    node.rpc_interruption_point = RpcInterruptionPoint;
    if (!StartHTTPRPC(&node))
        return false;
    if (args.GetBoolArg("-rest", DEFAULT_REST_ENABLE)) StartREST(&node);
    StartHTTPServer();
    return true;
}

// Parameter interaction based on rules
void InitParameterInteraction(ArgsManager& args)
{
    const auto is_connect_enable_toggle = [](const std::vector<std::string>& connect_args) {
        if (connect_args.size() != 1) return false;
        const std::string normalized{ToLower(util::TrimString(connect_args.front()))};
        return normalized == "1" || normalized == "true";
    };
    const auto connect_args = args.GetArgs("-connect");
    const bool connect_specified = !connect_args.empty() && !is_connect_enable_toggle(connect_args);

    if (args.GetBoolArg("-corepolicy", DEFAULT_COREPOLICY)) {
        args.SoftSetArg("-incrementalrelayfee", FormatMoney(CORE_INCREMENTAL_RELAY_FEE));
        if (!args.IsArgSet("-minrelaytxfee")) {
            args.ForceSetArg("-minrelaytxfee", FormatMoney(std::max(ParseMoney(args.GetArg("-incrementalrelayfee", "")).value_or(0), CORE_INCREMENTAL_RELAY_FEE)));
        }
        args.SoftSetArg("-blockmintxfee", "0.00000001");
        args.SoftSetArg("-blockreconstructionextratxn", "100");
        args.SoftSetArg("-blockreconstructionextratxnsize", strprintf("%s", std::numeric_limits<size_t>::max() / 1000000 + 1));
        args.SoftSetArg("-bytespersigopstrict", "0");
        args.SoftSetArg("-mempooltruc", "enforce");
        args.SoftSetArg("-permitephemeral", "anchor,send,dust");
        args.SoftSetArg("-spkreuse", "allow");
        args.SoftSetArg("-blockprioritysize", "0");
        args.SoftSetArg("-blockmaxsize", "24000000");
        args.SoftSetArg("-blockmaxweight", "24000000");

        // BTX is a financial-only chain. The datacarrier / bare-output / parasite
        // / token relay filters exist to keep inscription and content-storage
        // meta-protocols off the chain (inscription-elimination plan, Pillar 6).
        // On mainnet, -corepolicy MUST NOT be able to re-loosen those filters back
        // to upstream Bitcoin Core defaults; only the neutral fee/block/mempool
        // ergonomics above are applied. On regtest/testnet the full upstream
        // loosening is preserved so tests can build arbitrary outputs.
        if (args.GetChainType() != ChainType::MAIN) {
            args.SoftSetArg("-acceptnonstddatacarrier", "1");
            args.SoftSetArg("-permitbaredatacarrier", "1");
            args.SoftSetArg("-permitbarepubkey", "1");
            args.SoftSetArg("-permitbaremultisig", "1");
            args.SoftSetArg("-rejectparasites", "0");
            args.SoftSetArg("-datacarriercost", "0.25");
            args.SoftSetArg("-datacarrierfullcount", "0");
            args.SoftSetArg("-maxtxlegacysigops", strprintf("%s", std::numeric_limits<unsigned int>::max()));
            args.SoftSetArg("-maxscriptsize", strprintf("%s", std::numeric_limits<unsigned int>::max()));
        } else {
            LogPrintf("-corepolicy: ignoring datacarrier/bare-output/parasite/token relay loosenings on mainnet; BTX financial-only relay policy is enforced\n");
        }
    }

    // when specifying an explicit binding address, you want to listen on it
    // even when -connect or -proxy is specified
    if (!args.GetArgs("-bind").empty()) {
        if (args.SoftSetBoolArg("-listen", true))
            LogInfo("parameter interaction: -bind set -> setting -listen=1\n");
    }
    if (!args.GetArgs("-whitebind").empty()) {
        if (args.SoftSetBoolArg("-listen", true))
            LogInfo("parameter interaction: -whitebind set -> setting -listen=1\n");
    }

    if (connect_specified || args.IsArgNegated("-connect") || args.GetIntArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS) <= 0) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        // do the same when connections are disabled
        if (args.SoftSetBoolArg("-dnsseed", false))
            LogInfo("parameter interaction: -connect or -maxconnections=0 set -> setting -dnsseed=0\n");
        if (args.SoftSetBoolArg("-listen", false))
            LogInfo("parameter interaction: -connect or -maxconnections=0 set -> setting -listen=0\n");
        // Nor let the mining chain guard add the compiled peer mesh. An explicit
        // -miningpeermesh is the operator's own list, so its refresh stays on.
        if (!args.IsArgSet("-miningpeermesh") && args.SoftSetBoolArg("-miningchainguarddefaultmesh", false))
            LogInfo("parameter interaction: -connect or -maxconnections=0 set -> setting -miningchainguarddefaultmesh=0\n");
    }

    std::string proxy_arg = args.GetArg("-proxy", "");
    if (proxy_arg != "" && proxy_arg != "0") {
        // to protect privacy, do not listen by default if a default proxy server is specified
        if (args.SoftSetBoolArg("-listen", false))
            LogInfo("parameter interaction: -proxy set -> setting -listen=0\n");
        // to protect privacy, do not map ports when a proxy is set. The user may still specify -listen=1
        // to listen locally, so don't rely on this happening through -listen below.
        if (args.SoftSetBoolArg("-upnp", false))
            LogInfo("parameter interaction: -proxy set -> setting -upnp=0\n");
        if (args.SoftSetBoolArg("-natpmp", false)) {
            LogInfo("parameter interaction: -proxy set -> setting -natpmp=0\n");
        }
#ifdef ENABLE_MODELNET
        // The model helper listens on all interfaces and does not use -proxy.
        // With -listen=1 (an onion service) the -listen=0 rule below does not
        // apply, so keep the model port closed here unless -modelbind is set.
        if (args.SoftSetArg("-modelbind", "off")) {
            LogInfo("parameter interaction: -proxy set -> setting -modelbind=off\n");
        }
#endif
        // to protect privacy, do not discover addresses by default
        if (args.SoftSetBoolArg("-discover", false))
            LogInfo("parameter interaction: -proxy set -> setting -discover=0\n");
    }

    if (!args.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        if (args.SoftSetBoolArg("-upnp", false))
            LogInfo("parameter interaction: -listen=0 -> setting -upnp=0\n");
        if (args.SoftSetBoolArg("-natpmp", false)) {
            LogInfo("parameter interaction: -listen=0 -> setting -natpmp=0\n");
        }
        if (args.SoftSetBoolArg("-discover", false))
            LogInfo("parameter interaction: -listen=0 -> setting -discover=0\n");
        if (args.SoftSetBoolArg("-listenonion", false))
            LogInfo("parameter interaction: -listen=0 -> setting -listenonion=0\n");
        if (args.SoftSetBoolArg("-i2pacceptincoming", false)) {
            LogInfo("parameter interaction: -listen=0 -> setting -i2pacceptincoming=0\n");
        }
#ifdef ENABLE_MODELNET
        // The model helper's PQ1 port accepts connections from outside too.
        // Keep it closed unless the operator sets -modelbind.
        if (args.SoftSetArg("-modelbind", "off")) {
            LogInfo("parameter interaction: -listen=0 -> setting -modelbind=off\n");
        }
#endif
    }

#ifdef ENABLE_MODELNET
    {
        // A node restricted to non-IP networks, or bound to loopback only (for
        // example behind a local Tor onion service), must not open the model
        // helper's PQ1 port on all interfaces.
        bool only_non_ip{false};
        if (args.IsArgSet("-onlynet")) {
            only_non_ip = true;
            for (const std::string& net : args.GetArgs("-onlynet")) {
                const std::string n{ToLower(net)};
                if (n == "ipv4" || n == "ipv6") only_non_ip = false;
            }
        }
        const std::vector<std::string> binds{args.GetArgs("-bind")};
        bool loopback_bind{!binds.empty()};
        for (const std::string& bind : binds) {
            uint16_t port{0};
            std::string host;
            const std::string addr{bind.substr(0, bind.find('='))};
            const auto parsed{SplitHostPort(addr, port, host) ? LookupHost(host, /*fAllowLookup=*/false) : std::nullopt};
            if (!parsed || !parsed->IsLocal()) loopback_bind = false;
        }
        if (only_non_ip && args.SoftSetArg("-modelbind", "off")) {
            LogInfo("parameter interaction: -onlynet without ipv4/ipv6 -> setting -modelbind=off\n");
        }
        if (loopback_bind && args.SoftSetArg("-modelbind", "off")) {
            LogInfo("parameter interaction: -bind on loopback only -> setting -modelbind=off\n");
        }
    }
#endif

    if (!args.GetArgs("-externalip").empty()) {
        // if an explicit public IP is specified, do not try to find others
        if (args.SoftSetBoolArg("-discover", false))
            LogInfo("parameter interaction: -externalip set -> setting -discover=0\n");
    }

    if (args.GetArg("-matmulvalidation", "consensus") == "relay") {
        if (args.SoftSetBoolArg("-blocksonly", true)) {
            LogInfo("parameter interaction: -matmulvalidation=relay -> setting -blocksonly=1\n");
        }
    }

    if (args.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY)) {
        // disable whitelistrelay in blocksonly mode
        if (args.SoftSetBoolArg("-whitelistrelay", false))
            LogInfo("parameter interaction: -blocksonly=1 -> setting -whitelistrelay=0\n");
        // Reduce default mempool size in blocksonly mode to avoid unexpected resource usage,
        // but never below the descendant-size-derived minimum required by mempool policy.
        constexpr int64_t kDescendantLimitVBytes = static_cast<int64_t>(DEFAULT_DESCENDANT_SIZE_LIMIT_KVB) * 1'000;
        const int min_blocksonly_mempool_mb = static_cast<int>(
            (maxmempoolMinimumBytes(kDescendantLimitVBytes) + 999'999) / 1'000'000);
        const int blocksonly_mempool_mb = std::max(static_cast<int>(DEFAULT_BLOCKSONLY_MAX_MEMPOOL_SIZE_MB),
                                                   min_blocksonly_mempool_mb);
        if (args.SoftSetArg("-maxmempool", ToString(blocksonly_mempool_mb)))
            LogInfo("parameter interaction: -blocksonly=1 -> setting -maxmempool=%d\n", blocksonly_mempool_mb);
        InitWarning(_("This node is running -blocksonly=1. A mining or submit node must relay blocks aggressively (-blocksonly=0); otherwise winning blocks may never reach the ExactReplay signer and will orphan even on the attested chain."));
    }

    // Forcing relay from whitelisted hosts implies we will accept relays from them in the first place.
    if (args.GetBoolArg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY)) {
        if (args.SoftSetBoolArg("-whitelistrelay", true))
            LogInfo("parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n");
    }
    const auto onlynets = args.GetArgs("-onlynet");
    if (!onlynets.empty()) {
        bool clearnet_reachable = std::any_of(onlynets.begin(), onlynets.end(), [](const auto& net) {
            const auto n = ParseNetwork(net);
            return n == NET_IPV4 || n == NET_IPV6;
        });
        if (!clearnet_reachable && args.SoftSetBoolArg("-dnsseed", false)) {
            LogInfo("parameter interaction: -onlynet excludes IPv4 and IPv6 -> setting -dnsseed=0\n");
        }
        // The compiled mining peer mesh is clearnet host names. An explicit
        // -miningpeermesh is the operator's own list, so its refresh stays on.
        if (!clearnet_reachable && !args.IsArgSet("-miningpeermesh") &&
            args.SoftSetBoolArg("-miningchainguarddefaultmesh", false)) {
            LogInfo("parameter interaction: -onlynet excludes IPv4 and IPv6 -> setting -miningchainguarddefaultmesh=0\n");
        }
    }
}

/**
 * Initialize global loggers.
 *
 * Note that this is called very early in the process lifetime, so you should be
 * careful about what global state you rely on here.
 */
void InitLogging(const ArgsManager& args)
{
    init::SetLoggingOptions(args);
    init::LogPackageVersion();
}

namespace { // Variables internal to initialization process only

int nMaxConnections;
int available_fds;
ServiceFlags g_local_services = ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS | NODE_SHIELDED);
int64_t peer_connect_timeout;
std::set<BlockFilterType> g_enabled_filter_types;

class CleanseStringOnExit
{
public:
    explicit CleanseStringOnExit(std::string& value) : m_value{value} {}
    ~CleanseStringOnExit()
    {
        memory_cleanse(m_value.data(), m_value.size());
    }

    CleanseStringOnExit(const CleanseStringOnExit&) = delete;
    CleanseStringOnExit& operator=(const CleanseStringOnExit&) = delete;

private:
    std::string& m_value;
};

} // namespace

[[noreturn]] static void new_handler_terminate()
{
    // Rather than throwing std::bad-alloc if allocation fails, terminate
    // immediately to (try to) avoid chain corruption.
    // Since logging may itself allocate memory, set the handler directly
    // to terminate first.
    std::set_new_handler(std::terminate);
    LogError("Out of memory. Terminating.\n");

    // The log was successful, terminate now.
    std::terminate();
};

bool AppInitBasicSetup(const ArgsManager& args, std::atomic<int>& exit_status)
{
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, 0));
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable heap terminate-on-corruption
    HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
#endif
    if (!SetupNetworking()) {
        return InitError(Untranslated("Initializing networking failed."));
    }

#ifndef WIN32
    // Clean shutdown on SIGTERM
    registerSignalHandler(SIGTERM, HandleSIGTERM);
    registerSignalHandler(SIGINT, HandleSIGTERM);

    // Reopen debug.log on SIGHUP
    registerSignalHandler(SIGHUP, HandleSIGHUP);

    // Ignore SIGPIPE, otherwise it will bring the daemon down if the client closes unexpectedly
    signal(SIGPIPE, SIG_IGN);
#else
    SetConsoleCtrlHandler(consoleCtrlHandler, true);
#endif

    std::set_new_handler(new_handler_terminate);

    return true;
}

std::string DefaultMatMulRCExecutionMode(const CChainParams& chainparams)
{
    // Activation-aware, not a constant. auto-fallback was correct only while
    // every public net pinned nMatMulRCHeight to INT32_MAX: it let
    // pre-activation and CI nodes run the portable oracle. Once a chain carries
    // a finite RC height, that same default silently leaves the CPU ExactReplay
    // path reachable on an activated network, where a full-round host replay
    // does not fit the relay budget -- so a node would appear to validate while
    // falling arbitrarily far behind. Above a configured activation the default
    // fails closed; an operator who genuinely wants fallback must say so.
    //
    // Regtest is deliberately exempt. It sets finite RC heights as a matter of
    // course -- that is how the activation boundary is exercised at all -- and
    // runs toy dimensions on hosts with no qualified accelerator, so a strict
    // default there fails closed against the harness rather than against a real
    // risk. Regtest asks for strict-device explicitly when that is under test.
    if (chainparams.GetChainType() == ChainType::REGTEST) return "auto-fallback";
    return chainparams.GetConsensus().nMatMulRCHeight !=
                   std::numeric_limits<int32_t>::max()
               ? "strict-device"
               : "auto-fallback";
}

bool RefuseUnverifiableMatMulConsensusStartup(
    const CChainParams& chainparams,
    const std::string& validation_mode,
    bool strict_device_ready,
    bool allow_unverifiable_startup)
{
    // 0.34.5: an ordinary operator (CPU tarball, or `git clone && cmake
    // --build` of a tag whose fingerprint no longer matches the sealed
    // goldens) must be able to start. Exiting here made a fresh datadir
    // indistinguishable from a seed/discovery failure, and it made every
    // source build require a diagnostic flag. Mining and
    // NODE_MATMUL_CONSENSUS stay fail-closed in the caller; this predicate
    // no longer aborts startup. Arguments are kept so tests can name the
    // historical inputs.
    (void)chainparams;
    (void)validation_mode;
    (void)strict_device_ready;
    (void)allow_unverifiable_startup;
    return false;
}

MatMulRCRuntimeReprobeResult RunUnavailableMatMulRCRuntimeReprobe(
    const bool strict_device_ready,
    const std::string& provider,
    const std::function<std::pair<bool, std::string>(const std::string&)>& probe)
{
    MatMulRCRuntimeReprobeResult result;
    result.provider = provider;
    if (strict_device_ready || provider.empty() || !probe) {
        result.reason = strict_device_ready ? "strict_device_ready" :
            (provider.empty() ? "no_runtime_candidate" : "probe_unavailable");
        return result;
    }

    result.attempted = true;
    auto [available, reason] = probe(provider);
    result.runtime_candidate_available = available;
    result.reason = reason.empty()
        ? (available ? "runtime_identity_available"
                     : "runtime_identity_unavailable")
        : std::move(reason);
    return result;
}

bilingual_str MatMulRCNextBlockUnverifiableWarning(
    const int32_t rc_activation_height,
    const std::optional<int> tip_height,
    const std::string& provider,
    const std::string& reason)
{
    const std::string shown_provider{provider.empty() ? "unavailable" : provider};
    const std::string shown_reason{reason.empty() ? "strict_device_not_ready" : reason};
    if (tip_height && *tip_height >= int64_t{rc_activation_height} - 1) {
        return strprintf(
            _("CRITICAL: MatMul RC strict-device validation is unavailable. "
              "This node is at height %d and cannot connect block %d; MatMul "
              "consensus-validator and attestation-archive services are "
              "withheld. provider=%s reason=%s. To advance, either restart "
              "with a qualified strict-device GPU under "
              "-matmulvalidation=consensus, or run -matmulvalidation=trusted "
              "with at least two -matmultrustedpubkey pins and "
              "-matmultrustedthreshold=2 (mainnet refuses 1-of-1 unless "
              "-allowsinglekeytrustedmirror=1). Pins added while staying on "
              "-matmulvalidation=consensus do not skip ExactReplay. "
              "-matmulvalidation=relay only introduces peers and is not a "
              "chain-tip oracle."),
            *tip_height, int64_t{*tip_height} + 1, shown_provider, shown_reason);
    }
    return strprintf(
        _("CRITICAL: MatMul RC strict-device validation is unavailable. "
          "The next MatMul RC block at or after activation height %d "
          "cannot be independently verified by this node; MatMul "
          "consensus-validator and attestation-archive services are "
          "withheld. provider=%s reason=%s. Runtime presence is "
          "re-probed on a bounded cooldown, but presence alone is not "
          "qualification. Restart with a provider that passes the "
          "full self-qualification and production canary, or run as a "
          "trusted archive / discovery relay if this process is not a "
          "consensus validator."),
        rc_activation_height, shown_provider, shown_reason);
}

/** Refuse governor and model options whose value cannot be read. They used to
 * fall back to the default, or to 0, without a message. An empty value keeps
 * the default for the model options. */
static bool CheckGovernorAndModelOptions(const ArgsManager& args)
{
    for (const std::string name : {"-miningmaxintensity", "-governoridleseconds", "-governorcooldownseconds"}) {
        if (!args.IsArgSet(name)) continue;
        const std::string value{args.GetArg(name, "")};
        if (value.find_first_of("0123456789") == std::string::npos) {
            return InitError(strprintf(_("Invalid %s value '%s': it must be a number."), name, value));
        }
    }
#ifdef ENABLE_MODELNET
    if (!args.GetBoolArg("-modelnet", true)) return true;
    std::string err;
    uint64_t bytes{0};
    const std::string storage{args.GetArg("-modelstorage", "auto")};
    modelnet::StorageMode storage_mode;
    if (!storage.empty() && !modelnet::ParseModelStorage(storage, storage_mode, bytes, err)) {
        return InitError(strprintf(_("Invalid -modelstorage value '%s' (%s): use auto, 0 or a size such as 80GiB."), storage, err));
    }
    for (const std::string name : {"-modelstorageautocap", "-modelfreespacereserve", "-modeluploadlimit"}) {
        const std::string value{args.GetArg(name, "")};
        if (value.empty() || (name == "-modeluploadlimit" && value == "auto")) continue;
        if (!modelnet::ParseModelBytes(value, bytes, err)) {
            return InitError(strprintf(_("Invalid %s value '%s' (%s): use a number with an optional unit such as KiB, MiB or GiB."), name, value, err));
        }
    }
    const std::string seed{args.GetArg("-modelseed", "")};
    modelnet::SeedMode seed_mode;
    if (!seed.empty() && !modelnet::SeedModeFromName(seed, seed_mode)) {
        return InitError(strprintf(_("Invalid -modelseed value '%s': use auto, manual or off."), seed));
    }
#endif
    return true;
}

bool AppInitParameterInteraction(const ArgsManager& args)
{
#ifndef BTX_WALLET_CRYPTOCORE
    if (args.IsArgSet("-walletcryptocoremanifest")) return InitError(Untranslated("This build does not include optional CryptoCore wallet protection"));
#endif
    if (args.GetBoolArg("-walletcryptocoretest", false) && args.GetChainType() != ChainType::REGTEST)
        return InitError(Untranslated("Unqualified CryptoCore wallet test mode is restricted to regtest"));
    const CChainParams& chainparams = Params();
    // ********************************************************* Step 2: parameter interactions

    // also see: InitParameterInteraction()

    // Error if network-specific options (-addnode, -connect, etc) are
    // specified in default section of config file, but not overridden
    // on the command line or in this chain's section of the config file.
    ChainType chain = args.GetChainType();
    if (chain == ChainType::SIGNET) {
        LogPrintf("Signet derived magic (message start): %s\n", HexStr(chainparams.MessageStart()));
    }
    bilingual_str errors;
    for (const auto& arg : args.GetUnsuitableSectionOnlyArgs()) {
        errors += strprintf(_("Config setting for %s only applied on %s network when in [%s] section."), arg, ChainTypeToString(chain), ChainTypeToString(chain)) + Untranslated("\n");
    }

    if (!errors.empty()) {
        return InitError(errors);
    }

    // Testnet3 deprecation warning
    if (chain == ChainType::TESTNET) {
        LogInfo("Warning: Support for testnet3 is deprecated and will be removed in an upcoming release. Consider switching to testnet4.\n");
    }

    // Warn if unrecognized section name are present in the config file.
    bilingual_str warnings;
    for (const auto& section : args.GetUnrecognizedSections()) {
        warnings += Untranslated(strprintf("%s:%i ", section.m_file, section.m_line)) + strprintf(_("Section [%s] is not recognized."), section.m_name) + Untranslated("\n");
    }

    if (!warnings.empty()) {
        InitWarning(warnings);
    }

    if (!CheckGovernorAndModelOptions(args)) return false;

    const bool auto_update_enabled = node::AutoUpdateEnabled(args, chain);
    if (auto_update_enabled) {
        const int64_t interval = args.GetIntArg("-autoupdateinterval", node::DEFAULT_AUTOUPDATE_INTERVAL_SECONDS);
        if (interval < 1 || interval > 24 * 60 * 60) {
            return InitError(_("-autoupdateinterval must be between 1 and 86400 seconds."));
        }
        const int64_t initial_delay = args.GetIntArg("-autoupdateinitialdelay", node::DEFAULT_AUTOUPDATE_INITIAL_DELAY_SECONDS);
        if (initial_delay < 0 || initial_delay > 24 * 60 * 60) {
            return InitError(_("-autoupdateinitialdelay must be between 0 and 86400 seconds."));
        }
        const int64_t initial_jitter = args.GetIntArg("-autoupdateinitialjitter", node::DEFAULT_AUTOUPDATE_INITIAL_JITTER_SECONDS);
        if (initial_jitter < 0 || initial_jitter > 24 * 60 * 60) {
            return InitError(_("-autoupdateinitialjitter must be between 0 and 86400 seconds."));
        }
        const int64_t retry_interval = args.GetIntArg("-autoupdateretryinterval", node::DEFAULT_AUTOUPDATE_RETRY_SECONDS);
        if (retry_interval < 1 || retry_interval > 24 * 60 * 60) {
            return InitError(_("-autoupdateretryinterval must be between 1 and 86400 seconds."));
        }
        if (args.IsArgSet("-autoupdatecohort")) {
            const int64_t cohort = args.GetIntArg("-autoupdatecohort", 0);
            if (cohort < 0 || cohort > 99) {
                return InitError(_("-autoupdatecohort must be between 0 and 99."));
            }
        }
        const bool dev_origin = args.GetBoolArg("-autoupdatedevorigin", false);
        const std::string manifest_url = args.GetArg("-autoupdatemanifesturl", std::string{node::DEFAULT_AUTOUPDATE_MANIFEST_URL});
        const std::string trusted_origin = args.GetArg("-autoupdatetrustedorigin", std::string{node::DEFAULT_AUTOUPDATE_TRUSTED_ORIGIN});
        if (!node::AutoUpdateUrlMatchesTrustedOrigin(manifest_url, trusted_origin, dev_origin)) {
            return InitError(_("-autoupdatemanifesturl must be on -autoupdatetrustedorigin, and must use HTTPS unless -autoupdatedevorigin is set."));
        }
        const std::string release_pubkey = args.GetArg("-autoupdatepubkey", std::string{node::DEFAULT_AUTOUPDATE_RELEASE_PUBKEY});
        const std::string release_pubkey_algo = args.GetArg("-autoupdatepubkeyalgo", std::string{node::DEFAULT_AUTOUPDATE_RELEASE_PUBKEY_ALGO});
        // Empty/"0" makes auto-update inert. Skip the scheme restriction so a leftover
        // -autoupdatepubkeyalgo=secp256k1 cannot block start when the key is already off.
        if (!release_pubkey.empty() && release_pubkey != "0") {
            const auto release_pubkey_hex_len = node::AutoUpdateReleasePubkeyHexLength(release_pubkey_algo);
            if (!release_pubkey_hex_len) {
                return InitError(_("-autoupdatepubkeyalgo must be ml-dsa-44 or slh-dsa-128s."));
            }
            if (release_pubkey.size() != *release_pubkey_hex_len || !IsHex(release_pubkey)) {
                return InitError(strprintf(_("-autoupdatepubkey must be a %s public key hex string (%d hex characters), or 0 to make auto-update inert."), release_pubkey_algo, *release_pubkey_hex_len));
            }
        }
        if (args.GetArg("-autoupdatepython", "python3").empty()) {
            return InitError(_("-autoupdatepython must not be empty."));
        }
    }

    bool rpcpassword_on_cmdline{false};
    args.LockSettings([&](const common::Settings& settings) {
        rpcpassword_on_cmdline = settings.command_line_options.count("rpcpassword") > 0;
    });
    if (rpcpassword_on_cmdline) {
        InitWarning(_("-rpcpassword was given on the command line, which leaks the RPC password through process listings. Use cookie authentication, hashed -rpcauth, or put rpcpassword in the configuration file with restricted permissions."));
    }

    if (!fs::is_directory(args.GetBlocksDirPath())) {
        return InitError(strprintf(_("Specified blocks directory \"%s\" does not exist."), args.GetArg("-blocksdir", "")));
    }

    // parse and validate enabled filter types
    std::string blockfilterindex_value = args.GetArg("-blockfilterindex", DEFAULT_BLOCKFILTERINDEX);
    if (blockfilterindex_value == "" || blockfilterindex_value == "1") {
        g_enabled_filter_types = {BlockFilterType::BASIC};
    } else if (blockfilterindex_value != "0") {
        const std::vector<std::string> names = args.GetArgs("-blockfilterindex");
        for (const auto& name : names) {
            BlockFilterType filter_type;
            if (!BlockFilterTypeByName(name, filter_type)) {
                return InitError(strprintf(_("Unknown -blockfilterindex value %s."), name));
            }
            g_enabled_filter_types.insert(filter_type);
        }
    }

    // Signal NODE_P2P_V2 if BIP324 v2 transport is enabled.
    if (args.GetBoolArg("-v2transport", DEFAULT_V2_TRANSPORT)) {
        g_local_services = ServiceFlags(g_local_services | NODE_P2P_V2);
    } else if (args.GetBoolArg("-v2onlyclearnet", false)) {
        return InitError(_("Cannot set -v2onlyclearnet to true when v2transport is disabled."));
    } else if (args.GetBoolArg("-v2pqonly", false)) {
        // Without v2transport every connection is v1 and -v2pqonly would never be checked.
        return InitError(_("Cannot set -v2pqonly to true when v2transport is disabled."));
    }

    // Signal NODE_COMPACT_FILTERS if peerblockfilters and basic filters index are both enabled.
    if (args.GetBoolArg("-peerblockfilters", DEFAULT_PEERBLOCKFILTERS)) {
        if (g_enabled_filter_types.count(BlockFilterType::BASIC) != 1) {
            return InitError(_("Cannot set -peerblockfilters without -blockfilterindex."));
        }

        g_local_services = ServiceFlags(g_local_services | NODE_COMPACT_FILTERS);
    }

    // Mainnet permits independent consensus, the explicit operator-trusted
    // mirror, or a discovery relay that is not MatMul authority. Economic/SPV
    // still skip the required authority entirely and remain forbidden.
    const std::string matmul_validation_mode = args.GetArg("-matmulvalidation", "consensus");
    if (chainparams.GetChainType() == ChainType::REGTEST && matmul_validation_mode == "consensus") {
        LogInfo("regtest: -matmulvalidation=consensus requires ExactReplay before activation after the profile height. A CPU-only local test can set -matmulvalidation=economic. Transaction and script validation are unchanged.\n");
    }
    if (chainparams.GetChainType() == ChainType::MAIN &&
        matmul_validation_mode != "consensus" &&
        matmul_validation_mode != "trusted" &&
        matmul_validation_mode != "relay") {
        return InitError(_("MatMul validation mode on mainnet must be 'consensus', explicitly configured 'trusted', or 'relay'. Economic/SPV modes skip MatMul authority and are unsafe. Use -matmulvalidation=relay for public DNS/addnode hosts that only introduce peers."));
    }
    if (matmul_validation_mode != "consensus" &&
        matmul_validation_mode != "trusted" &&
        matmul_validation_mode != "relay" &&
        matmul_validation_mode != "economic" &&
        matmul_validation_mode != "spv") {
        return InitError(strprintf(
            _("Invalid -matmulvalidation value (%s). Valid values: consensus, trusted, relay, economic, spv"),
            matmul_validation_mode));
    }

    const bool trusted_mirror_mode{matmul_validation_mode == "trusted"};
    if (trusted_mirror_mode &&
        chainparams.GetConsensus().nMatMulRCProfile != 1) {
        return InitError(_("Trusted MatMul mirrors support only RC Profile 1 ExactReplay attestations; the configured network selects a different RC profile."));
    }
    const auto trusted_key_args{args.GetArgs("-matmultrustedpubkey")};
    const auto signer_keyfile{
        args.GetPathArg("-matmulattestationsignerkeyfile", {})};
    const auto pq_signer_keyfile{
        args.GetPathArg("-matmulattestationsignerpqfile", {})};
    const std::string inline_signer{
        args.GetArg("-matmulattestationsignerkey", "")};
    if (!signer_keyfile.empty() && !inline_signer.empty()) {
        return InitError(_("Use only one of -matmulattestationsignerkeyfile and -matmulattestationsignerkey."));
    }

    std::vector<CPubKey> trusted_signers;
    trusted_signers.reserve(trusted_key_args.size() + 1);
    for (const auto& encoded : trusted_key_args) {
        const CPubKey pubkey{ParseHex(encoded)};
        if (!pubkey.IsCompressed() || !pubkey.IsFullyValid()) {
            return InitError(strprintf(
                _("Invalid compressed public key in -matmultrustedpubkey: %s"),
                encoded));
        }
        // N must count INDEPENDENT attesting parties. A repeated key inflates
        // N without adding an independent signer, which would let
        // "-matmultrustedpubkey=X -matmultrustedpubkey=X
        // -matmultrustedthreshold=2" pass every M-of-N minimum while the
        // quorum still rests on a single private key. The store constructor
        // also rejects duplicates, but only in AppInitMain, after
        // daemonization; reject here so the operator sees the reason on the
        // terminal that started the node.
        if (std::find(trusted_signers.begin(), trusted_signers.end(),
                      pubkey) != trusted_signers.end()) {
            return InitError(strprintf(
                _("Duplicate -matmultrustedpubkey: %s. Every trusted signer must be a distinct key; a repeated key raises N without adding an independent attestation authority."),
                encoded));
        }
        trusted_signers.push_back(pubkey);
    }

    const auto trusted_pq_args{args.GetArgs("-matmultrustedpqpubkey")};
    std::vector<std::vector<unsigned char>> trusted_pq_signers;
    trusted_pq_signers.reserve(trusted_pq_args.size() + 1);
    for (const auto& encoded : trusted_pq_args) {
        const auto pubkey{ParseHex(encoded)};
        if (pubkey.size() != matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK) {
            return InitError(strprintf(
                _("Invalid ML-DSA-44 public key in -matmultrustedpqpubkey (need %u bytes): %s"),
                matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK, encoded));
        }
        if (std::find(trusted_pq_signers.begin(), trusted_pq_signers.end(),
                      pubkey) != trusted_pq_signers.end()) {
            return InitError(strprintf(
                _("Duplicate -matmultrustedpqpubkey: %s. Every trusted PQ signer must be a distinct key; a repeated key raises N without adding an independent attestation authority."),
                encoded));
        }
        trusted_pq_signers.push_back(pubkey);
    }

    const auto blocklist_args{args.GetArgs("-matmulattestationblocklist")};
    std::vector<CPubKey> attestation_blocklist;
    std::vector<std::vector<unsigned char>> attestation_pq_blocklist;
    attestation_blocklist.reserve(blocklist_args.size());
    attestation_pq_blocklist.reserve(blocklist_args.size());
    for (const auto& encoded : blocklist_args) {
        if (!IsHex(encoded)) {
            return InitError(strprintf(
                _("Invalid hex in -matmulattestationblocklist: %s"),
                encoded));
        }
        const std::vector<unsigned char> raw{ParseHex(encoded)};
        if (raw.size() == matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK) {
            if (std::find(attestation_pq_blocklist.begin(),
                          attestation_pq_blocklist.end(),
                          raw) != attestation_pq_blocklist.end()) {
                return InitError(strprintf(
                    _("Duplicate -matmulattestationblocklist: %s"),
                    encoded));
            }
            attestation_pq_blocklist.push_back(raw);
            continue;
        }
        const CPubKey pubkey{raw};
        if (!pubkey.IsCompressed() || !pubkey.IsFullyValid()) {
            return InitError(strprintf(
                _("Invalid compressed or ML-DSA-44 public key in -matmulattestationblocklist: %s"),
                encoded));
        }
        if (std::find(attestation_blocklist.begin(), attestation_blocklist.end(),
                      pubkey) != attestation_blocklist.end()) {
            return InitError(strprintf(
                _("Duplicate -matmulattestationblocklist: %s"),
                encoded));
        }
        attestation_blocklist.push_back(pubkey);
    }

    std::string signer_text;
    CleanseStringOnExit cleanse_signer_text{signer_text};
    if (!signer_keyfile.empty()) {
        const fs::path path{
            AbsPathForConfigVal(args, signer_keyfile)};
        std::ifstream stream{path};
        if (!stream.is_open() || !std::getline(stream, signer_text)) {
            return InitError(strprintf(
                _("Cannot read MatMul attestation signing key file %s"),
                fs::PathToString(path)));
        }
        std::string unexpected;
        if (std::getline(stream, unexpected) &&
            !util::TrimString(unexpected).empty()) {
            return InitError(_("-matmulattestationsignerkeyfile must contain exactly one WIF key."));
        }
        signer_text = util::TrimString(signer_text);
    } else if (!inline_signer.empty()) {
        signer_text = inline_signer;
        InitWarning(_("-matmulattestationsignerkey exposes an online signing key through process/config surfaces; use a permission-restricted -matmulattestationsignerkeyfile."));
    }

    std::vector<unsigned char> local_pq_pk;
    std::vector<unsigned char> local_pq_sk;
    if (!pq_signer_keyfile.empty()) {
        const fs::path path{AbsPathForConfigVal(args, pq_signer_keyfile)};
        std::ifstream stream{path};
        std::string line1;
        std::string line2;
        if (!stream.is_open() || !std::getline(stream, line1)) {
            return InitError(strprintf(
                _("Cannot read MatMul attestation PQ signing key file %s"),
                fs::PathToString(path)));
        }
        std::getline(stream, line2);
        std::string extra;
        if (std::getline(stream, extra) && !util::TrimString(extra).empty()) {
            memory_cleanse(line1.data(), line1.size());
            memory_cleanse(line2.data(), line2.size());
            return InitError(_("-matmulattestationsignerpqfile must contain one or two hex lines (pk then sk, or pk||sk)."));
        }
        line1 = util::TrimString(line1);
        line2 = util::TrimString(line2);
        std::vector<unsigned char> first{ParseHex(line1)};
        memory_cleanse(line1.data(), line1.size());
        if (!line2.empty()) {
            local_pq_pk = std::move(first);
            local_pq_sk = ParseHex(line2);
            memory_cleanse(line2.data(), line2.size());
        } else {
            memory_cleanse(line2.data(), line2.size());
            constexpr size_t concat_size{
                matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK +
                matmul::trusted::EXACT_REPLAY_ML_DSA_44_SK};
            if (first.size() != concat_size) {
                memory_cleanse(first.data(), first.size());
                return InitError(_("-matmulattestationsignerpqfile hex must be pk then sk (two lines) or concatenated pk||sk."));
            }
            local_pq_pk.assign(first.begin(),
                               first.begin() +
                                   matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK);
            local_pq_sk.assign(first.begin() +
                                   matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK,
                               first.end());
            memory_cleanse(first.data(), first.size());
        }
        if (local_pq_pk.size() != matmul::trusted::EXACT_REPLAY_ML_DSA_44_PK ||
            local_pq_sk.size() != matmul::trusted::EXACT_REPLAY_ML_DSA_44_SK) {
            memory_cleanse(local_pq_sk.data(), local_pq_sk.size());
            return InitError(_("-matmulattestationsignerpqfile must contain an ML-DSA-44 public key (1312 bytes) and secret key (2560 bytes)."));
        }
    }
    const bool has_local_secp_signer{!signer_text.empty()};
    const bool has_local_pq_signer{!local_pq_sk.empty()};
    const bool has_local_attestation_signer{has_local_secp_signer ||
                                           has_local_pq_signer};

    const int64_t trusted_threshold{
        args.GetIntArg("-matmultrustedthreshold", 1)};
    const bool open_attestors{
        args.GetBoolArg("-matmulopenattestors", false)};
    const int64_t open_threshold_arg{
        args.GetIntArg("-matmulopenthreshold", 0)};
    const int64_t trusted_wait_ms{
        args.GetIntArg("-matmultrustedwaitms", 60'000)};
    bool serve_attestations{
        args.GetBoolArg("-matmulattestationserve",
                        node::matmul_trusted::DefaultMatMulAttestationServe(
                            has_local_attestation_signer,
                            trusted_mirror_mode))};
    if (matmul_validation_mode != "consensus" &&
        has_local_attestation_signer) {
        return InitError(_("Only an independent MatMul consensus validator can load an attestation signing key; remove -matmulattestationsignerkeyfile/-matmulattestationsignerkey/-matmulattestationsignerpqfile from non-consensus nodes."));
    }
    if (serve_attestations &&
        matmul_validation_mode != "consensus" &&
        matmul_validation_mode != "trusted") {
        return InitError(_("Only a MatMul consensus validator or trusted mirror can serve attestations. Set -matmulattestationserve=0 on discovery-relay, economic, and SPV nodes."));
    }
    if (matmul_validation_mode == "relay" &&
        (!trusted_signers.empty() || !trusted_pq_signers.empty() ||
         has_local_attestation_signer ||
         serve_attestations || !attestation_blocklist.empty() ||
         !attestation_pq_blocklist.empty() ||
         open_attestors)) {
        return InitError(_("Discovery relay mode (-matmulvalidation=relay) is not MatMul authority and must not load a pin, signing key, GETMMATTEST serve, attestation blocklist, or open attestors. Archives follow GPU attestors via the pin; this node only introduces peers. Remove those flags or run -matmulvalidation=trusted / consensus."));
    }
    // -matmulattestationserve=1 with no pin and no local WIF used to
    // InitError. systemd Restart=always then crash-loops the node (live:
    // 653 restarts). Keep fail-closed on serving; do not refuse start.
    if (serve_attestations && trusted_signers.empty() &&
        trusted_pq_signers.empty() && !has_local_attestation_signer) {
        InitWarning(_("Ignoring -matmulattestationserve=1: serving GETMMATTEST requires at least one -matmultrustedpubkey/-matmultrustedpqpubkey or a local signer key. Continuing as a normal node with attestation serving disabled."));
        serve_attestations = false;
    }
    const bool attestation_config_requested{
        trusted_mirror_mode || !trusted_signers.empty() ||
        !trusted_pq_signers.empty() ||
        has_local_attestation_signer ||
        serve_attestations ||
        !attestation_blocklist.empty() ||
        !attestation_pq_blocklist.empty()};
    if (attestation_config_requested) {
        if (trusted_signers.empty() && trusted_pq_signers.empty() &&
            !has_local_attestation_signer) {
            return InitError(_("Trusted MatMul attestation operation requires at least one -matmultrustedpubkey/-matmultrustedpqpubkey or a local signer key."));
        }
        const bool secp_seeds_pin{
            has_local_secp_signer &&
            (!open_attestors || trusted_signers.empty() ||
             trusted_signers.size() < static_cast<size_t>(trusted_threshold))};
        const bool pq_already_pinned{
            has_local_pq_signer &&
            std::find(trusted_pq_signers.begin(), trusted_pq_signers.end(),
                      local_pq_pk) != trusted_pq_signers.end()};
        const bool pq_seeds_pin{has_local_pq_signer && !pq_already_pinned};
        const size_t preliminary_signer_capacity{
            trusted_signers.size() + trusted_pq_signers.size() +
            (secp_seeds_pin ? 1 : 0) + (pq_seeds_pin ? 1 : 0)};
        if (trusted_threshold < 1 ||
            static_cast<size_t>(trusted_threshold) >
                preliminary_signer_capacity) {
            return InitError(_("-matmultrustedthreshold must be between 1 and the number of configured signer keys."));
        }
        size_t unblocked_pin_members{0};
        for (const auto& signer : trusted_signers) {
            if (std::find(attestation_blocklist.begin(),
                          attestation_blocklist.end(),
                          signer) == attestation_blocklist.end()) {
                ++unblocked_pin_members;
            }
        }
        for (const auto& signer : trusted_pq_signers) {
            if (std::find(attestation_pq_blocklist.begin(),
                          attestation_pq_blocklist.end(),
                          signer) == attestation_pq_blocklist.end()) {
                ++unblocked_pin_members;
            }
        }
        if (pq_seeds_pin &&
            std::find(attestation_pq_blocklist.begin(),
                      attestation_pq_blocklist.end(),
                      local_pq_pk) == attestation_pq_blocklist.end()) {
            ++unblocked_pin_members;
        }
        // A local secp WIF seeds the pin in FinalizeConfiguration, as counted
        // in preliminary_signer_capacity above. Its pubkey is not known before
        // ECC_Start (it may already be pinned, or blocked), so it only lifts
        // this refusal: the AttestationStore constructor re-checks the
        // blocklist against the finalized pin and still refuses start if the
        // seeded key is blocked. The spare-member warning keeps the known count.
        const size_t unblocked_pin_capacity{
            unblocked_pin_members + (secp_seeds_pin ? 1 : 0)};
        if (unblocked_pin_capacity < static_cast<size_t>(trusted_threshold)) {
            return InitError(strprintf(
                _("-matmulattestationblocklist leaves %u unblocked pin member(s), below -matmultrustedthreshold=%d. Fail-closed: add another independent signer or remove a blocked key before start."),
                unblocked_pin_capacity, trusted_threshold));
        }
        if (unblocked_pin_members == static_cast<size_t>(trusted_threshold) &&
            chainparams.GetChainType() == ChainType::MAIN) {
            InitWarning(strprintf(
                _("This node has no spare unblocked MatMul pin member (%u unblocked signer(s), threshold %d). Blocking one more pin key would stall Profile-1 tips. Configure an extra independent signer."),
                unblocked_pin_members, trusted_threshold));
        }
        if (open_attestors &&
            chainparams.GetChainType() == ChainType::MAIN) {
            InitWarning(_("Open attestors are enabled (-matmulopenattestors=1). Open keys are a directory, not HasQuorum. Do not copy admitted_open_pubkeys into the pin during the M=2 ceremony."));
        }
        if (open_attestors &&
            (open_threshold_arg < 0 ||
             (args.IsArgSet("-matmulopenthreshold") &&
              open_threshold_arg < 1))) {
            return InitError(_("-matmulopenthreshold must be at least 1 when set."));
        }
        if (open_attestors && args.IsArgSet("-matmulopenthreshold") &&
            open_threshold_arg == 1 &&
            chainparams.GetChainType() == ChainType::MAIN) {
            InitWarning(_("This node enables open attestors with -matmulopenthreshold=1. A single admitted GPU key can then satisfy open quorum. Prefer the default max(M, 2) so pin quorum remains the only 1-key path."));
        }
        // Mainnet trusted mirrors skip ExactReplay. M<2 or N<2 is a single
        // stolen WIF hijacking the archive. 0.34 refuses that topology
        // unless -allowsinglekeytrustedmirror=1 (transition override).
        // Test networks keep 1-of-1 so harnesses stay single-signer.
        // Consensus+pin is telemetry and is never refused for 1-of-1.
        const bool allow_single_key_trusted_mirror{
            args.GetBoolArg("-allowsinglekeytrustedmirror", false)};
        if (node::matmul_trusted::MainnetTrustedMirrorRefusesSingleKey(
                trusted_mirror_mode,
                chainparams.GetChainType() == ChainType::MAIN,
                preliminary_signer_capacity,
                trusted_threshold,
                allow_single_key_trusted_mirror)) {
            return InitError(strprintf(
                _("Mainnet trusted MatMul mirrors require at least 2 independent signers and -matmultrustedthreshold=2 (%u signer(s), threshold %d). A 1-of-1 quorum replaces ExactReplay with one key: anyone who steals that WIF can make this node accept MatMul-invalid blocks. Configure a second independent signer (secp or ML-DSA-44), or pass -allowsinglekeytrustedmirror=1 only as an explicit transition override. -matmulvalidation=consensus validates MatMul independently instead."),
                preliminary_signer_capacity, trusted_threshold));
        }
        if (trusted_mirror_mode &&
            chainparams.GetChainType() == ChainType::MAIN &&
            allow_single_key_trusted_mirror &&
            (preliminary_signer_capacity < 2 || trusted_threshold < 2)) {
            InitWarning(strprintf(
                _("This node is a single-key trusted MatMul mirror on mainnet (%u signer(s), threshold %d) started only because -allowsinglekeytrustedmirror=1. Above the Profile-1 activation height the attestation quorum REPLACES ExactReplay. Anyone who steals that key can make this node accept MatMul-invalid blocks. Configure a second independent signer with -matmultrustedthreshold=2 and drop the override."),
                preliminary_signer_capacity, trusted_threshold));
        }
        if (!trusted_mirror_mode &&
            chainparams.GetChainType() == ChainType::MAIN &&
            (preliminary_signer_capacity < 2 || trusted_threshold < 2)) {
            InitWarning(strprintf(
                _("This consensus node tracks a 1-of-1 MatMul attestation quorum on mainnet (%u signer(s), threshold %d). Local ExactReplay remains the MatMul validity check; the pin does not steer FindMostWorkChain or getblocktemplate. The pin is telemetry (GETMMATTEST serve, directory) and local-signer lost-twin recovery only. A stolen pin key cannot make this node skip GPU. Configure additional independent signers (M-of-N) before using the same keys on a trusted-mirror archive."),
                preliminary_signer_capacity, trusted_threshold));
        }
        // Do not DecodeSecret/GetPubKey here. AppInitParameterInteraction
        // runs before bitcoind constructs ECC_Context (bitcoind.cpp).
        // CKey::GetPubKey() calls secp256k1_ec_pubkey_create with a null
        // secp256k1_context_sign and SIGSEGVs at address 0 — <node> 0.34
        // CUDA start, 2026-08-27, kernel: segfault at 0 in
        // secp256k1_ec_pubkey_create. Stage the WIF; derive the pubkey in
        // FinalizeConfiguration after ECC_Start. The collocated-signer
        // warning is emitted from AppInitMain once the store exists.
        matmul::trusted::StoreConfig config;
        config.chain_id = chainparams.GenesisBlock().GetHash();
        config.replay_authority_context =
            node::ComputeMatMulReplayAuthorityContext(chainparams);
        config.trusted_signers = trusted_signers;
        if (pq_seeds_pin) {
            trusted_pq_signers.push_back(local_pq_pk);
        }
        config.trusted_pq_signers = std::move(trusted_pq_signers);
        if (has_local_pq_signer) {
            config.local_pq_pk = std::move(local_pq_pk);
            config.local_pq_sk = std::move(local_pq_sk);
        }
        config.threshold = static_cast<size_t>(trusted_threshold);
        config.blocklist = attestation_blocklist;
        config.pq_blocklist = attestation_pq_blocklist;
        config.open_attestors = open_attestors;
        config.open_threshold =
            open_attestors && args.IsArgSet("-matmulopenthreshold")
                ? static_cast<size_t>(open_threshold_arg)
                : 0;
        std::string configure_error;
        if (!node::matmul_trusted::StageConfiguration(
                std::move(config),
                has_local_secp_signer
                    ? std::optional<std::string>{
                          std::move(signer_text)}
                    : std::nullopt,
                trusted_mirror_mode,
                serve_attestations,
                std::chrono::milliseconds{trusted_wait_ms},
                configure_error)) {
            return InitError(strprintf(
                _("Invalid MatMul trusted-attestation configuration: %s"),
                configure_error));
        }
    } else {
        node::matmul_trusted::Reset();
        if (matmul_validation_mode == "consensus") {
            LogInfo("This consensus node has no -matmultrustedpubkey/-matmultrustedpqpubkey. getmatmultrustedstatus reports configured=false and getmatmulattestedtip is empty, so the node cannot see or follow the attested tip. Mining/submit nodes should set -matmultrustedpubkey or -matmultrustedpqpubkey to the signer key(s) and -matmultrustedthreshold (ExactReplay is unchanged).\n");
        }
    }
    if (trusted_mirror_mode) {
        InitWarning(strprintf(
            _("TRUSTED MATMUL MIRROR ACTIVE: this node delegates Profile-1 ExactReplay to a configured threshold of %d signer(s). It validates block bodies and scripts but is not an independent full consensus validator."),
            trusted_threshold));
    }

    const std::string rc_execution_mode{
        args.GetArg("-matmulrcexecution",
                    DefaultMatMulRCExecutionMode(chainparams))};
    matmul::v4::rc::RCExactReplayExecutionPolicy rc_execution_policy;
    if (rc_execution_mode == "strict-device" ||
        rc_execution_mode == "strict") {
        rc_execution_policy =
            matmul::v4::rc::RCExactReplayExecutionPolicy::StrictDevice;
    } else if (rc_execution_mode == "auto-fallback" ||
               rc_execution_mode == "auto") {
        rc_execution_policy =
            matmul::v4::rc::RCExactReplayExecutionPolicy::AutoFallback;
    } else if (rc_execution_mode == "cpu-diagnostic" ||
               rc_execution_mode == "cpu") {
        rc_execution_policy =
            matmul::v4::rc::RCExactReplayExecutionPolicy::CpuDiagnostic;
    } else {
        return InitError(strprintf(
            _("Invalid -matmulrcexecution value (%s). Valid values: "
              "strict-device, auto-fallback, cpu-diagnostic"),
            rc_execution_mode));
    }
    matmul::v4::rc::SetRCExactReplayExecutionPolicy(
        rc_execution_policy);
    matmul::v4::rc::SetRCExactReplayCpuConfirmation(
        args.GetBoolArg("-matmulrcconfirmcpu", false));
    LogInfo("MatMul RC portable CPU mismatch confirmation: %s\n",
            matmul::v4::rc::GetRCExactReplayCpuConfirmation() ? "enabled (background)" : "disabled (qualified device authority)");

    // Validate invariant: nFastMineHeight must equal nMatMulAsertHeight on all
    // networks.  Misconfiguration silently breaks difficulty adjustment.
    if (chainparams.GetConsensus().fMatMulPOW &&
        chainparams.GetConsensus().nFastMineHeight != chainparams.GetConsensus().nMatMulAsertHeight) {
        return InitError(strprintf(_("CRITICAL: nFastMineHeight (%d) != nMatMulAsertHeight (%d). These MUST be equal for correct difficulty adjustment."),
            chainparams.GetConsensus().nFastMineHeight, chainparams.GetConsensus().nMatMulAsertHeight));
    }

    // Log the configured MatMul accelerator request at startup without
    // forcing a backend capability probe during early init.
    if (chainparams.GetConsensus().fMatMulPOW) {
        const char* const env_backend = std::getenv("BTX_MATMUL_BACKEND");
        const bool explicit_override = env_backend != nullptr && env_backend[0] != '\0';
        const std::string requested_label = explicit_override
            ? std::string{env_backend}
            :
#if defined(__APPLE__)
                std::string{"metal"};
#else
                std::string{"cpu"};
#endif
        LogPrintf("MatMul accelerator request: %s%s\n",
                  requested_label,
                  explicit_override ? "" : " (default)");
    }

    if (matmul_validation_mode == "spv") {
        LogPrintf("WARNING: Running in SPV mode: Phase 2 MatMul validation is disabled.\n");
        LogPrintf("WARNING: This node does not fully validate chain consensus and must not be used for consensus-critical wallet operations.\n");
        InitWarning(_("SPV mode active: this node cannot fully validate MatMul consensus."));
        if (g_wallet_init_interface.HasWalletSupport() && !args.GetBoolArg("-disablewallet", false)) {
            return InitError(_("SPV mode requires -disablewallet=1 to avoid serving wallet users from a non-fully-validating node."));
        }
    }
    if (matmul_validation_mode == "trusted") {
        LogPrintf("WARNING: trusted MatMul mirror mode: exact replay authority is delegated to configured signed attestations; NODE_MATMUL_CONSENSUS is disabled.\n");
    }
    if (matmul_validation_mode == "relay") {
        LogPrintf("WARNING: discovery relay: this node introduces peers only; it is not a chain-tip oracle and does not request or serve GETMMATTEST.\n");
        InitWarning(_("DISCOVERY RELAY: this node is not MatMul authority. It advertises NODE_MATMUL_DISCOVERY, does not serve the block chain (no NODE_NETWORK), and must not be used as getbestblockhash / getblocktemplate. Archives follow GPU attestors via the pin; this host only points at other nodes. Do not put GPU attestor IPs in DNS or addnode."));
        if (g_wallet_init_interface.HasWalletSupport() && !args.GetBoolArg("-disablewallet", false)) {
            return InitError(_("Discovery relay mode requires -disablewallet=1. It is not a chain oracle and must not serve wallet users."));
        }
        // -blocksonly / -whitelistrelay / -maxmempool SoftSet belongs in
        // InitParameterInteraction (non-const ArgsManager). This function
        // takes const ArgsManager and must not SoftSet.
    }

    node::discovery_relay::ResetHiddenNetAddrs();
    for (const auto& encoded : args.GetArgs("-discoveryrelayhideaddr")) {
        const std::optional<CNetAddr> hidden{
            LookupHost(encoded, /*fAllowLookup=*/false)};
        if (!hidden || !hidden->IsValid()) {
            return InitError(strprintf(
                _("Invalid -discoveryrelayhideaddr (%s). Use a literal IP, not a hostname."),
                encoded));
        }
        node::discovery_relay::AddHiddenNetAddr(*hidden);
    }
    if (matmul_validation_mode == "relay") {
        const uint16_t default_port{chainparams.GetDefaultPort()};
        const auto hidden_target = [&](const std::string& arg) -> std::optional<std::string> {
            for (const auto& target : args.GetArgs(arg)) {
                const std::optional<CService> resolved{
                    Lookup(target, default_port, /*fAllowLookup=*/false)};
                if (resolved &&
                    node::discovery_relay::IsHiddenNetAddr(*resolved)) {
                    return target;
                }
            }
            return std::nullopt;
        };
        for (const char* arg : {"-addnode", "-connect", "-seednode"}) {
            if (const auto hit{hidden_target(arg)}) {
                return InitError(strprintf(
                    _("Discovery relay %s target %s is listed in -discoveryrelayhideaddr. Relays must not connect to hidden GPU attestor addresses."),
                    arg, *hit));
            }
        }
    }

    if (chainparams.GetConsensus().fMatMulPOW && args.GetBoolArg("-reindex-chainstate", false)) {
        InitWarning(_("Using -reindex-chainstate on MatMul chains does not rerun all contextual Phase 2 checks. Use -reindex for full historical re-validation."));
        if (matmul_validation_mode != "consensus") {
            InitWarning(_("Using -reindex-chainstate with non-consensus MatMul validation mode can preserve previously unverified Phase 2 history."));
        }
    }

    if (chainparams.GetChainType() == ChainType::MAIN) {
        static const uint256 kBootstrapMinChainWork{"0000000000000000000000000000000000000000000000000000000100010001"};
        static bool warned_bootstrap_chainwork{false};
        if ((chainparams.GetConsensus().nMinimumChainWork.IsNull() ||
             chainparams.GetConsensus().nMinimumChainWork == kBootstrapMinChainWork) &&
            !warned_bootstrap_chainwork) {
            warned_bootstrap_chainwork = true;
            InitWarning(_("Mainnet nMinimumChainWork is still at bootstrap floor. Update it in the next release after enough canonical chain history is available."));
        }
        static bool warned_genesis_only_checkpoints{false};
        if (chainparams.Checkpoints().mapCheckpoints.size() <= 1 && !warned_genesis_only_checkpoints) {
            warned_genesis_only_checkpoints = true;
            InitWarning(_("Mainnet checkpoints only include genesis. Add post-genesis checkpoints in release updates to reduce long-range attack surface."));
        }
        static bool warned_missing_txdata{false};
        if (chainparams.TxData().tx_count == 0 && !warned_missing_txdata) {
            warned_missing_txdata = true;
            InitWarning(_("Mainnet chainTxData is still unset. Update it in a release once representative chain history is available so sync-progress estimates are anchored."));
        }
        static bool warned_missing_fixed_seeds{false};
        if (chainparams.FixedSeeds().empty() && !warned_missing_fixed_seeds) {
            warned_missing_fixed_seeds = true;
            InitWarning(_("Mainnet fixed seeds are still empty. Populate contrib/seeds and regenerate chainparamsseeds.h once canonical peers are stable enough for release pinning."));
        }
        if (chainparams.GetConsensus().fMatMulPOW && !args.GetArg("-assumevalid", "").empty() &&
            args.GetArg("-assumevalid", "") != "0") {
            InitWarning(_("WARNING: -assumevalid is set. BTX still verifies MatMul Phase 2 and shielded proofs, but historical script checks may be skipped below the assumed-valid height. Ensure this value comes from a trusted source."));
        }
    }

    if (args.GetIntArg("-prune", 0)) {
        if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX))
            return InitError(_("Prune mode is incompatible with -txindex."));
        if (args.GetBoolArg("-reindex-chainstate", false)) {
            return InitError(_("Prune mode is incompatible with -reindex-chainstate. Use full -reindex instead."));
        }
    }

    // If -forcednsseed is set to true, ensure -dnsseed has not been set to false
    if (args.GetBoolArg("-forcednsseed", DEFAULT_FORCEDNSSEED) && !args.GetBoolArg("-dnsseed", DEFAULT_DNSSEED)){
        return InitError(_("Cannot set -forcednsseed to true when setting -dnsseed to false."));
    }

    // -bind and -whitebind can't be set when not listening
    size_t nUserBind = args.GetArgs("-bind").size() + args.GetArgs("-whitebind").size();
    if (nUserBind != 0 && !args.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        return InitError(Untranslated("Cannot set -bind or -whitebind together with -listen=0"));
    }

    // if listen=0, then disallow listenonion=1
    if (!args.GetBoolArg("-listen", DEFAULT_LISTEN) && args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION)) {
        return InitError(Untranslated("Cannot set -listen=0 together with -listenonion=1"));
    }

    // Make sure enough file descriptors are available. We need to reserve enough FDs to account for the bare minimum,
    // plus all manual connections and all bound interfaces. Any remainder will be available for connection sockets

    // Number of bound interfaces (we have at least one)
    int nBind = std::max(nUserBind, size_t(1));
    // Maximum number of connections with other nodes, this accounts for all types of outbounds and inbounds except for manual
    int user_max_connection = args.GetIntArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS);
    if (user_max_connection < 0) {
        return InitError(Untranslated("-maxconnections must be greater or equal than zero"));
    }
    // Reserve enough FDs to account for the bare minimum, plus any manual connections, plus the bound interfaces
    int min_required_fds = MIN_CORE_FDS + MAX_ADDNODE_CONNECTIONS + nBind;

    // Try raising the FD limit to what we need (available_fds may be smaller than the requested amount if this fails)
    available_fds = RaiseFileDescriptorLimit(user_max_connection + min_required_fds);
    // If we are using select instead of poll, our actual limit may be even smaller
#ifndef USE_POLL
    available_fds = std::min(FD_SETSIZE, available_fds);
#endif
    if (available_fds < min_required_fds)
        return InitError(strprintf(_("Not enough file descriptors available. %d available, %d required."), available_fds, min_required_fds));

    // Trim requested connection counts, to fit into system limitations
    nMaxConnections = std::min(available_fds - min_required_fds, user_max_connection);

    if (nMaxConnections < user_max_connection)
        InitWarning(strprintf(_("Reducing -maxconnections from %d to %d, because of system limitations."), user_max_connection, nMaxConnections));

    // ********************************************************* Step 3: parameter-to-internal-flags
    if (auto result{init::SetLoggingCategories(args)}; !result) return InitError(util::ErrorString(result));
    if (auto result{init::SetLoggingLevel(args)}; !result) return InitError(util::ErrorString(result));

    nConnectTimeout = args.GetIntArg("-timeout", DEFAULT_CONNECT_TIMEOUT);
    if (nConnectTimeout <= 0) {
        nConnectTimeout = DEFAULT_CONNECT_TIMEOUT;
    }

    peer_connect_timeout = args.GetIntArg("-peertimeout", DEFAULT_PEER_CONNECT_TIMEOUT);
    if (peer_connect_timeout <= 0) {
        return InitError(Untranslated("peertimeout must be a positive integer."));
    }

    // Sanity check argument for min fee for including tx in block
    // TO-DO: Harmonize which arguments need sanity checking and where that happens
    if (args.IsArgSet("-blockmintxfee")) {
        if (!ParseMoney(args.GetArg("-blockmintxfee", ""))) {
            return InitError(AmountErrMsg("blockmintxfee", args.GetArg("-blockmintxfee", "")));
        }
    }

    if (args.IsArgSet("-blockmaxweight")) {
        const auto max_block_weight = args.GetIntArg("-blockmaxweight", DEFAULT_BLOCK_MAX_WEIGHT);
        if (max_block_weight > MAX_BLOCK_WEIGHT) {
            return InitError(strprintf(_("Specified -blockmaxweight (%d) exceeds consensus maximum block weight (%d)"), max_block_weight, MAX_BLOCK_WEIGHT));
        }
    }

    if (args.IsArgSet("-blockreservedweight")) {
        const auto block_reserved_weight = args.GetIntArg("-blockreservedweight", DEFAULT_BLOCK_RESERVED_WEIGHT);
        if (block_reserved_weight > MAX_BLOCK_WEIGHT) {
            return InitError(strprintf(_("Specified -blockreservedweight (%d) exceeds consensus maximum block weight (%d)"), block_reserved_weight, MAX_BLOCK_WEIGHT));
        }
        if (block_reserved_weight < MINIMUM_BLOCK_RESERVED_WEIGHT) {
            return InitError(strprintf(_("Specified -blockreservedweight (%d) is lower than minimum safety value of (%d)"), block_reserved_weight, MINIMUM_BLOCK_RESERVED_WEIGHT));
        }
    }

    if (auto parsed = args.GetFixedPointArg("-datacarriercost", 2)) {
        g_weight_per_data_byte = ((*parsed * WITNESS_SCALE_FACTOR) + 99) / 100;
    }

    if (auto err = args.AssignIntArgToVar("-maxscriptsize", g_script_size_policy_limit); !err) {
        return InitError(util::ErrorString(err));
    }

    if (auto err = args.AssignIntArgToVar("-bytespersigop", nBytesPerSigOp); !err) {
        return InitError(util::ErrorString(err));
    }
    if (auto err = args.AssignIntArgToVar("-bytespersigopstrict", nBytesPerSigOpStrict); !err) {
        return InitError(util::ErrorString(err));
    }

    if (!g_wallet_init_interface.ParameterInteraction()) return false;

    {
        std::string strSpkReuse = gArgs.GetArg("-spkreuse", DEFAULT_SPKREUSE);
        // Uses string values so future versions can implement other modes
        if (strSpkReuse == "allow" || gArgs.GetBoolArg("-spkreuse", false)) {
            SpkReuseMode = SRM_ALLOW;
        } else {
            SpkReuseMode = SRM_REJECT;
        }
    }

    // Option to startup with mocktime set (used for regression testing):
    SetMockTime(args.GetIntArg("-mocktime", 0)); // SetMockTime(0) is a no-op

    g_software_expiry = args.GetIntArg("-softwareexpiry", DEFAULT_SOFTWARE_EXPIRY);
    if (IsThisSoftwareExpired(GetTime())) {
        return InitError(_("This software is expired, and may be out of consensus. You must choose to upgrade or override this expiration."));
    }

    if (args.GetBoolArg("-peerbloomfilters", DEFAULT_PEERBLOOMFILTERS))
        g_local_services = ServiceFlags(g_local_services | NODE_BLOOM);

    if (args.GetBoolArg("-enablecomputetestprofiles", false) && chainparams.GetChainType() != ChainType::REGTEST) {
        return InitError(Untranslated("-enablecomputetestprofiles can only be used with regtest"));
    }

    const std::vector<std::string> test_options = args.GetArgs("-test");
    if (!test_options.empty()) {
        if (chainparams.GetChainType() != ChainType::REGTEST) {
            return InitError(Untranslated("-test=<option> can only be used with regtest"));
        }
        for (const std::string& option : test_options) {
            auto it = std::find_if(TEST_OPTIONS_DOC.begin(), TEST_OPTIONS_DOC.end(), [&option](const std::string& doc_option) {
                size_t pos = doc_option.find(" (");
                return (pos != std::string::npos) && (doc_option.substr(0, pos) == option);
            });
            if (it == TEST_OPTIONS_DOC.end()) {
                InitWarning(strprintf(_("Unrecognised option \"%s\" provided in -test=<option>."), option));
            }
        }
    }

    // Also report errors from parsing before daemonization
    {
        kernel::Notifications notifications{};
        ChainstateManager::Options chainman_opts_dummy{
            .chainparams = chainparams,
            .datadir = args.GetDataDirNet(),
            .notifications = notifications,
        };
        auto chainman_result{ApplyArgsManOptions(args, chainman_opts_dummy)};
        if (!chainman_result) {
            return InitError(util::ErrorString(chainman_result));
        }
        BlockManager::Options blockman_opts_dummy{
            .chainparams = chainman_opts_dummy.chainparams,
            .blocks_dir = args.GetBlocksDirPath(),
            .notifications = chainman_opts_dummy.notifications,
            .block_tree_db_params = DBParams{
                .path = args.GetDataDirNet() / "blocks" / "index",
                .cache_bytes = 0,
            },
        };
        auto blockman_result{ApplyArgsManOptions(args, blockman_opts_dummy)};
        if (!blockman_result) {
            return InitError(util::ErrorString(blockman_result));
        }
        CTxMemPool::Options mempool_opts{};
        auto mempool_result{ApplyArgsManOptions(args, chainparams, mempool_opts)};
        if (!mempool_result) {
            return InitError(util::ErrorString(mempool_result));
        }
    }

    if (!CStats::parameterInteraction()) return false;

    return true;
}

bool CheckMatMulAcceleratorPreForkInvariant()
{
    const auto resolution{
        matmul_v4::accel::ProbeLastRCExactGemmResolution()};
    const auto canary{
        matmul::v4::rc::GetLastRCProductionCanaryStatus()};
    if (!resolution.resolved &&
        canary.outcome ==
            matmul::v4::rc::RCProductionCanaryOutcome::NotRun &&
        !canary.attempted) {
        return true;
    }
    return InitError(Untranslated(strprintf(
        "MatMul accelerator pre-fork invariant failed "
        "(resolver_ran=%d, canary=%s, canary_attempted=%d). "
        "Accelerator readiness must run in the final daemon child.",
        resolution.resolved,
        matmul::v4::rc::RCProductionCanaryOutcomeName(canary.outcome),
        canary.attempted)));
}

static bool LockDirectory(const fs::path& dir, bool probeOnly)
{
    // Make sure only a single process is using the directory.
    switch (util::LockDirectory(dir, ".lock", probeOnly)) {
    case util::LockResult::ErrorWrite:
        return InitError(strprintf(_("Cannot write to directory '%s'; check permissions."), fs::PathToString(dir)));
    case util::LockResult::ErrorLock:
        return InitError(strprintf(_("Cannot obtain a lock on directory %s. %s is probably already running."), fs::PathToString(dir), CLIENT_NAME));
    case util::LockResult::Success: return true;
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}
static bool LockDirectories(bool probeOnly)
{
    return LockDirectory(gArgs.GetDataDirNet(), probeOnly) && \
           LockDirectory(gArgs.GetBlocksDirPath(), probeOnly);
}

bool AppInitSanityChecks(const kernel::Context& kernel)
{
    // ********************************************************* Step 4: sanity checks
    auto result{kernel::SanityChecks(kernel)};
    if (!result) {
        InitError(util::ErrorString(result));
        return InitError(strprintf(_("Initialization sanity check failed. %s is shutting down."), CLIENT_NAME));
    }

    if (!ECC_InitSanityCheck()) {
        return InitError(strprintf(_("Elliptic curve cryptography sanity check failure. %s is shutting down."), CLIENT_NAME));
    }

    // Probe the directory locks to give an early error message, if possible
    // We cannot hold the directory locks here, as the forking for daemon() hasn't yet happened,
    // and a fork will cause weird behavior to them.
    return LockDirectories(true);
}

bool AppInitLockDirectories()
{
    // After daemonization get the directory locks again and hold on to them until exit
    // This creates a slight window for a race condition to happen, however this condition is harmless: it
    // will at most make us exit without printing a message to console.
    if (!LockDirectories(false)) {
        // Detailed error printed inside LockDirectory
        return false;
    }
    return true;
}

/**
 * Once initial block sync is finished and no change in block height or queued downloads,
 * sync utxo state to protect against data loss
 */
static void SyncCoinsTipAfterChainSync(const NodeContext& node)
{
    LOCK(node.chainman->GetMutex());
    if (node.chainman->IsInitialBlockDownload()) {
        LogDebug(BCLog::COINDB, "Node is still in IBD, rescheduling post-IBD chainstate disk sync...\n");
        node.scheduler->scheduleFromNow([&node] {
            SyncCoinsTipAfterChainSync(node);
        }, SYNC_CHECK_INTERVAL);
        return;
    }

    static auto last_chain_height{-1};
    const auto current_height{node.chainman->ActiveHeight()};
    if (last_chain_height != current_height) {
        LogDebug(BCLog::COINDB, "Chain height updated since last check, rescheduling post-IBD chainstate disk sync...\n");
        last_chain_height = current_height;
        node.scheduler->scheduleFromNow([&node] {
            SyncCoinsTipAfterChainSync(node);
        }, SYNC_CHECK_INTERVAL);
        return;
    }

    if (node.peerman->GetNumberOfPeersWithValidatedDownloads() > 0) {
        LogDebug(BCLog::COINDB, "Still downloading blocks from peers, rescheduling post-IBD chainstate disk sync...\n");
        node.scheduler->scheduleFromNow([&node] {
            SyncCoinsTipAfterChainSync(node);
        }, SYNC_CHECK_INTERVAL);
        return;
    }

    // A chainstate batch commits a recovery marker that names its target block.
    // Flush block data and the block index before that marker can reach disk,
    // otherwise a crash during the batch may leave ReplayBlocks unable to find
    // the target. ForceFlushStateToDisk preserves the required ordering.
    LogDebug(BCLog::COINDB, "Finished syncing to tip, flushing block index and chainstate to disk\n");
    node.chainman->ActiveChainstate().ForceFlushStateToDisk();
}

bool AppInitInterfaces(NodeContext& node)
{
    node.chain = node.init->makeChain();
    node.mining = node.init->makeMining();
    return true;
}

bool CheckHostPortOptions(const ArgsManager& args) {
    for (const std::string port_option : {
        "-port",
        "-rpcport",
    }) {
        if (args.IsArgSet(port_option)) {
            const std::string port = args.GetArg(port_option, "");
            uint16_t n;
            if (!ParseUInt16(port, &n) || n == 0) {
                return InitError(InvalidPortErrMsg(port_option, port));
            }
        }
    }

    for ([[maybe_unused]] const auto& [arg, unix, suffix_allowed] : std::vector<std::tuple<std::string, bool, bool>>{
        // arg name          UNIX socket support  =suffix allowed
        {"-i2psam",          false,               false},
        {"-onion",           true,                false},
        {"-proxy",           true,                true},
        {"-bind",            false,               true},
        {"-rpcbind",         false,               false},
        {"-torcontrol",      false,               false},
        {"-whitebind",       false,               false},
        {"-zmqpubhashblock", true,                false},
        {"-zmqpubhashtx",    true,                false},
        {"-zmqpubrawblock",  true,                false},
        {"-zmqpubrawtx",     true,                false},
        {"-zmqpubsequence",  true,                false},
        {"-zmqpubhashwallettx", true,             false},
        {"-zmqpubrawwallettx",  true,             false},
    }) {
        for (const std::string& socket_addr : args.GetArgs(arg)) {
            const std::string param_value_hostport{
                suffix_allowed ? socket_addr.substr(0, socket_addr.rfind('=')) : socket_addr};
            std::string host_out;
            uint16_t port_out{0};
            if (!SplitHostPort(param_value_hostport, port_out, host_out)) {
#ifdef HAVE_SOCKADDR_UN
                // Allow unix domain sockets for some options e.g. unix:/some/file/path
                if (!unix || (!socket_addr.starts_with(ADDR_PREFIX_UNIX) && socket_addr.rfind("ipc:", 0) != 0)) {
                    return InitError(InvalidPortErrMsg(arg, socket_addr));
                }
#else
                return InitError(InvalidPortErrMsg(arg, socket_addr));
#endif
            }
        }
    }

    return true;
}

// A GUI user may opt to retry once with do_reindex set if there is a failure during chainstate initialization.
// The function therefore has to support re-entry.
static ChainstateLoadResult InitAndLoadChainstate(
    NodeContext& node,
    bool do_reindex,
    const bool do_reindex_chainstate,
    const kernel::CacheSizes& cache_sizes,
    const ArgsManager& args)
{
    // This function may be called twice, so any dirty state must be reset.
    node.notifications.reset(); // Drop state, such as a cached tip block
    node.mempool.reset();
    node.chainman.reset(); // Drop state, such as an initialized m_block_tree_db

    const CChainParams& chainparams = Params();

    Assert(!node.notifications); // Was reset above
    node.notifications = std::make_unique<KernelNotifications>(Assert(node.shutdown_request), node.exit_status, *Assert(node.warnings));
    ReadNotificationArgs(args, *node.notifications);

    CTxMemPool::Options mempool_opts{
        .estimator = node.fee_estimator.get(),
        .scheduler = &*node.scheduler,
        .check_ratio = chainparams.DefaultConsistencyChecks() ? 1 : 0,
        .signals = node.validation_signals.get(),
    };
    Assert(ApplyArgsManOptions(args, chainparams, mempool_opts)); // no error can happen, already checked in AppInitParameterInteraction
    bilingual_str mempool_error;
    Assert(!node.mempool); // Was reset above
    node.mempool = std::make_unique<CTxMemPool>(mempool_opts, mempool_error);
    if (!mempool_error.empty()) {
        return {ChainstateLoadStatus::FAILURE_FATAL, mempool_error};
    }
    LogPrintf("* Using %.1f MiB for in-memory UTXO set (plus up to %.1f MiB of unused mempool space)\n", cache_sizes.coins * (1.0 / 1024 / 1024), mempool_opts.max_size_bytes * (1.0 / 1024 / 1024));

    if (gArgs.IsArgSet("-lowmem")) {
        g_low_memory_threshold = std::max(int64_t{0}, gArgs.GetIntArg("-lowmem", 0 /* not used */)) * 1024 * 1024;
    }
    if (g_low_memory_threshold > 0) {
        LogPrintf("* Flushing caches if available system memory drops below %s MiB\n", g_low_memory_threshold / 1024 / 1024);
    }

    ChainstateManager::Options chainman_opts{
        .chainparams = chainparams,
        .datadir = args.GetDataDirNet(),
        .notifications = *node.notifications,
        .signals = node.validation_signals.get(),
    };
    Assert(ApplyArgsManOptions(args, chainman_opts)); // no error can happen, already checked in AppInitParameterInteraction

    BlockManager::Options blockman_opts{
        .chainparams = chainman_opts.chainparams,
        .blocks_dir = args.GetBlocksDirPath(),
        .notifications = chainman_opts.notifications,
        .block_tree_db_params = DBParams{
            .path = args.GetDataDirNet() / "blocks" / "index",
            .cache_bytes = cache_sizes.block_tree_db,
            .wipe_data = do_reindex,
        },
    };
    Assert(ApplyArgsManOptions(args, blockman_opts)); // no error can happen, already checked in AppInitParameterInteraction

    // Selfish-mining mitigation: configure randomized equal-work tie-breaking
    // before the block index is populated. Node-local policy on equal-work tips
    // only (see node/blockstorage.h); on by default. The seed is freshly random
    // per node and never persisted, so an attacker cannot predict which of two
    // equal-work tips this node will prefer.
    if (args.GetBoolArg("-randomtiebreak", true)) {
        node::SetRandomTiebreak(/*enabled=*/true);
        LogPrintf("Selfish-mining mitigation: randomized equal-work tie-breaking ENABLED (node-local, non-consensus)\n");
    }

    // Creating the chainstate manager internally creates a BlockManager, opens
    // the blocks tree db, and wipes existing block files in case of a reindex.
    // The coinsdb is opened at a later point on LoadChainstate.
    node::matmul_trusted::SetBlockIndexHeightLookup({});
    Assert(!node.chainman); // Was reset above
    try {
        node.chainman = std::make_unique<ChainstateManager>(*Assert(node.shutdown_signal), chainman_opts, blockman_opts);
    } catch (dbwrapper_error& e) {
        LogError("%s", e.what());
        return {ChainstateLoadStatus::FAILURE, _("Error opening block database")};
    } catch (std::exception& e) {
        return {ChainstateLoadStatus::FAILURE_FATAL, Untranslated(strprintf("Failed to initialize ChainstateManager: %s", e.what()))};
    }
    ChainstateManager& chainman = *node.chainman;
    node::matmul_trusted::SetBlockIndexHeightLookup(
        [chainman_ptr = node.chainman.get()](
            const uint256& hash) -> std::optional<int32_t> {
            if (chainman_ptr == nullptr) return std::nullopt;
            LOCK(::cs_main);
            const CBlockIndex* const index{
                chainman_ptr->m_blockman.LookupBlockIndex(hash)};
            if (index == nullptr) return std::nullopt;
            return index->nHeight;
        });
    if (chainman.m_interrupt) return {ChainstateLoadStatus::INTERRUPTED, {}};

    // This is defined and set here instead of inline in validation.h to avoid a hard
    // dependency between validation and index/base, since the latter is not in
    // libbitcoinkernel.
    chainman.snapshot_download_completed = [&node]() {
        if (!node.chainman->m_blockman.IsPruneMode() &&
            !node.chainman->IsDiscoveryRelay()) {
            LogPrintf("[snapshot] re-enabling NODE_NETWORK services\n");
            node.connman->AddLocalServices(NODE_NETWORK);
        }
        LogPrintf("[snapshot] restarting indexes\n");
        // Drain the validation interface queue to ensure that the old indexes
        // don't have any pending work.
        Assert(node.validation_signals)->SyncWithValidationInterfaceQueue();
        for (auto* index : node.indexes) {
            index->Interrupt();
            index->Stop();
            if (!(index->Init() && index->StartBackgroundSync())) {
                LogPrintf("[snapshot] WARNING failed to restart index %s on snapshot chain\n", index->GetName());
            }
        }
    };
    node::ChainstateLoadOptions options;
    options.mempool = Assert(node.mempool.get());
    options.wipe_chainstate_db = do_reindex || do_reindex_chainstate;
    options.prune = chainman.m_blockman.IsPruneMode();
    options.check_blocks = args.GetIntArg("-checkblocks", DEFAULT_CHECKBLOCKS);
    options.check_level = args.GetIntArg("-checklevel", DEFAULT_CHECKLEVEL);
    options.require_full_verification = args.IsArgSet("-checkblocks") || args.IsArgSet("-checklevel");
    options.coins_error_cb = [] {
        uiInterface.ThreadSafeMessageBox(
            _("Error reading from database, shutting down."),
            "", CClientUIInterface::MSG_ERROR);
    };
    uiInterface.InitMessage(_("Loading block index…"));
    auto catch_exceptions = [](auto&& f) -> ChainstateLoadResult {
        try {
            return f();
        } catch (const std::exception& e) {
            LogError("%s\n", e.what());
            return std::make_tuple(node::ChainstateLoadStatus::FAILURE, _("Error loading databases"));
        }
    };
    auto [status, error] = catch_exceptions([&] { return LoadChainstate(chainman, cache_sizes, options); });
    if (status == node::ChainstateLoadStatus::SUCCESS) {
        uiInterface.InitMessage(_("Verifying blocks…"));
        if (chainman.m_blockman.m_have_pruned && options.check_blocks > MIN_BLOCKS_TO_KEEP) {
            LogWarning("pruned datadir may not have more than %d blocks; only checking available blocks\n",
                       MIN_BLOCKS_TO_KEEP);
        }
        std::tie(status, error) = catch_exceptions([&] { return VerifyLoadedChainstate(chainman, options); });
        if (status == node::ChainstateLoadStatus::SUCCESS) {
            LogInfo("Block index and chainstate loaded");
        }
    }
    return {status, error};
};

/** Resolve production RC accelerators only after Unix daemonization.
 *
 * CUDA, Metal, and other device runtimes are not fork-safe once initialized.
 * AppInitParameterInteraction therefore limits itself to validating arguments
 * and selecting the execution policy. This function performs the first
 * provider probe, self-qualification, production canary, and readiness-bound
 * service publication in the final daemon process.
 */
static bool InitializeMatMulRCReadinessPostDaemon(
    const ArgsManager& args, const CChainParams& chainparams)
{
    // Only the final daemon process may hold canary-issued provider
    // capabilities. Never retain a registry assembled before fork().
    matmul::v4::rc::ClearRCExactReplayAlternateProviders();
    matmul::v4::rc::SetRCExactReplayAllowUnverifiableCatchUp(
        args.GetBoolArg("-allowunverifiablematmulconsensus", false));
    if (args.GetBoolArg("-allowunverifiablematmulconsensus", false)) {
        std::string pool_reason;
        if (btx::cuda::EnsureMatMulBufferPoolReady(pool_reason)) {
            LogPrintf("MatMul CUDA digest buffer pool reserved for catch-up ExactReplay (%s)\n",
                      pool_reason);
        } else {
            LogPrintf("MatMul CUDA digest buffer pool not reserved (%s); catch-up ExactReplay still uses the available device GEMM or CPU\n",
                      pool_reason);
        }
    }
    const std::string matmul_validation_mode{
        args.GetArg("-matmulvalidation", "consensus")};
    const auto rc_execution_policy{
        matmul::v4::rc::GetRCExactReplayExecutionPolicy()};
    const bool rc_epoch_configured{
        chainparams.GetConsensus().nMatMulRCHeight !=
        std::numeric_limits<int32_t>::max()};
    const bool production_rc_epoch_configured{
        rc_epoch_configured &&
        !chainparams.GetConsensus().fMatMulRCUseToyDims};

    // Preserve the existing v3 consensus-tier service on networks where RC is
    // disabled and on explicitly toy-dimension regtest epochs. Once a
    // production-shape RC epoch is configured, the same unversioned bit is
    // withheld unless this process is genuinely strict-device ready.
    bool rc_strict_device_ready{!production_rc_epoch_configured};
    std::string rc_provider{
        production_rc_epoch_configured ? "not-probed" :
        (rc_epoch_configured ? "toy-rc" : "rc-disabled")};
    std::string rc_resolution_reason{
        production_rc_epoch_configured ? "non-strict-mode" :
        (rc_epoch_configured ? "toy-dimensions"
                             : "current-network-v3-only")};
    uint64_t rc_workspace_capacity_bytes{0};
    uint64_t rc_workspace_required_bytes{0};
    if (production_rc_epoch_configured &&
        matmul_validation_mode == "consensus" &&
        rc_execution_policy ==
            matmul::v4::rc::RCExactReplayExecutionPolicy::StrictDevice) {
        auto resolved{
            matmul_v4::accel::ResolveExactGemmBackendForRC()};
        rc_provider = resolved.provider;
        rc_resolution_reason = resolved.reason;
        const auto rc_episode_params{
            matmul::v4::rc::ResolveRCEpisodeParams(
                chainparams.GetConsensus(),
                chainparams.GetConsensus().nMatMulRCHeight)};
        rc_workspace_required_bytes =
            matmul::v4::rc::EstimateRCExactReplayWorkspaceBytes(
                rc_episode_params);
        if (rc_provider.find("cuda") != std::string::npos) {
            const auto probe{btx::cuda::ProbeCudaRuntime()};
            if (probe.available) {
                // Reserve 25% for the driver, concurrent non-RC allocations,
                // allocator fragmentation, and backend-private scratch.
                rc_workspace_capacity_bytes =
                    probe.global_memory_bytes -
                    probe.global_memory_bytes / 4;
            }
        } else if (rc_provider.find("metal") != std::string::npos) {
            const auto probe{matmul_v4::metal::ProbeLtMetalArch()};
            if (probe.available) {
                rc_workspace_capacity_bytes =
                    probe.recommended_working_set_bytes -
                    probe.recommended_working_set_bytes / 4;
            }
        }
        matmul::v4::rc::GetRCAcceleratorScheduler().
            ConfigureWorkspaceCapacity(
                rc_provider, rc_workspace_capacity_bytes);
        const auto canary{
            matmul::v4::rc::RunRCProductionStartupCanary(
                resolved.provider, resolved.backend,
                chainparams.GetConsensus(),
                chainparams.GetConsensus().nMatMulRCHeight)};
        // Re-resolve from the child process cache so public telemetry and
        // every later mining/validation caller observe the canary-bound
        // production eligibility decision.
        resolved = matmul_v4::accel::ResolveExactGemmBackendForRC();
        rc_resolution_reason = resolved.reason + ":canary=" +
            matmul::v4::rc::RCProductionCanaryOutcomeName(canary.outcome);
        rc_strict_device_ready =
            resolved.self_qualified && resolved.production_eligible &&
            resolved.backend.gemm_s8s8 != nullptr &&
            resolved.activation_ready &&
            matmul::v4::rc::RCExactReplayWorkspaceFits(
                rc_episode_params,
                rc_workspace_capacity_bytes);
        if (rc_strict_device_ready) {
            std::string capability_reason;
            const auto capability{
                matmul::v4::rc::GetRCProductionProviderCapability(
                    resolved.provider, resolved.backend,
                    chainparams.GetConsensus(),
                    chainparams.GetConsensus().nMatMulRCHeight,
                    &capability_reason)};
            if (!capability.has_value() ||
                !matmul::v4::rc::RegisterRCExactReplayAlternateProvider({
                    .backend = resolved.backend,
                    .provider = resolved.provider,
                    .capability = capability.value_or(
                        matmul::v4::rc::RCProductionProviderCapability{}),
                }, &capability_reason)) {
                rc_strict_device_ready = false;
                rc_resolution_reason += ":capability=" +
                    (capability_reason.empty()
                         ? std::string{"unavailable"}
                         : capability_reason);
            }
        }
        if (!rc_strict_device_ready) {
            InitWarning(strprintf(
                _("MatMul RC strict-device provider is not ready "
                  "(provider=%s, reason=%s, production_goldens=%d, "
                  "startup_canary=%d, workspace_required=%llu, "
                  "workspace_capacity=%llu). "
                  "RC blocks will remain retryable "
                  "on local execution failure and this node will not "
                  "advertise MatMul consensus-validator service."),
                rc_provider, rc_resolution_reason,
                resolved.production_goldens_available,
                resolved.startup_canary_passed,
                static_cast<unsigned long long>(
                    rc_workspace_required_bytes),
                static_cast<unsigned long long>(
                    rc_workspace_capacity_bytes)));
        }
    }
    LogPrintf(
        "MatMul RC execution policy: %s provider=%s ready=%d reason=%s "
        "workspace_required=%llu workspace_capacity=%llu "
        "allow_unverifiable_catchup=%d\n",
        matmul::v4::rc::RCExactReplayExecutionPolicyName(
            rc_execution_policy),
        rc_provider, rc_strict_device_ready, rc_resolution_reason,
        static_cast<unsigned long long>(
            rc_workspace_required_bytes),
        static_cast<unsigned long long>(
            rc_workspace_capacity_bytes),
        matmul::v4::rc::GetRCExactReplayAllowUnverifiableCatchUp() ? 1 : 0);

    // Actionable guidance when this node cannot validate post-activation blocks.
    //
    // Without it the failure is silent and unactionable: a CPU-only node syncs
    // perfectly up to the Epoch-A activation height and then pins one block
    // below it, logging only "ExactReplay: local execution failed" every ~60s
    // forever. An operator has no way to know that the node is working as
    // designed and simply needs either a qualified GPU or trusted mode.
    // Reported by an independent operator 2026-08-11 whose fresh CPU node
    // stalled at 184999 with no idea why.
    const bool unverifiable_consensus{
        !rc_strict_device_ready &&
        chainparams.GetConsensus().nMatMulRCHeight !=
            std::numeric_limits<int32_t>::max() &&
        matmul_validation_mode == "consensus"};
    if (RefuseUnverifiableMatMulConsensusStartup(
            chainparams, matmul_validation_mode, rc_strict_device_ready,
            args.GetBoolArg("-allowunverifiablematmulconsensus", false))) {
        // Unreachable after 0.34.5 (predicate always false). Kept so a
        // future fail-closed restore does not lose the operator-facing text.
        return InitError(strprintf(
            _("MatMul consensus startup refused: no qualified ExactReplay "
              "provider is ready (provider=%s, reason=%s, "
              "workspace_required=%llu, workspace_capacity=%llu)."),
            rc_provider, rc_resolution_reason,
            static_cast<unsigned long long>(rc_workspace_required_bytes),
            static_cast<unsigned long long>(rc_workspace_capacity_bytes)));
    }
    if (unverifiable_consensus) {
        const bool allow_unverifiable_catchup{
            args.GetBoolArg("-allowunverifiablematmulconsensus", false)};
        if (allow_unverifiable_catchup) {
            LogPrintf(
                "MatMul RC DEGRADED START: this node has NO qualified ExactReplay device "
                "(provider=%s reason=%s) and is running -matmulvalidation=consensus "
                "with -allowunverifiablematmulconsensus=1. NODE_MATMUL_CONSENSUS is "
                "withheld and mining stays fail-closed. Catch-up still fully "
                "ExactReplays every body before ConnectTip, on the available device "
                "GEMM if present, otherwise on CPU. The CUDA mining digest buffer "
                "pool is reserved at startup so the chain guard does not freeze on "
                "buffer_pool_uninitialized before the first mining digest. "
                "Reseal goldens (doc/release-process.md) to advertise consensus and "
                "mine. workspace_required=%llu\n",
                rc_provider, rc_resolution_reason,
                static_cast<unsigned long long>(rc_workspace_required_bytes));
        } else {
            LogPrintf(
                "MatMul RC DEGRADED START: this node has NO qualified ExactReplay device "
                "(provider=%s reason=%s) and is running -matmulvalidation=consensus. "
                "Startup is allowed so a CPU tarball and a source build can join "
                "discovery and header-sync; NODE_MATMUL_CONSENSUS is withheld. "
                "The node will validate normally up to the Epoch-A activation height and "
                "then STALL one block below it, deferring every MatMul block with "
                "\"ExactReplay: local execution failed\". Choose one:\n"
                "  (a) provide a qualified GPU (see the operator runbook; a Profile-1 "
                "episode needs ~%llu bytes of device workspace), or\n"
                "  (b) run as a trusted mirror instead: -matmulvalidation=trusted "
                "plus -matmultrustedpubkey=<signer> (repeat for N signers) and "
                "-matmultrustedthreshold=<M>, which replaces local ExactReplay with "
                "a signed archive-validator quorum. A trusted mirror is NOT an "
                "independently validating full node.\n"
                "  (c) if this is a source build whose fingerprint moved, reseal "
                "goldens (doc/release-process.md) so mining admission can pass.\n",
                rc_provider, rc_resolution_reason,
                static_cast<unsigned long long>(rc_workspace_required_bytes));
        }
    }

    // Publish validation-tier services only after provider readiness is known.
    // In particular, no parent process may advertise consensus or attestation
    // archive service based on accelerator state inherited across fork().
    const auto clear_mask =
        static_cast<uint64_t>(NODE_MATMUL_CONSENSUS) |
        static_cast<uint64_t>(NODE_MATMUL_TRUSTED_MIRROR) |
        static_cast<uint64_t>(NODE_MATMUL_ECONOMIC) |
        static_cast<uint64_t>(NODE_MATMUL_ATTESTATION_ARCHIVE) |
        static_cast<uint64_t>(NODE_MATMUL_DISCOVERY) |
        static_cast<uint64_t>(NODE_MODEL_RELAY) |
        static_cast<uint64_t>(NODE_MODEL_HOST);
    uint64_t services{static_cast<uint64_t>(g_local_services) & ~clear_mask};
    if (matmul_validation_mode == "consensus") {
        if (rc_strict_device_ready) {
            services |= static_cast<uint64_t>(NODE_MATMUL_CONSENSUS);
        }
    } else if (matmul_validation_mode == "trusted") {
        services |= static_cast<uint64_t>(NODE_MATMUL_TRUSTED_MIRROR);
    } else if (matmul_validation_mode == "relay") {
        // Pointer-only: never a MatMul or chain-tip oracle, never a block
        // source. ADDR introduction uses NODE_MATMUL_DISCOVERY.
        services |= static_cast<uint64_t>(NODE_MATMUL_DISCOVERY);
        services &= ~static_cast<uint64_t>(NODE_NETWORK);
        services &= ~static_cast<uint64_t>(NODE_NETWORK_LIMITED);
    } else if (matmul_validation_mode == "economic") {
        services |= static_cast<uint64_t>(NODE_MATMUL_ECONOMIC);
    } else if (matmul_validation_mode != "spv") {
        // Parameter interaction rejects this before daemonization; retain a
        // defensive check so future callers cannot publish an undefined tier.
        return InitError(strprintf(
            _("Invalid -matmulvalidation value (%s). Valid values: consensus, trusted, relay, economic, spv"),
            matmul_validation_mode));
    }

    // FinalizeConfiguration has already derived and installed the signer in
    // the child. Query that runtime state instead of copying sensitive key
    // arguments again during service publication.
    // ARCHIVE means "answers GETMMATTEST", not "holds the signing key".
    // Signers advertise it only when they also serve (GPU-ready consensus).
    // Trusted mirrors advertise it for cache-and-forward so miners/archives
    // do not have to fan GETMMATTEST into the signing path.
    if (node::matmul_trusted::ServesAttestations()) {
        if (matmul_validation_mode == "trusted") {
            services |= static_cast<uint64_t>(NODE_MATMUL_ATTESTATION_ARCHIVE);
        } else if (node::matmul_trusted::HasLocalSigner() &&
                   matmul_validation_mode == "consensus" &&
                   rc_strict_device_ready) {
            services |= static_cast<uint64_t>(NODE_MATMUL_ATTESTATION_ARCHIVE);
        }
    }
#ifdef ENABLE_MODELNET
    // Unauthenticated introduction hints only. Never seed-mask, AddrMan
    // artifact metadata, MatMul authority, or a chain source.
    // INFRA-04: never OR NODE_MODEL_HOST here. GetBoolArg("-modelhost") cannot
    // represent auto (InterpretBool("auto") is 0; a later bool-true reading
    // would advertise before proven reachability). Explicit -modelhost=1 also
    // waits until the helper reports advertised_host. Supervisor polls
    // getmodelnetworkinfo and calls SetNodeModelHostAdvertised → CConnman
    // AddLocalServices / RemoveLocalServices.
    if (args.GetBoolArg("-modelnet", true) && args.GetBoolArg("-modelrelay", false)) {
        services |= static_cast<uint64_t>(NODE_MODEL_RELAY);
    }
#endif
    g_local_services = static_cast<ServiceFlags>(services);
    return true;
}

/**
 * Offer the attested UTXO snapshot named by -offerattestedutxosnapshot and
 * -offerattestedutxosnapshotmanifest, with the same checks as the
 * offerattestedutxosnapshot RPC. The offer itself is process-local, so this is
 * how an offering host keeps serving across restarts.
 */
static bool OfferAttestedUTXOSnapshotAtStartup(NodeContext& node,
                                               const ArgsManager& args,
                                               std::string& error)
{
    const fs::path snapshot_arg{args.GetPathArg("-offerattestedutxosnapshot")};
    const fs::path manifest_arg{args.GetPathArg("-offerattestedutxosnapshotmanifest")};
    if (snapshot_arg.empty() || manifest_arg.empty()) {
        error = "set both -offerattestedutxosnapshot and -offerattestedutxosnapshotmanifest";
        return false;
    }
    if (!node.chainman || !node.peerman || !node.connman) {
        error = "node is not fully initialized";
        return false;
    }
    if (node.chainman->IsDiscoveryRelay()) {
        error = "a discovery relay (-matmulvalidation=relay) does not serve snapshots";
        return false;
    }
    const fs::path snapshot_path{AbsPathForConfigVal(args, snapshot_arg)};
    const fs::path manifest_path{AbsPathForConfigVal(args, manifest_arg)};
    node::AttestedUTXOSnapshotOffer offer;
    if (!node::BuildAttestedUTXOSnapshotOfferFromFiles(
            snapshot_path, manifest_path, node::ATTESTED_UTXO_SNAPSHOT_CHUNK_SIZE,
            offer, error)) {
        return false;
    }
    if (node::matmul_trusted::IsConfigured()) {
        const auto verified{
            node::matmul_trusted::VerifyUtxoSnapshotManifest(offer.manifest)};
        if (verified != matmul::trusted::UtxoSnapshotVerifyResult::Valid) {
            error = strprintf("manifest failed local quorum check: %s",
                              matmul::trusted::UtxoSnapshotVerifyResultName(verified));
            return false;
        }
    }
    const int32_t height{offer.height};
    const uint256 block_hash{offer.block_hash};
    const uint32_t chunk_count{offer.chunk_count};
    const size_t signatures{offer.manifest.signatures.size()};
    if (!node.peerman->AttestedUTXOSnapshotCoordinator().OfferSnapshot(
            std::move(offer), error)) {
        return false;
    }
    LogInfo("Offering attested UTXO snapshot from -offerattestedutxosnapshot: "
            "height=%d block=%s chunks=%u signatures=%u\n",
            height, block_hash.ToString(), chunk_count, signatures);
    return true;
}

// The book refuses symlinks. Resolve the datadir first: the operator may keep
// it behind one, and only the book's own path has to be strict.
static fs::path CommercialBookPath(const ArgsManager& args)
{
    return fs::canonical(args.GetDataDirNet()) / "commercial" / "book.txt";
}

bool AppInitMain(NodeContext& node, interfaces::BlockAndHeaderTipInfo* tip_info)
{
    const ArgsManager& args = *Assert(node.args);
    const CChainParams& chainparams = Params();

    std::string trusted_attestation_error;
    if (!node::matmul_trusted::FinalizeConfiguration(
            trusted_attestation_error)) {
        return InitError(strprintf(
            _("Invalid MatMul trusted-attestation configuration: %s"),
            trusted_attestation_error));
    }
    if (chainparams.GetChainType() == ChainType::MAIN &&
        node::matmul_trusted::HasLocalSigner()) {
        const auto local_pk{node::matmul_trusted::LocalSigner()};
        const auto local_pq{node::matmul_trusted::LocalPqSigner()};
        const bool signer_in_pin{
            (local_pk.has_value() &&
             node::matmul_trusted::IsAuthoritySigner(*local_pk)) ||
            (local_pq.has_value() &&
             node::matmul_trusted::IsAuthorityPqSigner(*local_pq))};
        const size_t n_signers{
            node::matmul_trusted::TrustedSigners().size() +
            node::matmul_trusted::TrustedPqSigners().size()};
        if (node::matmul_trusted::CollocatedSignerPinIsHijackAmplifier(
                node::matmul_trusted::IsTrustedMirror(),
                /*has_local_signer=*/true,
                signer_in_pin,
                n_signers,
                node::matmul_trusted::Threshold())) {
            InitWarning(_("This node's attestation signing key is also a pin member in a single-key or trusted-mirror topology. A stolen keyfile hijacks SignAuthoritative and, on a trusted mirror, ExactReplay skip. Prefer a distinct M=2 pin from the miner WIF."));
        }
    }
    if (node::matmul_trusted::IsConfigured()) {
        std::string persist_error;
        if (!node::matmul_trusted::OpenPersistence(
                args.GetDataDirNet() / "matmul_attestations.dat",
                persist_error)) {
            node::matmul_trusted::ClosePersistence();
            // Authority history is not a disposable cache. Preserve the
            // archive and WAL byte-for-byte for diagnosis/recovery and refuse
            // to continue with an implicitly empty signer history.
            return InitError(strprintf(
                _("Failed to load the durable MatMul attestation archive: %s. The archive and WAL were preserved; repair or explicitly replace them before restarting."),
                persist_error));
        }
    }

    auto opt_max_upload = ParseByteUnits(args.GetArg("-maxuploadtarget", DEFAULT_MAX_UPLOAD_TARGET), ByteUnit::M);
    if (!opt_max_upload) {
        return InitError(strprintf(_("Unable to parse -maxuploadtarget: '%s'"), args.GetArg("-maxuploadtarget", "")));
    }

    // ********************************************************* Step 4a: application initialization

#if defined(__APPLE__)
    // Force Apple Accelerate to use a single thread for cblas_dgemm.
    // This eliminates non-deterministic GCD dispatch ordering that could
    // produce different floating-point accumulation results across runs,
    // breaking consensus (different transcript hashes for the same header).
    if (setenv("VECLIB_MAXIMUM_THREADS", "1", /*overwrite=*/1) != 0) {
        LogWarning("Failed to set VECLIB_MAXIMUM_THREADS=1: %s\n", SysErrorString(errno));
    }
#endif

    if (!CreatePidFile(args)) {
        // Detailed error printed inside CreatePidFile().
        return false;
    }
    if (!init::StartLogging(args)) {
        // Detailed error printed inside StartLogging().
        return false;
    }
    if (!InitializeMatMulRCReadinessPostDaemon(args, chainparams)) {
        return false;
    }

    // Install the process-owned Stage-3 normalized proof provider before any
    // mining interface can create a block template. This is intentionally not
    // SetRCStage3ProofSource: that mutable callback is a legacy test/R&D seam
    // and must never become production consensus authority by initialization
    // accident. The normalized provider remains fail-closed until its complete
    // builder and matching consensus consumer are executable.
    matmul::v4::rc::InitializeRCStage3ProductionProofProvider();
    assert(matmul::v4::rc::HasRCStage3ProductionProofProvider());

    LogPrintf("Using at most %i automatic connections (%i file descriptors available)\n", nMaxConnections, available_fds);

    // Warn about relative -datadir path.
    if (args.IsArgSet("-datadir") && !args.GetPathArg("-datadir").is_absolute()) {
        LogPrintf("Warning: relative datadir option '%s' specified, which will be interpreted relative to the "
                  "current working directory '%s'. This is fragile, because if BTX is started in the future "
                  "from a different location, it will be unable to locate the current data files. There could "
                  "also be data loss if BTX is started while in a temporary directory.\n",
                  args.GetArg("-datadir", ""), fs::PathToString(fs::current_path()));
    }

    assert(!node.scheduler);
    node.scheduler = std::make_unique<CScheduler>();
    auto& scheduler = *node.scheduler;

    // Start the lightweight task scheduler thread
    scheduler.m_service_thread = std::thread(util::TraceThread, "scheduler", [&] { scheduler.serviceQueue(); });

    // Gather some entropy once per minute.
    scheduler.scheduleEvery([]{
        RandAddPeriodic();
    }, std::chrono::minutes{1});

    // Check disk space every 5 minutes to avoid db corruption.
    scheduler.scheduleEvery([&args, &node]{
        constexpr uint64_t min_disk_space = 50 << 20; // 50 MB
        if (!CheckDiskSpace(args.GetBlocksDirPath(), min_disk_space)) {
            LogError("Shutting down due to lack of disk space!\n");
            if (!(Assert(node.shutdown_request))()) {
                LogError("Failed to send shutdown signal after disk space check\n");
            }
        }
    }, std::chrono::minutes{5});

    {
        node::GovernorMode gm = node::GovernorMode::AUTO;
        // A value the governor does not know (a typo, or "0" from
        // -noresourcegovernor) used to run AUTO without a word.
        const std::string governor_arg{args.GetArg("-resourcegovernor", "auto")};
        if (!node::ParseGovernorMode(governor_arg, gm)) {
            return InitError(strprintf(_("Invalid -resourcegovernor value '%s': use auto, performance, balanced, eco, manual or off."), governor_arg));
        }
        if (gm == node::GovernorMode::OFF &&
            (args.GetBoolArg("-gen", false) || args.GetBoolArg("-automining", false))) {
            InitWarning(_("-resourcegovernor=off denies all governed work including mining; there is no ungoverned mining mode. Mining requested by -gen or -automining will be deferred."));
        }
        auto& gov = node::GlobalResourceGovernor();
        gov.SetMode(gm);
        gov.SetAutoSchedule(args.GetBoolArg("-automining", false));
        gov.SetMiningConsent(args.GetBoolArg("-gen", false) || args.GetBoolArg("-automining", false));
        node::GovernorPolicy pol = gov.Policy();
        pol.battery_background_allowed = args.GetBoolArg("-backgroundonbattery", false);
        pol.preserve_on_battery = args.GetBoolArg("-backgroundonbattery", false);
        pol.background_on_metered = args.GetBoolArg("-backgroundonmetered", false);
        if (args.IsArgSet("-miningmaxintensity")) {
            pol.mining_max_intensity = static_cast<int>(args.GetIntArg("-miningmaxintensity", 100));
        }
        if (args.IsArgSet("-governoridleseconds")) {
            pol.idle_resume_seconds = static_cast<int>(args.GetIntArg("-governoridleseconds", 30));
        }
        if (args.IsArgSet("-governorcooldownseconds")) {
            pol.cooldown_seconds = static_cast<int>(args.GetIntArg("-governorcooldownseconds", 10));
        }
        const std::string uplim = args.GetArg("-modeluploadlimit", "auto");
        if (uplim != "auto" && !uplim.empty()) {
#ifdef ENABLE_MODELNET
            uint64_t bps = 0;
            std::string uerr;
            if (modelnet::ParseModelBytes(uplim, bps, uerr) && bps > 0) {
                pol.upload_auto = false;
                pol.upload_max_bps = static_cast<int64_t>(bps);
            }
#endif
        }
        gov.SetPolicy(pol);
        const fs::path permit_dir = ModelDirPath(args);
        fs::create_directories(permit_dir);
        const fs::path permit = permit_dir / "governor-permit.json";
        // Take the first sample now. Work that asks for a permit during the
        // rest of startup, such as ComputeNet worker qualification, would
        // otherwise see no sample and be denied.
        gov.Observe(node::SampleHostSignals(), TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now()));
        scheduler.scheduleEvery([permit] {
            auto& g = node::GlobalResourceGovernor();
            g.Observe(node::SampleHostSignals(),
                      TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now()));
            (void)g.WritePermitFile(fs::PathToString(permit));
        }, std::chrono::seconds{2});
    }

    if (args.GetBoolArg("-logratelimit", BCLog::DEFAULT_LOGRATELIMIT)) {
        LogInstance().SetRateLimiting(BCLog::LogRateLimiter::Create(
            [&scheduler](auto func, auto window) { scheduler.scheduleEvery(std::move(func), window); },
            BCLog::RATELIMIT_MAX_BYTES,
            BCLog::RATELIMIT_WINDOW));
    } else {
        LogInfo("Log rate limiting disabled");
    }

    assert(!node.validation_signals);
    node.validation_signals = std::make_unique<ValidationSignals>(std::make_unique<SerialTaskRunner>(scheduler));
    auto& validation_signals = *node.validation_signals;

    // Create client interfaces for wallets that are supposed to be loaded
    // according to -wallet and -disablewallet options. This only constructs
    // the interfaces, it doesn't load wallet data. Wallets actually get loaded
    // when load() and start() interface methods are called below.
    g_wallet_init_interface.Construct(node);
    uiInterface.InitWallet();

    if (interfaces::Ipc* ipc = node.init->ipc()) {
        for (std::string address : gArgs.GetArgs("-ipcbind")) {
            try {
                ipc->listenAddress(address);
            } catch (const std::exception& e) {
                return InitError(Untranslated(strprintf("Unable to bind to IPC address '%s'. %s", address, e.what())));
            }
            LogPrintf("Listening for IPC requests on address %s\n", address);
        }
    }

    /* Register RPC commands regardless of -server setting so they will be
     * available in the GUI RPC console even if external calls are disabled.
     */
    RegisterAllCoreRPCCommands(tableRPC);
    for (const auto& client : node.chain_clients) {
        client->registerRpcs();
    }
#ifdef ENABLE_ZMQ
    RegisterZMQRPCCommands(tableRPC);
#endif

    // Check port numbers
    if (!CheckHostPortOptions(args)) return false;

    // Configure reachable networks before we start the RPC server.
    // This is necessary for -rpcallowip to distinguish CJDNS from other RFC4193
    const auto onlynets = args.GetArgs("-onlynet");
    if (!onlynets.empty()) {
        g_reachable_nets.RemoveAll();
        for (const std::string& snet : onlynets) {
            enum Network net = ParseNetwork(snet);
            if (net == NET_UNROUTABLE)
                return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet));
            g_reachable_nets.Add(net);
        }
    }

    if (!args.IsArgSet("-cjdnsreachable")) {
        if (!onlynets.empty() && g_reachable_nets.Contains(NET_CJDNS)) {
            return InitError(
                _("Outbound connections restricted to CJDNS (-onlynet=cjdns) but "
                  "-cjdnsreachable is not provided"));
        }
        g_reachable_nets.Remove(NET_CJDNS);
    }
    // Now g_reachable_nets.Contains(NET_CJDNS) is true if:
    // 1. -cjdnsreachable is given and
    // 2.1. -onlynet is not given or
    // 2.2. -onlynet=cjdns is given

    /* Start the RPC server already.  It will be started in "warmup" mode
     * and not really process calls already (but it will signify connections
     * that the server is there and will be ready later).  Warmup mode will
     * be disabled when initialisation is finished.
     */
    if (args.GetBoolArg("-server", false)) {
        uiInterface.InitMessage_connect(SetRPCWarmupStatus);
        if (!AppInitServers(node))
            return InitError(_("Unable to start HTTP server. See debug log for details."));
    }

    // ********************************************************* Step 5: verify wallet database integrity
    for (const auto& client : node.chain_clients) {
        if (!client->verify()) {
            return false;
        }
    }

    // ********************************************************* Step 6: network initialization
    // Note that we absolutely cannot open any actual connections
    // until the very end ("start node") as the UTXO/block state
    // is not yet setup and may end up being set up twice if we
    // need to reindex later.

    fListen = args.GetBoolArg("-listen", DEFAULT_LISTEN);
    fDiscover = args.GetBoolArg("-discover", true);

    PeerManager::Options peerman_opts{};
    ApplyArgsManOptions(args, peerman_opts);

    {

        // Read asmap file if configured
        std::vector<bool> asmap;
        if (args.IsArgSet("-asmap") && !args.IsArgNegated("-asmap")) {
            fs::path asmap_path = args.GetPathArg("-asmap", DEFAULT_ASMAP_FILENAME);
            if (!asmap_path.is_absolute()) {
                asmap_path = args.GetDataDirNet() / asmap_path;
            }
            if (!fs::exists(asmap_path)) {
                InitError(strprintf(_("Could not find asmap file %s"), fs::quoted(fs::PathToString(asmap_path))));
                return false;
            }
            asmap = DecodeAsmap(asmap_path);
            if (asmap.size() == 0) {
                InitError(strprintf(_("Could not parse asmap file %s"), fs::quoted(fs::PathToString(asmap_path))));
                return false;
            }
            const uint256 asmap_version = (HashWriter{} << asmap).GetHash();
            LogPrintf("Using asmap version %s for IP bucketing\n", asmap_version.ToString());
        } else {
            LogPrintf("Using /16 prefix for IP bucketing\n");
        }

        // Initialize netgroup manager
        assert(!node.netgroupman);
        node.netgroupman = std::make_unique<NetGroupManager>(std::move(asmap));

        // Initialize addrman
        assert(!node.addrman);
        uiInterface.InitMessage(_("Loading P2P addresses…"));
        auto addrman{LoadAddrman(*node.netgroupman, args)};
        if (!addrman) return InitError(util::ErrorString(addrman));
        node.addrman = std::move(*addrman);
    }

    FastRandomContext rng;
    assert(!node.banman);
    node.banman = std::make_unique<BanMan>(args.GetDataDirNet() / "banlist", &uiInterface, args.GetIntArg("-bantime", DEFAULT_MISBEHAVING_BANTIME));
    assert(!node.connman);
    node.connman = std::make_unique<CConnman>(rng.rand64(),
                                              rng.rand64(),
                                              *node.addrman, *node.netgroupman, chainparams, args.GetBoolArg("-networkactive", true));

    assert(!node.fee_estimator);
    // Don't initialize fee estimation with old data if we don't relay transactions,
    // as they would never get updated.
    if (!peerman_opts.ignore_incoming_txs) {
        bool read_stale_estimates = args.GetBoolArg("-acceptstalefeeestimates", DEFAULT_ACCEPT_STALE_FEE_ESTIMATES);
        if (read_stale_estimates && (chainparams.GetChainType() != ChainType::REGTEST)) {
            return InitError(strprintf(_("acceptstalefeeestimates is not supported on %s chain."), chainparams.GetChainTypeString()));
        }
        node.fee_estimator = std::make_unique<CBlockPolicyEstimator>(FeeestPath(args), read_stale_estimates);

        // Flush estimates to disk periodically
        CBlockPolicyEstimator* fee_estimator = node.fee_estimator.get();
        scheduler.scheduleEvery([fee_estimator] { fee_estimator->FlushFeeEstimates(); }, FEE_FLUSH_INTERVAL);
        validation_signals.RegisterValidationInterface(fee_estimator);
    }

    for (const std::string& socket_addr : args.GetArgs("-bind")) {
        std::string host_out;
        uint16_t port_out{0};
        std::string bind_socket_addr = socket_addr.substr(0, socket_addr.rfind('='));
        if (!SplitHostPort(bind_socket_addr, port_out, host_out)) {
            return InitError(InvalidPortErrMsg("-bind", socket_addr));
        }
    }

    // sanitize comments per BIP-0014, format user agent and check total size
    std::vector<std::string> uacomments;
    for (const std::string& cmt : args.GetArgs("-uacomment")) {
        if (cmt != SanitizeString(cmt, SAFE_CHARS_UA_COMMENT))
            return InitError(strprintf(_("User Agent comment (%s) contains unsafe characters."), cmt));
        uacomments.push_back(cmt);
    }
    strSubVersion = FormatSubVersion(UA_NAME, CLIENT_VERSION, uacomments);
    if (gArgs.IsArgSet("-uaspoof")) {
        std::string uaspoof_val = gArgs.GetArg("-uaspoof", "");
        if (uaspoof_val == "0" || uaspoof_val.empty()) {
            // explicitly disabled, do nothing
        } else if (uaspoof_val == "1") {
            // enabled, but not specified: just use base name for now
            strSubVersion = FormatSubVersion(UA_NAME, CLIENT_VERSION, uacomments, /*base_name_only=*/ true);
        } else {
            if (uaspoof_val.at(0) != '/') {
                InitWarning(strprintf(_("Specified %s option is not in BIP 14 format. User-agent strings should look like '%s'."), "uaspoof", BIP14_EXAMPLE_UA));
            }
            if (!uacomments.empty()) {
                InitWarning(_("Both uaspoof and uacomment(s) are specified, but uacomment(s) are ignored when uaspoof is in use."));
            }
            strSubVersion = uaspoof_val;
        }
    }
    for (auto append : gArgs.GetArgs("-uaappend")) {
        if (append.back() != '/') append += '/';
        strSubVersion += append;
    }
    if (strSubVersion.size() > MAX_SUBVERSION_LENGTH) {
        return InitError(strprintf(_("Total length of network version string (%i) exceeds maximum length (%i). Reduce the number or size of uacomments."),
            strSubVersion.size(), MAX_SUBVERSION_LENGTH));
    }

    // Requesting DNS seeds entails connecting to IPv4/IPv6, which -onlynet options may prohibit:
    // If -dnsseed=1 is explicitly specified, abort. If it's left unspecified by the user, we skip
    // the DNS seeds by adjusting -dnsseed in InitParameterInteraction.
    if (args.GetBoolArg("-dnsseed") == true && !g_reachable_nets.Contains(NET_IPV4) && !g_reachable_nets.Contains(NET_IPV6)) {
        return InitError(strprintf(_("Incompatible options: -dnsseed=1 was explicitly specified, but -onlynet forbids connections to IPv4/IPv6")));
    };

    // Check for host lookup allowed before parsing any network related parameters
    fNameLookup = args.GetBoolArg("-dns", DEFAULT_NAME_LOOKUP);

    Proxy onion_proxy;

    bool proxyRandomize = args.GetBoolArg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE);
    // -proxy sets a proxy for outgoing network traffic, possibly per network.
    // -noproxy, -proxy=0 or -proxy="" can be used to remove the proxy setting, this is the default
    Proxy ipv4_proxy;
    Proxy ipv6_proxy;
    Proxy name_proxy;
    Proxy cjdns_proxy;
    for (const std::string& param_value : args.GetArgs("-proxy")) {
        const auto eq_pos{param_value.rfind('=')};
        const std::string proxyArg{param_value.substr(0, eq_pos)}; // e.g. 127.0.0.1:9050=ipv4 -> 127.0.0.1:9050
        std::string net_str;
        if (eq_pos != std::string::npos) {
            if (eq_pos + 1 == param_value.length()) {
                return InitError(strprintf(_("Invalid -proxy address or hostname, ends with '=': '%s'"), param_value));
            }
            net_str = ToLower(param_value.substr(eq_pos + 1)); // e.g. 127.0.0.1:9050=ipv4 -> ipv4
        }

        Proxy addrProxy;
      if (!proxyArg.empty() && proxyArg != "0") {
        if (IsUnixSocketPath(proxyArg)) {
            addrProxy = Proxy(proxyArg, proxyRandomize);
        } else {
            const std::optional<CService> proxyAddr{Lookup(proxyArg, 9050, fNameLookup)};
            if (!proxyAddr.has_value()) {
                return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));
            }

            addrProxy = Proxy(proxyAddr.value(), proxyRandomize);
        }

        if (!addrProxy.IsValid())
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));
      }

        if (net_str.empty()) { // For all networks.
            ipv4_proxy = ipv6_proxy = name_proxy = cjdns_proxy = onion_proxy = addrProxy;
        } else if (net_str == "ipv4") {
            ipv4_proxy = name_proxy = addrProxy;
        } else if (net_str == "ipv6") {
            ipv6_proxy = name_proxy = addrProxy;
        } else if (net_str == "tor" || net_str == "onion") {
            onion_proxy = addrProxy;
        } else if (net_str == "cjdns") {
            cjdns_proxy = addrProxy;
        } else {
            return InitError(strprintf(_("Unrecognized network in -proxy='%s': '%s'"), param_value, net_str));
        }
    }
    if (ipv4_proxy.IsValid()) {
        SetProxy(NET_IPV4, ipv4_proxy);
    }
    if (ipv6_proxy.IsValid()) {
        SetProxy(NET_IPV6, ipv6_proxy);
    }
    if (name_proxy.IsValid()) {
        SetNameProxy(name_proxy);
    }
    if (cjdns_proxy.IsValid()) {
        SetProxy(NET_CJDNS, cjdns_proxy);
    }

    const bool onlynet_used_with_onion{!onlynets.empty() && g_reachable_nets.Contains(NET_ONION)};

    // -onion can be used to set only a proxy for .onion, or override normal proxy for .onion addresses
    // -noonion (or -onion=0) disables connecting to .onion entirely
    // An empty string is used to not override the onion proxy (in which case it defaults to -proxy set above, or none)
    std::string onionArg = args.GetArg("-onion", "");
    if (onionArg != "") {
        if (onionArg == "0") { // Handle -noonion/-onion=0
            onion_proxy = Proxy{};
            if (onlynet_used_with_onion) {
                return InitError(
                    _("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for "
                      "reaching the Tor network is explicitly forbidden: -onion=0"));
            }
        } else {
            if (IsUnixSocketPath(onionArg)) {
                onion_proxy = Proxy(onionArg, proxyRandomize);
            } else {
                const std::optional<CService> addr{Lookup(onionArg, 9050, fNameLookup)};
                if (!addr.has_value() || !addr->IsValid()) {
                    return InitError(strprintf(_("Invalid -onion address or hostname: '%s'"), onionArg));
                }

                onion_proxy = Proxy(addr.value(), proxyRandomize);
            }
        }
    }

    if (onion_proxy.IsValid()) {
        SetProxy(NET_ONION, onion_proxy);
    } else {
        // If -listenonion is set, then we will (try to) connect to the Tor control port
        // later from the torcontrol thread and may retrieve the onion proxy from there.
        const bool listenonion_disabled{!args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION)};
        if (onlynet_used_with_onion && listenonion_disabled) {
            return InitError(
                _("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for "
                  "reaching the Tor network is not provided: none of -proxy, -onion or "
                  "-listenonion is given"));
        }
        g_reachable_nets.Remove(NET_ONION);
    }

    for (const std::string& strAddr : args.GetArgs("-externalip")) {
        const std::optional<CService> addrLocal{Lookup(strAddr, GetListenPort(), fNameLookup)};
        if (addrLocal.has_value() && addrLocal->IsValid())
            AddLocal(addrLocal.value(), LOCAL_MANUAL, /*add_even_if_unreachable=*/true);
        else
            return InitError(ResolveErrMsg("externalip", strAddr));
    }

#ifdef ENABLE_ZMQ
    std::vector<bilingual_str> zmq_warnings;
    auto zmq_notification_interface{CZMQNotificationInterface::Create(
        [&chainman = node.chainman](std::vector<uint8_t>& block, const CBlockIndex& index) {
            assert(chainman);
            return chainman->m_blockman.ReadRawBlock(block, WITH_LOCK(cs_main, return index.GetBlockPos()));
        },
        zmq_warnings)};
    for (const bilingual_str& warning : zmq_warnings) InitWarning(warning);
    if (!zmq_notification_interface) return InitError(util::ErrorString(zmq_notification_interface));
    g_zmq_notification_interface = std::move(*zmq_notification_interface);

    if (g_zmq_notification_interface) {
        validation_signals.RegisterValidationInterface(g_zmq_notification_interface.get());
    }
#else
    // This btxd was built without ZMQ support. Any zmqpub* settings would otherwise be silently inert --
    // no publisher binds and downstream subscribers (explorers, pools, kill-switches) go dark with no
    // error at all, which is very hard to diagnose. Warn loudly for each one that is configured so the
    // mismatch between the config and the binary is obvious. (To actually publish, rebuild with
    // -DWITH_ZMQ=ON.)
    for (const std::string zmq_arg : {"-zmqpubhashblock", "-zmqpubhashtx", "-zmqpubhashwallettx",
                                      "-zmqpubrawblock", "-zmqpubrawtx", "-zmqpubrawwallettx",
                                      "-zmqpubsequence"}) {
        if (args.IsArgSet(zmq_arg)) {
            InitWarning(strprintf(_("%s is set but this btxd was built without ZMQ support; the setting "
                                    "is ignored and no notifications will be published (rebuild with "
                                    "-DWITH_ZMQ=ON to enable)."),
                                  zmq_arg));
        }
    }
#endif

    // ********************************************************* Step 7: load block chain

    // cache size calculations
    const auto [index_cache_sizes, kernel_cache_sizes] = CalculateCacheSizes(args, g_enabled_filter_types.size());

    LogInfo("Cache configuration:");
    LogInfo("* Using %.1f MiB for block index database", kernel_cache_sizes.block_tree_db * (1.0 / 1024 / 1024));
    if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
        LogInfo("* Using %.1f MiB for transaction index database", index_cache_sizes.tx_index * (1.0 / 1024 / 1024));
    }
    for (BlockFilterType filter_type : g_enabled_filter_types) {
        LogInfo("* Using %.1f MiB for %s block filter index database",
                  index_cache_sizes.filter_index * (1.0 / 1024 / 1024), BlockFilterTypeName(filter_type));
    }
    LogInfo("* Using %.1f MiB for chain state database", kernel_cache_sizes.coins_db * (1.0 / 1024 / 1024));

    assert(!node.mempool);
    assert(!node.chainman);

    bool do_reindex{args.GetBoolArg("-reindex", false)};
    const bool do_reindex_chainstate{args.GetBoolArg("-reindex-chainstate", false)};

    // Size the v4.4 ENC-DR sketch cache (tension-resolution §4.3): a bounded,
    // memory-only, NON-consensus cache of self-authenticating 8·m² sketch
    // payloads. Nothing here is load-bearing: every entry is regenerable from
    // headers by anyone, and validation falls back to the exact digest
    // recompute whenever the cache is empty or disabled.
    {
        const int64_t sketch_cache_entries =
            std::max<int64_t>(0, args.GetIntArg("-mmsketchcache", DEFAULT_MMSKETCH_CACHE_ENTRIES));
        matmul::GetMatMulSketchCache().SetCapacity(static_cast<size_t>(sketch_cache_entries));
    }

    // Chainstate initialization and loading may be retried once with reindexing by GUI users
    auto [status, error] = InitAndLoadChainstate(
        node,
        do_reindex,
        do_reindex_chainstate,
        kernel_cache_sizes,
        args);
    if (status == ChainstateLoadStatus::FAILURE && !do_reindex && !ShutdownRequested(node)) {
        // If reindex=auto, directly start the reindex
        bool fAutoReindex = (args.GetArg("-reindex", "0") == "auto");
        bool do_retry;
        if (!fAutoReindex) {
        // suggest a reindex
            do_retry = HasTestOption(args, "reindex_after_failure_noninteractive_yes") ||
            uiInterface.ThreadSafeQuestion(
            error + Untranslated(".\n\n") + _("Do you want to rebuild the databases now?"),
            error.original + ".\nPlease restart with -reindex or -reindex-chainstate to recover.",
            "", CClientUIInterface::MSG_ERROR | CClientUIInterface::BTN_ABORT);
        } else {
            LogPrintf("Automatically running a reindex.\n");
            do_retry = true;
        }
        if (!do_retry) {
            return false;
        }
        do_reindex = true;
        if (!Assert(node.shutdown_signal)->reset()) {
            LogError("Internal error: failed to reset shutdown signal.\n");
        }
        std::tie(status, error) = InitAndLoadChainstate(
            node,
            do_reindex,
            do_reindex_chainstate,
            kernel_cache_sizes,
            args);
    }
    if (status != ChainstateLoadStatus::SUCCESS && status != ChainstateLoadStatus::INTERRUPTED) {
        return InitError(error);
    }

    // As LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill the GUI during the last operation. If so, exit.
    if (ShutdownRequested(node)) {
        LogPrintf("Shutdown requested. Exiting.\n");
        return true;
    }

    ChainstateManager& chainman = *Assert(node.chainman);
    auto& kernel_notifications{*Assert(node.notifications)};

    // Initialize Dandelion++ privacy relay (before PeerManager so we can pass the pointer)
    if (args.GetBoolArg("-dandelion", true)) {
        node.dandelion = std::make_unique<Dandelion::DandelionManager>();
        node.dandelion->Initialize(node.connman.get());
        LogInfo("Dandelion++ privacy relay enabled (activation height: %d)\n",
                Params().GetConsensus().nShieldedMatRiCTDisableHeight);
    }

    assert(!node.peerman);
    node.peerman = PeerManager::make(*node.connman, *node.addrman,
                                     node.banman.get(), chainman,
                                     *node.mempool, *node.warnings,
                                     peerman_opts);
    validation_signals.RegisterValidationInterface(node.peerman.get());

    // Wire the Dandelion++ manager into PeerManager now that both exist.
    if (node.dandelion) {
        node.peerman->SetDandelionManager(node.dandelion.get());
    }

    // ********************************************************* Step 8: start indexers

    if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
        g_txindex = std::make_unique<TxIndex>(interfaces::MakeChain(node), index_cache_sizes.tx_index, false, do_reindex);
        node.indexes.emplace_back(g_txindex.get());
    }

    for (const auto& filter_type : g_enabled_filter_types) {
        InitBlockFilterIndex([&]{ return interfaces::MakeChain(node); }, filter_type, index_cache_sizes.filter_index, false, do_reindex);
        node.indexes.emplace_back(GetBlockFilterIndex(filter_type));
    }

    if (args.GetBoolArg("-coinstatsindex", DEFAULT_COINSTATSINDEX)) {
        // Fail closed: CoinStatsIndex::CustomAppend asserts when the transparent
        // unclaimed-rewards identity underflows. On BTX that happens in normal
        // operation because shielded fees/unshields create coinbase/value that
        // the Bitcoin-style coinstats equation does not credit. Prefer rejecting
        // at startup over crash-looping after sync begins.
        return InitError(_("-coinstatsindex is unsupported in this release: shielded value flows break the transparent unclaimed-rewards accounting and previously crash-looped the node. Remove -coinstatsindex (or set -coinstatsindex=0). gettxoutsetinfo without the index remains available."));
    }

    // Init indexes
    for (auto index : node.indexes) if (!index->Init()) return false;

    // ********************************************************* Step 9: load wallet
    for (const auto& client : node.chain_clients) {
        if (!client->load()) {
            return false;
        }
    }

    // ********************************************************* Step 10: data directory maintenance

    {
        LOCK(cs_main);
        if (chainman.ShouldMaintainShieldedState()) {
            uiInterface.InitMessage(_("Initializing shielded state…"));
        }
        if (!chainman.EnsureShieldedStateInitialized()) {
            return InitError(Untranslated("Failed to initialize shielded state database."));
        }
    }

    // if pruning, perform the initial blockstore prune
    // after any wallet rescanning and shielded-state auditing has taken place.
    if (chainman.m_blockman.IsPruneMode()) {
        if (chainman.m_blockman.m_blockfiles_indexed) {
            LOCK(cs_main);
            for (Chainstate* chainstate : chainman.GetAll()) {
                uiInterface.InitMessage(_("Pruning blockstore…"));
                chainstate->PruneAndFlush();
            }
        }
    } else if (chainman.IsDiscoveryRelay()) {
        LogPrintf("Discovery relay: not advertising NODE_NETWORK / NODE_NETWORK_LIMITED (ADDR introduction only)\n");
        g_local_services = ServiceFlags(
            (static_cast<uint64_t>(g_local_services) &
             ~static_cast<uint64_t>(NODE_NETWORK) &
             ~static_cast<uint64_t>(NODE_NETWORK_LIMITED)) |
            static_cast<uint64_t>(NODE_MATMUL_DISCOVERY));
    } else {
        // Prior to setting NODE_NETWORK, check if we can provide historical blocks.
        if (!WITH_LOCK(chainman.GetMutex(), return chainman.BackgroundSyncInProgress())) {
            LogPrintf("Setting NODE_NETWORK on non-prune mode\n");
            g_local_services = ServiceFlags(g_local_services | NODE_NETWORK);
        } else {
            LogPrintf("Running node in NODE_NETWORK_LIMITED mode until snapshot background sync completes\n");
        }
    }

    // ********************************************************* Step 11: import blocks

    if (!CheckDiskSpace(args.GetDataDirNet())) {
        InitError(strprintf(_("Error: Disk space is low for %s"), fs::quoted(fs::PathToString(args.GetDataDirNet()))));
        return false;
    }
    if (!CheckDiskSpace(args.GetBlocksDirPath())) {
        InitError(strprintf(_("Error: Disk space is low for %s"), fs::quoted(fs::PathToString(args.GetBlocksDirPath()))));
        return false;
    }

    int chain_active_height = WITH_LOCK(cs_main, return chainman.ActiveChain().Height());

    // On first startup, warn on low block storage space
    if (!do_reindex && !do_reindex_chainstate && chain_active_height <= 1) {
        uint64_t assumed_chain_bytes{chainparams.AssumedBlockchainSize() * 1'000'000'000};
        uint64_t additional_bytes_needed{
            chainman.m_blockman.IsPruneMode() ?
                std::min(chainman.m_blockman.GetPruneTarget(), assumed_chain_bytes) :
                assumed_chain_bytes};

        if (!CheckDiskSpace(args.GetBlocksDirPath(), additional_bytes_needed)) {
            InitWarning(strprintf(_(
                    "Disk space for %s may not accommodate the block files. " \
                    "Approximately %u GB of data will be stored in this directory."
                ),
                fs::quoted(fs::PathToString(args.GetBlocksDirPath())),
                CeilDiv(additional_bytes_needed, 1'000'000'000)
            ));
        }
    }

#if HAVE_SYSTEM
    if (args.IsArgSet("-blocknotify")) {
        auto blocknotify_commands = args.GetArgs("-blocknotify");
        uiInterface.NotifyBlockTip_connect([blocknotify_commands](SynchronizationState sync_state, const CBlockIndex* pBlockIndex) {
            if (sync_state != SynchronizationState::POST_INIT || !pBlockIndex) return;
            const std::string blockhash_hex = pBlockIndex->GetBlockHash().GetHex();
            for (std::string command : blocknotify_commands) {
                ReplaceAll(command, "%s", blockhash_hex);

                std::thread t(runCommand, command);
                t.detach(); // thread runs free
            }
        });
    }
#endif

    std::vector<fs::path> vImportFiles;
    for (const std::string& strFile : args.GetArgs("-loadblock")) {
        vImportFiles.push_back(fs::PathFromString(strFile));
    }

    node.background_init_thread = std::thread(&util::TraceThread, "initload", [=, &chainman, &args, &kernel_notifications, &node] {
        ScheduleBatchPriority();
        // Import blocks and ActivateBestChain()
        ImportBlocks(chainman, vImportFiles);
        // An interrupted import may return without activating genesis. Wake
        // the init thread's genesis wait so it can observe the shutdown request.
        WITH_LOCK(kernel_notifications.m_tip_block_mutex, kernel_notifications.m_tip_block_cv.notify_all());
        if (args.GetBoolArg("-stopafterblockimport", DEFAULT_STOPAFTERBLOCKIMPORT)) {
            LogPrintf("Stopping after block import\n");
            if (!(Assert(node.shutdown_request))()) {
                LogError("Failed to send shutdown signal after finishing block import\n");
            }
            return;
        }

        // Start indexes initial sync
        if (!StartIndexBackgroundSync(node)) {
            bilingual_str err_str = _("Failed to start indexes, shutting down..");
            chainman.GetNotifications().fatalError(err_str);
            return;
        }
        // Load mempool from disk
        if (auto* pool{chainman.ActiveChainstate().GetMempool()}) {
            bool has_tip;
            {
                LOCK(cs_main);
                has_tip = chainman.ActiveChain().Tip() != nullptr;
            }
            if (has_tip) {
                LoadMempool(*pool, ShouldPersistMempool(args) ? MempoolPath(args) : fs::path{}, chainman.ActiveChainstate(), {
                    .load_knots_data = true,
                });
            }
            pool->SetLoadTried(!chainman.m_interrupt);
        }
    });

    /*
     * Wait for genesis block to be processed. Typically kernel_notifications.m_tip_block
     * has already been set by a call to LoadChainTip() in CompleteChainstateInitialization().
     * But this is skipped if the chainstate doesn't exist yet or is being wiped:
     *
     * 1. first startup with an empty datadir
     * 2. reindex
     * 3. reindex-chainstate
     *
     * In these case it's connected by a call to ActivateBestChain() in the initload thread.
     */
    {
        WAIT_LOCK(kernel_notifications.m_tip_block_mutex, lock);
        kernel_notifications.m_tip_block_cv.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(kernel_notifications.m_tip_block_mutex) {
            return kernel_notifications.TipBlock() || ShutdownRequested(node);
        });
    }

    if (ShutdownRequested(node)) {
        return true;
    }

    // Re-offer a configured attested UTXO snapshot before the network starts,
    // so the service bit is in our VERSION from the first connection.
    if (args.IsArgSet("-offerattestedutxosnapshot") ||
        args.IsArgSet("-offerattestedutxosnapshotmanifest")) {
        std::string offer_error;
        if (OfferAttestedUTXOSnapshotAtStartup(node, args, offer_error)) {
            g_local_services = ServiceFlags(g_local_services | NODE_ATTESTED_UTXO_SNAPSHOT);
        } else {
            InitWarning(strprintf(_("Not offering the attested UTXO snapshot from -offerattestedutxosnapshot: %s"), offer_error));
        }
    }

    // ********************************************************* Step 12: start node

    int64_t best_block_time{};
    {
        LOCK(chainman.GetMutex());
        const auto& tip{*Assert(chainman.ActiveTip())};
        LogPrintf("block tree size = %u\n", chainman.BlockIndex().size());
        chain_active_height = tip.nHeight;
        best_block_time = tip.GetBlockTime();
        if (tip_info) {
            tip_info->block_height = chain_active_height;
            tip_info->block_time = best_block_time;
            tip_info->verification_progress = chainman.GuessVerificationProgress(&tip);
        }
        if (tip_info && chainman.m_best_header) {
            tip_info->header_height = chainman.m_best_header->nHeight;
            tip_info->header_time = chainman.m_best_header->GetBlockTime();
        }
    }
    LogPrintf("nBestHeight = %d\n", chain_active_height);
    if (node.peerman) node.peerman->SetBestBlock(chain_active_height, std::chrono::seconds{best_block_time});

    // Map ports with UPnP or NAT-PMP
    StartMapPort(args.GetBoolArg("-upnp", DEFAULT_UPNP), args.GetBoolArg("-natpmp", DEFAULT_NATPMP));

    CConnman::Options connOptions;
    connOptions.m_local_services = g_local_services;
    connOptions.m_max_automatic_connections = nMaxConnections;
    connOptions.uiInterface = &uiInterface;
    connOptions.m_banman = node.banman.get();
    connOptions.m_msgproc = node.peerman.get();
    connOptions.nSendBufferMaxSize = 1000 * args.GetIntArg("-maxsendbuffer", DEFAULT_MAXSENDBUFFER);
    connOptions.nReceiveFloodSize = 1000 * args.GetIntArg("-maxreceivebuffer", DEFAULT_MAXRECEIVEBUFFER);
    connOptions.m_added_nodes = args.GetArgs("-addnode");
    connOptions.nMaxOutboundLimit = *opt_max_upload;
    connOptions.m_peer_connect_timeout = peer_connect_timeout;
    connOptions.whitelist_forcerelay = args.GetBoolArg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY);
    connOptions.whitelist_relay = args.GetBoolArg("-whitelistrelay", DEFAULT_WHITELISTRELAY);
    connOptions.disable_v1conn_clearnet = args.GetBoolArg("-v2onlyclearnet", false);

    // Port to bind to if `-bind=addr` is provided without a `:port` suffix.
    const uint16_t default_bind_port =
        static_cast<uint16_t>(args.GetIntArg("-port", Params().GetDefaultPort()));

    const uint16_t default_bind_port_onion = default_bind_port + 1;

    const auto BadPortWarning = [](const char* prefix, uint16_t port) {
        return strprintf(_("%s request to listen on port %u. This port is considered \"bad\" and "
                           "thus it is unlikely that any peer will connect to it. See "
                           "doc/p2p-bad-ports.md for details and a full list."),
                         prefix,
                         port);
    };

    for (const std::string& bind_arg : args.GetArgs("-bind")) {
        std::optional<CService> bind_addr;
        const size_t index = bind_arg.rfind('=');
        if (index == std::string::npos) {
            bind_addr = Lookup(bind_arg, default_bind_port, /*fAllowLookup=*/false);
            if (bind_addr.has_value()) {
                connOptions.vBinds.push_back(bind_addr.value());
                if (IsBadPort(bind_addr.value().GetPort())) {
                    InitWarning(BadPortWarning("-bind", bind_addr.value().GetPort()));
                }
                continue;
            }
        } else {
            const std::string network_type = bind_arg.substr(index + 1);
            if (network_type == "onion") {
                const std::string truncated_bind_arg = bind_arg.substr(0, index);
                bind_addr = Lookup(truncated_bind_arg, default_bind_port_onion, false);
                if (bind_addr.has_value()) {
                    connOptions.onion_binds.push_back(bind_addr.value());
                    continue;
                }
            }
        }
        return InitError(ResolveErrMsg("bind", bind_arg));
    }

    NetPermissionFlags all_permission_flags{NetPermissionFlags::None};

    for (const std::string& strBind : args.GetArgs("-whitebind")) {
        NetWhitebindPermissions whitebind;
        bilingual_str error;
        if (!NetWhitebindPermissions::TryParse(strBind, whitebind, error)) return InitError(error);
        NetPermissions::AddFlag(all_permission_flags, whitebind.m_flags);
        connOptions.vWhiteBinds.push_back(whitebind);
    }

    // If the user did not specify -bind= or -whitebind= then we bind
    // on any address - 0.0.0.0 (IPv4) and :: (IPv6).
    connOptions.bind_on_any = args.GetArgs("-bind").empty() && args.GetArgs("-whitebind").empty();

    // Emit a warning if a bad port is given to -port= but only if -bind and -whitebind are not
    // given, because if they are, then -port= is ignored.
    if (connOptions.bind_on_any && args.IsArgSet("-port")) {
        const uint16_t port_arg = args.GetIntArg("-port", 0);
        if (IsBadPort(port_arg)) {
            InitWarning(BadPortWarning("-port", port_arg));
        }
    }

    connOptions.listenonion = args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION);

    CService onion_service_target;
    if (!connOptions.onion_binds.empty()) {
        onion_service_target = connOptions.onion_binds.front();
    } else if (!connOptions.vBinds.empty()) {
        onion_service_target = connOptions.vBinds.front();
        if (connOptions.listenonion) {
            std::string alternate_connections{"clearnet"}, only_from_localhost;
            if (onion_service_target.IsBindAny()) {
                only_from_localhost = " from localhost";
            } else if (onion_service_target.IsLocal()) {
                alternate_connections = "local";
            }
            InitWarning(strprintf(_("You are using a common listening port (%s) for both Tor and %s connections. All connections to this port%s will be assumed to be Tor connections, and will be denied any whitelist permissions. If this is not your intent, setup a separate -bind=<addr>[:<port>]=onion configuration, or set -listenonion=0."),
                                  onion_service_target.ToStringAddrPort(),
                                  alternate_connections,
                                  only_from_localhost));
        }
    } else {
        onion_service_target = DefaultOnionServiceTarget(default_bind_port_onion);
        connOptions.onion_binds.push_back(onion_service_target);
    }

    if (connOptions.listenonion) {
        if (connOptions.onion_binds.size() > 1) {
            InitWarning(strprintf(_("More than one onion bind address is provided. Using %s "
                                    "for the automatically created Tor onion service."),
                                  onion_service_target.ToStringAddrPort()));
        }
        if (onion_service_target.IsBindAny()) {
            CNetAddr loopback_addr = onion_service_target;
            // NOTE: GetNetwork is not_publicly_routable here
            if (onion_service_target.ToStringAddr() == "0.0.0.0") {
                loopback_addr = LookupHost("127.0.0.1", /*fAllowLookup=*/false).value();
            } else {
                loopback_addr = LookupHost("[::1]", /*fAllowLookup=*/false).value();
            }
            onion_service_target.SetIP(loopback_addr);
        }
        StartTorControl(onion_service_target);
    }

    bool should_discover = connOptions.bind_on_any;
    if (!should_discover) {
        for (const auto& bind : connOptions.vBinds) {
            if (bind.IsBindAny()) {
                should_discover = true;
                break;
            }
        }
    }

    if (!should_discover) {
        for (const auto& whitebind : connOptions.vWhiteBinds) {
            if (whitebind.m_service.IsBindAny()) {
                should_discover = true;
                break;
            }
        }
    }

    if (should_discover) {
        // Only add all IP addresses of the machine if we would be listening on
        // any address - 0.0.0.0 (IPv4) and :: (IPv6).
        Discover();
    }

    std::vector<std::string> whitelist_opts = args.GetArgs("-whitelist");
    if ((g_local_services & NODE_BLOOM) != NODE_BLOOM && args.GetBoolArg("-peerbloomfilters", true)) {
        // If peerbloomfilters isn't specified, enable it only for localhost by default
        whitelist_opts.emplace_back("in,out,bloomfilter@127.0.0.0/8");
        whitelist_opts.emplace_back("in,out,bloomfilter@[::1]/128");
    }
    const bool allow_dangerous_noban = args.GetBoolArg("-allowdangerousnoban", false);

    for (const auto& net : whitelist_opts) {
        NetWhitelistPermissions subnet;
        ConnectionDirection connection_direction;
        bilingual_str error;
        if (!NetWhitelistPermissions::TryParse(net, subnet, connection_direction, error)) return InitError(error);
        if (IsDangerousNoBanWhitelistRange(subnet) && !allow_dangerous_noban) {
            return InitError(strprintf(
                _("Refusing broad -whitelist=noban range '%s' without -allowdangerousnoban=1"),
                subnet.m_subnet.ToString()));
        }
        if (IsDangerousNoBanWhitelistRange(subnet) && allow_dangerous_noban) {
            InitWarning(strprintf(
                _("Dangerous configuration: broad -whitelist=noban range '%s' enabled by -allowdangerousnoban=1"),
                subnet.m_subnet.ToString()));
        }
        if (NetPermissions::HasFlag(subnet.m_flags, NetPermissionFlags::NoBan) &&
            !(connection_direction & ConnectionDirection::In)) {
            InitWarning(strprintf(
                _("whitelist '%s' grants noban without inbound ('in'). A bare 'out' replaces the default inbound direction, so NoBan does not apply to inbound peers that announce a heavier tip. Use in,out,noban if those peers should bypass MatMul near-tip disconnects."),
                net));
        }
        NetPermissions::AddFlag(all_permission_flags, subnet.m_flags);
        if (connection_direction & ConnectionDirection::In) {
            connOptions.vWhitelistedRangeIncoming.push_back(subnet);
        }
        if (connection_direction & ConnectionDirection::Out) {
            connOptions.vWhitelistedRangeOutgoing.push_back(subnet);
        }
    }

    if (NetPermissions::HasFlag(all_permission_flags, NetPermissionFlags::BlockFilters_Explicit)) {
        if (g_enabled_filter_types.count(BlockFilterType::BASIC) != 1) {
            return InitError(_("Cannot grant blockfilters permission without -blockfilterindex."));
        }
    }

    connOptions.vSeedNodes = args.GetArgs("-seednode");

    const auto connect = args.GetArgs("-connect");
    const auto normalize_connect_arg = [](const std::string& value) {
        return ToLower(util::TrimString(value));
    };
    const auto is_connect_enable_toggle_value = [&normalize_connect_arg](const std::string& value) {
        const std::string normalized{normalize_connect_arg(value)};
        return normalized == "1" || normalized == "true";
    };
    const auto is_connect_disable_toggle_value = [&normalize_connect_arg](const std::string& value) {
        const std::string normalized{normalize_connect_arg(value)};
        return normalized == "0" || normalized == "false";
    };
    const auto is_connect_enable_toggle = [&normalize_connect_arg](const std::vector<std::string>& connect_args) {
        if (connect_args.size() != 1) return false;
        const std::string normalized{normalize_connect_arg(connect_args.front())};
        return normalized == "1" || normalized == "true";
    };
    const auto is_connect_disable_toggle = [&is_connect_disable_toggle_value](const std::vector<std::string>& connect_args) {
        if (connect_args.size() != 1) return false;
        return is_connect_disable_toggle_value(connect_args.front());
    };
    const bool connect_specified = !connect.empty() && !is_connect_enable_toggle(connect);

    if (connect_specified || args.IsArgNegated("-connect")) {
        // Do not initiate other outgoing connections when connecting to trusted
        // nodes, or when -noconnect is specified.
        connOptions.m_use_addrman_outgoing = false;

        if (connect_specified) {
            std::vector<std::string> connect_targets = connect;
            connect_targets.erase(
                std::remove_if(connect_targets.begin(), connect_targets.end(), is_connect_enable_toggle_value),
                connect_targets.end());
            if (!connect_targets.empty() && !is_connect_disable_toggle(connect_targets)) {
                connOptions.m_specified_outgoing = std::move(connect_targets);
            }
        }
        if (!connOptions.m_specified_outgoing.empty() && !connOptions.vSeedNodes.empty()) {
            LogPrintf("-seednode is ignored when -connect is used\n");
        }

        if (args.IsArgSet("-dnsseed") && args.GetBoolArg("-dnsseed", DEFAULT_DNSSEED) && args.IsArgSet("-proxy")) {
            LogPrintf("-dnsseed is ignored when -connect is used and -proxy is specified\n");
        }
    }

    const std::string& i2psam_arg = args.GetArg("-i2psam", "");
    if (!i2psam_arg.empty()) {
        const std::optional<CService> addr{Lookup(i2psam_arg, 7656, fNameLookup)};
        if (!addr.has_value() || !addr->IsValid()) {
            return InitError(strprintf(_("Invalid -i2psam address or hostname: '%s'"), i2psam_arg));
        }
        SetProxy(NET_I2P, Proxy{addr.value()});
    } else {
        if (!onlynets.empty() && g_reachable_nets.Contains(NET_I2P)) {
            return InitError(
                _("Outbound connections restricted to i2p (-onlynet=i2p) but "
                  "-i2psam is not provided"));
        }
        g_reachable_nets.Remove(NET_I2P);
    }

    connOptions.m_i2p_accept_incoming = args.GetBoolArg("-i2pacceptincoming", DEFAULT_I2P_ACCEPT_INCOMING);

    // Advertised validation tier must track aggregate validator readiness, not
    // merely the startup result or the health of one provider. A quarantined
    // provider may be recovered by an independent qualified alternate; service
    // withdrawal occurs only after all eligible strict providers are exhausted.
    const ServiceFlags withdrawn{static_cast<ServiceFlags>(
        static_cast<uint64_t>(NODE_MATMUL_CONSENSUS) |
        static_cast<uint64_t>(NODE_MATMUL_ATTESTATION_ARCHIVE))};
    const ServiceFlags ready_services{static_cast<ServiceFlags>(
        connOptions.m_local_services & withdrawn)};
    const bool rc_runtime_monitor_enabled{
        chainparams.GetConsensus().nMatMulRCHeight !=
            std::numeric_limits<int32_t>::max() &&
        !chainparams.GetConsensus().fMatMulRCUseToyDims &&
        args.GetArg("-matmulvalidation", "consensus") == "consensus" &&
        matmul::v4::rc::GetRCExactReplayExecutionPolicy() ==
            matmul::v4::rc::RCExactReplayExecutionPolicy::StrictDevice};
    const int32_t rc_activation_height{
        chainparams.GetConsensus().nMatMulRCHeight};
    const auto rc_runtime_ready{std::make_shared<std::atomic_bool>(
        !rc_runtime_monitor_enabled || ready_services != NODE_NONE)};
    // Last tip height seen by the warning. It is read with TRY_LOCK so the
    // readiness notifier never waits on cs_main; if the lock is busy the
    // previous height is reused.
    const auto rc_warning_tip_height{std::make_shared<std::atomic<int>>(-1)};
    const auto publish_rc_unverifiable_warning =
        [&node, rc_activation_height, rc_warning_tip_height](
            const std::string& provider, const std::string& reason) {
            // Keep this independent of tip movement so -alertnotify does not
            // fire on every bounded scheduler observation. The warning is
            // intentionally persistent: this process has no safe transition
            // that can clear a process-lifetime provider quarantine and issue
            // a new canary-bound capability atomically. The tip height only
            // enters the text once the tip is at nMatMulRCHeight - 1 or
            // later, where this node cannot connect the next block, so it
            // does not change with ordinary tip movement.
            {
                TRY_LOCK(::cs_main, lock_main);
                if (lock_main) {
                    rc_warning_tip_height->store(
                        node.chainman->ActiveHeight(),
                        std::memory_order_relaxed);
                }
            }
            const int tip{rc_warning_tip_height->load(std::memory_order_relaxed)};
            const auto warning{MatMulRCNextBlockUnverifiableWarning(
                rc_activation_height,
                tip >= 0 ? std::optional<int>{tip} : std::nullopt,
                provider, reason)};
            node.chainman->GetNotifications().warningSet(
                kernel::Warning::MATMUL_RC_NEXT_BLOCK_UNVERIFIABLE,
                warning, /*update=*/true);
        };
    const auto withdraw_validator_readiness =
        [&node, rc_runtime_monitor_enabled, rc_runtime_ready,
         publish_rc_unverifiable_warning](
            const std::string& provider, const std::string& reason) {
            if (rc_runtime_monitor_enabled) {
                rc_runtime_ready->store(false, std::memory_order_release);
                publish_rc_unverifiable_warning(provider, reason);
            }
            if (!node.connman) return;
            const ServiceFlags withdrawn{static_cast<ServiceFlags>(
                static_cast<uint64_t>(NODE_MATMUL_CONSENSUS) |
                static_cast<uint64_t>(NODE_MATMUL_ATTESTATION_ARCHIVE))};
            const bool was_advertised{
                (node.connman->GetLocalServices() & withdrawn) != 0};
            node.connman->RemoveLocalServices(withdrawn);
            if (!was_advertised) return;
            // RemoveLocalServices only changes what we send in FUTURE VERSION
            // messages. Every peer, including one still handshaking, may have
            // captured the old value. Drop all of them so the next handshake
            // learns the fail-closed service set.
            const size_t dropped{node.connman->DisconnectAllNodes()};
            LogWarning(
                "Withdrawing NODE_MATMUL_CONSENSUS and "
                "NODE_MATMUL_ATTESTATION_ARCHIVE: all strict providers are "
                "unavailable (last_provider=%s, reason=%s). Disconnected %u "
                "peer(s) so they re-handshake without stale service flags. "
                "This node no longer advertises MatMul consensus validation; "
                "a byte-exact auto-recovery will restore it without restart.\n",
                provider, reason, dropped);
        };

    const auto restore_validator_readiness =
        [&node, rc_runtime_monitor_enabled, rc_runtime_ready](
            const std::string& provider, const std::string& reason) {
            if (rc_runtime_monitor_enabled) {
                rc_runtime_ready->store(true, std::memory_order_release);
            }
            node.chainman->GetNotifications().warningUnset(
                kernel::Warning::MATMUL_RC_NEXT_BLOCK_UNVERIFIABLE);
            if (!node.connman) return;
            const ServiceFlags restored{static_cast<ServiceFlags>(
                static_cast<uint64_t>(NODE_MATMUL_CONSENSUS) |
                static_cast<uint64_t>(NODE_MATMUL_ATTESTATION_ARCHIVE))};
            node.connman->AddLocalServices(restored);
            const size_t reconnected{node.connman->DisconnectAllNodes()};
            LogWarning(
                "Restored NODE_MATMUL_CONSENSUS and NODE_MATMUL_ATTESTATION_ARCHIVE "
                "after byte-exact auto-recovery (provider=%s reason=%s); "
                "reconnected %u peer(s), no restart required.\n",
                provider, reason, reconnected);
        };

    // Start fail-closed with readiness-dependent bits withheld. This removes
    // the otherwise unavoidable window between CConnman initialization and a
    // post-Start health check. If startup remains healthy, publish the bits
    // below and reconnect any peer that initialized during this brief gap.
    connOptions.m_local_services = static_cast<ServiceFlags>(
        connOptions.m_local_services & ~withdrawn);

    // Install before network threads start. Set() also reconciles any terminal
    // readiness loss caused by pre-network import or ActivateBestChain work.
    matmul::v4::rc::SetRCValidatorReadinessLossNotifier(
        withdraw_validator_readiness);
    matmul::v4::rc::SetRCValidatorReadinessRestoredNotifier(
        restore_validator_readiness);

    if (!node.connman->Start(scheduler, connOptions)) {
        matmul::v4::rc::ClearRCValidatorReadinessLossNotifier();
        matmul::v4::rc::ClearRCValidatorReadinessRestoredNotifier();
        return false;
    }

    if (ready_services != NODE_NONE) {
        const auto health{
            matmul::v4::rc::GetRCExactReplayProviderHealth()};
        if (!health.validator_readiness_lost) {
            node.connman->AddLocalServices(ready_services);

            // A readiness loss may race the Add. Re-read after publication;
            // the idempotent observer closes that ordering in either direction.
            const auto published_health{
                matmul::v4::rc::GetRCExactReplayProviderHealth()};
            if (published_health.validator_readiness_lost) {
                withdraw_validator_readiness(
                    published_health.provider, published_health.reason);
            } else {
                // Peers created by Start saw the intentionally withheld bits.
                // Reconnect all (including incomplete handshakes) so every peer
                // observes the now-authoritative healthy service set.
                const size_t reconnect{node.connman->DisconnectAllNodes()};
                if (reconnect != 0) {
                    LogPrintf(
                        "MatMul strict-provider readiness published; "
                        "reconnecting %u startup peer(s) with the validated "
                        "service flags\n",
                        reconnect);
                }
            }
        }
    }

    if (rc_runtime_monitor_enabled) {
        if (!rc_runtime_ready->load(std::memory_order_acquire)) {
            const auto resolution{
                matmul_v4::accel::ProbeLastRCExactGemmResolution()};
            const auto health{
                matmul::v4::rc::GetRCExactReplayProviderHealth()};
            publish_rc_unverifiable_warning(
                health.provider.empty() ? resolution.provider : health.provider,
                health.reason.empty() ? resolution.reason : health.reason);
        }

        // A production-shape canary can be extremely expensive. This monitor
        // therefore does one cheap, non-secret runtime-identity observation per
        // cooldown and only while unavailable. It never clears quarantine,
        // mutates provider registration, runs self-qualification, or reruns a
        // golden canary. Quarantine auto-recovers from a byte-exact strict
        // replay after backoff (RB-1/N9); claiming recovery from runtime
        // presence alone would be a fail-open consensus bug.
        scheduler.scheduleEvery(
            [rc_runtime_ready, publish_rc_unverifiable_warning] {
                if (rc_runtime_ready->load(std::memory_order_acquire)) return;

                const auto resolution{
                    matmul_v4::accel::ProbeLastRCExactGemmResolution()};
                std::string candidate{resolution.provider};
                if (candidate.empty() || candidate == "cpu" ||
                    candidate == "not-probed") {
                    if (resolution.requested == "cuda" ||
                        resolution.requested == "nvidia") {
                        candidate = "cuda";
                    } else if (resolution.requested == "metal" ||
                               resolution.requested == "mlx" ||
                               resolution.requested == "apple") {
                        candidate = "metal";
                    } else {
#if defined(__APPLE__)
                        candidate = "metal";
#else
                        candidate = "cuda";
#endif
                    }
                }

                const auto observation{RunUnavailableMatMulRCRuntimeReprobe(
                    /*strict_device_ready=*/false, candidate,
                    [](const std::string& provider) {
                        const auto identity{
                            matmul::v4::rc::ProbeRCProductionProviderIdentity(
                                provider)};
                        // Do not surface driver strings, device names, paths,
                        // or other deployment details in the persistent alert.
                        return std::pair<bool, std::string>{
                            identity.complete,
                            identity.complete
                                ? "runtime_identity_present_but_full_qualification_requires_restart"
                                : "runtime_identity_unavailable"};
                    })};
                publish_rc_unverifiable_warning(
                    observation.provider, observation.reason);
                LogPrintf(
                    "MatMul RC runtime re-probe: provider=%s present=%d "
                    "reason=%s; validator readiness remains fail-closed\n",
                    observation.provider,
                    observation.runtime_candidate_available,
                    observation.reason);
            },
            std::chrono::minutes{30});
    }

    // ********************************************************* Step 13: finished

    // The best block is consistent with ChainstateManager here. RPC stays in
    // warmup until SwapNet startup below finishes, so callers do not observe a
    // node whose discovery runtime is still loading.
    uiInterface.InitMessage(_("Done loading"));

    if (g_software_expiry) {
        scheduler.scheduleFromNow([&node] {
            auto msg = strprintf(_("This software expires soon, and may fall out of consensus. Before %s, you must choose to upgrade or override this expiration."), FormatISO8601Date(g_software_expiry));
            node.chainman->GetNotifications().warningSet(kernel::Warning::SOFTWARE_EXPIRY, msg);
            // TO-DO: Make this a modal dialog (but DON'T block the scheduler thread!)
            uiInterface.ThreadSafeMessageBox(msg, "Warning", CClientUIInterface::ICON_WARNING | CClientUIInterface::BTN_OK);
        }, std::chrono::seconds{std::max<int64_t>(1, g_software_expiry - SOFTWARE_EXPIRY_WARN_PERIOD - GetTime())});

        scheduler.scheduleFromNow([&node] {
            auto msg = _("This software is expired, and may be out of consensus. You must choose to upgrade or override this expiration.");
            node.chainman->GetNotifications().warningSet(kernel::Warning::SOFTWARE_EXPIRY, msg, /*update=*/ true);
            uiInterface.ThreadSafeMessageBox(msg, "Error", CClientUIInterface::ICON_ERROR | CClientUIInterface::BTN_OK);
        }, std::chrono::seconds{std::max<int64_t>(2, g_software_expiry - GetTime())});
    }

    for (const auto& client : node.chain_clients) {
        client->start(scheduler);
    }

    BanMan* banman = node.banman.get();
    scheduler.scheduleEvery([banman]{
        banman->DumpBanlist();
    }, DUMP_BANS_INTERVAL);
    banman->SetScheduler(scheduler);

    if (node.peerman) node.peerman->StartScheduledTasks(scheduler);

    node.autoupdate = node::MakeAutoUpdateManager(args, chainparams.GetChainType());
    if (node.autoupdate) node.autoupdate->Start();

    if (node.chainman->IsInitialBlockDownload()) {
        node.scheduler->scheduleFromNow([&node] {
            SyncCoinsTipAfterChainSync(node);
        }, SYNC_CHECK_INTERVAL);
    }

#ifdef ENABLE_MODELNET
    if (args.GetBoolArg("-modelnet", true)) {
        modelnet::HelperLaunchConfig hcfg;
        hcfg.crypto_manifest = args.GetArg("-modelcryptomanifest", "");
        hcfg.required = args.GetBoolArg("-modelnetrequired", false);
        hcfg.external_socket = args.IsArgSet("-modelrpcsocket");
        hcfg.modeldir = ModelDirPath(args);
        const std::string modeldir_arg = args.GetArg("-modeldir", "");
        if (!modeldir_arg.empty() && !fs::PathFromString(modeldir_arg).is_absolute()) {
            LogInfo("Model store for relative -modeldir: %s\n", fs::quoted(fs::PathToString(hcfg.modeldir)));
            if (hcfg.modeldir != AbsPathForConfigVal(args, fs::PathFromString(modeldir_arg))) {
                InitWarning(strprintf(_("Using the model store %s from the folder btxd was started in. From another folder it would not be found: set -modeldir to this full path."), fs::quoted(fs::PathToString(hcfg.modeldir))));
            }
        }
        if (hcfg.external_socket) {
            hcfg.rpc_socket = fs::PathFromString(args.GetArg("-modelrpcsocket", ""));
        } else {
            hcfg.rpc_socket = args.GetDataDirNet() / "modelnet" / "modeld.sock";
        }
        hcfg.storage_arg = args.GetArg("-modelstorage", "auto");
        hcfg.seed = args.GetArg("-modelseed", "auto");
        hcfg.preserve_rare = args.GetBoolArg("-modelpreserverare", false);
        hcfg.follow_peers = args.GetBoolArg("-modelfollowpeers", true);
        // Respect node-wide proxy/private-network posture; an explicit choice can enable LAN discovery.
        hcfg.lan_discovery = args.GetBoolArg("-modellandiscovery", !args.IsArgSet("-proxy") && !args.IsArgSet("-connect"));
        hcfg.peers = args.GetArgs("-modelpeer");
        {
            const auto aliases = args.GetArgs("-modelseednode");
            hcfg.peers.insert(hcfg.peers.end(), aliases.begin(), aliases.end());
        }
        if (hcfg.peers.empty()) {
            // First peer: DNS names from chainparams, currently empty. Does not
            // dial monetary seeds or MDPEERS hints, and does not embed a host.
            auto lookup = [](const std::string& name) {
                return LookupHost(name, 16, /*fAllowLookup=*/true);
            };
            const auto found = modelnet::ModelContactsFromDnsSeeds(chainparams.ModelDNSSeeds(), modelnet::DEFAULT_MODEL_PORT, lookup);
            hcfg.peers.insert(hcfg.peers.end(), found.begin(), found.end());
        }
        {
            std::string err;
            uint64_t cap = 0, reserve = 0;
            if (args.IsArgSet("-modelstorageautocap") && modelnet::ParseModelBytes(args.GetArg("-modelstorageautocap", ""), cap, err)) {
                hcfg.auto_cap_bytes = cap;
            }
            if (args.IsArgSet("-modelfreespacereserve") && modelnet::ParseModelBytes(args.GetArg("-modelfreespacereserve", ""), reserve, err)) {
                hcfg.reserve_bytes = reserve;
            }
        }
        {
            std::string err;
            uint64_t bps = 0;
            if (args.IsArgSet("-modeluploadlimit") && modelnet::ParseModelBytes(args.GetArg("-modeluploadlimit", "0"), bps, err)) {
                hcfg.upload_bps = bps;
            }
        }
        hcfg.watch_dir = args.GetArg("-modelwatch", "");
        hcfg.pwc_chain = ChainTypeToString(args.GetChainType());
        {
            const std::string qarg = args.GetArg("-computequalificationfile", "");
            fs::path qpath;
            if (!qarg.empty()) {
                const fs::path given = fs::PathFromString(qarg);
                qpath = given.is_relative() ? args.GetDataDirNet() / given : given;
            } else {
                qpath = args.GetDataDirNet() / "compute_qualifications.dat";
            }
            hcfg.qualification_file = fs::PathToString(qpath);
        }
        hcfg.commercial_book = fs::PathToString(CommercialBookPath(args));
        hcfg.relay = args.GetBoolArg("-modelrelay", false);
        {
            modelnet::HostMode parsed_host = modelnet::HostMode::OFF;
            if (args.IsArgNegated("-modelhost")) {
                parsed_host = modelnet::HostMode::OFF;
            } else if (args.IsArgSet("-modelhost")) {
                if (!modelnet::ParseHostMode(args.GetArg("-modelhost", "0"), parsed_host)) {
                    return InitError(_("Invalid -modelhost (allowed: auto, 1, 0, true, false). auto is not a boolean; do not use GetBoolArg."));
                }
            }
            hcfg.host_mode = parsed_host;
        }
        {
            modelnet::ProfileOverrides ov;
            if (args.IsArgSet("-modelrelay")) ov.relay = hcfg.relay;
            if (args.IsArgSet("-modelhost") || args.IsArgNegated("-modelhost")) ov.host_mode = hcfg.host_mode;
            if (args.IsArgSet("-modelstorage")) ov.storage_arg = hcfg.storage_arg;
            if (args.IsArgSet("-modelstorageautocap") && hcfg.auto_cap_bytes > 0) ov.auto_cap_bytes = hcfg.auto_cap_bytes;
            if (args.IsArgSet("-modeluploadlimit") && hcfg.upload_bps > 0) ov.upload_bps = hcfg.upload_bps;
            if (args.IsArgSet("-modelfollowpeers")) ov.follow_peers = hcfg.follow_peers;
            if (args.IsArgSet("-modelpreserverare")) ov.preserve_rare = hcfg.preserve_rare;
            if (args.IsArgSet("-modelseed")) ov.seed = hcfg.seed;

            hcfg.profile_overrides = ov;
            modelnet::OperatorProfile prof = modelnet::OperatorProfile::CUSTOM;
            modelnet::ProfilePolicy policy;
            std::string profile_err;
            const auto profile_path = modelnet::OperatorProfilePath(hcfg.modeldir);
            bool apply_profile = modelnet::LoadOperatorProfile(profile_path, prof, policy, profile_err);
            if (apply_profile) {
                policy = modelnet::ApplyProfileOverrides(policy, ov);
            }
            if (args.IsArgSet("-modelprofile")) {
                if (!modelnet::ParseOperatorProfile(args.GetArg("-modelprofile", "custom"), prof)) {
                    return InitError(_("Invalid -modelprofile (allowed: personal, infrastructure, mirror, custom)"));
                }
                hcfg.explicit_profile = prof;
                policy = modelnet::ResolveProfile(prof, ov);
                apply_profile = true;
                std::string serr;
                if (!modelnet::SaveOperatorProfile(profile_path, prof, policy, serr)) {
                    LogPrintf("model profile: failed to persist %s (%s)\n", fs::PathToString(profile_path), serr);
                }
            }
            if (apply_profile) {
                modelnet::ApplyProfileToLaunchConfig(policy, hcfg);
            }
            // A fresh headless node has a bounded 1 GiB free-model cache.
            // Explicit settings, saved disable choices and exact consent or
            // environment limits take precedence over that starter budget.
            const std::string requested_storage = hcfg.storage_arg;
            hcfg.storage_arg = modelnet::ResolveHeadlessStorageArg(
                requested_storage,
                args.IsArgSet("-modelstorage") || args.IsArgSet("-modelprofile") || apply_profile,
                modelnet::FirstRunConsentPath(args.GetDataDirNet()));
            if (hcfg.storage_arg != requested_storage) {
                LogPrintf("model storage: resolved requested budget %s to %s using saved policy or the bounded starter default.\n",
                          requested_storage, hcfg.storage_arg);
            }
        }
        const std::string modeld_arg = args.IsArgSet("-modelhelper") ? args.GetArg("-modelhelper", "") :
                                       (args.IsArgSet("-modeld") ? args.GetArg("-modeld", "") : "");
        if (args.IsArgSet("-modelhelper") || args.IsArgSet("-modeld")) {
            hcfg.helper_exe = fs::PathFromString(modeld_arg);
            if (hcfg.helper_exe.empty() || !fs::exists(hcfg.helper_exe)) {
                hcfg.helper_exe.clear();
                hcfg.helper_explicitly_missing = true;
                LogPrintf("model helper: -modeld/-modelhelper path does not exist; not spawning a substitute\n");
            }
        } else {
            hcfg.helper_exe = modelnet::FindPackagedModeld({});
        }
        if (args.IsArgSet("-modelbind")) {
            hcfg.bind = args.GetArg("-modelbind", "");
            if (hcfg.bind == "0" || hcfg.bind == "off" || hcfg.bind == "none") hcfg.bind.clear();
        } else {
            hcfg.bind = "0.0.0.0:29447";
        }
        if (hcfg.bind.empty() && hcfg.host_mode != modelnet::HostMode::OFF) {
            LogPrintf("model helper: -modelhost is on but -modelbind is off, so the helper listens on loopback only; set -modelbind=<ip:port> to serve peers (-listen=0 turns the default off)\n");
        }
        hcfg.natpmp = args.GetBoolArg("-natpmp", DEFAULT_NATPMP);
        // A helper that listens on all interfaces cannot name an address peers
        // can dial. Pass the public addresses this node announces for itself.
        if (node.connman) {
            for (const auto& [addr, info] : node.connman->getNetLocalAddresses()) {
                if ((addr.IsIPv4() || addr.IsIPv6()) && addr.IsRoutable()) hcfg.external_ips.push_back(addr.ToStringAddr());
            }
        }
        // The helper reaches its peers by the node's -proxy, -onion and -onlynet.
        {
            Proxy proxy;
            for (const Network net : {NET_IPV4, NET_IPV6, NET_ONION}) {
                if (GetProxy(net, proxy)) hcfg.proxies.push_back(proxy.ToString() + "=" + GetNetworkName(net));
            }
            if (GetNameProxy(proxy)) hcfg.proxies.push_back(proxy.ToString() + "=name");
            hcfg.proxy_randomize = args.GetBoolArg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE);
            for (const std::string& net : args.GetArgs("-onlynet")) {
                hcfg.onlynets.push_back(GetNetworkName(ParseNetwork(net)));
            }
        }
        LogPrintf("model helper exe=%s socket=%s storage=%s bind=%s host=%s relay=%d missing=%d proxies=%d onlynet=%s\n",
                  fs::PathToString(hcfg.helper_exe),
                  fs::PathToString(hcfg.rpc_socket),
                  hcfg.storage_arg,
                  hcfg.bind,
                  modelnet::HostModeName(hcfg.host_mode),
                  hcfg.relay ? 1 : 0,
                  hcfg.helper_explicitly_missing ? 1 : 0,
                  hcfg.proxies.size(),
                  hcfg.onlynets.empty() ? "all" : Join(hcfg.onlynets, ","));
        modelnet::SetModelHostServiceBitHook([&node](bool on) {
            if (!node.connman) return;
            if (on) {
                node.connman->AddLocalServices(NODE_MODEL_HOST);
            } else {
                node.connman->RemoveLocalServices(NODE_MODEL_HOST);
            }
        });
        if (node.connman) {
            if (hcfg.relay) {
                node.connman->AddLocalServices(NODE_MODEL_RELAY);
            } else {
                node.connman->RemoveLocalServices(NODE_MODEL_RELAY);
            }
        }
        g_model_helper = std::make_unique<modelnet::HelperSupervisor>(hcfg, [&node] {
            return ShutdownRequested(node);
        });
        modelnet::SetManagedSupervisor(g_model_helper.get());
        std::string helper_err;
        if (!g_model_helper->Start(helper_err)) {
            LogPrintf("model helper required but failed: %s\n", helper_err);
            return InitError(strprintf(_("Model network required (-modelnetrequired) but helper failed: %s"), helper_err));
        }
        if (!helper_err.empty()) {
            LogPrintf("model helper: %s (monetary node continues)\n", helper_err);
        }
        // Observer subscriptions and the mesh refresh live in this process.
        // A missing catalog does nothing. The Python sidecar is not started.
        modelnet::StartSwarmObserver(hcfg.modeldir);
    } else {
        LogPrintf("model network disabled (-modelnet=0); monetary node continues\n");
    }
#endif

    // SWAPNET-START-AFTER-WALLET
#ifdef SWAPNET_WITH_WALLET
    swapnet::InstallWalletBridge();
#endif
    try {
        btx::commercial::Book::Instance().SetStorage(CommercialBookPath(*node.args));
    } catch (const std::exception& error) {
        LogPrintf("Commercial book is unavailable (%s); monetary startup continues\n", error.what());
    } catch (...) {
        LogPrintf("Commercial book is unavailable; monetary startup continues\n");
    }
    // SwapNet starts unless -swapnet=0. A start that fails stops the node with
    // an init error that names the reason and -swapnet=0. Startup authorizes no spend.
    if (std::string swapnet_error; !swapnet::StartNode(node, swapnet_error)) {
        return InitError(Untranslated(strprintf("SwapNet could not start (%s). No funds were authorized by startup. "
            "See debug.log, or start with -swapnet=0 to run the node without SwapNet (existing swaps then have no recovery worker).", swapnet_error)));
    }
#ifdef BTX_WITH_COMPUTENET
    // Optional ComputeNet failure fences only ComputeNet, never monetary startup.
    computenet::StartNode(node);
#endif
    SetRPCWarmupFinished();

    // Notify only once RPC is out of warmup and no startup step can still fail.
#if HAVE_SYSTEM
    StartupNotify(args);
#endif

    return true;
}

bool StartIndexBackgroundSync(NodeContext& node)
{
    // Find the oldest block among all indexes.
    // This block is used to verify that we have the required blocks' data stored on disk,
    // starting from that point up to the current tip.
    // indexes_start_block='nullptr' means "start from height 0".
    std::optional<const CBlockIndex*> indexes_start_block;
    BaseIndex* older_index{nullptr};
    ChainstateManager& chainman = *Assert(node.chainman);
    const Chainstate& chainstate = WITH_LOCK(::cs_main, return chainman.GetChainstateForIndexing());
    const CChain& index_chain = chainstate.m_chain;

    for (auto index : node.indexes) {
        const IndexSummary& summary = index->GetSummary();
        if (summary.synced) continue;

        // Get the last common block between the index best block and the active chain
        LOCK(::cs_main);
        const CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(summary.best_block_hash);
        if (!index_chain.Contains(pindex)) {
            pindex = index_chain.FindFork(pindex);
        }

        if (!indexes_start_block || !pindex || pindex->nHeight < indexes_start_block.value()->nHeight) {
            indexes_start_block = pindex;
            older_index = index;
            if (!pindex) break; // Starting from genesis so no need to look for earlier block.
        }
    };

    // Verify all blocks needed to sync to current tip are present.
    if (indexes_start_block) {
        LOCK(::cs_main);
        const CBlockIndex* start_block = *indexes_start_block;
        if (!start_block) start_block = chainman.ActiveChain().Genesis();
        if (!chainman.m_blockman.CheckBlockDataAvailability(*index_chain.Tip(), *Assert(start_block))) {
            return InitError(strprintf(
                _("Index \"%s\" needs block data that has been pruned.\nRestart with -reindex to rebuild (re-downloading the entire blockchain), or %s to disable."),
                older_index->GetName(), older_index->GetDisableAction()));
        }
    }

    // Start threads
    for (auto index : node.indexes) if (!index->StartBackgroundSync()) return false;
    return true;
}
