// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_REGISTER_H
#define BITCOIN_RPC_REGISTER_H

#include <bitcoin-build-config.h> // IWYU pragma: keep

/** These are in one header file to avoid creating tons of single-function
 * headers for everything under src/rpc/ */
class CRPCTable;

void RegisterBlockchainRPCCommands(CRPCTable &tableRPC);
void RegisterFeeRPCCommands(CRPCTable&);
void RegisterMempoolRPCCommands(CRPCTable&);
void RegisterMiningRPCCommands(CRPCTable &tableRPC);
void RegisterMatMulTrustedRPCCommands(CRPCTable&);
void RegisterComputeRPCCommands(CRPCTable&);
#ifdef BTX_WITH_COMPUTENET
void RegisterComputeNetRPCCommands(CRPCTable&);
#endif
void RegisterCommercialRPCCommands(CRPCTable&);
void RegisterNodeRPCCommands(CRPCTable&);
void RegisterCustodyRPCCommands(CRPCTable&);
void RegisterResourceGovernorRPCCommands(CRPCTable&);
void RegisterNetRPCCommands(CRPCTable&);
void RegisterOutputScriptRPCCommands(CRPCTable&);
void RegisterRawTransactionRPCCommands(CRPCTable &tableRPC);
void RegisterSignMessageRPCCommands(CRPCTable&);
void RegisterSignerRPCCommands(CRPCTable &tableRPC);
void RegisterTxoutProofRPCCommands(CRPCTable&);
void RegisterStatsRPCCommands(CRPCTable&);
void RegisterSwapNetRPCCommands(CRPCTable&);
#ifdef ENABLE_MODELNET
void RegisterModelNetRPCCommands(CRPCTable&);
#endif

static inline void RegisterAllCoreRPCCommands(CRPCTable &t)
{
    RegisterBlockchainRPCCommands(t);
    RegisterFeeRPCCommands(t);
    RegisterMempoolRPCCommands(t);
    RegisterMiningRPCCommands(t);
    RegisterMatMulTrustedRPCCommands(t);
    RegisterComputeRPCCommands(t);
#ifdef BTX_WITH_COMPUTENET
    RegisterComputeNetRPCCommands(t);
#endif
    RegisterCommercialRPCCommands(t);
    RegisterNodeRPCCommands(t);
    RegisterCustodyRPCCommands(t);
    RegisterResourceGovernorRPCCommands(t);
    RegisterNetRPCCommands(t);
    RegisterOutputScriptRPCCommands(t);
    RegisterRawTransactionRPCCommands(t);
    RegisterSignMessageRPCCommands(t);
#ifdef ENABLE_EXTERNAL_SIGNER
    RegisterSignerRPCCommands(t);
#endif // ENABLE_EXTERNAL_SIGNER
    RegisterTxoutProofRPCCommands(t);
    RegisterStatsRPCCommands(t);
    RegisterSwapNetRPCCommands(t);
#ifdef ENABLE_MODELNET
    RegisterModelNetRPCCommands(t);
#endif
}

#endif // BITCOIN_RPC_REGISTER_H
