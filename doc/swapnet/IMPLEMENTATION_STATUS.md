# Implementation and qualification status

The runtime implementation, native lifecycle/network/RPC adapters, wallet-only HTLC provider bridge, durable coordinator, external-chain transaction drivers, backup/restore, schemas and local integration tools are supplied as source. They replace the disconnected reference-only execution path in the earlier package.

See the [testing and release guide](TESTING_AND_RELEASE.md) in the matching BTX source tree for qualification commands and scoped test receipts. The `getswapvalidationinfo` RPC reports the running build and SwapNet source version. Its observations do not certify a release.

**Not executed here:** full merged BTX checkout compilation; actual native wallet/P2P functional suite; actual BTX/BTC settlement/refund/restart; Solidity compilation/Foundry; actual BTX/ETH settlement and withdrawal; packaged macOS/Windows builds; independent audit. The matching source tree includes commands, test source and acceptance materials for those gates. No receipt or deployed address is invented.

Implemented scope is bilateral native BTX/BTC, BTX/LTC and BTX/ETH. ERC-20 runtime routing, AMM pools, wrapped balances, partial fills, economic multihop, a new graphical trading panel and public proof-of-reserves certification are not advertised as implemented. Existing Qt behavior is preserved and the RPC console shares the native API.
