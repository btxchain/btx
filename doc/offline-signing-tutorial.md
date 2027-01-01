# Offline Signing Tutorial

> [!NOTE]
> This tutorial explains the generic offline-signing pattern. BTX production
> operators should pair it with the
> [BTX Key Management Guide](btx-key-management-guide.md) and use P2MR
> descriptor wallets, watch-only coordinators, and signer separation instead of
> treating legacy Bitcoin address types as the preferred BTX model.

This tutorial will describe how to use two BTX nodes, one online and one offline, to greatly increase security by not having private keys reside on a networked device.

Maintaining an air-gap between private keys and any network connections drastically reduces the opportunity for those keys to be exfiltrated from the user.

This workflow uses [Partially Signed Bitcoin Transactions](https://github.com/bitcoin/bitcoin/blob/master/doc/psbt.md) (PSBTs) to transfer the transaction to and from the offline wallet for signing using the private keys.

> [!NOTE]
> While this tutorial demonstrates the process using `signet` network, you should omit the `-signet` flag in the provided commands when working with `mainnet`.

## Overview
In this tutorial we have two hosts, both running the same BTX release

* `offline` host which is disconnected from all networks (internet, Tor, wifi, bluetooth etc.) and does not have, or need, a copy of the blockchain.
* `online` host which is a regular online node with a synced blockchain.

We are going to first create an `offline_wallet` on the offline host. We will then create a `watch_only_wallet` on the online host and import the public descriptors of a batch of addresses from the `offline_wallet`. Next we will receive some coins into the wallet. In order to spend these coins we'll create an unsigned PSBT using the `watch_only_wallet`, sign the PSBT using the private keys in the `offline_wallet`, and finally broadcast the signed PSBT using the online host.

### Requirements
- [jq](https://jqlang.github.io/jq/) installation - This tutorial uses jq on both hosts to process certain fields from JSON RPC responses.

### Create and Prepare the `offline_wallet`

1. On the offline machine create a wallet named `offline_wallet` secured by a wallet `passphrase`. This wallet will contain private keys and must remain unconnected to any networks at all times.

```sh
[offline]$ ./build/bin/btx-cli -signet -named createwallet \
                wallet_name="offline_wallet" \
                passphrase="** enter passphrase **"

{
  "name": "offline_wallet"
}
```

> [!NOTE]
> The use of a passphrase is crucial to encrypt the wallet.dat file. This encryption ensures that even if an unauthorized individual gains access to the offline host, they won't be able to access the wallet's contents. Further details about securing your wallet can be found in  [Managing the Wallet](https://github.com/bitcoin/bitcoin/blob/master/doc/managing-wallets.md#12-encrypting-the-wallet)

2. Unlock the wallet and create a batch of addresses: five to receive coins, and five for the change of later payments. Write the public descriptor of each address to a JSON file named `descriptors.json`, and the addresses to `receive.txt` and `change.txt`.

```sh
[offline]$ ./build/bin/btx-cli -signet -rpcwallet="offline_wallet" walletpassphrase "** enter passphrase **" 60

[offline]$ for i in 1 2 3 4 5; do ./build/bin/btx-cli -signet -rpcwallet="offline_wallet" getnewaddress; done > /path/to/receive.txt

[offline]$ for i in 1 2 3 4 5; do ./build/bin/btx-cli -signet -rpcwallet="offline_wallet" getrawchangeaddress; done > /path/to/change.txt

[offline]$ cat /path/to/receive.txt /path/to/change.txt | while read -r address; do \
             ./build/bin/btx-cli -signet -rpcwallet="offline_wallet" getaddressinfo "$address"; done \
             | jq -s 'map({desc: .desc, timestamp: "now", internal: .ischange})' \
             > /path/to/descriptors.json
```

> [!NOTE]
> A BTX address commits to post-quantum public keys. Unlike the keys behind a Bitcoin `xpub`, these cannot be derived from a parent public key. The ranged descriptors that `listdescriptors` prints therefore only work in a wallet with the private keys, and `importdescriptors` refuses them in a watch-only wallet. The descriptor of a single address holds its public keys and can be imported.

> [!NOTE]
> The three files hold no private keys. They will be transferred to the online machine (e.g. using a USB flash drive), where the descriptors are imported to create a related watch-only wallet. Keep a copy of both address lists on the offline host.

### Create the online `watch_only_wallet`

1. On the online machine create a blank watch-only wallet which has private keys disabled and is named `watch_only_wallet`. This is achieved by using the `createwallet` options: `disable_private_keys=true, blank=true`.

The `watch_only_wallet` wallet will be used to track and validate incoming transactions, create unsigned PSBTs when spending coins, and broadcast signed and finalized PSBTs.

> [!NOTE]
> `disable_private_keys` indicates that the wallet should refuse to import private keys, i.e. will be a dedicated watch-only wallet.

```sh
[online]$ ./build/bin/btx-cli -signet -named createwallet \
              wallet_name="watch_only_wallet" \
              disable_private_keys=true \
              blank=true

{
  "name": "watch_only_wallet"
}
```

2. Import the public descriptors to the online `watch_only_wallet` using the `descriptors.json` file created on the offline host.

```sh
[online]$ ./build/bin/btx-cli -signet -rpcwallet="watch_only_wallet" importdescriptors "$(cat /path/to/descriptors.json)"

[
  {
    "success": true
  },
  ...
]
```
> [!NOTE]
> The result has one entry per address. Every entry must show `"success": true`.

> [!NOTE]
> `"timestamp": "now"` tells the online wallet that the addresses are new. The wallet does not look for payments made before the import, so import a batch before you use an address from it.

### Fund the `offline_wallet`

At this point, the `watch_only_wallet` knows the ten addresses of the batch and their public keys. It can follow their coins and create transactions, but only the `offline_wallet` can add valid signatures, as only it has the private keys.

1. Choose an unused address from `receive.txt` to receive coins. `getnewaddress` does not work in the `watch_only_wallet`, because it cannot derive addresses.

```sh
[online]$ sed -n 1p /path/to/receive.txt

tbtx1z...
```

Use the next line for the next payment. When the batch runs out, repeat the export and import with new addresses.

2. Send a small amount of coins to this address.

3. Confirm that coins were received using the online `watch_only_wallet`. Note that the transaction may take a few moments before being received on your local node, depending on its connectivity. Just re-run the command periodically until the transaction is received.

```sh
[online]$ ./build/bin/btx-cli -signet -rpcwallet="watch_only_wallet" listunspent

[
  {
    "txid": "58db86d7888911e784cfb3de34ee38eeb6651baddfcc13481fb31cda7327136a",
    "vout": 1,
    "address": "tbtx1z...",
    "label": "",
    "amount": 0.01000000,
    "confirmations": 4,
    ...
  }
]
```

### Create and Export an Unsigned PSBT

1. Get a destination address for the transaction, and an unused address from `change.txt`. In this tutorial we'll be sending funds to the address `tbtx1zdestination`.

2. Create a funded but unsigned PSBT to the destination address with the online `watch_only_wallet` by using `send` and export the unsigned PSBT to a file `funded_psbt.txt` for easy portability to the `offline_wallet` for signing:

```sh
[online]$ ./build/bin/btx-cli -signet -rpcwallet="watch_only_wallet" -named send \
              outputs='{"tbtx1zdestination": 0.005}' \
              change_address="$(sed -n 1p /path/to/change.txt)" \
              | jq -r '.psbt' \
              > /path/to/funded_psbt.txt

[online]$ cat /path/to/funded_psbt.txt

cHNidP8BAIkCAAAAA...
```
> [!NOTE]
> `change_address` is needed because the `watch_only_wallet` cannot create an address for the change. Use the next line of `change.txt` for the next payment.

### Decode and Analyze the Unsigned PSBT

Decode and analyze the unsigned PSBT on the `offline_wallet` using the `funded_psbt.txt` file:

```sh
[offline]$ ./build/bin/btx-cli -signet decodepsbt $(cat /path/to/funded_psbt.txt)

{
    ...
}

[offline]$ ./build/bin/btx-cli -signet analyzepsbt $(cat /path/to/funded_psbt.txt)

{
  "inputs": [
    {
      "has_utxo": true,
      "is_final": false,
      "next": "updater"
    }
  ],
  "fee": 0.00200000,
  "next": "updater"
}
```

Check in the output of `decodepsbt` that the payment goes to the destination address with the amount you want, that the only other output is the address from `change.txt`, and that the fee is acceptable. `"next": "updater"` means that the public keys and scripts of the inputs are still missing. The `offline_wallet` adds them together with the signature in the next step.

### Process and Sign the PSBT

1. Unlock the `offline_wallet` with the Passphrase:

Use the walletpassphrase command to unlock the `offline_wallet` with the passphrase. You should specify the passphrase and a timeout (in seconds) for how long you want the wallet to remain unlocked.

```sh
[offline]$ ./build/bin/btx-cli -signet -rpcwallet="offline_wallet" walletpassphrase "** enter passphrase **" 60
```

2. Process, sign and finalize the PSBT on the `offline_wallet` using the `walletprocesspsbt` command, saving the output to a file `final_psbt.txt`.

 ```sh
[offline]$ ./build/bin/btx-cli -signet -rpcwallet="offline_wallet" walletprocesspsbt \
                $(cat /path/to/funded_psbt.txt) \
                | jq -r .hex \
                > /path/to/final_psbt.txt
 ```

### Broadcast the Signed and Finalized PSBT
Broadcast the funded, signed and finalized PSBT `final_psbt.txt` using `sendrawtransaction` with an online node:

```sh
[online]$ ./build/bin/btx-cli -signet sendrawtransaction $(cat /path/to/final_psbt.txt)

c2430a0e46df472b04b0ca887bbcd5c4abf7b2ce2eb71de981444a80e2b96d52
```

### Confirm Wallet Balance

Confirm the updated balance of the offline wallet using the `watch_only_wallet`.

```sh
[online]$ ./build/bin/btx-cli -signet -rpcwallet="watch_only_wallet" getbalances

{
  "mine": {
    "trusted": 0.00300000,
    "settlement_safe": 0.00000000,
    "untrusted_pending": 0.00000000,
    "immature": 0.00000000
  },
  ...
}
```


You can also show transactions related to the wallet using `listtransactions`

```sh
[online]$ ./build/bin/btx-cli -signet -rpcwallet="watch_only_wallet" listtransactions

{
    ...
}
```
