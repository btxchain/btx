Wallet
------

- `send` and `sendall` now sign the P2MR leaf that `preferred_pq_algo`
  selects. Before, both signed the ML-DSA-44 leaf of a default two-leaf
  wallet coin whatever the option said: `send` with `"slh_dsa_128s"` sized
  the fee for the SLH-DSA-128s leaf and then signed the smaller ML-DSA-44
  leaf, so it paid about 2.5 times the requested fee rate. `sendall` now
  also sizes the fee for that leaf.
- `walletprocesspsbt` has a new option `preferred_pq_algo`. Pass the value
  given to `walletcreatefundedpsbt`, so the PSBT is signed with the leaf its
  fee was sized for. A leaf already selected in the PSBT (`p2mr_leaf`, or an
  earlier signer) is kept.
- Without `preferred_pq_algo` nothing changes.
