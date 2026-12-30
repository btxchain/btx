Wallet
------

- In 0.34.19, when an ML-DSA disable height is set, the wallet signs the SLH-DSA backup
  leaf of default P2MR coins from the block at which the mempool starts
  refusing ML-DSA-44 spends (960 blocks before that height), unless
  `preferred_pq_algo` is given, and sizes the fee for that leaf. A one-input
  send is then 10,000 vB instead of 3,916 vB, so it pays about 2.6 times the
  fee at the same rate. Outside that window the default is unchanged: the
  wallet still prefers the ML-DSA leaf. No network sets a disable height in
  0.34.19.
- A send signed with the ML-DSA leaf before that block and still unconfirmed
  when it is reached is dropped from the node's mempool and is not re-signed
  by the wallet. `bumpfee` re-signs it with the SLH-DSA leaf;
  `abandontransaction` and a new send also work. If nothing is done, the
  wallet keeps rebroadcasting the same transaction, which the mempool refuses,
  and its inputs stay unavailable.
