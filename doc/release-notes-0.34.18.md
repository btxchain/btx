# 0.34.18

This branch reports `v0.34.18`. It does not change consensus, script, issuance, fork choice, or who qualifies. `automatic_spend_atoms` remains `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. ExactReplay of this commit was not run.

`v0.34.17` remains the previous prerelease. The last final shipping tag remains `v0.34.16`. `SHA256SUMS` for this prerelease is not signed.

A nonce-threshold step whose product does not fit in 64 bits now saturates at the top of the range. On MSVC, `_udiv128` was raising a hardware divide error for that quotient, which stopped `matmul_metal_tests` in `metal_nonce_threshold_tuner_increases_when_pass_rate_too_low`. The other compilers truncated the same quotient. The value is used by that test and by the genesis tool after a Metal batch. It is not used when a node connects a block.

The published Linux CPU archive matches the commit the `v0.34.18` tag peels to. It needs GLIBC 2.38, GLIBCXX 3.4.32, CXXABI 1.3.15, and `awk`. Ubuntu 22.04, Debian 12, and EL9 cannot run that binary. `btx-qt` is not in the archive. This prerelease does not publish a `snapshot_manifest`, so `--preset miner` stops. Extract the archive and use the scripts in `contrib/mining/`.

SwapNet exchanges a signed directory of node contacts with peers it is already connected to. That exchange is on unless `-swapnetdirectory=0`. `-swapneturl` publishes an HTTPS contact. `-swapnetendpoint` publishes a public `host:port` other nodes may dial. No seed host is compiled in. A pair reference is the lower median of at least three signatures that sit within a factor of two of that median, one signature per identity. A repeated record is ignored, and an offer votes only with a tier within a factor of two of one coin. It is not an executable quote and it does not spend. A node with `-swapneturl` or `-swapnetendpoint` set publishes that contact when the signed record is missing or near expiry. Expired directory watermarks are dropped. One identity can publish eight pair references. A full page continues from the last signature that verified. Only a public unicast address is dialed.

The same branch also carries the open SwapNet, Atlas, modelnet, and tooling patches that do not change what a block or a spend accepts. Atlas keeps the open SwapNet panel, tells a refused quote from one still waiting, and keeps offers when a later page fails. The Python client reads market readiness. A mined claim that never entered this mempool is read from the watch wallet before any block walk, and the 4 MiB RPC cap stays. `getblockchaininfo` reports the existing ML-DSA mempool cutoff; the cutoff itself is unchanged. Five more stage-3 length checks store the serialized size before comparing it, the same way the dual-proof commitment already does. The hashed bytes on the success path are unchanged.

A CUDA archive for this version is linked from the same source. That build tree has no checkout, so the binary reports v0.34.18 and does not embed the commit. `libcuda` stays on the host.

Notes for the previous prerelease stay in [release-notes-0.34.17.md](release-notes-0.34.17.md).
