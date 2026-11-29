# 0.34.18

This branch reports `v0.34.18`. It does not change consensus, script, issuance, fork choice, or who qualifies. `automatic_spend_atoms` remains `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. ExactReplay of this commit was not run.

`v0.34.17` remains the previous prerelease. The last final shipping tag remains `v0.34.16`. `SHA256SUMS` for this prerelease is not signed.

A nonce-threshold step whose product does not fit in 64 bits now saturates at the top of the range. On MSVC, `_udiv128` was raising a hardware divide error for that quotient, which stopped `matmul_metal_tests` in `metal_nonce_threshold_tuner_increases_when_pass_rate_too_low`. The other compilers truncated the same quotient. The value is used by that test and by the genesis tool after a Metal batch. It is not used when a node connects a block.

The Linux CPU archive is this commit. It needs GLIBC 2.38, GLIBCXX 3.4.32, CXXABI 1.3.15, and `awk`. Ubuntu 22.04, Debian 12, and EL9 cannot run that binary. `btx-qt` is not in the archive. This prerelease does not publish a `snapshot_manifest`, so `--preset miner` stops. Extract the archive and use the scripts in `contrib/mining/`.

A CUDA archive for this version is linked from the same source. That build tree has no checkout, so the binary reports v0.34.18 and does not embed the commit. `libcuda` stays on the host.

Notes for the previous prerelease stay in [release-notes-0.34.17.md](release-notes-0.34.17.md).
