# v2 ML-KEM key lifetime

A responder's ephemeral ML-KEM-768 key pair is held only while the post-quantum handshake still needs it. `m_pq_keypair` is `std::optional<mlkem::KeyPair>`. It is empty at construction. A PQ-capable responder generates it in `ProcessReceivedKeyBytes` when the peer's 64-byte ElligatorSwift key has arrived. Initiators never generate one. `-v2pqhybrid=0` never generates one, and a v1 header never generates one, because the transport switches to v1 before a full v2 key is accepted.

`reset()` runs when:

- decapsulation succeeds (`RecvState::PQ_CT`), after `Decaps` and before `RekeyHybridPQ`;
- the version packet is not a matching hybrid offer, and the transport falls back to secp256k1 ElligatorSwift only;
- `-v2pqonly` refuses that peer.

`reset()` destroys the `KeyPair`. `secure_allocator::deallocate` wipes the 2400-byte secret and `LockedPoolManager::free` returns the chunk. A transport that fails earlier (truncated ciphertext, missing garbage terminator, decrypt failure, or a drop before the v2 key arrives) may keep the allocation until the transport is destroyed. A bad ciphertext length returns before `reset()`.

## What stays

The wire format and the hybrid are unchanged. The responder's version packet is still the one-byte PQ flag plus the 1184-byte public key. The initiator still checks `IsValidEncapsulationKey`, encapsulates, sends the ciphertext under the current cipher, and calls `RekeyHybridPQ`. The responder still decapsulates and calls `RekeyHybridPQ`. Application bytes stay gated by `m_pq_send_gated` until negotiation finishes. `-v2pqonly` still rejects an empty or wrong-shaped version packet and still does not reconnect that peer as v1. The BIP324 session id is not an input to the hybrid rekey. This does not change consensus.

`BuildVersionContents` and the `PQ_CT` decapsulation both use `Assert(m_pq_keypair)`. A missing key aborts. It does not return false.

## Regression

`net_tests/v2transport_mlkem_key_lifetime_test` reads `LockedPoolManager::Instance().stats().used`. Arena chunks are the requested size (`ARENA_ALIGN` is 16; 32 and 2400 are multiples of 16). The test measures one `CKey` (32 bytes) and expects:

1. Two PQ transports, before any byte: baseline plus two `CKey`s. After the initiator's key: baseline plus one `CKey` plus `SECRETKEYBYTES`. After the hybrid handshake, with both transports still alive: baseline.
2. A v1 version header: baseline plus one `CKey`, and no ML-KEM allocation.
3. An empty version packet: baseline after fallback.
4. The same peer under `-v2pqonly`: `Interact` fails and the pool is back to baseline.
5. `-v2pqhybrid=0`: two `CKey`s before the handshake, baseline after, session ids match, hybrid inactive.

Holding the key for the life of the connection fails (1) before any byte (an extra 2400 bytes) and again after the handshake. The arguments are restored to `-v2pqonly=0` and `-v2pqhybrid=1`.

## How to verify

These commands were not run for this change.

Linux, from an existing Release build (this host's tree is `build-gcc13`; do not configure a second Debug tree):

```
cmake --build build-gcc13 --target test_btx -j12
./build-gcc13/bin/test_btx --run_test=net_tests/v2transport_mlkem_key_lifetime_test
./build-gcc13/bin/test_btx --run_test=net_tests/v2transport_pq_hybrid_test,net_tests/v2transport_pqonly_enforcement_test
```

macOS arm64:

```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=OFF -DBUILD_BENCH=OFF -DBUILD_TESTS=ON
cmake --build build --target test_btx -j$(sysctl -n hw.ncpu)
./build/bin/test_btx --run_test=net_tests/v2transport_mlkem_key_lifetime_test
```

Windows:

```
cmake -S . -B build -DBUILD_GUI=OFF -DBUILD_BENCH=OFF -DBUILD_TESTS=ON
cmake --build build --config Release --target test_btx
build\bin\Release\test_btx.exe --run_test=net_tests/v2transport_mlkem_key_lifetime_test
```

Functional tests, any of the three, after `test_btx` is built so the framework can find `btxd`:

```
python3 test/functional/test_runner.py --timeout-factor=1 p2p_v2_transport.py p2p_v2_encrypted.py p2p_v2_misbehaving.py rpc_net.py p2p_timeouts.py feature_maxuploadtarget.py p2p_v2pqonly.py p2p_handshake.py p2p_disconnect_ban.py p2p_addr_relay.py p2p_eviction.py p2p_ping.py
python3 test/functional/test_runner.py --timeout-factor=1 --v2transport rpc_net.py p2p_timeouts.py p2p_handshake.py p2p_disconnect_ban.py
```

## Eight functional failures

Contributor-reported, not used as verification: on their baseline and on their patch, the same eight runs failed and eight others passed (`p2p_v2pqonly.py`, `p2p_handshake.py` v1/v2, `p2p_disconnect_ban.py` v1/v2, `p2p_addr_relay.py`, `p2p_eviction.py`, `p2p_ping.py`). They named lines for the first three.

Classified by reading this tree. None of the eight is caused by releasing the ML-KEM key. The patch does not change bytes on the wire, the inactivity timeout, connection counts, block validation, or the upload reserve. No functional change was required in the patch.

1. `test/functional/p2p_v2_transport.py:133`, `connect_nodes(1, 4, peer_advertises_v2=True)`. Node 1 is v2 and node 4 is v1. The log context wants `start sending v2 handshake` and `retrying with v1 transport protocol`. `SendMessages` pushes VERSION to the inbound v1 peer immediately (`src/net_processing.cpp` around the `m_outbound_version_message_sent` push). Those bytes sit in the initiator's `RecvState::KEY`, so `ShouldReconnectV1` (`src/net.cpp`, the empty-buffer check) is false and the retry log at the disconnect loop never happens. `connect_nodes` then waits for a pong (`test_framework.py`, the `bytesrecv_per_msg` pong check) and times out. An initiator does not hold an ML-KEM key.

2. `test/functional/p2p_v2_encrypted.py:109`, the `success=True` call of `send_blocks_and_test` on the second loop pass. The test does not set `setup_clean_chain`, so the tip is the cached chain, already past regtest `nMatMulV4Height = 100` (`src/kernel/chainparams.cpp`). `CBlock.solve()` sets `matmul_digest = 0` and `matmul_dim` to `DEFAULT_REGTEST_MATMUL_DIM` (64) (`test_framework/messages.py`). Phase 1 accepts dimension 64 as the v3 dimension and a zero digest under the regtest target (`CheckMatMulProofOfWork_Phase1` in `src/pow.cpp`). `fSkipMatMulValidation` skips the contextual dimension check (`src/validation.cpp`, the `!fSkipMatMulValidation` block). `ContextualCheckBlock` still runs the v4 ENC-DR recompute when `IsMatMulV4Active` (`src/validation.cpp`, the `fCheckPOW && fMatMulPOW && IsMatMulV4Active` branch, and the `CheckMatMulProofOfWork_V4EncDr` call). Digest 0 does not match, the tip does not move, and the wait inside the line 109 call times out. The decoy pass just above it only checks that the tip stays put, so the same blocks get through that iteration. The Python v2 handshake ignores version contents, and the node falls back to the secp256k1 cipher, which is why the earlier verack checks can succeed.

3. `test/functional/p2p_v2_misbehaving.py:156`, `peer1.wait_for_disconnect(timeout=1)` after `bumpmocktime(4)` with `-peertimeout=3`. The peer has sent ElligatorSwift bytes and no garbage terminator, so the handshake is incomplete and `bytesrecv` is not zero. `TrustedMirrorGpuHandshakeTimeout` (`src/node/matmul_trusted_attestations.h`) returns `max(configured, 180s)` for that case. Four seconds of mock time does not disconnect, so the wait at line 156 fails before the expected `V2 handshake timeout` log can match. While the receiver is still in `GARB_GARBTERM`, `GetInfo` still reports `DETECTING` (`src/net.cpp`). The 180s floor is what stops the disconnect. Generating the ML-KEM key at key arrival does not finish this handshake.

4. `test/functional/p2p_timeouts.py` v1, line 100, `no_verack_node.wait_for_disconnect(timeout=1)`. Mock time has advanced 4 seconds and `-peertimeout=3`. Peer 0 has exchanged version bytes and has not completed the handshake, so the same 180s floor applies. The node also pushes VERSION immediately, so `has_sent` is true. A peer that never sends anything would be logged as `trusted mirror: dropping handshake-dead` (`src/net.cpp`, `InactivityCheck`), which is not the `socket no message in first 3 seconds, never sent to peer` string the test lists for peers 1 and 2. The first exception is the disconnect wait at line 100.

5. `test/functional/p2p_timeouts.py` v2, the same line 100. With `--v2transport`, each peer still performs the ElligatorSwift handshake when `send_version` is false, so all three have received bytes and an incomplete handshake. The timeout is 180s, not 3s. The expected `version handshake timeout` lines are not reached.

6. `test/functional/rpc_net.py` v1. Reading the assertions against `getpeerinfo` (`src/rpc/net.cpp`), `SendMessages`, and `on_version` (`test_framework/p2p.py`): connection count 2 (line 104) matches node1→node0 plus `connect_nodes(0, 1)`; the help network list (line 136) matches `GetNetworkNames`; the no-version snapshot (lines 151–204) matches a peer whose `nVersion` stays 0, so `VERACK` is ignored and `bytessent_per_msg` stays `["version"]`, while the peer's `wtxidrelay` / `verack` / `getaddr` replies are what `on_version` sends (`support_addrv2` defaults false). The v1 service-name check (line 305) matches `serviceFlagsToStr` for bits 4 and 63. `addpeeraddress` still stores `NODE_NETWORK | NODE_WITNESS`. The deterministic addrman key is still `uint256{1}`. No v1 assertion in that path contradicts this tree. The contributor reported this run failed on both baseline and the patch. That report is separate from this reading. Releasing the ML-KEM key does not change peer info, message bytes, or addrman.

7. `test/functional/rpc_net.py` v2, line 303. The same prefix matches, including the v2 session id, which hybrid rekey does not change. Line 303 expects `servicesnames` to contain `P2P_V2` for a peer that advertised `(1 << 4) | (1 << 63)`. `m_their_services` is assigned only from the version message (`src/net_processing.cpp`, the `peer->m_their_services = nServices` assignment). `NODE_P2P_V2` is a local service (`src/init.cpp`). `getpeerinfo` prints `their_services` and does not OR in the transport bit. This fails the v2 run and is independent of the key lifetime.

8. `test/functional/feature_maxuploadtarget.py:66`, `assert_uploadtarget_state(target_reached=False, serve_historical_blocks=True)`. `serve_historical_blocks` is `!OutboundTargetReached(true)` (`src/rpc/net.cpp`). At cycle start, time left is the full 24h (`GetMaxOutboundTimeLeftInCycle_`), so the reserve is `144 * MAX_BLOCK_SERIALIZED_SIZE`. `MAX_BLOCK_SERIALIZED_SIZE` is 24000000 (`src/consensus/consensus.h`), and `144 * 24000000 = 3456000000`. `-maxuploadtarget=800M` is `800 * 2^20 = 838860800` (`ByteUnit::M`). The reserve is already above the target, so historical serving is exhausted while `target_reached` (bytes actually sent) is still false. The test's later `daily_buffer = 144 * 4000000` (line 112) is the old 4MB block. Line 66 fails before any peer or `generate`.

## SHA256

```
34798f6a18f3378a0ed2e8367626b43ab3357198fefe04bb54ef63e12fb86cf2  src/net.cpp
cb0ab536d5e04cee6415b6af4474c76b9900803bd94d089027f9f099b49748f9  src/net.h
9f65099c7201c13bfae1593347a4f023ecdfcde02a9b945dd9f6336d13bd361a  src/test/net_tests.cpp
```
