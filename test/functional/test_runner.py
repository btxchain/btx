#!/usr/bin/env python3
# Copyright (c) 2014-2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run regression test suite.

This module calls down into individual test cases via subprocess. It will
forward all unrecognized arguments onto the individual test scripts.

For a description of arguments recognized by test scripts, see
`test/functional/test_framework/test_framework.py:BitcoinTestFramework.main`.

"""

import argparse
import atexit
import codecs
from collections import deque
import configparser
import csv
import datetime
import os
import pathlib
import platform
import time
import shutil
import signal
import subprocess
import sys
import tempfile
import re
import logging

os.environ["REQUIRE_WALLET_TYPE_SET"] = "1"

# Minimum amount of space to run the tests.
MIN_FREE_SPACE = 1.1 * 1024 * 1024 * 1024
# Additional space to run an extra job.
ADDITIONAL_SPACE_PER_JOB = 100 * 1024 * 1024
# Minimum amount of space required for --nocleanup
MIN_NO_CLEANUP_SPACE = 12 * 1024 * 1024 * 1024

# Formatting. Default colors to empty strings.
DEFAULT, BOLD, GREEN, RED = ("", ""), ("", ""), ("", ""), ("", "")
try:
    # Make sure python thinks it can write unicode to its stdout
    "✓✖○".encode(sys.stdout.encoding)
    TICK = "✓ "
    CROSS = "✖ "
    CIRCLE = "○ "
except UnicodeEncodeError:
    TICK = "P "
    CROSS = "x "
    CIRCLE = "o "

if platform.system() == 'Windows':
    import ctypes
    kernel32 = ctypes.windll.kernel32  # type: ignore
    ENABLE_VIRTUAL_TERMINAL_PROCESSING = 4
    STD_OUTPUT_HANDLE = -11
    STD_ERROR_HANDLE = -12
    # Enable ascii color control to stdout
    stdout = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
    stdout_mode = ctypes.c_int32()
    kernel32.GetConsoleMode(stdout, ctypes.byref(stdout_mode))
    kernel32.SetConsoleMode(stdout, stdout_mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    # Enable ascii color control to stderr
    stderr = kernel32.GetStdHandle(STD_ERROR_HANDLE)
    stderr_mode = ctypes.c_int32()
    kernel32.GetConsoleMode(stderr, ctypes.byref(stderr_mode))
    kernel32.SetConsoleMode(stderr, stderr_mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
else:
    # primitive formatting on supported
    # terminal via ANSI escape sequences:
    DEFAULT = ('\033[0m', '\033[0m')
    BOLD = ('\033[0m', '\033[1m')
    GREEN = ('\033[0m', '\033[0;32m')
    RED = ('\033[0m', '\033[0;31m')

TEST_EXIT_PASSED = 0
TEST_EXIT_SKIPPED = 77

TEST_FRAMEWORK_UNIT_TESTS = 'feature_framework_unit_tests.py'

EXTENDED_SCRIPTS = [
    # Explicit verified previous BTX path required; otherwise skips.
    'wallet_release_transition.py --descriptors',
    # Native Qt/X11 recovery; explicitly skips without --qt-binary and pyatspi.
    'feature_qt_wallet_recovery.py --descriptors',
    # These tests are not run by default.
    # Longest test should go first, to favor running tests in parallel
    'feature_matmul_cuda_daemon_lifecycle.py',
    'feature_pruning.py',
    'feature_dbcrash.py',
    'feature_index_prune.py',
    'wallet_pruning.py --legacy-wallet',
    'feature_shieldedv2dev_launch_rehearsal.py',
    'feature_shielded_v2_proof_redteam_campaign.py',
    # BTX: KAWPOW is currently disabled in consensus params; keep coverage categorized,
    # but don't run it as part of the base suite.
    'feature_btx_kawpow_consensus.py',
    # BTX: upstream test that builds SHA256d blocks; MatMul regtest rejects them
    # (DoS 100). Keep it categorized, out of the base suite, until it is ported
    # to node-built MatMul blocks.
    'p2p_unrequested_blocks.py',
    # Race against blocks being disconnected; whether it hits depends on load.
    'wallet_shielded_rebuild_chain_shrink.py --descriptors',
]

BASE_SCRIPTS = [
    # SWAPNET-FUNCTIONAL-TEST
    "feature_cryptocore_optional.py",
    "feature_swapnet.py",
    "feature_swapnet_market.py --descriptors",
    "feature_swapnet_public_identity.py --descriptors",
    "rpc_swapnet_principal.py --descriptors",
    "p2p_swapnet_frames.py",
    "p2p_swapnet_connection_types.py",
    "wallet_swapnet_relock.py --descriptors",
    "wallet_swapnet_directory_restart.py --descriptors",
    # Scripts that are run by default.
    # Longest test should go first, to favor running tests in parallel
    # vv Tests less than 5m vv
    'feature_fee_estimation.py',
    'feature_taproot.py',
    'feature_block.py',
    'mempool_ephemeral_dust.py',
    'wallet_conflicts.py --descriptors',
    'p2p_opportunistic_1p1c.py',
    'p2p_node_network_limited.py --v1transport',
    'p2p_node_network_limited.py --v2transport',
    # vv Tests less than 2m vv
    'mining_getblocktemplate_longpoll.py',
    'p2p_segwit.py',
    'feature_maxuploadtarget.py',
    'feature_assumeutxo.py',
    'mempool_updatefromblock.py',
    'mempool_persist.py --descriptors',
    # vv Tests less than 60s vv
    'rpc_psbt.py --descriptors',
    'wallet_fundedpsbt_p2mr_leaf.py --descriptors',
    'wallet_load_maxscriptsize.py --descriptors',
    # BTX disables creation of new legacy wallets. Generic current-wallet tests
    # therefore run only against the supported descriptor/P2MR wallet; the
    # createwallet rejection contract is covered by
    # feature_btx_pq_wallet_enforcement.py. Tests dedicated to loading,
    # inspecting, importing, or migrating pre-existing legacy-wallet data
    # remain registered separately for compatibility coverage.
    'wallet_fundrawtransaction.py --descriptors',
    'wallet_recipient_amount_range.py --descriptors',
    'wallet_bumpfee.py --descriptors',
    'wallet_p2mr_bumpfee_slhdsa.py --descriptors',
    'wallet_import_rescan.py --legacy-wallet',
    'wallet_backup.py --descriptors',
    'feature_segwit.py --descriptors --v1transport',
    'feature_segwit.py --descriptors --v2transport',
    'p2p_tx_download.py',
    'wallet_avoidreuse.py --descriptors',
    'wallet_balance_at_height_reuse.py --descriptors',
    'feature_abortnode.py',
    'wallet_address_types.py --descriptors',
    'p2p_orphan_handling.py',
    'wallet_basic.py --descriptors',
    'feature_maxtipage.py',
    'wallet_multiwallet.py --descriptors',
    'wallet_multiwallet.py --usecli',
    'p2p_dns_seeds.py',
    'wallet_groups.py --descriptors',
    'p2p_blockfilters.py',
    'feature_assumevalid.py',
    'feature_btx_faststart.py',
    'wallet_taproot.py --descriptors',
    'feature_bip68_sequence.py',
    'feature_btx_matmul_consensus.py',
    'feature_content_elimination.py --descriptors',
    'mining_content_elimination_witness.py --descriptors',
    'feature_btx_block_capacity.py --descriptors',
    'mining_shielded_exit_velocity_template.py',
    'feature_btx_subsidy_schedule.py',
    'feature_btx_fast_mining_phase.py',
    'feature_btx_genesis_readiness.py',
    'feature_btx_dgw_convergence.py',
    'feature_matmul_activation_rehearsal.py',
    'feature_matmul_v4_activation.py',
    'feature_matmul_bmx4c_activation.py',
    'feature_matmul_drlt_activation.py',
    'feature_matmul_drlt_sealaspow.py',
    'feature_matmul_rc_activation.py',
    'feature_matmul_61000_boundary.py',
    'feature_btx_multinode_genesis.py',
    'feature_shielded_v2_multinode_validation.py',
    'feature_btx_validation_mode_safety.py --descriptors',
    'feature_validation_epoch_heal.py',
    'feature_issue_116_mmattest_wire.py',
    'feature_btx_pq_wallet_enforcement.py',
    'mempool_mldsa_relay_window.py --descriptors',
    'feature_pq_multisig.py --descriptors',
    'feature_whitelist_noban_guardrails.py',
    'rpc_combinerawtransaction_p2mr.py --descriptors',
    'rpc_pq_wallet.py',
    'rpc_pq_signing.py --descriptors',
    'wallet_shielded_encrypted_persistence.py',
    'wallet_shielded_rescan_stop_height.py --descriptors',
    'wallet_shielded_restart_persistence.py',
    'wallet_shielded_view_spend_restart.py --descriptors',
    'wallet_bundle_restore_shielded.py --descriptors',
    'wallet_seed_pruned_recovery.py --descriptors',
    'wallet_importbundle_shielded.py --descriptors',
    'wallet_shielded_rehydrate_issued.py --descriptors',
    'wallet_shielded_reorg_recovery.py',
    'feature_shielded_prune_reorg.py',
    'wallet_shielded_anchor_window.py',
    'wallet_shielded_ring_size_policy.py',
    'wallet_shielded_send_fee_bucket.py --descriptors',
    'wallet_shielded_chunking.py',
    'wallet_shieldfunds_commit_retry.py',
    'wallet_shielded_cross_wallet.py',
    'wallet_shielded_restore_gap_window.py',
    'wallet_shielded_longhaul_sim.py',
    'wallet_shielded_topology_sim.py',
    'wallet_shielded_send_flow.py',
    'wallet_shielded_sendmany_stress.py',
    'wallet_shielded_mixed_stress.py',
    'wallet_shielded_randomized_sim.py',
    'wallet_shielded_replacement.py',
    'wallet_shielded_unlock_rehydrate_autoshield.py',
    'wallet_shielded_postfork_coinbase_autoshield.py',
    'wallet_shielded_autoshield_optin.py',
    'wallet_shielded_sunset_rpc_guards.py',
    'wallet_shielded_velocity_cap.py',
    'wallet_shielded_postfork_privacy.py',
    'wallet_shielded_rpc_surface.py',
    'wallet_shielded_viewingkey_rescan.py',
    'wallet_shielded_blank_birth_time.py --descriptors',
    'wallet_shielded_psbt.py --descriptors',
    'wallet_shielded_psbt_3of3.py --descriptors',
    'wallet_shielded_transfer_builder.py --descriptors',
    'wallet_shielded_transfer_builder_locks.py --descriptors',
    'wallet_smile_v2_benchmark.py',
    'wallet_smile_v2_full_lifecycle.py --descriptors',
    'wallet_bridge_egress_build.py',
    'feature_spend_path_recovery_activation_compat.py',
    'feature_spend_path_recovery_reorg.py',
    'feature_spend_path_recovery_stale_anchor_template.py',
    'rpc_btx_difficulty_health.py',
    'rpc_pq_multisig.py',
    'feature_p2mr_end_to_end.py',
    'p2mr_end_to_end.py',
    'mining_matmul_basic.py',
    'feature_btx_matmul_metal_high_hash_repro.py',
    'p2p_matmul_dos_mitigation.py',
    'p2p_matmul_encdr_sketch_cache.py',
    'p2p_matmul_inbound_punishment.py',
    'p2p_matmul_ibd_budget_enforcement.py',
    'p2p_matmul_budget_reconnect.py',
    'p2p_matmul_provisional_body_relay.py',
    'p2p_matmul_provisional_body_relay.py --product-payload',
    'p2p_matmul_compact_admission.py',
    'p2p_matmul_admission_precheck.py',
    'p2p_matmul_rc_provisional_punish.py',
    'p2p_authority_serves_headers.py',
    'p2p_dandelion_originator.py',
    'p2p_dandelion_restart.py',
    'p2p_dandelion_acc_below_activation.py',
    'p2p_dandelion_nondandelion_relay.py',
    'rpc_packages.py',
    'rpc_bind.py --ipv4',
    'rpc_bind.py --ipv6',
    'rpc_bind.py --nonloopback',
    'p2p_headers_sync_with_minchainwork.py',
    'p2p_feefilter.py',
    'feature_csv_activation.py',
    'p2p_sendheaders.py',
    'p2p_outbound_unconnecting_headers.py',
    'p2p_shielded_relay.py',
    'feature_config_args.py',
    'feature_io_errors.py --descriptors',
    'feature_prevoutfetch.py',
    'wallet_listtransactions.py --descriptors',
    'wallet_miniscript.py --descriptors',
    # vv Tests less than 30s vv
    'p2p_invalid_messages.py',
    'p2p_deserialization_failures.py',
    'p2p_headers_nonzero_txcount.py',
    'p2p_trailing_block_headers_data.py',
    'p2p_block_chunk_transport.py',
    'p2p_block_chunk_request_race.py',
    'p2p_large_block_transport.py',
    'p2p_inv_announcement_bounds.py',
    'rpc_createmultisig.py',
    'p2p_timeouts.py --v1transport',
    'p2p_timeouts.py --v2transport',
    'wallet_dump.py --legacy-wallet',
    'rpc_signer.py',
    'wallet_signer.py --descriptors',
    'wallet_shielded_birth_time_restart.py --descriptors',
    'wallet_importmulti.py --legacy-wallet',
    'mempool_limit.py',
    'rpc_txoutproof.py',
    'rpc_orphans.py',
    'wallet_listreceivedby.py --descriptors',
    'wallet_abandonconflict.py --descriptors',
    'feature_reindex.py',
    'feature_reindex_readonly.py',
    'wallet_labels.py --descriptors',
    'wallet_labels_jsonl.py --descriptors',
    'p2p_compactblocks.py',
    'p2p_compactblocks_blocksonly.py',
    'p2p_compactblocks_extratxs.py',
    'wallet_hd.py --descriptors',
    'wallet_blank.py --descriptors',
    'wallet_keypool_topup.py --descriptors',
    'wallet_encrypted_backup_recovery.py --descriptors',
    'wallet_fast_rescan.py --descriptors',
    'wallet_gethdkeys.py --descriptors',
    'wallet_createwalletdescriptor.py --descriptors',
    'feature_fee_estimates_persist.py',
    'interface_zmq.py',
    'interface_zmq_unavailable_address.py',
    'rpc_invalid_address_message.py',
    'rpc_validateaddress.py',
    'interface_bitcoin_cli.py --descriptors',
    'feature_bind_extra.py',
    'mempool_resurrect.py',
    'wallet_p2mr_multiparty_psbt.py --descriptors',
    'wallet_p2mr_timelock_domains.py --descriptors',
    'wallet_sendall_pq.py',
    'wallet_send_lock_unspents.py --descriptors',
    'wallet_pq_sigop_fee.py',
    'wallet_pq_sigop_limit.py',
    'wallet_p2mr_locked_key_lookup.py --descriptors',
    'wallet_p2mr_coin_selection.py --descriptors',
    'wallet_locked_funding.py --descriptors',
    'wallet_locked_funding_more.py --descriptors',
    'wallet_sweepprivkeys.py',
    'wallet_sweeptoself.py',
    'wallet_txn_doublespend.py --mineblock',
    'tool_cli_completion.py',
    'tool_matmul_memory_bench.py',
    'tool_wallet.py --legacy-wallet',
    'tool_wallet.py --legacy-wallet --bdbro',
    'tool_wallet.py --legacy-wallet --bdbro --swap-bdb-endian',
    'tool_wallet.py --descriptors',
    'tool_signet_miner.py --descriptors',
    'wallet_txn_clone.py',
    'mining_coin_age_priority.py',
    'rpc_getchaintips.py',
    'rpc_misc.py',
    'p2p_1p1c_network.py',
    'interface_rest.py',
    'mempool_spend_coinbase.py',
    'wallet_avoid_mixing_output_types.py --descriptors',
    'wallet_sendall_amount_sum.py --descriptors',
    'mempool_reorg.py',
    'mempool_reorg_bip68_stale_lockpoints.py',
    'p2p_block_sync.py --v1transport',
    'p2p_block_sync.py --v2transport',
    'p2p_block_times.py',
    'wallet_createwallet.py --usecli --descriptors',
    'wallet_createwallet.py --descriptors',
    'wallet_watchonly.py --descriptors',
    'wallet_watchonly.py --usecli --descriptors',
    'wallet_reindex.py --descriptors',
    'wallet_reorg_settlement.py --descriptors',
    'wallet_reorgsrestore.py',
    'wallet_chain_reprocess.py',
    'interface_http.py',
    'rpc_submitblock_http_body.py',
    'interface_rpc.py',
    'interface_usdt_coinselection.py',
    'interface_usdt_mempool.py',
    'interface_usdt_net.py',
    'interface_usdt_utxocache.py',
    'interface_usdt_validation.py',
    'rpc_users.py',
    'rpc_whitelist.py',
    'rpc_getrpcwhitelist.py',
    'feature_proxy.py',
    'feature_torcontrol.py',
    'wallet_signrawtransactionwithwallet.py --descriptors',
    'wallet_signraw_pq_preference.py --descriptors',
    'rpc_signrawtransactionwithkey.py',
    'rpc_rawtransaction.py --descriptors',
    'wallet_transactiontime_rescan.py --descriptors',
    'p2p_addrv2_relay.py',
    'p2p_compactblocks_hb.py --v1transport',
    'p2p_compactblocks_hb.py --v2transport',
    'p2p_disconnect_ban.py --v1transport',
    'p2p_disconnect_ban.py --v2transport',
    'feature_posix_fs_permissions.py',
    'rpc_decodescript.py',
    'rpc_blockchain.py --v1transport',
    'rpc_blockchain.py --v2transport',
    'rpc_deprecated.py',
    'wallet_disable.py',
    'wallet_change_address.py --descriptors',
    'p2p_addr_relay.py',
    'p2p_getaddr_caching.py',
    'p2p_getdata.py',
    'p2p_addrfetch.py',
    'rpc_net.py --v1transport',
    'rpc_net.py --v2transport',
    'rpc_mining_peer_mesh.py',
    'wallet_keypool.py --descriptors',
    'wallet_descriptor.py --descriptors',
    'p2p_nobloomfilter_messages.py',
    'p2p_getblocktxn_empty.py',
    TEST_FRAMEWORK_UNIT_TESTS,
    'p2p_filter.py',
    'rpc_setban.py --v1transport',
    'rpc_setban.py --v2transport',
    'p2p_blocksonly.py',
    'mining_prioritisetransaction.py',
    'mining_shared_parent_fee.py --descriptors',
    'p2p_invalid_locator.py',
    'p2p_invalid_block.py --v1transport',
    'p2p_invalid_block.py --v2transport',
    'p2p_invalid_tx.py --v1transport',
    'p2p_invalid_tx.py --v2transport',
    'p2p_v2_transport.py',
    'p2p_v2_encrypted.py',
    'p2p_v2_misbehaving.py',
    'p2p_v2pqonly.py',
    'example_test.py',
    'mempool_truc.py',
    'wallet_multisig_descriptor_psbt.py --descriptors',
    'wallet_miniscript_decaying_multisig_descriptor_psbt.py --descriptors',
    'wallet_txn_doublespend.py --descriptors',
    'wallet_backwards_compatibility.py --legacy-wallet',
    'wallet_backwards_compatibility.py --descriptors',
    'wallet_txn_clone.py --mineblock',
    'feature_notifications.py',
    'rpc_getblockfilter.py',
    'rpc_getblockfrompeer.py',
    'rpc_invalidateblock.py',
    'feature_utxo_set_hash.py',
    'feature_rbf.py',
    'mempool_packages.py',
    'mempool_package_onemore.py',
    'mempool_package_limits.py',
    'mempool_package_rbf.py',
    'tool_utxo_to_sqlite.py',
    'feature_versionbits_warning.py',
    'feature_blocksxor.py',
    'rpc_preciousblock.py',
    'wallet_importprunedfunds.py --descriptors',
    'p2p_leak_tx.py --v1transport',
    'p2p_leak_tx.py --v2transport',
    'p2p_eviction.py',
    'p2p_outbound_eviction.py',
    'p2p_ibd_stalling.py --v1transport',
    'p2p_ibd_stalling.py --v2transport',
    'p2p_net_deadlock.py --v1transport',
    'p2p_net_deadlock.py --v2transport',
    'wallet_signmessagewithaddress.py',
    'rpc_signmessagewithprivkey.py',
    'rpc_generate.py',
    'wallet_balance.py --descriptors',
    'p2p_initial_headers_sync.py',
    'feature_nulldummy.py',
    'mempool_accept.py',
    'mempool_content_elimination.py --descriptors',
    'mempool_fee_histogram.py',
    'mempool_expiry.py',
    'rpc_sort_multisig.py',
    'wallet_import_with_label.py --legacy-wallet',
    'wallet_importdescriptors.py --descriptors',
    'wallet_descriptor_range_bounds.py --descriptors',
    'wallet_importseed.py --descriptors',
    'wallet_upgradewallet.py --legacy-wallet',
    'wallet_crosschain.py',
    'mining_basic.py',
    'mining_mainnet.py',
    'feature_signet.py',
    'p2p_mutated_blocks.py',
    'wallet_implicitsegwit.py --legacy-wallet',
    'rpc_named_arguments.py',
    'feature_startupnotify.py',
    'wallet_simulaterawtx.py --descriptors',
    'wallet_listsinceblock.py --descriptors',
    'wallet_listdescriptors.py --descriptors',
    'wallet_btxwallet.py --descriptors',
    'wallet_backupbundle.py --descriptors',
    'wallet_backupbundle_private_descriptors.py --descriptors',
    'wallet_backupbundle_cli_named.py --descriptors',
    'wallet_bundlearchive.py --descriptors',
    'wallet_shielded_lock_order.py --descriptors',
    'wallet_verifywalletintegrity.py --descriptors',
    'wallet_bridge_planin.py --descriptors',
    'wallet_bridge_batch_in.py --descriptors',
    'wallet_bridge_batch_anchor.py --descriptors',
    'wallet_bridge_batch_receipt.py --descriptors',
    'wallet_bridge_proof_receipt.py --descriptors',
    'wallet_bridge_proof_profile.py --descriptors',
    'wallet_bridge_proof_claim.py --descriptors',
    'wallet_bridge_proof_adapter.py --descriptors',
    'wallet_bridge_proof_artifact.py --descriptors',
    'wallet_bridge_aggregate_settlement.py --descriptors',
    'wallet_bridge_aggregate_artifact_bundle.py --descriptors',
    'wallet_bridge_proof_compression_target.py --descriptors',
    'wallet_bridge_capacity_estimate.py --descriptors',
    'wallet_bridge_state_growth.py --descriptors',
    'wallet_bridge_state_retention.py --descriptors',
    'wallet_bridge_prover_capacity.py --descriptors',
    'wallet_bridge_prover_profile.py --descriptors',
    'wallet_bridge_prover_template.py --descriptors',
    'wallet_bridge_prover_benchmark.py --descriptors',
    'wallet_bridge_verifier_set.py --descriptors',
    'wallet_bridge_hybrid_anchor.py --descriptors',
    'wallet_bridge_planout.py --descriptors',
    'wallet_bridge_refund.py --descriptors',
    'wallet_bridge_psbt.py --descriptors',
    'wallet_bridge_pending_recovery.py --descriptors',
    'wallet_bridge_exchange_watchonly.py --descriptors',
    'wallet_bridge_batch_commitment.py --descriptors',
    'wallet_bridge_rebalance.py --descriptors',
    'wallet_bridge_happy_path.py --descriptors',
    'wallet_bridge_attested_unshield.py --descriptors',
    'wallet_bridge_refund_timeout.py --descriptors',
    'wallet_htlc_atomicswap.py --descriptors',
    'wallet_htlc_fixes.py --descriptors',
    'wallet_htlc_locked.py --descriptors',
    'wallet_htlc_presign.py --descriptors',
    'wallet_htlc_review.py --descriptors',
    'feature_htlc_preimage32_activation.py --descriptors',
    'feature_htlc_mixed_version.py --descriptors',
    'wallet_otc_offer.py --descriptors',
    'p2p_leak.py',
    'wallet_encryption.py --descriptors',
    'wallet_passphrase_lock_order.py --descriptors',
    'wallet_unlock_cache_upgrade.py --descriptors',
    'feature_dersig.py',
    'feature_reindex_init.py',
    'feature_cltv.py',
    'rpc_uptime.py',
    'feature_discover.py',
    'wallet_resendwallettransactions.py --descriptors',
    'wallet_fallbackfee.py --descriptors',
    'rpc_dumptxoutset.py',
    'feature_shielded_snapshot_retention_profile.py',
    'rpc_getblocklocations.py',
    'feature_minchainwork.py',
    'rpc_estimatefee.py',
    'rpc_getblockstats.py',
    'rpc_getblockstats_shielded.py',
    'feature_port.py',
    'feature_bind_port_externalip.py',
    'wallet_send.py --descriptors',
    'wallet_sendall.py --descriptors',
    'wallet_sendmany.py --descriptors',
    'wallet_create_tx.py --descriptors',
    'wallet_inactive_hdchains.py --legacy-wallet',
    'wallet_spend_unconfirmed.py',
    'wallet_rescan_unconfirmed.py --descriptors',
    'p2p_fingerprint.py',
    'feature_uacomment.py',
    'feature_init.py',
    'wallet_coinbase_category.py --descriptors',
    'feature_filelock.py',
    'feature_loadblock.py',
    'wallet_assumeutxo.py --descriptors',
    'p2p_dos_header_tree.py',
    'p2p_add_connections.py',
    'p2p_duplicate_manual_connections.py',
    'feature_bind_port_discover.py',
    'p2p_message_capture.py',
    'feature_softwareexpiry.py',
    'feature_includeconf.py',
    'feature_addrman.py',
    'feature_asmap.py',
    'feature_chain_tiebreaks.py',
    'feature_fastprune.py',
    'feature_framework_miniwallet.py',
    'feature_sync_coins_tip_after_chain_sync.py',
    'mempool_unbroadcast.py',
    'mempool_compatibility.py',
    'mempool_accept_wtxid.py',
    'mempool_dust.py',
    'mempool_sigoplimit.py',
    'rpc_deriveaddresses.py',
    'rpc_deriveaddresses.py --usecli',
    'p2p_ping.py',
    'p2p_tx_privacy.py',
    'rpc_getdescriptoractivity.py',
    'rpc_scanblocks.py',
    'p2p_sendtxrcncl.py',
    'rpc_scantxoutset.py',
    'rpc_scantxoutset_range_end.py',
    'feature_unsupported_utxo_db.py',
    'feature_logging.py',
    'feature_anchors.py',
    'mempool_datacarrier.py',
    'feature_coinstatsindex.py',
    'wallet_orphanedreward.py',
    'wallet_timelock.py',
    'p2p_permissions.py',
    'feature_blocksdir.py',
    'wallet_startup.py',
    'feature_remove_pruned_files_on_startup.py',
    'p2p_i2p_ports.py',
    'p2p_i2p_sessions.py',
    'feature_presegwit_node_upgrade.py',
    'feature_settings.py',
    'rpc_getdescriptorinfo.py',
    'rpc_mempool_info.py',
    'rpc_getgeneralinfo.py',
    'rpc_help.py',
    'p2p_handshake.py',
    'p2p_handshake.py --v2transport',
    'feature_dirsymlinks.py',
    'feature_help.py',
    'feature_shutdown.py',
    'feature_modelnet_helper.py',
    'feature_model_security_v2.py',
    'rpc_modelsecurity_wallet_restriction.py',
    'feature_modelnet_0348.py',
    'feature_modelnet_0348_ops.py',
    'feature_modelnet_campaigns_unreadable.py',
    'feature_modelnet_jit_capability.py',
    'feature_modelnet_btx_model.py',
    'feature_modelnet_unique_todos.py',
    'feature_modelnet_hcp.py',
    'feature_modelnet_hcp_journeys.py',
    'feature_modelnet_hcpd_chunked_framing.py',
    'feature_modelnet_hcpd_slow_client.py',
    'feature_modelnet_hcpd_state_save.py',
    'feature_modelnet_helper_busy.py',
    'feature_modelnet_cr11.py',
    'feature_modelnet_cr11_journeys.py',
    'feature_modelnet_helper_long_calls.py',
    'feature_modelnet_cr12.py',
    'feature_modelnet_cr12_scale.py',
    'feature_modelnet_cr12_stage_chunk.py',
    'feature_modelnet_firstrun.py',
    'feature_modelnet_listen.py',
    'feature_modelnet_listen_sockets.py',
    'feature_modelnet_loaded_model_eviction.py',
    'feature_modelbind_privacy.py',
    'feature_modelnet_events.py',
    'feature_modelnet_proxy.py',
    'feature_modelnet_proxy_fetch.py',
    'feature_modelnet_helper_log.py',
    'feature_modelnet_bounty_lifecycle.py --descriptors',
    'rpc_compute_qualification.py',
    'rpc_commercial_book.py',
    'feature_modeldir_relative.py',
    'rpc_resource_governor_info.py',
    'feature_unreadable_options.py',
    'feature_modelnet_compute_economy.py --descriptors',
    'feature_pay_with_compute.py --descriptors',
    'feature_pay_with_compute_review.py --descriptors',
    'feature_modelnet_search.py',
    'feature_modelnet_index_peers.py',
    'feature_modelnet_lan_stampede.py',
    'feature_modelnet_packages.py',
    'feature_modelnet_search_lock.py',
    'feature_modelnet_release_cards.py --descriptors',
    'rpc_modelnet_restricted_campaign_funding.py --descriptors',
    'rpc_bounty_secret_ref_wallet_restriction.py --descriptors',
    'rpc_wallet_file_rpc_restriction.py --descriptors',
    'rpc_modelnet_wallet_restriction.py --descriptors',
    'rpc_modelnet_resource.py',
    'rpc_modelnet_htlc_destination.py --descriptors',
    'feature_modelnet_jit_remaining.py',
    'feature_modelnet_swarm_live.py',
    'feature_modelnet_retrieve_regressions.py',
    'feature_swarm_catalog.py',
    'feature_swarm_regtest_spend.py',
    'feature_swarm_model_settlement.py',
    'feature_swarm_funded_objective.py --descriptors',
    'feature_swarm_lan_discover.py',
    'feature_swarm_lan_discover.py --onlynet=ipv4',
    'feature_swarm_profile_overrides.py',
    'feature_swarm_three_local.py',
    'feature_lightwatch.py',
    'feature_lightwatch_concurrent.py',
    'feature_hcp_remaining.py --descriptors',
    'feature_modelnet_minio.py',
    'feature_modelnet_security_r10.py',
    'feature_modelnet_lab_peer_auth.py',
    'feature_modelnet_rehost_release.py',
    'feature_modelnet_rehost_card.py',
    'wallet_modelnet_funding.py --descriptors',
    'feature_modelnet_funding_refund_recovery.py --descriptors',
    'feature_modelnet_funding_campaign_quote.py --descriptors',
    'wallet_bounty_funding_fee_bound.py --descriptors',
    'wallet_bounty_funding_refund_terms.py --descriptors',
    'wallet_migration.py',
    'p2p_ibd_txrelay.py',
    'p2p_seednode.py',
    # Don't append tests at the end to avoid merge conflicts
    # Put them in a random line within the section that fits their approximate run-time
]

# BTX fork default matrix: user-journey and operational coverage for the
# P2MR-only chain. Use --extended (or BTX_RUN_UPSTREAM_BASE_SUITE=1) to run the
# broad upstream-style matrix.
BTX_BASE_SCRIPTS = [
    'wallet_p2mr_bumpfee_slhdsa.py --descriptors',
    'wallet_load_maxscriptsize.py --descriptors',
    'interface_zmq_unavailable_address.py',
    'wallet_send_psbt_preview.py --descriptors',
    'wallet_encrypted_backup_recovery.py --descriptors',
    'feature_bcp1.py --descriptors',
    'wallet_bcp1_object_form.py --descriptors',
    'wallet_bcp1_lock_unspents.py --descriptors',
    'wallet_custody_recovery.py --descriptors',
    'feature_p2mr_end_to_end.py',
    'p2mr_end_to_end.py',
    'rpc_combinerawtransaction_p2mr.py --descriptors',
    'rpc_pq_wallet.py',
    'rpc_pq_signing.py --descriptors',
    'wallet_bcp1_plan_inputs.py --descriptors',
    'rpc_getshieldedstateinfo.py',
    'wallet_bcp1_pool_entry_fields.py --descriptors',
    'rpc_getblockstats_shielded.py',
    'rpc_btx_help_summary.py',
    'wallet_bcp1_omnibus_change.py --descriptors',
    'wallet_shielded_encrypted_persistence.py',
    'wallet_shielded_restart_persistence.py',
    'wallet_shielded_view_spend_restart.py --descriptors',
    'wallet_bundle_restore_shielded.py --descriptors',
    'wallet_seed_pruned_recovery.py --descriptors',
    'wallet_importbundle_shielded.py --descriptors',
    'wallet_shielded_reorg_recovery.py',
    'wallet_bcp1_deposit_notify_conflicted.py --descriptors',
    'wallet_bcp1_deposit_notify_spent.py --descriptors',
    'feature_shielded_prune_reorg.py',
    'wallet_shielded_anchor_window.py',
    'wallet_bcp1_prepare_package.py --descriptors',
    'wallet_bcp1_cli_package.py --descriptors',
    'wallet_fundedpsbt_p2mr_leaf.py --descriptors',
    'wallet_shielded_ring_size_policy.py',
    'wallet_bcp1_depositpool_rescan.py --descriptors',
    'wallet_bcp1_deposit_notify_after_reorg.py --descriptors',
    'wallet_bcp1_recovery.py --descriptors',
    'wallet_shielded_chunking.py',
    'wallet_shieldfunds_commit_retry.py',
    'wallet_shielded_cross_wallet.py',
    'wallet_shielded_restore_gap_window.py',
    'wallet_bcp1_consolidation_target.py --descriptors',
    'wallet_shielded_longhaul_sim.py',
    'wallet_bcp1_pool_change_branch.py --descriptors',
    'wallet_shielded_matrict_disable_transition.py',
    'wallet_shielded_topology_sim.py',
    'wallet_shielded_send_flow.py',
    'wallet_shielded_concurrent_sends.py --descriptors',
    'wallet_shielded_sendmany_stress.py',
    'wallet_shielded_mixed_stress.py',
    'wallet_shielded_randomized_sim.py',
    'wallet_shielded_replacement.py',
    'wallet_shielded_concurrent_shieldcoinbase.py --descriptors',
    'wallet_shielded_unlock_rehydrate_autoshield.py',
    'wallet_shielded_rehydrate_issued.py --descriptors',
    'wallet_shielded_mempool_note_reload.py --descriptors',
    'wallet_unlock_cache_upgrade.py --descriptors',
    'wallet_shielded_postfork_coinbase_autoshield.py',
    'wallet_shielded_autoshield_optin.py',
    'wallet_shielded_sunset_rpc_guards.py',
    'wallet_shielded_c002_sunset_lifecycle.py',
    'wallet_shielded_exact_exit_search_limit.py',
    'wallet_c002_slh_mempool_boundary.py',
    'wallet_bcp1_slh_height.py --descriptors',
    'wallet_mldsa_disable_window.py',
    'wallet_shielded_velocity_cap.py',
    'mining_shielded_exit_velocity_template.py',
    'wallet_shielded_rpc_surface.py',
    'wallet_shielded_concurrent_shieldfunds.py --descriptors',
    'wallet_shielded_shieldfunds_shortfall.py --descriptors',
    'wallet_shielded_viewingkey_rescan.py',
    'wallet_shielded_psbt.py --descriptors',
    'wallet_shielded_lock_order.py --descriptors',
    'wallet_passphrase_lock_order.py --descriptors',
    'wallet_smile_v2_benchmark.py',
    'wallet_smile_v2_full_lifecycle.py --descriptors',
    'wallet_bridge_egress_build.py',
    'wallet_bridge_viewgrant.py --descriptors',
    'wallet_bridge_rebalance.py --descriptors',
    'wallet_p2mr_multiparty_psbt.py --descriptors',
    'wallet_p2mr_timelock_domains.py --descriptors',
    'wallet_p2mr_external_parent.py --descriptors',
    'wallet_sendall_pq.py',
    'wallet_send_lock_unspents.py --descriptors',
    'wallet_sendall.py --descriptors',
    'wallet_bcp1_pool_slot_unique.py --descriptors',
    'wallet_pq_sigop_fee.py',
    'wallet_pq_psbt_leaf_preference.py',
    'wallet_p2mr_locked_key_lookup.py --descriptors',
    'wallet_p2mr_coin_selection.py --descriptors',
    'wallet_locked_funding.py --descriptors',
    'wallet_locked_funding_more.py --descriptors',
    'wallet_sweeptoself.py',
    'wallet_pq_sigop_limit.py',
    'wallet_pq_cache_mismatch_load.py --descriptors',
    'feature_btx_matmul_consensus.py',
    'feature_shieldedv2dev_datadir_isolation.py',
    'feature_autoupdate_installer.py',
    'feature_autoupdate_fetch.py',
    'feature_atlas_operation_templates.py --descriptors',
    'feature_torcontrol.py',
    'feature_btx_block_capacity.py --descriptors',
    'feature_btx_subsidy_schedule.py',
    'feature_btx_fast_mining_phase.py',
    'feature_btx_genesis_readiness.py',
    'feature_btx_dgw_convergence.py',
    'rpc_btx_difficulty_health.py',
    'rpc_btx_preparereorg_cli.py',
    'feature_matmul_activation_rehearsal.py',
    'feature_matmul_v4_activation.py',
    'feature_matmul_bmx4c_activation.py',
    'feature_matmul_drlt_activation.py',
    'feature_matmul_drlt_sealaspow.py',
    'feature_matmul_v47_epoch_a_activation.py',
    'wallet_signraw_pq_preference.py --descriptors',
    'rpc_matmul_attestation_aliases.py',
    'rpc_matmul_attestation_blocklist.py',
    'feature_matmul_trusted_mirrors.py',
    'p2p_mirror_relay_to_signer.py',
    'feature_matmul_heard_serve.py',
    'feature_matmul_signer_node_ibd.py',
    'feature_matmul_trusted_mirror_convergence.py',
    'feature_matmul_trusted_mirror_bounded_park.py',
    'feature_matmul_trusted_mirror_bounded_stall_open.py',
    'feature_deepfork_autoresolve.py',
    'feature_deepfork_local_signer.py',
    'feature_deep_reorg_warning.py',
    'rpc_getfinalityinfo.py',
    'feature_matmul_trusted_mirror_follow_forward.py',
    'feature_matmul_trusted_mirror_snapshot_backfill.py',
    'feature_matmul_trusted_mirror_no_attestation_peer.py',
    'feature_matmul_unrequested_followed_persist.py',
    'rpc_getfinalityinfo_pq_pin_warnings.py',
    'p2p_matmul_handoff_budget_retain.py',
    'p2p_matmul_encdr_pending_cap_retain.py',
    'feature_matmul_trusted_mirror_backfill.py',
    'feature_matmul_signer_wif_only_start.py',
    'feature_block_download_slot_reclaim.py',
    'p2p_archive_requested_body_no_punish.py',
    'p2p_noconnect_inbound_relay.py',
    'p2p_unconnected_block_relay.py',
    'p2p_unconnected_block_relay_catchup.py',
    'p2p_connect_strict_inbound.py',
    'p2p_strict_connect_inbound_punished.py',
    'feature_attested_utxo_snapshot_p2p.py',
    'feature_attested_utxo_snapshot_offer_restart.py',
    'feature_matmul_rc_activation.py',
    'feature_btx_multinode_genesis.py',
    'feature_shielded_v2_multinode_validation.py',
    'feature_btx_validation_mode_safety.py --descriptors',
    'feature_validation_epoch_heal.py',
    'feature_issue_116_mmattest_wire.py',
    'feature_btx_pq_wallet_enforcement.py',
    'mempool_mldsa_relay_window.py --descriptors',
    'feature_pq_multisig.py --descriptors',
    'feature_whitelist_noban_guardrails.py',
    'rpc_pq_multisig.py',
    'feature_modelnet_helper.py',
    'feature_model_security_v2.py',
    'tool_btx_security_configure.py',
    'rpc_modelsecurity_wallet_restriction.py',
    'feature_modelnet_0348.py',
    'feature_modelnet_0348_ops.py',
    'feature_modelnet_campaigns_unreadable.py',
    'feature_modeld_seed_alias.py',
    'feature_modelnet_index_after_restart.py',
    'feature_modelnet_import_close.py',
    'feature_modelnet_link_sync.py',
    'feature_modelnet_generation_write.py',
    'feature_modelnet_jit_capability.py',
    'feature_capabilityd_file_modes.py',
    'tool_btx_capability_recipe_file.py',
    'feature_modelnet_btx_model.py',
    'feature_modelnet_unique_todos.py',
    'feature_modelnet_helper_after_kill.py',
    'feature_modeldir_lock.py',
    'feature_modelnet_watch_card_retrieve.py',
    'feature_modelnet_release_search_sync.py',
    'feature_modelnet_allowlist.py',
    'feature_modelnet_stream_withdrawn.py',
    'feature_modelnet_peer_fanout.py --descriptors',
    'feature_modelnet_watch_bad_header.py',
    'feature_modelnet_watch_partial_copy.py',
    'feature_modelnet_hcp.py',
    'feature_modelnet_hcp_journeys.py',
    'feature_modelnet_hcpd_chunked_framing.py',
    'feature_modelnet_hcpd_slow_client.py',
    'feature_modelnet_hcpd_state_save.py',
    'feature_modelnet_helper_busy.py',
    'feature_modelnet_cr11.py',
    'feature_modelnet_cr11_journeys.py',
    'feature_modelnet_helper_long_calls.py',
    'feature_modelnet_cr12.py',
    'feature_modelnet_cr12_scale.py',
    'feature_modelnet_cr12_stage_chunk.py',
    'feature_modelnet_firstrun.py',
    'feature_modelnet_listen.py',
    'feature_modelnet_listen_sockets.py',
    'feature_modelbind_privacy.py',
    'feature_modelnet_events.py',
    'feature_modelnet_proxy.py',
    'feature_modelnet_proxy_fetch.py',
    'feature_modelnet_helper_log.py',
    'feature_modelnet_bounty_lifecycle.py --descriptors',
    'rpc_compute_qualification.py',
    'rpc_commercial_book.py',
    'feature_modeldir_relative.py',
    'rpc_resource_governor_info.py',
    'feature_unreadable_options.py',
    'feature_modelnet_compute_economy.py --descriptors',
    'feature_pay_with_compute.py --descriptors',
    'feature_pay_with_compute_review.py --descriptors',
    'feature_modelnet_search.py',
    'feature_modelnet_index_peers.py',
    'feature_modelnet_lan_stampede.py',
    'feature_modelnet_packages.py',
    'feature_modelnet_search_lock.py',
    'feature_modelnet_release_cards.py --descriptors',
    'feature_modelnet_release_fail_closed.py',
    'rpc_modelnet_restricted_campaign_funding.py --descriptors',
    'rpc_bounty_secret_ref_wallet_restriction.py --descriptors',
    'rpc_wallet_file_rpc_restriction.py --descriptors',
    'rpc_modelnet_wallet_restriction.py --descriptors',
    'rpc_modelnet_resource.py',
    'rpc_modelnet_htlc_destination.py --descriptors',
    'feature_modelnet_jit_remaining.py',
    'feature_modelnet_swarm_live.py',
    'feature_modelnet_retrieve_regressions.py',
    'feature_swarm_catalog.py',
    'feature_swarm_regtest_spend.py',
    'feature_swarm_model_settlement.py',
    'feature_swarm_funded_objective.py --descriptors',
    'feature_swarm_lan_discover.py',
    'feature_swarm_lan_discover.py --onlynet=ipv4',
    'feature_swarm_profile_overrides.py',
    'feature_swarm_three_local.py',
    'feature_lightwatch.py',
    'feature_lightwatch_concurrent.py',
    'feature_hcp_remaining.py --descriptors',
    'feature_modelnet_minio.py',
    'feature_modelnet_security_r10.py',
    'feature_modelnet_lab_peer_auth.py',
    'wallet_modelnet_funding.py --descriptors',
    'feature_modelnet_funding_refund_recovery.py --descriptors',
    'feature_modelnet_funding_campaign_quote.py --descriptors',
    'feature_modelnet_fund_disclosed_release.py --descriptors',
    'feature_modelnet_rehost_card.py',
    'feature_modelnet_rehost_release.py',
    'wallet_bounty_funding_fee_bound.py --descriptors',
    'wallet_bounty_funding_refund_terms.py --descriptors',
    'mining_basic.py',
    'mining_mainnet.py',
    'mining_matmul_basic.py',
    'feature_btx_matmul_metal_high_hash_repro.py',
    'mining_getblocktemplate_longpoll.py',
    'p2p_matmul_dos_mitigation.py',
    'p2p_matmul_encdr_sketch_cache.py',
    'p2p_matmul_inbound_punishment.py',
    'p2p_matmul_ibd_budget_enforcement.py',
    'p2p_matmul_budget_reconnect.py',
    'p2p_matmul_compact_admission.py',
    'p2p_matmul_admission_precheck.py',
    'p2p_matmul_rc_provisional_punish.py',
    'p2p_authority_serves_headers.py',
    'p2p_dandelion_originator.py',
    'p2p_dandelion_restart.py',
    'p2p_dandelion_acc_below_activation.py',
    'p2p_dandelion_nondandelion_relay.py',
    'p2p_shielded_relay.py',
    'p2p_handshake.py',
    'p2p_handshake.py --v2transport',
    'p2p_v2pqonly.py',
    'p2p_announce_after_handshake.py',
    'p2p_addr_relay.py',
    'mempool_limit.py',
    'wallet_bcp1_deposit_notify_confirmed.py --descriptors',
    'mempool_package_limits.py',
]

# Place EXTENDED_SCRIPTS first since it has the 3 longest running tests. The
# BTX matrix intentionally overlaps upstream coverage, so preserve first-seen
# ordering while ensuring --extended and explicit-name selection run each
# exact test variant only once.
ALL_SCRIPTS = list(dict.fromkeys(EXTENDED_SCRIPTS + BASE_SCRIPTS + BTX_BASE_SCRIPTS))

NON_SCRIPTS = [
    # These are python files that live in the functional tests directory, but are not test scripts.
    "combine_logs.py",
    "create_cache.py",
    "feature_prevoutfetch_benchmark.py",
    "shielded_reference_vectors.py",
    "test_runner.py",
]

def _config_has_built_daemon(config: configparser.ConfigParser) -> bool:
    try:
        build_dir = config["environment"]["BUILDDIR"]
    except KeyError:
        return False
    exeext = config["environment"].get("EXEEXT", "")
    bin_dir = pathlib.Path(build_dir) / "bin"
    return any((bin_dir / binary).is_file() for binary in (f"btxd{exeext}", f"bitcoind{exeext}"))


def _load_config(configfile: str) -> configparser.ConfigParser:
    config = configparser.ConfigParser()
    with open(configfile, encoding="utf8") as f:
        config.read_file(f)
    return config


def _resolve_configfile(explicit_configfile) -> str:
    if explicit_configfile:
        return os.path.abspath(explicit_configfile)

    test_dir = pathlib.Path(__file__).resolve().parent.parent
    default_configfile = (test_dir / "config.ini").resolve()
    build_configfiles = sorted(test_dir.parent.glob("build*/test/config.ini"))
    preferred_build_configfile = test_dir.parent / "build-btx" / "test" / "config.ini"

    candidates = [default_configfile]
    if preferred_build_configfile in build_configfiles:
        candidates.append(preferred_build_configfile)
        build_configfiles.remove(preferred_build_configfile)
    candidates.extend(build_configfiles)

    seen = set()
    for candidate in candidates:
        candidate = candidate.resolve()
        if candidate in seen:
            continue
        seen.add(candidate)
        if not candidate.is_file():
            continue
        try:
            config = _load_config(str(candidate))
        except OSError:
            continue
        if _config_has_built_daemon(config):
            return str(candidate)

    return str(default_configfile)


def main():
    # Keep the pipe encoding while escaping characters it cannot represent.
    if (not sys.stdout.isatty() and codecs.lookup(sys.stdout.encoding).name != "utf-8"
            and sys.stdout.errors in ("strict", "surrogateescape")):
        sys.stdout.reconfigure(errors="backslashreplace")

    # Parse arguments and pass through unrecognised args
    parser = argparse.ArgumentParser(add_help=False,
                                     usage='%(prog)s [test_runner.py options] [script options] [scripts]',
                                     description=__doc__,
                                     epilog='''
    Help text and arguments for individual test script:''',
                                     formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument('--ansi', action='store_true', default=sys.stdout.isatty(), help="Use ANSI colors and dots in output (enabled by default when standard output is a TTY)")
    parser.add_argument('--combinedlogslen', '-c', type=int, default=0, metavar='n', help='On failure, print a log (of length n lines) to the console, combined from the test framework and all test nodes.')
    parser.add_argument('--coverage', action='store_true', help='generate a basic coverage report for the RPC interface')
    parser.add_argument('--ci', action='store_true', help='Run checks and code that are usually only enabled in a continuous integration environment')
    parser.add_argument('--exclude', '-x', help='specify a comma-separated-list of scripts to exclude.')
    parser.add_argument('--extended', action='store_true', help='run the extended test suite in addition to the basic tests')
    parser.add_argument('--help', '-h', '-?', action='store_true', help='print help text and exit')
    parser.add_argument('--jobs', '-j', type=int, default=4, help='how many test scripts to run in parallel. Default=4.')
    parser.add_argument('--keepcache', '-k', action='store_true', help='the default behavior is to flush the cache directory on startup. --keepcache retains the cache from the previous testrun.')
    parser.add_argument('--quiet', '-q', action='store_true', help='only print dots, results summary and failure logs')
    parser.add_argument('--tmpdirprefix', '-t', default=tempfile.gettempdir(), help="Root directory for datadirs")
    parser.add_argument('--failfast', '-F', action='store_true', help='stop execution after the first test failure')
    parser.add_argument('--filter', help='filter scripts to run by regular expression')
    parser.add_argument('--configfile', help='Location of the test framework config file (default: auto-detected)')
    parser.add_argument("--nocleanup", dest="nocleanup", default=False, action="store_true",
                        help="Leave bitcoinds and test.* datadir on exit or error")
    parser.add_argument('--resultsfile', '-r', help='store test results (as CSV) to the provided file')

    args, unknown_args = parser.parse_known_args()
    fail_on_warn = args.ci
    if not args.ansi:
        global DEFAULT, BOLD, GREEN, RED
        DEFAULT = ("", "")
        BOLD = ("", "")
        GREEN = ("", "")
        RED = ("", "")

    # args to be passed on always start with two dashes; tests are the remaining unknown args
    tests = [arg for arg in unknown_args if arg[:2] != "--"]
    passon_args = [arg for arg in unknown_args if arg[:2] == "--"]

    # Read config generated by configure.
    default_configfile = os.path.abspath(os.path.dirname(__file__)) + "/../config.ini"
    configfile = _resolve_configfile(args.configfile)
    config = _load_config(configfile)

    passon_args.append(f"--configfile={configfile}")

    # Set up logging
    logging_level = logging.INFO if args.quiet else logging.DEBUG
    logging.basicConfig(format='%(message)s', level=logging_level)
    if not args.configfile and os.path.abspath(configfile) != os.path.abspath(default_configfile):
        logging.debug("Auto-selected config file %s instead of default %s", configfile, default_configfile)

    # Create base test directory. Use mkdtemp to avoid collisions when
    # multiple test_runner.py processes start within the same second.
    tmpdir_prefix = "test_runner_₿_🏃_{}_" .format(datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    tmpdir = tempfile.mkdtemp(prefix=tmpdir_prefix, dir=args.tmpdirprefix)

    # Pick a pid-based port minimum unless the caller already set
    # TEST_RUNNER_PORT_MIN. Nodes bind p2p_port() and rpc_port(), and a node
    # started without -bind also binds tor_port(); together they take the
    # 3 * PORT_RANGE ports above that minimum, so keep them in 19445-32767.
    # That is above the mainnet, shieldedv2dev and regtest default ports and
    # the fixed hcpd ports of the ModelNet tests (18780-18832), and below
    # 32768, where the Linux ephemeral range starts (49152 on macOS and
    # Windows). A port in the ephemeral range can already be the local end of
    # a loopback connection, and the node then fails to bind it ("Unable to
    # bind", "Unable to start HTTP server").
    if "TEST_RUNNER_PORT_MIN" not in os.environ:
        dynamic_port_min = 19_445 + ((os.getpid() * 97) % 125)
        os.environ["TEST_RUNNER_PORT_MIN"] = str(dynamic_port_min)
        logging.debug("Assigned TEST_RUNNER_PORT_MIN=%s", dynamic_port_min)

    # btx-modeld moves its unix socket under XDG_RUNTIME_DIR when the path it
    # is given does not fit in sun_path (108 bytes on Linux). The runner's
    # directory names push a node's <datadir>/regtest/modelnet/modeld.sock
    # past that, so give the tests a short private directory if there is none.
    if not os.environ.get("XDG_RUNTIME_DIR"):
        runtime_dir = tempfile.mkdtemp(prefix="btxrt")
        os.environ["XDG_RUNTIME_DIR"] = runtime_dir
        atexit.register(shutil.rmtree, runtime_dir, ignore_errors=True)
        logging.debug("Set XDG_RUNTIME_DIR=%s", runtime_dir)

    logging.debug("Temporary test directory at %s" % tmpdir)

    results_filepath = None
    if args.resultsfile:
        results_filepath = pathlib.Path(args.resultsfile)
        # Stop early if the parent directory doesn't exist
        assert results_filepath.parent.exists(), "Results file parent directory does not exist"
        logging.debug("Test results will be written to " + str(results_filepath))

    enable_bitcoind = config["components"].getboolean("ENABLE_BITCOIND")

    if not enable_bitcoind:
        print("No functional tests to run.")
        print("Re-compile with the -DBUILD_DAEMON=ON build option")
        sys.exit(1)

    # Build list of tests
    test_list = []
    run_upstream_base_suite = os.getenv("BTX_RUN_UPSTREAM_BASE_SUITE", "0") == "1"

    if tests:
        # Individual tests have been specified. Run specified tests that exist
        # in the ALL_SCRIPTS list. Accept names with or without a .py extension.
        # Specified tests can contain wildcards, but in that case the supplied
        # paths should be coherent, e.g. the same path as that provided to call
        # test_runner.py. Examples:
        #   `test/functional/test_runner.py test/functional/wallet*`
        #   `test/functional/test_runner.py ./test/functional/wallet*`
        #   `test_runner.py wallet*`
        #   but not:
        #   `test/functional/test_runner.py wallet*`
        # Multiple wildcards can be passed:
        #   `test_runner.py tool* mempool*`
        for test in tests:
            script = test.split("/")[-1]
            script = script + ".py" if ".py" not in script else script
            matching_scripts = [s for s in ALL_SCRIPTS if s.startswith(script)]
            if matching_scripts:
                test_list.extend(matching_scripts)
            else:
                print("{}WARNING!{} Test '{}' not found in full test list.".format(BOLD[1], BOLD[0], test))
    elif args.extended:
        # Include extended tests
        test_list += ALL_SCRIPTS
    elif run_upstream_base_suite:
        # Opt-in path for broad upstream-style base matrix on BTX fork.
        test_list += BASE_SCRIPTS
    else:
        # Run BTX fork base matrix by default.
        test_list += BTX_BASE_SCRIPTS

    # Remove the test cases that the user has explicitly asked to exclude.
    # The user can specify a test case with or without the .py extension.
    if args.exclude:

        def print_warning_missing_test(test_name):
            print("{}WARNING!{} Test '{}' not found in current test list. Check the --exclude list.".format(BOLD[1], BOLD[0], test_name))
            if fail_on_warn:
                sys.exit(1)

        def remove_tests(exclude_list):
            if not exclude_list:
                print_warning_missing_test(exclude_test)
            for exclude_item in exclude_list:
                test_list.remove(exclude_item)

        exclude_tests = [test.strip() for test in args.exclude.split(",")]
        for exclude_test in exclude_tests:
            # A space in the name indicates it has arguments such as "wallet_basic.py --descriptors"
            if ' ' in exclude_test:
                remove_tests([test for test in test_list if test.replace('.py', '') == exclude_test.replace('.py', '')])
            else:
                # Exclude all variants of a test
                remove_tests([test for test in test_list if test.split('.py')[0] == exclude_test.split('.py')[0]])

    if args.filter:
        test_list = list(filter(re.compile(args.filter).search, test_list))

    if not test_list:
        print("No valid test scripts specified. Check that your test is in one "
              "of the test lists in test_runner.py, or run test_runner.py with no arguments to run all tests")
        sys.exit(1)

    if args.help:
        # Print help for test_runner.py, then print help of the first script (with args removed) and exit.
        parser.print_help()
        subprocess.check_call([sys.executable, os.path.join(config["environment"]["SRCDIR"], 'test', 'functional', test_list[0].split()[0]), '-h'])
        sys.exit(0)

    # Warn if there is not enough space on tmpdir to run the tests with --nocleanup
    if args.nocleanup:
        if shutil.disk_usage(tmpdir).free < MIN_NO_CLEANUP_SPACE:
            print(f"{BOLD[1]}WARNING!{BOLD[0]} There may be insufficient free space in {tmpdir} to run the functional test suite with --nocleanup. "
                  f"A minimum of {MIN_NO_CLEANUP_SPACE // (1024 * 1024 * 1024)} GB of free space is required.")
        passon_args.append("--nocleanup")

    check_script_list(src_dir=config["environment"]["SRCDIR"], fail_on_warn=fail_on_warn)
    check_script_prefixes()

    run_tests(
        test_list=test_list,
        build_dir=config["environment"]["BUILDDIR"],
        tmpdir=tmpdir,
        jobs=args.jobs,
        enable_coverage=args.coverage,
        args=passon_args,
        combined_logs_len=args.combinedlogslen,
        failfast=args.failfast,
        use_term_control=args.ansi,
        keepcache=args.keepcache,
        results_filepath=results_filepath,
    )

def run_tests(*, test_list, build_dir, tmpdir, jobs=1, enable_coverage=False, args=None, combined_logs_len=0, failfast=False, use_term_control, keepcache=False, results_filepath=None):
    args = args or []

    # Warn if btxd/bitcoind is already running
    try:
        # pgrep exits with code zero when one or more matching processes found
        if subprocess.run(["pgrep", "-x", "btxd|bitcoind"], stdout=subprocess.DEVNULL).returncode == 0:
            print("%sWARNING!%s There is already a btxd/bitcoind process running on this system. Tests may fail unexpectedly due to resource contention!" % (BOLD[1], BOLD[0]))
    except OSError:
        # pgrep not supported
        pass

    # Use an isolated cache for each runner by default to avoid cross-process races.
    # `--keepcache` explicitly opts into the shared build cache for faster repeated runs.
    cache_dir = ("%s/test/cache" % build_dir) if keepcache else ("%s/cache" % tmpdir)
    if keepcache and os.path.isdir(cache_dir):
        print("%sWARNING!%s There is a cache directory here: %s. If tests fail unexpectedly, try deleting the cache directory." % (BOLD[1], BOLD[0], cache_dir))

    # Warn if there is not enough space on the testing dir
    min_space = MIN_FREE_SPACE + (jobs - 1) * ADDITIONAL_SPACE_PER_JOB
    if shutil.disk_usage(tmpdir).free < min_space:
        print(f"{BOLD[1]}WARNING!{BOLD[0]} There may be insufficient free space in {tmpdir} to run the Bitcoin functional test suite. "
              f"Running the test suite with fewer than {min_space // (1024 * 1024)} MB of free space might cause tests to fail.")

    tests_dir = f"{build_dir}/test/functional/"
    # This allows `test_runner.py` to work from an out-of-source build directory using a symlink,
    # a hard link or a copy on any platform. See https://github.com/bitcoin/bitcoin/pull/27561.
    sys.path.append(tests_dir)

    flags = ['--cachedir={}'.format(cache_dir)] + args

    if enable_coverage:
        coverage = RPCCoverage()
        flags.append(coverage.flag)
        logging.debug("Initializing coverage directory at %s" % coverage.dir)
    else:
        coverage = None

    # Populate cache up front for deterministic behavior, even for single-test runs.
    # This prevents races where concurrent runners observe a partially initialized cache.
    try:
        subprocess.check_output([sys.executable, tests_dir + 'create_cache.py'] + flags + ["--tmpdir=%s/cache_setup" % tmpdir])
    except subprocess.CalledProcessError as e:
        sys.stdout.buffer.write(e.output)
        raise

    #Run Tests
    job_queue = TestHandler(
        num_tests_parallel=jobs,
        tests_dir=tests_dir,
        tmpdir=tmpdir,
        test_list=test_list,
        flags=flags,
        use_term_control=use_term_control,
    )
    start_time = time.time()
    test_results = []

    max_len_name = len(max(test_list, key=len))
    test_count = len(test_list)
    all_passed = True
    while not job_queue.done():
        if failfast and not all_passed:
            break
        for test_result, testdir, stdout, stderr, skip_reason in job_queue.get_next():
            test_results.append(test_result)
            done_str = f"{len(test_results)}/{test_count} - {BOLD[1]}{test_result.name}{BOLD[0]}"
            if test_result.status == "Passed":
                logging.debug("%s passed, Duration: %s s" % (done_str, test_result.time))
            elif test_result.status == "Skipped":
                logging.debug(f"{done_str} skipped ({skip_reason})")
            else:
                all_passed = False
                print("%s failed, Duration: %s s\n" % (done_str, test_result.time))
                print(BOLD[1] + 'stdout:\n' + BOLD[0] + stdout + '\n')
                print(BOLD[1] + 'stderr:\n' + BOLD[0] + stderr + '\n')
                if combined_logs_len and os.path.isdir(testdir):
                    # Print the final `combinedlogslen` lines of the combined logs
                    print('{}Combine the logs and print the last {} lines ...{}'.format(BOLD[1], combined_logs_len, BOLD[0]))
                    print('\n============')
                    print('{}Combined log for {}:{}'.format(BOLD[1], testdir, BOLD[0]))
                    print('============\n')
                    combined_logs_args = [sys.executable, os.path.join(tests_dir, 'combine_logs.py'), testdir]
                    if BOLD[0]:
                        combined_logs_args += ['--color']
                    combined_logs, _ = subprocess.Popen(
                        combined_logs_args, text=True, encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
                        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                    ).communicate()
                    print("\n".join(deque(combined_logs.splitlines(), combined_logs_len)))

                if failfast:
                    logging.debug("Early exiting after test failure")
                    break

                if "[Errno 28] No space left on device" in stdout:
                    sys.exit(f"Early exiting after test failure due to insufficient free space in {tmpdir}\n"
                             f"Test execution data left in {tmpdir}.\n"
                             f"Additional storage is needed to execute testing.")

    runtime = int(time.time() - start_time)
    print_results(test_results, max_len_name, runtime)
    if results_filepath:
        write_results(test_results, results_filepath, runtime)

    if coverage:
        coverage_passed = coverage.report_rpc_coverage()

        logging.debug("Cleaning up coverage data")
        coverage.cleanup()
    else:
        coverage_passed = True

    # Clear up the temp directory if all subdirectories are gone
    if not os.listdir(tmpdir):
        os.rmdir(tmpdir)


    # Clean up dangling processes if any. This may only happen with --failfast option.
    # Killing the process group will also terminate the current process but that is
    # not an issue
    if not os.getenv("CI_FAILFAST_TEST_LEAVE_DANGLING") and len(job_queue.jobs):
        os.killpg(os.getpgid(0), signal.SIGKILL)

    sys.exit(not all_passed)


def print_results(test_results, max_len_name, runtime):
    results = "\n" + BOLD[1] + "%s | %s | %s\n\n" % ("TEST".ljust(max_len_name), "STATUS   ", "DURATION") + BOLD[0]

    test_results.sort(key=TestResult.sort_key)
    all_passed = True
    time_sum = 0

    for test_result in test_results:
        all_passed = all_passed and test_result.was_successful
        time_sum += test_result.time
        test_result.padding = max_len_name
        results += str(test_result)

    status = TICK + "Passed" if all_passed else CROSS + "Failed"
    if not all_passed:
        results += RED[1]
    results += BOLD[1] + "\n%s | %s | %s s (accumulated) \n" % ("ALL".ljust(max_len_name), status.ljust(9), time_sum) + BOLD[0]
    if not all_passed:
        results += RED[0]
    results += "Runtime: %s s\n" % (runtime)
    print(results)


def write_results(test_results, filepath, total_runtime):
    with open(filepath, mode="w", encoding="utf8") as results_file:
        results_writer = csv.writer(results_file)
        results_writer.writerow(['test', 'status', 'duration(seconds)'])
        all_passed = True
        for test_result in test_results:
            all_passed = all_passed and test_result.was_successful
            results_writer.writerow([test_result.name, test_result.status, str(test_result.time)])
        results_writer.writerow(['ALL', ("Passed" if all_passed else "Failed"), str(total_runtime)])

class TestHandler:
    """
    Trigger the test scripts passed in via the list.
    """

    def __init__(self, *, num_tests_parallel, tests_dir, tmpdir, test_list, flags, use_term_control):
        assert num_tests_parallel >= 1
        self.num_jobs = num_tests_parallel
        self.tests_dir = tests_dir
        self.tmpdir = tmpdir
        self.test_list = test_list
        self.flags = flags
        self.jobs = []
        self.use_term_control = use_term_control
        # Make portseed process-unique so independent test_runner.py invocations
        # can run concurrently without RPC/P2P port collisions.
        self.portseed_base = os.getpid() << 8

    def done(self):
        return not (self.jobs or self.test_list)

    def get_next(self):
        while len(self.jobs) < self.num_jobs and self.test_list:
            # Add tests
            test = self.test_list.pop(0)
            portseed = self.portseed_base + len(self.test_list)
            portseed_arg = ["--portseed={}".format(portseed)]
            log_stdout = tempfile.SpooledTemporaryFile(max_size=2**16)
            log_stderr = tempfile.SpooledTemporaryFile(max_size=2**16)
            test_argv = test.split()
            testdir = "{}/{}_{}".format(self.tmpdir, re.sub(".py$", "", test_argv[0]), portseed)
            tmpdir_arg = ["--tmpdir={}".format(testdir)]
            self.jobs.append((test,
                              time.time(),
                              subprocess.Popen([sys.executable, self.tests_dir + test_argv[0]] + test_argv[1:] + self.flags + portseed_arg + tmpdir_arg,
                                               text=True,
                                               stdout=log_stdout,
                                               stderr=log_stderr),
                              testdir,
                              log_stdout,
                              log_stderr))
        if not self.jobs:
            raise IndexError('pop from empty list')

        # Print remaining running jobs when all jobs have been started.
        if not self.test_list:
            print("Remaining jobs: [{}]".format(", ".join(j[0] for j in self.jobs)))

        dot_count = 0
        while True:
            # Return all procs that have finished, if any. Otherwise sleep until there is one.
            time.sleep(.5)
            ret = []
            for job in self.jobs:
                (name, start_time, proc, testdir, log_out, log_err) = job
                if proc.poll() is not None:
                    log_out.seek(0), log_err.seek(0)
                    [stdout, stderr] = [log_file.read().decode('utf-8') for log_file in (log_out, log_err)]
                    log_out.close(), log_err.close()
                    skip_reason = None
                    if proc.returncode == TEST_EXIT_PASSED and stderr == "":
                        status = "Passed"
                    elif proc.returncode == TEST_EXIT_SKIPPED:
                        status = "Skipped"
                        skip_reason = re.search(r"Test Skipped: (.*)", stdout).group(1).strip()
                    else:
                        status = "Failed"
                    self.jobs.remove(job)
                    if self.use_term_control:
                        clearline = '\r' + (' ' * dot_count) + '\r'
                        print(clearline, end='', flush=True)
                    dot_count = 0
                    ret.append((TestResult(name, status, int(time.time() - start_time)), testdir, stdout, stderr, skip_reason))
            if ret:
                return ret
            if self.use_term_control:
                print('.', end='', flush=True)
            dot_count += 1


class TestResult():
    def __init__(self, name, status, time):
        self.name = name
        self.status = status
        self.time = time
        self.padding = 0

    def sort_key(self):
        if self.status == "Passed":
            return 0, self.name.lower()
        elif self.status == "Failed":
            return 2, self.name.lower()
        elif self.status == "Skipped":
            return 1, self.name.lower()

    def __repr__(self):
        if self.status == "Passed":
            color = GREEN
            glyph = TICK
        elif self.status == "Failed":
            color = RED
            glyph = CROSS
        elif self.status == "Skipped":
            color = DEFAULT
            glyph = CIRCLE

        return color[1] + "%s | %s%s | %s s\n" % (self.name.ljust(self.padding), glyph, self.status.ljust(7), self.time) + color[0]

    @property
    def was_successful(self):
        return self.status != "Failed"


def check_script_prefixes():
    """Check that test scripts start with one of the allowed name prefixes."""

    good_prefixes_re = re.compile("^(example|feature|interface|mempool|mining|p2mr|p2p|rpc|wallet|tool)_")
    bad_script_names = [script for script in ALL_SCRIPTS if good_prefixes_re.match(script) is None]

    if bad_script_names:
        print("%sERROR:%s %d tests not meeting naming conventions:" % (BOLD[1], BOLD[0], len(bad_script_names)))
        print("  %s" % ("\n  ".join(sorted(bad_script_names))))
        raise AssertionError("Some tests are not following naming convention!")


def check_script_list(*, src_dir, fail_on_warn):
    """Check scripts directory.

    Check that all python files in this directory are categorized
    as a test script or meta script."""
    script_dir = src_dir + '/test/functional/'
    python_files = set([test_file for test_file in os.listdir(script_dir) if test_file.endswith(".py")])
    missed_tests = list(python_files - set(map(lambda x: x.split()[0], ALL_SCRIPTS + NON_SCRIPTS)))
    if len(missed_tests) != 0:
        print("%sWARNING!%s The following scripts are not being run: %s. Check the test lists in test_runner.py." % (BOLD[1], BOLD[0], str(missed_tests)))
        if fail_on_warn:
            sys.exit(1)


class RPCCoverage():
    """
    Coverage reporting utilities for test_runner.

    Coverage calculation works by having each test script subprocess write
    coverage files into a particular directory. These files contain the RPC
    commands invoked during testing, as well as a complete listing of RPC
    commands per `bitcoin-cli help` (`rpc_interface.txt`).

    After all tests complete, the commands run are combined and diff'd against
    the complete list to calculate uncovered RPC commands.

    See also: test/functional/test_framework/coverage.py

    """
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="coverage")
        self.flag = '--coveragedir=%s' % self.dir

    def report_rpc_coverage(self):
        """
        Print out RPC commands that were unexercised by tests.

        """
        uncovered = self._get_uncovered_rpc_commands()

        if uncovered:
            print("Uncovered RPC commands:")
            print("".join(("  - %s\n" % command) for command in sorted(uncovered)))
            return False
        else:
            print("All RPC commands covered.")
            return True

    def cleanup(self):
        return shutil.rmtree(self.dir)

    def _get_uncovered_rpc_commands(self):
        """
        Return a set of currently untested RPC commands.

        """
        # This is shared from `test/functional/test_framework/coverage.py`
        reference_filename = 'rpc_interface.txt'
        coverage_file_prefix = 'coverage.'

        coverage_ref_filename = os.path.join(self.dir, reference_filename)
        coverage_filenames = set()
        all_cmds = set()
        # Consider RPC generate covered, because it is overloaded in
        # test_framework/test_node.py and not seen by the coverage check.
        covered_cmds = set({'generate'})

        if not os.path.isfile(coverage_ref_filename):
            raise RuntimeError("No coverage reference found")

        with open(coverage_ref_filename, 'r', encoding="utf8") as coverage_ref_file:
            all_cmds.update([line.strip() for line in coverage_ref_file.readlines()])

        for root, _, files in os.walk(self.dir):
            for filename in files:
                if filename.startswith(coverage_file_prefix):
                    coverage_filenames.add(os.path.join(root, filename))

        for filename in coverage_filenames:
            with open(filename, 'r', encoding="utf8") as coverage_file:
                covered_cmds.update([line.strip() for line in coverage_file.readlines()])

        return all_cmds - covered_cmds


if __name__ == '__main__':
    main()
