#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. MIT license.
"""Funded local regtest through the actual CryptoCore custody coordinator.

Three isolated daemons: a test miner plus two distinct, pinned custody nodes with
private-key-disabled wallets and narrowly scoped RPC accounts. The production
LocalNode, PolicyEngine, NativeBackend and CustodyService perform preparation,
two-person approval, real ML-DSA signing, independent verification/finalization
and mempool inspection. Only this regtest harness explicitly broadcasts.

Default cryptography is explicitly PUBLIC_TEST. --cryptocore-manifest selects a
preprovisioned approved deployment; then --cryptocore-approved enforces its
qualification and service indicators. No test creates qualification claims.
"""
from decimal import Decimal
import copy
import hashlib
import hmac
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "contrib" / "cryptocore"))
from btx_cryptocore import canonical
from btx_cryptocore.backend import NativeBackend
from btx_cryptocore.custody import LOCAL_METHODS, CustodyError, CustodyService, LocalNode, SigningKey
from btx_cryptocore.identity import CREDENTIAL_DOMAIN, REVOCATION_DOMAIN, RootKey, TrustStore, encode64
from btx_cryptocore.policy import AUTH_DOMAIN, APPROVAL_DOMAIN, PolicyEngine, RoutePolicy
from test_framework.blocktools import COINBASE_MATURITY, REGTEST_GENERIC_P2P_MATMUL_ARGS
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, rpc_port


class CryptoCoreCustodyTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)
        parser.add_argument("--cryptocore-tool", default=os.environ.get("BTX_CRYPTOCORE_TOOL"))
        parser.add_argument("--cryptocore-manifest", default=os.environ.get("BTX_CRYPTOCORE_MANIFEST"))
        parser.add_argument("--cryptocore-approved", action="store_true")

    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.wallet_names = ["miner", False, False]
        self.node_ids = [f"{n + 1:064x}" for n in range(3)]
        self.rpc_passwords = ["isolated-regtest-custody-" + str(n) for n in range(3)]
        self.extra_args = []
        for n in range(3):
            salt = "regtest-salt-" + str(n)
            digest = hmac.digest(salt.encode(), self.rpc_passwords[n].encode(), "sha256").hex()
            self.extra_args.append(list(REGTEST_GENERIC_P2P_MATMUL_ARGS) + [
                "-nomodelnet", "-autoshieldcoinbase=0", "-fallbackfee=0.0002", "-txindex=1",
                "-custodynodeid=" + self.node_ids[n],
                f"-rpcauth=custody:{salt}${digest}:watch",
                "-rpcwhitelist=custody:" + ",".join(sorted(LOCAL_METHODS)), "-rpcwhitelistdefault=0",
            ])

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def signed(self, backend, body, key_ref, public, domain):
        return {"body": body, "signer_key_id": key_ref, "algorithm": "ML-DSA-44",
                "signature_b64": encode64(backend.sign(key_ref, "ML-DSA-44", domain + canonical.dumps(body), context=b""))}

    def run_test(self):
        if not self.options.cryptocore_tool:
            raise AssertionError("--cryptocore-tool is required; native custody acceptance cannot be silently skipped")
        with tempfile.TemporaryDirectory(prefix="btx-custody-regtest-", dir=Path.home()) as directory:
            root = Path(directory)
            tool = root / "btx-cryptocore-tool"
            shutil.copyfile(self.options.cryptocore_tool, tool)
            tool.chmod(0o700)
            (root / "bin").mkdir(mode=0o700)
            (root / "lib").mkdir(mode=0o700)
            cli = root / "bin" / "btx-cli"
            shutil.copyfile(self.options.bitcoincli, cli)
            cli.chmod(0o700)
            # Preserve an ordinary CMake $ORIGIN/../lib build layout when the
            # selected test CLI depends on locally built shared dependencies.
            built_libraries = Path(self.options.bitcoincli).resolve().parent.parent / "lib"
            if built_libraries.is_dir():
                for library in built_libraries.glob("*.so*"):
                    if library.is_file():
                        target = root / "lib" / library.name
                        shutil.copyfile(library, target)
                        target.chmod(0o500)
            if self.options.cryptocore_manifest:
                manifest = self.options.cryptocore_manifest
                # An approved claim binds the original executable. Never copy
                # the approved binary to a different release path for execution.
                selected_tool = self.options.cryptocore_tool
            else:
                if self.options.cryptocore_approved:
                    raise AssertionError("approved acceptance requires an actual deployment manifest")
                keys = root / "keys"
                keys.mkdir(mode=0o700)
                master = root / "master.key"
                master.write_bytes(os.urandom(32))
                master.chmod(0o600)
                manifest = root / "provider.json"
                manifest.write_bytes(canonical.dumps({"version": 1, "mode": "PUBLIC_TEST",
                    "key_directory": str(keys), "vault_kek_file": str(master), "keks": {}}))
                manifest.chmod(0o600)
                selected_tool = str(tool)
            backend = NativeBackend(str(selected_tool), str(manifest), require_approved=self.options.cryptocore_approved)
            prefix = "regtest-" + os.urandom(8).hex() + "-"
            public = {}
            names = {role: prefix + role for role in ("root", "authorizer", "approve1", "approve2", "treasury")}
            for role, key_ref in names.items():
                purpose = "TREASURY_BCP1" if role == "treasury" else "IDENTITY" if role == "root" else "AUTHORIZATION"
                created = backend.create_key(key_ref, "ML-DSA-44", purpose=purpose, allowed_contexts=[b""])
                public[role] = canonical.unb64(created["public_key_raw_b64"])

            miner = self.nodes[0].get_wallet_rpc("miner")
            wallets = []
            adapters = []
            pubhex = public["treasury"].hex()
            deposit = self.nodes[0].deriveaddresses(f"mr({pubhex})", None, {"require_checksum": False})[0]
            for n in (1, 2):
                self.nodes[n].createwallet(wallet_name="watch", disable_private_keys=True, blank=True, descriptors=True)
                wallet = self.nodes[n].get_wallet_rpc("watch")
                wallet.importdepositpool([{"pubkey": pubhex, "index": 0}])
                assert_equal(wallet.getwalletinfo()["private_keys_enabled"], False)
                wallets.append(wallet)
                config = root / f"node-{n}.conf"
                config.write_text(f"regtest=1\nrpcuser=custody\nrpcpassword={self.rpc_passwords[n]}\n")
                config.chmod(0o600)
                adapters.append(LocalNode(str(cli), str(config), "watch", rpc_port=rpc_port(n), expected_node_id=self.node_ids[n]))
            self.generatetoaddress(self.nodes[0], COINBASE_MATURITY + 10, miner.getnewaddress(), sync_fun=self.no_op)
            self.sync_blocks(timeout=300)
            miner.sendtoaddress(deposit, Decimal("2"))
            self.sync_mempools()
            self.generatetoaddress(self.nodes[0], 1, miner.getnewaddress())
            destination = miner.getnewaddress()
            built = wallets[0].createexchangebatch([{"address": destination, "amount_atoms": 100_000_000}],
                                                    {"change_address": deposit, "fee_rate": 25})
            package = wallets[0].getsigningdigests(built)["package"]
            assert all(entry.get("pubkey") == pubhex and entry.get("algo") == "ml_dsa_44" for entry in package["inputs"])
            wrong_key_package = copy.deepcopy(package)
            wrong_key_package["inputs"][0]["pubkey"] = public["approve1"].hex()
            assert_raises_rpc_error(-8, "", wallets[0].getsigningdigests, wrong_key_package)
            change_script = wallets[0].getaddressinfo(deposit)["scriptPubKey"]
            now = time.time_ns() // 1_000_000
            genesis = self.nodes[0].getblockhash(0)
            trust = TrustStore(root / "trust.sqlite", backend, [RootKey(names["root"], "regtest-org", "ML-DSA-44", public["root"])])
            policy = None
            try:
                for role, purpose, authority in (("authorizer", "AUTHORIZATION", "AUTHORIZE"),
                                                  ("approve1", "APPROVAL", "APPROVE"),
                                                  ("approve2", "APPROVAL", "APPROVE"),
                                                  ("treasury", "TREASURY", "SIGN_NATIVE")):
                    body = {"version": 1, "organization_id": "regtest-org", "key_id": names[role],
                            "subject_id": role, "algorithm": "ML-DSA-44", "public_key_b64": encode64(public[role]),
                            "purpose": purpose, "roles": [authority], "endpoints": ["local"], "applications": ["custody"],
                            "credential_epoch": 1, "not_before_ms": now - 1000, "expires_at_ms": now + 3_600_000,
                            "tls_spki_sha384": ""}
                    trust.enroll(self.signed(backend, body, names["root"], public["root"], CREDENTIAL_DOMAIN))
                revocation = {"version": 1, "organization_id": "regtest-org", "serial": 1, "issued_at_ms": now - 1000,
                              "expires_at_ms": now + 3_600_000, "revoked": []}
                trust.update_revocations(self.signed(backend, revocation, names["root"], public["root"], REVOCATION_DOMAIN))
                policy = PolicyEngine(root / "policy.sqlite", trust, RoutePolicy("BTX-PQ1-FIPS-V1"), required_approvals=2)
                authorization = {"version": 1, "authorization_id": "regtest-grant", "organization_id": "regtest-org",
                    "actor_id": "regtest-operator", "network_id": genesis, "credential_epoch": 1,
                    "not_before_ms": now - 1000, "expires_at_ms": now + 1_800_000, "allowed_actions": ["SIGN_NATIVE"],
                    "allowed_destinations": [destination], "allowed_terms_ids": ["regtest-terms"], "allowed_routes": ["BTX_NATIVE"],
                    "allowed_approvers": [names["approve1"], names["approve2"]], "allowed_signing_key_ids": [names["treasury"]],
                    "per_operation_limit_atoms": "100000000", "total_principal_limit_atoms": "100000000",
                    "total_fee_limit_atoms": "10000000", "outstanding_exposure_limit_atoms": "110000000",
                    "max_concurrent_reservations": 1, "profile_id": "BTX-PQ1-FIPS-V1"}
                policy.install_authorization(self.signed(backend, authorization, names["authorizer"], public["authorizer"], AUTH_DOMAIN))
                service = CustodyService(policy, adapters[0], [SigningKey(names["treasury"], names["treasury"], "ML-DSA-44", public["treasury"])],
                    network="regtest", genesis_hash=genesis, change_scripts=frozenset({change_script}),
                    independent_node=adapters[1], require_approved=self.options.cryptocore_approved)
                service.validate_nodes()
                original_verifier = service.independent_node
                service.independent_node = LocalNode(str(cli), str(root / "node-1.conf"), "watch", rpc_port=rpc_port(1), expected_node_id=self.node_ids[1])
                try:
                    service.validate_nodes()
                    raise AssertionError("same daemon alias passed independent verification")
                except CustodyError as exc:
                    assert "MUST_BE_DISTINCT" in str(exc)
                service.independent_node = original_verifier
                request = {"operation_id": "regtest-withdrawal", "idempotency_key": "regtest-request", "authorization_id": "regtest-grant",
                           "action": "SIGN_NATIVE", "terms_id": "regtest-terms", "package": package}
                prepared = service.prepare(request, actor_id="regtest-operator")
                assert_equal(prepared["review"]["principal_atoms"], "100000000")
                for role in ("approve1", "approve2"):
                    status = policy.status("regtest-withdrawal", actor_id="regtest-operator")
                    approval = {"version": 1, "operation_id": "regtest-withdrawal", "request_sha384": status["request_sha384"],
                                "authorization_id": "regtest-grant", "actor_id": "regtest-operator",
                                "expires_at_ms": now + 1_200_000, "credential_epoch": 1}
                    policy.approve(self.signed(backend, approval, names[role], public[role], APPROVAL_DOMAIN), actor_id="regtest-operator")
                signed = service.sign("regtest-withdrawal", actor_id="regtest-operator")
                assert_equal(signed["state"], "SIGNED")
                assert_equal(signed["result"]["broadcast"], False)
                txid = signed["result"]["txid"]
                assert all(txid not in node.getrawmempool() for node in self.nodes)
                assert_equal(service.sign("regtest-withdrawal", actor_id="regtest-operator"), signed)
                # Broadcast is an explicit harness step and can only reach these isolated regtest nodes.
                assert_equal(self.nodes[0].sendrawtransaction(signed["result"]["hex"]), txid)
                self.sync_mempools()
                block = self.generatetoaddress(self.nodes[0], 1, miner.getnewaddress())[0]
                assert all(txid in node.getblock(block)["tx"] for node in self.nodes)
                assert_equal(policy.status("regtest-withdrawal", actor_id="regtest-operator")["state"], "SIGNED")
                self.log.info("PASS: real CryptoCore custody, independent watch-only nodes, scoped RPC, replay, explicit regtest broadcast and confirmation")
            finally:
                if policy is not None:
                    policy.close()
                trust.close()


if __name__ == "__main__":
    CryptoCoreCustodyTest(__file__).main()
