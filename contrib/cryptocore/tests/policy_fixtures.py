"""Test-only deterministic backend; never imported by production modules."""
import hashlib
import hmac
import tempfile
from pathlib import Path

from btx_cryptocore import canonical
from btx_cryptocore.identity import (CREDENTIAL_DOMAIN, REVOCATION_DOMAIN, RootKey, TrustStore, encode64)
from btx_cryptocore.policy import AUTH_DOMAIN, APPROVAL_DOMAIN, PolicyEngine, RoutePolicy

NOW = 1_800_000_000_000
GENESIS = "75a998a39d2d6e25a9ca7de2cc659309c4105839c06cd435ba2b1aabf0fa4601"


class TestBackend:
    def __init__(self):
        self.sign_count = 0
        self.keys = {}
        self.fail_sign = False

    def digest(self, message):
        return hashlib.sha384(message).digest()

    def verify(self, algorithm, public_key, message, signature, context=b""):
        return hmac.compare_digest(hmac.digest(public_key, context + message, "sha384"), signature)

    def sign(self, key_ref, algorithm, message, context=b""):
        self.sign_count += 1
        if self.fail_sign:
            raise RuntimeError("test signer failure")
        return hmac.digest(self.keys[key_ref], context + message, "sha384")

    def service_evidence(self):
        return {"approved": False, "deployment_qualified": False, "self_test_passed": True, "profile_id": "TEST_ONLY"}


def envelope(body, key_id, key, domain, algorithm="ML-DSA-44"):
    return {"body": body, "signer_key_id": key_id, "algorithm": algorithm,
            "signature_b64": encode64(hmac.digest(key, domain + canonical.dumps(body), "sha384"))}


class Fixture:
    def __init__(self, required=2):
        self.tmp = tempfile.TemporaryDirectory(prefix="btxcc-test-")
        self.path = Path(self.tmp.name)
        self.now = NOW
        self.backend = TestBackend()
        self.root = hashlib.shake_256(b"organization root public test key").digest(1312)
        self.trust = TrustStore(self.path / "trust.sqlite", self.backend,
                               [RootKey("root", "organization", "ML-DSA-44", self.root)], clock=lambda: self.now)
        self.keys = {name: hashlib.shake_256(("test key " + name).encode()).digest(1312) for name in ["auth", "approval1", "approval2", "treasury", "network"]}
        for key_id, purpose, role, subject in [
            ("auth", "AUTHORIZATION", "AUTHORIZE", "owner"),
            ("approval1", "APPROVAL", "APPROVE", "person1"),
            ("approval2", "APPROVAL", "APPROVE", "person2"),
            ("treasury", "TREASURY", "SIGN_NATIVE", "vault"),
            ("network", "NETWORK", "SESSION", "node1"),
        ]:
            self.enroll(key_id, purpose, role, subject)
        self.revocations([])
        self.policy = PolicyEngine(self.path / "policy.sqlite", self.trust, RoutePolicy("BTX-PQ1-FIPS-V1"),
                                   clock=lambda: self.now, required_approvals=required)
        self.grant = self.authorization()
        self.policy.install_authorization(self.grant)

    def enroll(self, key_id, purpose, role, subject, epoch=1):
        body = {"version": 1, "organization_id": "organization", "key_id": key_id, "subject_id": subject,
                "algorithm": "ML-DSA-44", "public_key_b64": encode64(self.keys[key_id]), "purpose": purpose,
                "roles": [role], "endpoints": ["node.example:443"], "applications": ["custody"],
                "credential_epoch": epoch, "not_before_ms": NOW - 1000, "expires_at_ms": NOW + 100_000,
                "tls_spki_sha384": "a" * 96 if purpose == "NETWORK" else ""}
        signed = envelope(body, "root", self.root, CREDENTIAL_DOMAIN)
        self.trust.enroll(signed)
        return signed

    def revocations(self, revoked, serial=1):
        body = {"version": 1, "organization_id": "organization", "serial": serial,
                "issued_at_ms": NOW - 1000, "expires_at_ms": NOW + 100_000, "revoked": revoked}
        signed = envelope(body, "root", self.root, REVOCATION_DOMAIN)
        self.trust.update_revocations(signed)
        return signed

    def authorization(self, **changes):
        body = {"version": 1, "authorization_id": "grant1", "organization_id": "organization", "actor_id": "agent1",
                "network_id": GENESIS, "credential_epoch": 1, "not_before_ms": NOW - 1000, "expires_at_ms": NOW + 50_000,
                "allowed_actions": ["SIGN_NATIVE"], "allowed_destinations": ["destination1"], "allowed_terms_ids": ["terms1"],
                "allowed_routes": ["BTX_NATIVE"], "allowed_approvers": ["approval1", "approval2"], "allowed_signing_key_ids": ["treasury"],
                "per_operation_limit_atoms": "100", "total_principal_limit_atoms": "200", "total_fee_limit_atoms": "20",
                "outstanding_exposure_limit_atoms": "210", "max_concurrent_reservations": 2, "profile_id": "BTX-PQ1-FIPS-V1"}
        body.update(changes)
        return envelope(body, "auth", self.keys["auth"], AUTH_DOMAIN)

    def request(self, **changes):
        body = {"version": 1, "operation_id": "operation1", "idempotency_key": "request1", "authorization_id": "grant1",
                "actor_id": "agent1", "network_id": GENESIS, "action": "SIGN_NATIVE", "terms_id": "terms1",
                "route": "BTX_NATIVE", "destinations": ["destination1"], "principal_atoms": "100", "fee_atoms": "5",
                "transaction_sha384": "b" * 96, "signing_key_ids": ["treasury"], "profile_id": "BTX-PQ1-FIPS-V1"}
        body.update(changes)
        return body

    def approval(self, key_id="approval1", operation_id="operation1"):
        status = self.policy.status(operation_id, actor_id="agent1")
        body = {"version": 1, "operation_id": operation_id, "request_sha384": status["request_sha384"],
                "authorization_id": "grant1", "actor_id": "agent1", "expires_at_ms": NOW + 20_000, "credential_epoch": 1}
        return envelope(body, key_id, self.keys[key_id], APPROVAL_DOMAIN)

    def approve_all(self, operation_id="operation1"):
        for key in ["approval1", "approval2"]:
            self.policy.approve(self.approval(key, operation_id), actor_id="agent1")

    def close(self):
        self.policy.close()
        self.trust.close()
        self.tmp.cleanup()
