"""Persistent, finite BTX authorization with replay and budget accounting.

This policy is outside chain consensus. All amounts are integer atoms; caller
strings are canonical decimal strings. Signing uncertainty retains reservations.
"""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import canonical
from .identity import (IdentityError, TrustStore, exact_fields, identifier, immediate,
                       integer, now_ms, secure_database, text_list)

AUTH_DOMAIN = b"BTX/CryptoCore/Authorization/v1\x00"
APPROVAL_DOMAIN = b"BTX/CryptoCore/Approval/v1\x00"
MAX_ATOMS = 2_100_000_000_000_000
PROFILES = frozenset({"PUBLIC", "BTX-PQ1-FIPS-V1", "BTX-PQ1-HIGH-V1"})
ROUTES = {
    "BTX_NATIVE": {"pq_authorization": True, "external": False, "chain": "BTX"},
    "BITCOIN": {"pq_authorization": False, "external": True, "chain": "BTC"},
    "LITECOIN": {"pq_authorization": False, "external": True, "chain": "LTC"},
    "ETHEREUM": {"pq_authorization": False, "external": True, "chain": "ETH"},
    "BANK_RAIL": {"pq_authorization": False, "external": True, "chain": "EXTERNAL"},
    "BROWSER_WEBPKI": {"pq_authorization": False, "external": True, "chain": "NONE"},
    "EXTERNAL_IDP": {"pq_authorization": False, "external": True, "chain": "NONE"},
}


class PolicyError(ValueError):
    pass


def atoms(value: Any) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,15}", value):
        raise PolicyError("NONCANONICAL_ATOMS")
    result = int(value)
    if result > MAX_ATOMS:
        raise PolicyError("ATOMS_RANGE")
    return result


def checked_sum(values) -> int:
    result = sum(values)
    if not 0 <= result <= MAX_ATOMS:
        raise PolicyError("AMOUNT_SUM_RANGE")
    return result


@dataclass(frozen=True)
class RoutePolicy:
    profile_id: str
    allowed_routes: frozenset[str] = frozenset({"BTX_NATIVE"})

    def __post_init__(self):
        if self.profile_id not in PROFILES or not self.allowed_routes or not self.allowed_routes <= ROUTES.keys():
            raise PolicyError("INVALID_ROUTE_POLICY")

    def classify(self, route: str) -> dict:
        if route not in ROUTES or route not in self.allowed_routes:
            raise PolicyError("ROUTE_NOT_ALLOWED")
        classification = ROUTES[route]
        if self.profile_id != "PUBLIC" and not classification["pq_authorization"]:
            raise PolicyError("ROUTE_ASSURANCE_DOWNGRADE")
        return {"route": route, "profile_id": self.profile_id, **classification}


class PolicyEngine:
    def __init__(self, database: str | Path, trust: TrustStore, route_policy: RoutePolicy,
                 *, clock=now_ms, required_approvals: int = 2):
        integer(required_approvals, 1, 16)
        self.db = secure_database(database)
        self.trust, self.backend = trust, trust.backend
        self.route_policy, self.clock = route_policy, clock
        self.required_approvals = required_approvals
        self.lock = threading.RLock()
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS authorizations(
            authorization_id TEXT PRIMARY KEY, document BLOB NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS operations(
            operation_id TEXT PRIMARY KEY, actor_id TEXT NOT NULL,
            idempotency_key TEXT NOT NULL, authorization_id TEXT NOT NULL,
            request_hash TEXT NOT NULL, request BLOB NOT NULL,
            principal INTEGER NOT NULL, fee INTEGER NOT NULL,
            state TEXT NOT NULL, result BLOB, created_at INTEGER NOT NULL, payload BLOB,
            UNIQUE(actor_id,idempotency_key),
            FOREIGN KEY(authorization_id) REFERENCES authorizations(authorization_id));
          CREATE TABLE IF NOT EXISTS approvals(
            operation_id TEXT NOT NULL, signer_key_id TEXT NOT NULL,
            document BLOB NOT NULL, PRIMARY KEY(operation_id,signer_key_id),
            FOREIGN KEY(operation_id) REFERENCES operations(operation_id));
          CREATE TABLE IF NOT EXISTS audit(
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at INTEGER NOT NULL, event TEXT NOT NULL,
            operation_id TEXT, details BLOB NOT NULL);
        """)

    def close(self):
        self.db.close()

    def _event(self, name: str, operation_id: str | None, details: dict):
        self.db.execute("INSERT INTO audit(occurred_at,event,operation_id,details) VALUES(?,?,?,?)",
                        (self.clock(), name, operation_id, canonical.dumps(details)))

    def _validate_authorization(self, envelope: dict) -> dict:
        body, credential = self.trust.verify_signed(envelope, domain=AUTH_DOMAIN, purpose="AUTHORIZATION", role="AUTHORIZE")
        exact_fields(body, {"version", "authorization_id", "organization_id", "actor_id", "network_id",
                            "credential_epoch", "not_before_ms", "expires_at_ms", "allowed_actions",
                            "allowed_destinations", "allowed_terms_ids", "allowed_routes", "allowed_approvers", "allowed_signing_key_ids",
                            "per_operation_limit_atoms", "total_principal_limit_atoms", "total_fee_limit_atoms",
                            "outstanding_exposure_limit_atoms", "max_concurrent_reservations", "profile_id"})
        if type(body["version"]) is not int or body["version"] != 1 or body["profile_id"] != self.route_policy.profile_id:
            raise PolicyError("AUTHORIZATION_PROFILE")
        for key in ("authorization_id", "organization_id", "actor_id", "network_id"):
            identifier(body[key])
        integer(body["credential_epoch"], 1)
        if body["organization_id"] != credential.body["organization_id"] or body["credential_epoch"] != credential.body["credential_epoch"]:
            raise PolicyError("AUTHORIZATION_IDENTITY")
        if not integer(body["not_before_ms"]) <= self.clock() < integer(body["expires_at_ms"], 1):
            raise PolicyError("AUTHORIZATION_EXPIRED")
        if body["expires_at_ms"] > credential.body["expires_at_ms"]:
            raise PolicyError("AUTHORIZATION_EXCEEDS_CREDENTIAL")
        if not set(text_list(body["allowed_actions"])) <= {"SIGN_NATIVE", "RECOVER_NATIVE"}:
            raise PolicyError("UNKNOWN_ACTION")
        for key in ("allowed_destinations", "allowed_terms_ids", "allowed_routes", "allowed_approvers", "allowed_signing_key_ids"):
            text_list(body[key], maximum=256)
        if len(body["allowed_approvers"]) < self.required_approvals:
            raise PolicyError("INSUFFICIENT_APPROVER_SET")
        for route in body["allowed_routes"]:
            self.route_policy.classify(route)
        for key in ("per_operation_limit_atoms", "total_principal_limit_atoms", "total_fee_limit_atoms", "outstanding_exposure_limit_atoms"):
            atoms(body[key])
        integer(body["max_concurrent_reservations"], 1, 32)
        return body

    def install_authorization(self, envelope: dict) -> str:
        body = self._validate_authorization(envelope)
        encoded = canonical.dumps(envelope)
        with self.lock, immediate(self.db):
            old = self.db.execute("SELECT document FROM authorizations WHERE authorization_id=?", (body["authorization_id"],)).fetchone()
            if old is not None and old["document"] != encoded:
                raise PolicyError("AUTHORIZATION_ID_REUSED")
            self.db.execute("INSERT OR IGNORE INTO authorizations(authorization_id,document) VALUES(?,?)", (body["authorization_id"], encoded))
            if old is None:
                self._event("AUTHORIZATION_INSTALLED", None, {"authorization_id": body["authorization_id"]})
        return body["authorization_id"]

    def _authorization(self, authorization_id: str) -> dict:
        row = self.db.execute("SELECT * FROM authorizations WHERE authorization_id=?", (authorization_id,)).fetchone()
        if row is None or row["revoked"]:
            raise PolicyError("AUTHORIZATION_UNAVAILABLE")
        return self._validate_authorization(canonical.loads(row["document"]))

    def revoke_authorization(self, authorization_id: str):
        """Local operator-only API. Revocation never releases signed exposure."""
        with self.lock, immediate(self.db):
            changed = self.db.execute("UPDATE authorizations SET revoked=1 WHERE authorization_id=?", (identifier(authorization_id),)).rowcount
            if not changed:
                raise PolicyError("UNKNOWN_AUTHORIZATION")
            self._event("AUTHORIZATION_REVOKED", None, {"authorization_id": authorization_id})

    def _validate_request(self, request: dict, grant: dict, actor_id: str):
        exact_fields(request, {"version", "operation_id", "idempotency_key", "authorization_id", "actor_id",
                               "network_id", "action", "terms_id", "route", "destinations", "principal_atoms",
                               "fee_atoms", "transaction_sha384", "signing_key_ids", "profile_id"})
        if type(request["version"]) is not int or request["version"] != 1 or request["actor_id"] != actor_id or grant["actor_id"] != actor_id:
            raise PolicyError("CALLER_SCOPE")
        for key in ("operation_id", "idempotency_key", "authorization_id", "actor_id", "network_id", "terms_id"):
            identifier(request[key])
        if request["network_id"] != grant["network_id"] or request["profile_id"] != grant["profile_id"]:
            raise PolicyError("NETWORK_OR_PROFILE_MISMATCH")
        if request["action"] not in grant["allowed_actions"] or request["terms_id"] not in grant["allowed_terms_ids"]:
            raise PolicyError("ACTION_OR_TERMS_NOT_AUTHORIZED")
        if request["route"] not in grant["allowed_routes"]:
            raise PolicyError("ROUTE_NOT_AUTHORIZED")
        self.route_policy.classify(request["route"])
        if not set(text_list(request["destinations"], maximum=256)) <= set(grant["allowed_destinations"]):
            raise PolicyError("DESTINATION_NOT_AUTHORIZED")
        if not set(text_list(request["signing_key_ids"], maximum=256)) <= set(grant["allowed_signing_key_ids"]):
            raise PolicyError("TREASURY_KEY_NOT_AUTHORIZED")
        if not re.fullmatch(r"[0-9a-f]{96}", request["transaction_sha384"]):
            raise PolicyError("TRANSACTION_DIGEST_INVALID")
        principal, fee = atoms(request["principal_atoms"]), atoms(request["fee_atoms"])
        if principal > atoms(grant["per_operation_limit_atoms"]):
            raise PolicyError("PER_OPERATION_LIMIT")
        checked_sum([principal, fee])

    def reserve(self, request: dict, *, actor_id: str, payload: dict | None = None) -> dict:
        """Called only after custody independently derives this summary from bytes."""
        encoded = canonical.dumps(request)
        request_hash = self.backend.digest(encoded).hex()
        with self.lock, immediate(self.db):
            grant = self._authorization(request.get("authorization_id", ""))
            self._validate_request(request, grant, actor_id)
            old = self.db.execute("SELECT * FROM operations WHERE actor_id=? AND idempotency_key=?", (actor_id, request["idempotency_key"])).fetchone()
            if old is not None:
                if old["request_hash"] != request_hash:
                    raise PolicyError("IDEMPOTENCY_CONFLICT")
                return self._public(old)
            if self.db.execute("SELECT 1 FROM operations WHERE operation_id=?", (request["operation_id"],)).fetchone():
                raise PolicyError("OPERATION_ID_REUSED")
            usage = self.db.execute("""SELECT COALESCE(SUM(principal),0) p,COALESCE(SUM(fee),0) f,
                    COALESCE(SUM(CASE WHEN state IN ('RESERVED','APPROVED','SIGNING','UNKNOWN','SIGNED') THEN principal+fee ELSE 0 END),0) exposure,
                    SUM(CASE WHEN state IN ('RESERVED','APPROVED','SIGNING','UNKNOWN','SIGNED') THEN 1 ELSE 0 END) count
                    FROM operations WHERE authorization_id=? AND state!='CANCELLED'""", (request["authorization_id"],)).fetchone()
            principal, fee = atoms(request["principal_atoms"]), atoms(request["fee_atoms"])
            if usage["p"] + principal > atoms(grant["total_principal_limit_atoms"]) or usage["f"] + fee > atoms(grant["total_fee_limit_atoms"]):
                raise PolicyError("TOTAL_BUDGET_EXCEEDED")
            if usage["exposure"] + principal + fee > atoms(grant["outstanding_exposure_limit_atoms"]):
                raise PolicyError("OUTSTANDING_EXPOSURE_EXCEEDED")
            if (usage["count"] or 0) >= grant["max_concurrent_reservations"]:
                raise PolicyError("CONCURRENT_RESERVATION_LIMIT")
            self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                            (request["operation_id"], actor_id, request["idempotency_key"], request["authorization_id"], request_hash,
                             encoded, principal, fee, "RESERVED", None, self.clock(),
                             canonical.dumps(payload) if payload is not None else None))
            self._event("PREPARED", request["operation_id"], {"request_sha384": request_hash})
            return self._public(self._operation(request["operation_id"], actor_id))

    def _operation(self, operation_id: str, actor_id: str | None = None):
        row = self.db.execute("SELECT * FROM operations WHERE operation_id=?", (identifier(operation_id),)).fetchone()
        if row is None or (actor_id is not None and row["actor_id"] != actor_id):
            raise PolicyError("OPERATION_UNAVAILABLE")
        return row

    @staticmethod
    def _public(row) -> dict:
        return {"operation_id": row["operation_id"], "state": row["state"], "request_sha384": row["request_hash"],
                "result": canonical.loads(row["result"]) if row["result"] is not None else None}

    def status(self, operation_id: str, *, actor_id: str) -> dict:
        with self.lock:
            return self._public(self._operation(operation_id, actor_id))

    def payload(self, operation_id: str, *, actor_id: str) -> dict:
        with self.lock:
            row = self._operation(operation_id, actor_id)
            if row["payload"] is None:
                raise PolicyError("OPERATION_PAYLOAD_MISSING")
            return canonical.loads(row["payload"])

    def _check_approval(self, envelope: dict, row, grant: dict) -> str:
        body, credential = self.trust.verify_signed(envelope, domain=APPROVAL_DOMAIN, purpose="APPROVAL", role="APPROVE",
                                                    organization_id=grant["organization_id"])
        exact_fields(body, {"version", "operation_id", "request_sha384", "authorization_id", "actor_id", "expires_at_ms", "credential_epoch"})
        integer(body["version"], 1, 1)
        integer(body["credential_epoch"], 1)
        expected = {"version": 1, "operation_id": row["operation_id"], "request_sha384": row["request_hash"],
                    "authorization_id": row["authorization_id"], "actor_id": row["actor_id"],
                    "credential_epoch": credential.body["credential_epoch"]}
        if any(body[k] != value for k, value in expected.items()):
            raise PolicyError("APPROVAL_BINDING")
        if not self.clock() < integer(body["expires_at_ms"], 1) <= min(grant["expires_at_ms"], credential.body["expires_at_ms"]):
            raise PolicyError("APPROVAL_EXPIRED")
        if credential.key_id not in grant["allowed_approvers"] or credential.body["subject_id"] == row["actor_id"]:
            raise PolicyError("APPROVER_NOT_INDEPENDENT_OR_ALLOWED")
        return credential.key_id

    def approve(self, envelope: dict, *, actor_id: str) -> dict:
        if not isinstance(envelope, dict) or not isinstance(envelope.get("body"), dict):
            raise PolicyError("INVALID_APPROVAL_ENVELOPE")
        operation_id = envelope["body"].get("operation_id", "")
        with self.lock, immediate(self.db):
            row = self._operation(operation_id, actor_id)
            if row["state"] not in {"RESERVED", "APPROVED"}:
                raise PolicyError("OPERATION_NOT_APPROVABLE")
            grant = self._authorization(row["authorization_id"])
            key_id = self._check_approval(envelope, row, grant)
            encoded = canonical.dumps(envelope)
            self.db.execute("INSERT INTO approvals VALUES(?,?,?) ON CONFLICT(operation_id,signer_key_id) DO UPDATE SET document=excluded.document",
                            (operation_id, key_id, encoded))
            count = self._valid_approval_count(row, grant)
            if count >= self.required_approvals:
                self.db.execute("UPDATE operations SET state='APPROVED' WHERE operation_id=?", (operation_id,))
            self._event("APPROVED_BY", operation_id, {"key_id": key_id, "valid_approvals": count})
            return self._public(self._operation(operation_id, actor_id))

    def _valid_approval_count(self, row, grant: dict) -> int:
        subjects = set()
        for approval in self.db.execute("SELECT document FROM approvals WHERE operation_id=?", (row["operation_id"],)):
            try:
                envelope = canonical.loads(approval["document"])
                key_id = self._check_approval(envelope, row, grant)
                credential = self.trust.resolve(key_id, purpose="APPROVAL", role="APPROVE")
                subjects.add(credential.body["subject_id"])
            except (PolicyError, IdentityError):
                continue
        return len(subjects)

    def begin_sign(self, operation_id: str, *, actor_id: str) -> tuple[dict, bool]:
        with self.lock, immediate(self.db):
            row = self._operation(operation_id, actor_id)
            if row["state"] == "SIGNED":
                return self._public(row), False
            if row["state"] != "APPROVED":
                raise PolicyError("SIGN_NOT_APPROVED_OR_UNCERTAIN")
            grant = self._authorization(row["authorization_id"])
            if self._valid_approval_count(row, grant) < self.required_approvals:
                raise PolicyError("APPROVALS_NO_LONGER_VALID")
            request = canonical.loads(row["request"])
            self._validate_request(request, grant, actor_id)
            purpose = "RECOVERY" if request["action"] == "RECOVER_NATIVE" else "TREASURY"
            for key_id in request["signing_key_ids"]:
                self.trust.resolve(key_id, purpose=purpose, role="SIGN_NATIVE", organization_id=grant["organization_id"])
            self.db.execute("UPDATE operations SET state='SIGNING' WHERE operation_id=?", (operation_id,))
            self._event("SIGNING_STARTED", operation_id, {"request_sha384": row["request_hash"]})
            return request, True

    def complete_sign(self, operation_id: str, *, actor_id: str, result: dict) -> dict:
        encoded = canonical.dumps(result)
        with self.lock, immediate(self.db):
            row = self._operation(operation_id, actor_id)
            if row["state"] != "SIGNING":
                raise PolicyError("INVALID_SIGNING_STATE")
            self.db.execute("UPDATE operations SET state='SIGNED',result=? WHERE operation_id=?", (encoded, operation_id))
            self._event("SIGNED", operation_id, {"result_sha384": self.backend.digest(encoded).hex()})
            return self._public(self._operation(operation_id, actor_id))

    def mark_unknown(self, operation_id: str, *, actor_id: str):
        with self.lock, immediate(self.db):
            row = self._operation(operation_id, actor_id)
            if row["state"] == "SIGNING":
                self.db.execute("UPDATE operations SET state='UNKNOWN' WHERE operation_id=?", (operation_id,))
                self._event("SIGNING_OUTCOME_UNKNOWN", operation_id, {})

    def cancel(self, operation_id: str, *, actor_id: str) -> dict:
        with self.lock, immediate(self.db):
            row = self._operation(operation_id, actor_id)
            if row["state"] not in {"RESERVED", "APPROVED", "CANCELLED"}:
                raise PolicyError("SIGNED_OR_UNCERTAIN_CANNOT_RELEASE_BUDGET")
            self.db.execute("UPDATE operations SET state='CANCELLED' WHERE operation_id=?", (operation_id,))
            self._event("CANCELLED_BEFORE_SIGNING", operation_id, {})
            return self._public(self._operation(operation_id, actor_id))

    def audit_events(self, after_sequence: int = 0, limit: int = 100) -> list[dict]:
        integer(after_sequence)
        integer(limit, 1, 1000)
        with self.lock:
            return [{"sequence": r["sequence"], "occurred_at_ms": r["occurred_at"], "event": r["event"],
                     "operation_id": r["operation_id"], "details": canonical.loads(r["details"])}
                    for r in self.db.execute("SELECT * FROM audit WHERE sequence>? ORDER BY sequence LIMIT ?", (after_sequence, limit))]
