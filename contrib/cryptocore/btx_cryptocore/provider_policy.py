"""Noncircular authenticated binding for a deployment's complete provider policy."""
from __future__ import annotations
from . import canonical

ALGORITHM = "BTXCC-PROVIDER-POLICY-1"
DOMAIN = b"BTXCC-PROVIDER-POLICY-1\x00"


def policy_digest(backend, manifest: dict) -> str:
    if (type(manifest) is not dict or type(manifest.get("version")) is not int
            or manifest["version"] != 1 or manifest.get("mode") != "APPROVED"
            or manifest.get("deployment_qualified") is not True
            or type(manifest.get("qualification_claim_file")) is not str
            or not manifest["qualification_claim_file"].startswith("/")):
        raise ValueError("qualified candidate provider policy required")
    canonical.digest_hex(manifest.get("qualification_claim_sha384"))
    # The claim authenticates this accepted release. Its own digest must be
    # filled after acceptance, so it is the sole excluded field. Changing any
    # provider/profile/provenance/endpoint/path field changes this policy digest.
    projected = {key: value for key, value in manifest.items() if key != "qualification_claim_sha384"}
    return backend.digest(DOMAIN + canonical.dumps(projected)).hex()
