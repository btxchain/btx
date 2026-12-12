#!/usr/bin/env python3
"""Bind nonsecret example manifests to the actually installed service accounts.

Run after systemd-sysusers. Writes new files only; never overwrites a live
manifest, creates credentials, issues qualification, or starts a service.
"""
import argparse
import grp
import json
import os
from pathlib import Path
import pwd


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-directory", type=Path, default=Path(__file__).resolve().parents[1] / "config")
    parser.add_argument("--output-directory", type=Path, required=True)
    parser.add_argument("--operator-uid", type=int, required=True,
                        help="Existing authorized local operator account; must belong to btx-crypto")
    args = parser.parse_args()
    policy = pwd.getpwnam("btx-policy")
    gateway = pwd.getpwnam("btx-gateway")
    group = grp.getgrnam("btx-crypto")
    if policy.pw_uid == gateway.pw_uid or 0 in (policy.pw_uid, gateway.pw_uid):
        raise ValueError("Distinct unprivileged service accounts are required")
    operator = pwd.getpwuid(args.operator_uid)
    if operator.pw_uid in {0, policy.pw_uid, gateway.pw_uid}:
        raise ValueError("The local operator must have its own unprivileged account")
    if group.gr_gid != operator.pw_gid and operator.pw_name not in group.gr_mem:
        raise ValueError("The explicitly authorized operator must belong to the restricted btx-crypto group")
    args.output_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    outputs = []
    for source, name in (("custody-service.example.json", "custody.json"), ("provider.gateway.example.json", "gateway.json")):
        data = json.loads((args.config_directory / source).read_text())
        if name == "custody.json":
            data["socket_group"] = group.gr_gid
            for entry in data.get("transport_publications", []):
                entry["group"] = group.gr_gid
            # Human/operator ACL UIDs are deployment choices. Only the gateway
            # entry can be inferred from the named service account.
            for peer in data["peers"]:
                if peer["gateway"]:
                    peer["uid"] = gateway.pw_uid
                else:
                    peer["uid"] = operator.pw_uid
        else:
            data["gateway"].update(policy_uid=policy.pw_uid, policy_gid=group.gr_gid,
                                     enrollment_authority_uid=policy.pw_uid)
        target = args.output_directory / name
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        outputs.append(str(target))
    print(json.dumps({"rendered": outputs, "policy_uid": policy.pw_uid, "gateway_uid": gateway.pw_uid,
                      "policy_gid": group.gr_gid, "qualification_created": False}))


if __name__ == "__main__":
    main()
