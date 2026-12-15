"""Administrator-configured release acceptance / descriptor-based launch entrypoint."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import sys
import time
from . import canonical
from .backend import NativeBackend
from .deployment import _root_path, accept_deployment, prepare_launch, execute_verified
from .release import ReleaseKey, ReleaseState
from .launch_entrypoint import resolve_entrypoint
from .provider_policy import policy_digest


def main(argv=None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",choices=["accept","launch"])
    parser.add_argument("--config",required=True,type=Path)
    args=parser.parse_args(argv)
    try:
        _root_path(args.config)
        config=canonical.loads(args.config.read_bytes())
        common={"version","native_executable","native_manifest","staging_root","release_envelope_file",
                "acceptance_file","candidate_provider_manifest"}
        specific=({"release_database","trusted_keys","threshold","product","channel","loader_version","build_bindings"}
                  if args.operation=="accept" else {"entrypoint_file"})
        canonical.exact_keys(config,common|specific)
        if config["version"]!=2:raise ValueError("deployment configuration version")
        for field in ["native_executable","native_manifest","release_envelope_file","candidate_provider_manifest"]:_root_path(Path(config[field]))
        backend=NativeBackend(config["native_executable"],config["native_manifest"])
        envelope=canonical.loads(Path(config["release_envelope_file"]).read_bytes())
        now=time.time_ns()//1_000_000
        if args.operation=="accept":
            keys={}
            for row in config["trusted_keys"]:
                canonical.exact_keys(row,{"key_id","algorithm","public_key_b64","not_before_ms","not_after_ms","revoked"})
                if row["key_id"] in keys:raise ValueError("duplicate release key")
                keys[row["key_id"]]=ReleaseKey(row["key_id"],row["algorithm"],canonical.unb64(row["public_key_b64"]),
                    row["not_before_ms"],row["not_after_ms"],row["revoked"])
            state=ReleaseState(config["release_database"],backend)
            try:
                result=accept_deployment(backend,state,envelope,staging_root=config["staging_root"],trusted_keys=keys,
                    threshold=config["threshold"],now_ms=now,loader_version=config["loader_version"],
                    product=config["product"],channel=config["channel"],candidate_provider_manifest=config["candidate_provider_manifest"],
                    build_bindings=config["build_bindings"],acceptance_file=config["acceptance_file"])
                sys.stdout.buffer.write(canonical.dumps(result)+b"\n")
            finally:state.close()
        else:
            candidate=canonical.loads(Path(config["candidate_provider_manifest"]).read_bytes())
            expected_policy=policy_digest(backend,candidate)
            executable,arguments=resolve_entrypoint(backend,config["staging_root"],envelope["manifest"],config["entrypoint_file"])
            fd=prepare_launch(backend,staging_root=config["staging_root"],manifest=envelope["manifest"],
                acceptance_file=config["acceptance_file"],executable=executable,
                expected_provider_manifest_digest=expected_policy,now_ms=now)
            try:execute_verified(fd,executable,arguments)
            finally:os.close(fd)
        return 0
    except (ValueError,OSError,RuntimeError):
        print("CryptoCore deployment acceptance or launch rejected; consult the local qualification records",file=sys.stderr)
        return 1


if __name__=="__main__":raise SystemExit(main())
