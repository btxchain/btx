#!/usr/bin/env python3
"""Run the native approved ModelNet binding in a strictly separate-UID fixture.

Synthetic records test enforcement only and never qualify a deployment. The
test runs the actual ModelNet TLS/HTTP/storage runtime as a nonroot service UID;
its enrollment authority, release records, module and libraries remain root
owned. A one-UID user namespace cannot pass this gate.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary",required=True,type=Path)
    for option,variable in [("module","BTX_TEST_FIPS_MODULE"),("integrity-config","BTX_TEST_FIPS_CONFIG"),
                            ("libcrypto","BTX_TEST_LIBCRYPTO"),("libssl","BTX_TEST_LIBSSL"),
                            ("fixture-parent","BTX_TEST_FIXTURE_PARENT")]:
        parser.add_argument("--"+option,type=Path,default=os.environ.get(variable))
    parser.add_argument("--service-uid",type=int,default=os.environ.get("BTX_TEST_SERVICE_UID"))
    args=parser.parse_args()
    def report(code,detail):
        print(json.dumps({"gate":"cryptocore_modelnet_approved_runtime","pass":code==0,
                          "skipped":code==77,"deployment_qualification":False,
                          "synthetic_records_only":True,"detail":detail},indent=2))
        return code
    if any(value is None for value in [args.module,args.integrity_config,args.libcrypto,args.libssl,args.fixture_parent,args.service_uid]):
        return report(77,"exact provider/library fixtures and a distinct service UID were not supplied; required gate remains outstanding")
    if os.geteuid()!=0:
        return report(77,"administrator plus separately mapped nonroot service UID is required")
    if not 0<args.service_uid<2**32-1:
        return report(1,"nonroot service UID/GID required")
    parent=args.fixture_parent
    if not parent.is_absolute() or parent.resolve()!=parent:
        return report(1,"canonical absolute fixture parent required")
    for item in [parent,*parent.parents]:
        info=item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            return report(1,"fixture ancestry must satisfy production root ownership and mode checks")
        if not info.st_mode&stat.S_IXOTH:
            return report(1,"fixture ancestry must be traversable by the distinct service UID; use a dedicated root-owned test parent")
    with tempfile.TemporaryDirectory(prefix="synthetic-modelnet-approved-",dir=parent) as temp:
        root=Path(temp);root.chmod(0o755)
        for name in ["bin","lib","provider","state"]:(root/name).mkdir(mode=0o755)
        binary=root/"bin/modelnet-approved-runtime-tests"
        module=root/"provider/fips.so";config=root/"provider/fipsmodule.cnf"
        for source,target in [(args.binary,binary),(args.module,module),(args.integrity_config,config),
                              (args.libcrypto,root/"lib/libcrypto.so.3"),(args.libssl,root/"lib/libssl.so.3")]:
            shutil.copyfile(source.resolve(),target);target.chmod(0o555 if target==binary else 0o444)
        command=[str(binary),str(module),str(config),hashlib.sha256(module.read_bytes()).hexdigest(),
                 hashlib.sha256(config.read_bytes()).hexdigest(),str(root/"state"),str(args.service_uid)]
        process=subprocess.run(command,capture_output=True,text=True,timeout=180,
                               env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"})
        return report(process.returncode if process.returncode in (0,77) else 1,(process.stdout+process.stderr).strip())


if __name__=="__main__":raise SystemExit(main())
