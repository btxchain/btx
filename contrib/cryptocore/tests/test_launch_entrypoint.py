"""Signed entrypoint policy; fixture hashing is not an approved-service claim."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from _evidence_test_backend import FixtureBackend
from btx_cryptocore.backend import content_digest
from btx_cryptocore.launch_entrypoint import resolve_entrypoint
from btx_cryptocore.release import ReleaseError


@unittest.skipUnless(os.geteuid()==0,"run root-path tests in an isolated root user namespace")
class LaunchEntrypointTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="btx-entrypoint-",dir=Path.home())
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.backend=FixtureBackend()
        (self.root/"program").write_bytes(b"ELF fixture inspected by native prepare_launch, not this parser")
        (self.root/"program").chmod(0o500)
        (self.root/"policy.py").write_text("# reviewed source fixture\n")
        self.record={"format":"BTXCC-ENTRYPOINT-1","kind":"PYTHON_ISOLATED",
                     "program":"program","script":"policy.py","arguments":["serve","--config","/etc/btx-cryptocore/custody.json"]}

    def tearDown(self):self.temp.cleanup()

    def resolve(self):
        descriptor=self.root/"entrypoint.json"
        descriptor.write_text(json.dumps(self.record));descriptor.chmod(0o400)
        files=[]
        for path in self.root.iterdir():
            digest,length=content_digest(self.backend,[path.read_bytes()])
            files.append({"path":path.name,"length":length,"digest_algorithm":"BTXCC-CONTENT-1",
                          "digest":digest,"executable":bool(path.stat().st_mode&0o111)})
        return resolve_entrypoint(self.backend,str(self.root),{"files":files},str(descriptor))

    def test_isolated_python_script_and_fixed_arguments(self):
        program,args=self.resolve()
        self.assertEqual(program,str(self.root/"program"))
        self.assertEqual(args,["-I","-B",str(self.root/"policy.py"),*self.record["arguments"]])

    def test_native_entrypoint_does_not_accept_script(self):
        self.record["kind"]="NATIVE"
        with self.assertRaises(ReleaseError):self.resolve()
        self.record["script"]=None
        self.assertEqual(self.resolve()[1],self.record["arguments"])

    def test_outside_unsigned_and_injected_paths_rejected(self):
        for value in ["../policy.py","/etc/elsewhere.py","app//policy.py","-c","missing.py"]:
            with self.subTest(value=value):
                self.record["script"]=value
                with self.assertRaises(ReleaseError):self.resolve()
        self.record["script"]="policy.py";self.record["arguments"]=["a\x00b"]
        with self.assertRaises(ReleaseError):self.resolve()


if __name__=="__main__":unittest.main()
