"""Release/launcher policy tests. Fixtures never constitute validated signatures."""
import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from _evidence_test_backend import FixtureBackend
from btx_cryptocore import canonical
from btx_cryptocore.backend import content_digest
from btx_cryptocore.deployment import accept_deployment, prepare_launch
from btx_cryptocore import deployment
from btx_cryptocore.provider_policy import ALGORITHM, policy_digest
from btx_cryptocore.release import ReleaseState, ReleaseKey, ReleaseError, sign_release


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path.home(),prefix="btx-deployment-test-")
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.stage=self.root/"release";self.stage.mkdir(mode=0o700)
        self.backend=FixtureBackend()
        self.backend.file_digest=lambda path:{"sha384":hashlib.sha384(Path(path).read_bytes()).hexdigest(),"length":Path(path).stat().st_size}
        self.backend.service_evidence=lambda:{"approved":True,"deployment_qualified":True,"test_only":True}
        self.binding={"library_version":"TEST_ONLY","files":[]};files=[]
        for role in ["application","libcrypto","libssl"]:
            # Minimal format fixtures, never executable test applications or
            # accepted deployment evidence. The format gate and file contents
            # are tested independently of privileged ownership qualification.
            header=bytearray(64);header[:7]=b"\x7fELF\x02\x01\x01";header[16]=2 if role=="application" else 3
            path=self.stage/role;path.write_bytes(bytes(header)+(role+"-test-only").encode());path.chmod(0o500 if role=="application" else 0o400)
            self.binding["files"].append({"role":role,"path":str(path),"sha384":hashlib.sha384(path.read_bytes()).hexdigest()})
            digest,length=content_digest(self.backend,[path.read_bytes()])
            files.append({"path":role,"length":length,"digest_algorithm":"BTXCC-CONTENT-1","digest":digest,"executable":role=="application"})
        self.candidate=self.root/"candidate-provider.json"
        self.policy={"version":1,"mode":"APPROVED","deployment_qualified":True,
                     "qualification_claim_file":str(self.root/"qualification.json"),"qualification_claim_sha384":"0"*96}
        self.candidate.write_bytes(canonical.dumps(self.policy));self.candidate.chmod(0o600)
        self.policy_sha=policy_digest(self.backend,self.policy)
        self.manifest={"format":"BTXCC-RELEASE-2","provider_policy_digest_algorithm":ALGORITHM,"product":"btx-cryptocore","channel":"stable","version_counter":2,"version_label":"1.1.0","created_at_ms":100,"expires_at_ms":1000,"minimum_loader_version":1,"provider_manifest_digest":self.policy_sha,"files":files}
        self.keys={k:ReleaseKey(k,"ML-DSA-44",self.backend.keys[k],0,1000) for k in ["release-a","release-b"]}
        self.state=ReleaseState(str(self.root/"state.db"),self.backend)
        self.output=self.root/"accepted.json"
        self.options=dict(staging_root=str(self.stage),trusted_keys=self.keys,threshold=2,now_ms=200,loader_version=1,
            product="btx-cryptocore",channel="stable",candidate_provider_manifest=str(self.candidate),build_bindings=[self.binding],acceptance_file=str(self.output))

    def tearDown(self):self.state.close();self.temp.cleanup()
    def envelope(self,m=None):
        m=m or self.manifest
        return {"manifest":m,"signatures":[sign_release(self.backend,m,key_ref=k,key_id=k,algorithm="ML-DSA-44",now_ms=200) for k in self.keys]}

    @unittest.skipUnless(os.geteuid()==0,"run this deployment test under an isolated root user namespace")
    def test_accept_launch_inode_tamper_counter_and_restart(self):
        accepted=accept_deployment(self.backend,self.state,self.envelope(),**self.options)
        self.assertEqual(accepted["acceptance"]["version_counter"],2)
        args=dict(staging_root=str(self.stage),manifest=self.manifest,acceptance_file=str(self.output),
            executable=str(self.stage/"application"),expected_provider_manifest_digest=self.policy_sha,now_ms=300)
        fd=prepare_launch(self.backend,**args)
        self.assertEqual(os.read(fd,100),(self.stage/"application").read_bytes());os.close(fd)
        altered=copy.deepcopy(self.manifest);altered["version_counter"]=1
        with self.assertRaises(ReleaseError):accept_deployment(self.backend,self.state,self.envelope(altered),**self.options)
        self.state.close();self.state=ReleaseState(str(self.root/"state.db"),self.backend)
        with self.assertRaises(ReleaseError):accept_deployment(self.backend,self.state,self.envelope(altered),**self.options)
        with self.assertRaises(ReleaseError):prepare_launch(self.backend,**dict(args,executable=str(self.stage/"libcrypto")))
        with self.assertRaises(ReleaseError):prepare_launch(self.backend,**dict(args,now_ms=1001))
        (self.stage/"libssl").chmod(0o600);(self.stage/"libssl").write_bytes(b"replacement")
        with self.assertRaises(ReleaseError):prepare_launch(self.backend,**args)

    @unittest.skipUnless(os.geteuid()==0,"run this deployment test under an isolated root user namespace")
    def test_unqualified_verifier_and_binding_rejected(self):
        changed=copy.deepcopy(self.options);changed["build_bindings"][0]["files"][0]["sha384"]="0"*96
        with self.assertRaises(ReleaseError):accept_deployment(self.backend,self.state,self.envelope(),**changed)
        self.backend.service_evidence=lambda:{"approved":False,"deployment_qualified":False}
        with self.assertRaises(ReleaseError):accept_deployment(self.backend,self.state,self.envelope(),**self.options)

    def test_nonadministrator_acceptance_fails(self):
        with patch("btx_cryptocore.deployment.os.geteuid",return_value=1001):
            with self.assertRaises(ReleaseError):accept_deployment(self.backend,self.state,self.envelope(),**self.options)

    def fixture_acceptance(self):
        self.output.write_bytes(canonical.dumps({"format":"BTXCC-ACCEPTED-RELEASE-2",
            "approved_verifier":True,"manifest_sha384":self.backend.digest(canonical.dumps(self.manifest)).hex(),
            "version_counter":2,"product":"btx-cryptocore","channel":"stable","accepted_at_ms":200,
            "expires_at_ms":1000,"build_bindings":[self.binding],"provider_policy_digest_algorithm":ALGORITHM,
            "provider_policy_sha384":self.policy_sha}))
        return dict(staging_root=str(self.stage),manifest=self.manifest,acceptance_file=str(self.output),
            executable=str(self.stage/"application"),expected_provider_manifest_digest=self.policy_sha,now_ms=300)

    @unittest.skipUnless(os.geteuid()==0,"run deployment acceptance in an isolated root user namespace")
    def test_policy_projection_finalization_and_tamper(self):
        self.policy["qualification_claim_sha384"]="a"*96
        self.candidate.write_bytes(canonical.dumps(self.policy))
        accepted=accept_deployment(self.backend,self.state,self.envelope(),**self.options)
        self.assertEqual(accepted["acceptance"]["provider_policy_sha384"],self.policy_sha)
        self.policy["approved_imports"]={"unknown-origin":"not-qualified"}
        self.candidate.write_bytes(canonical.dumps(self.policy))
        with self.assertRaises(ReleaseError):
            accept_deployment(self.backend,self.state,self.envelope(),**self.options)

    @unittest.skipUnless(os.geteuid()==0,"run deployment acceptance in an isolated root user namespace")
    def test_old_release_and_circular_payload_policy_rejected(self):
        legacy=copy.deepcopy(self.manifest);legacy["format"]="BTXCC-RELEASE-1";legacy.pop("provider_policy_digest_algorithm")
        with self.assertRaises(ReleaseError):accept_deployment(self.backend,self.state,self.envelope(legacy),**self.options)
        circular=self.stage/"candidate-provider.json";circular.write_bytes(canonical.dumps(self.policy));circular.chmod(0o400)
        with self.assertRaises(ReleaseError):
            accept_deployment(self.backend,self.state,self.envelope(),**dict(self.options,candidate_provider_manifest=str(circular)))

    def test_final_descriptor_content_not_only_path_identity(self):
        """Exercise the upgrade race with ownership checks isolated to fixtures."""
        args=self.fixture_acceptance()
        digest=self.backend.file_digest
        replaced=False
        def replace_after_last_path_hash(path):
            nonlocal replaced
            result=digest(path)
            if Path(path).name=="libssl" and not replaced:
                replacement=self.stage/"replacement"
                data=bytearray((self.stage/"application").read_bytes());data[-1]^=1
                replacement.write_bytes(data);replacement.chmod(0o500)
                os.replace(replacement,self.stage/"application");replaced=True
            return result
        self.backend.file_digest=replace_after_last_path_hash
        with patch.object(deployment,"_root_path"),patch.object(deployment,"_root_executable"):
            with self.assertRaisesRegex(ReleaseError,"opened executable differs"):
                prepare_launch(self.backend,**args)
        self.assertTrue(replaced)

    def test_verified_descriptor_retains_original_inode_after_rename(self):
        args=self.fixture_acceptance();expected=(self.stage/"application").read_bytes()
        with patch.object(deployment,"_root_path"),patch.object(deployment,"_root_executable"):
            fd=prepare_launch(self.backend,**args)
        try:
            replacement=self.stage/"replacement";replacement.write_bytes(b"not accepted");replacement.chmod(0o500)
            os.replace(replacement,self.stage/"application")
            self.assertEqual(os.read(fd,len(expected)+1),expected)
        finally:os.close(fd)

    def test_duplicate_objects_and_script_entries_rejected(self):
        changed=copy.deepcopy(self.binding)
        changed["files"][1]["path"]=changed["files"][0]["path"]
        changed["files"][1]["sha384"]=changed["files"][0]["sha384"]
        with patch.object(deployment,"_root_path"):
            with self.assertRaisesRegex(ReleaseError,"distinct canonical"):
                deployment._binding(self.backend,changed,self.stage,self.manifest)
        application=self.stage/"application";application.chmod(0o700);application.write_bytes(b"#!/usr/bin/python3\n"+b"#"*100)
        with patch.object(deployment,"_root_path"):
            with self.assertRaisesRegex(ReleaseError,"native ELF"):
                deployment._binding(self.backend,self.binding,self.stage,self.manifest)


if __name__=="__main__":unittest.main()
