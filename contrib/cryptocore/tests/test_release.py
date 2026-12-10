import copy
import os
import tempfile
import unittest
from pathlib import Path

from btx_cryptocore.backend import content_digest
from btx_cryptocore.release import (ReleaseError,ReleaseKey,ReleaseState,sign_release,verify_release,verify_release_files)
from _evidence_test_backend import FixtureBackend


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.backend=FixtureBackend()
        self.temp=tempfile.TemporaryDirectory()
        os.chmod(self.temp.name,0o700)
        self.stage=Path(self.temp.name)/"stage"
        self.stage.mkdir(mode=0o700)
        (self.stage/"btx-cryptocore-tool").write_bytes(b"test executable content")
        (self.stage/"btx-cryptocore-tool").chmod(0o700)
        digest,length=content_digest(self.backend,[b"test executable content"])
        self.manifest={"format":"BTXCC-RELEASE-1","product":"btx-cryptocore","channel":"stable","version_counter":1,"version_label":"1.0.0","created_at_ms":100,"expires_at_ms":1000,"minimum_loader_version":1,"provider_manifest_digest":"0"*96,"files":[{"path":"btx-cryptocore-tool","length":length,"digest_algorithm":"BTXCC-CONTENT-1","digest":digest,"executable":True}]}
        self.keys={key:ReleaseKey(key,"ML-DSA-44",self.backend.keys[key],0,1000) for key in ["release-a","release-b"]}

    def tearDown(self):
        self.temp.cleanup()

    def envelope(self,manifest=None):
        manifest=self.manifest if manifest is None else manifest
        return {"manifest":manifest,"signatures":[sign_release(self.backend,manifest,key_ref=key,key_id=key,algorithm="ML-DSA-44",now_ms=200) for key in self.keys]}

    def verify(self,envelope):
        return verify_release(self.backend,envelope,trusted_keys=self.keys,threshold=2,now_ms=200,loader_version=1,expected_product="btx-cryptocore",expected_channel="stable",expected_provider_manifest_digest="0"*96)

    def test_threshold_tamper_duplicate_unknown_and_wrong_target(self):
        good=self.envelope()
        self.verify(good)
        bad=copy.deepcopy(good)
        bad["manifest"]["version_counter"]=2
        with self.assertRaises(ReleaseError):self.verify(bad)
        bad=copy.deepcopy(good)
        bad["signatures"][1]=bad["signatures"][0]
        with self.assertRaises(ReleaseError):self.verify(bad)
        bad=copy.deepcopy(good)
        bad["signatures"]=bad["signatures"][:1]
        with self.assertRaises(ReleaseError):self.verify(bad)
        bad=copy.deepcopy(good)
        bad["signatures"][1]["key_id"]="unknown"
        with self.assertRaises(ReleaseError):self.verify(bad)

    def test_quorum_rejects_key_aliases_and_noncanonical_encodings(self):
        key = self.keys["release-a"]
        self.keys["release-b"] = ReleaseKey("release-b", key.algorithm, key.public_key, 0, 1000)
        self.backend.keys["release-b"] = key.public_key
        with self.assertRaisesRegex(ReleaseError, "distinct public keys"):
            self.verify(self.envelope())
        with self.assertRaisesRegex(ReleaseError, "canonical raw"):
            ReleaseKey("wrapped-key", key.algorithm, b"DER-prefix" + key.public_key, 0, 1000)

    def test_signed_release_rejects_wrong_provider_manifest(self):
        changed=copy.deepcopy(self.manifest)
        changed["provider_manifest_digest"]="1"*96
        with self.assertRaisesRegex(ReleaseError,"provider manifest binding"):
            self.verify(self.envelope(changed))

    def test_files_tamper_extra_symlink(self):
        verify_release_files(self.backend,str(self.stage),self.manifest)
        (self.stage/"extra").write_bytes(b"bad")
        with self.assertRaises(ReleaseError):verify_release_files(self.backend,str(self.stage),self.manifest)
        (self.stage/"extra").unlink()
        (self.stage/"btx-cryptocore-tool").write_bytes(b"changed")
        with self.assertRaises(ReleaseError):verify_release_files(self.backend,str(self.stage),self.manifest)

    def test_monotonic_acceptance_and_restart(self):
        path=str(Path(self.temp.name)/"release.sqlite")
        state=ReleaseState(path,self.backend)
        args={"staging_root":str(self.stage),"trusted_keys":self.keys,"threshold":2,"now_ms":200,"loader_version":1,"product":"btx-cryptocore","channel":"stable","expected_provider_manifest_digest":"0"*96}
        self.assertFalse(state.accept(self.envelope(),**args)["replayed"])
        self.assertTrue(state.accept(self.envelope(),**args)["replayed"])
        newer=copy.deepcopy(self.manifest)
        newer["version_counter"]=2
        state.accept(self.envelope(newer),**args)
        state.close()
        state=ReleaseState(path,self.backend)
        with self.assertRaises(ReleaseError):state.accept(self.envelope(),**args)
        equivocal=copy.deepcopy(newer)
        equivocal["version_label"]="different"
        with self.assertRaises(ReleaseError):state.accept(self.envelope(equivocal),**args)
        state.close()

    def test_unsafe_path_and_expiration(self):
        bad=copy.deepcopy(self.manifest)
        bad["files"][0]["path"]="../escape"
        with self.assertRaises(ReleaseError):self.envelope(bad)
        bad=copy.deepcopy(self.manifest)
        bad["expires_at_ms"]=150
        with self.assertRaises(ReleaseError):self.envelope(bad)


if __name__=="__main__":
    unittest.main()
