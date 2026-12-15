import ctypes
import hashlib
import hmac
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from btx_cryptocore import canonical
from btx_cryptocore.migration import (BtxEnc2Decoder, CHUNK, MigrationError, MigrationManager,
    WalletAuthenticatedDecoder, read_verified_artifact, verify_artifact, write_artifact)
from _evidence_test_backend import FixtureBackend


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.backend = FixtureBackend()
        self.temp = tempfile.TemporaryDirectory()
        os.chmod(self.temp.name, 0o700)

    def tearDown(self):
        self.temp.cleanup()

    def artifact(self, data):
        output = io.BytesIO()
        info = write_artifact(self.backend, output, (data[i:i+CHUNK] for i in range(0,len(data),CHUNK)),
                              kek_ref="storage", artifact_id="artifact1", source_digest="0"*96,
                              source_format="PLAINTEXT_IMPORT", key_origin="DATA_ONLY")
        return output.getvalue(), info

    def test_roundtrip_empty_and_multichunk(self):
        for data in [b"", b"hello", b"x" * (CHUNK + 107)]:
            encoded, expected = self.artifact(data)
            self.assertEqual(verify_artifact(self.backend, io.BytesIO(encoded), kek_ref="storage"), expected)
            chunks = []
            read_verified_artifact(self.backend, io.BytesIO(encoded), kek_ref="storage", sink=chunks.append)
            self.assertEqual(b"".join(chunks), data)

    def test_truncation_tamper_and_trailing_data_release_no_plaintext(self):
        encoded, _ = self.artifact(b"sensitive" * 100)
        cases = [encoded[:-1], encoded[:100], encoded + b"x", encoded[:-10] + bytes([encoded[-10]^1]) + encoded[-9:]]
        for bad in cases:
            released = []
            with self.subTest(length=len(bad)), self.assertRaises(Exception):
                read_verified_artifact(self.backend, io.BytesIO(bad), kek_ref="storage", sink=released.append)
            self.assertEqual(released, [])

    def test_mutable_input_is_snapshotted_before_plaintext_release(self):
        encoded, _ = self.artifact(b"authenticated original")
        substituted, _ = self.artifact(b"different authenticated object")
        class ChangingStream(io.BytesIO):
            def seek(self, *args):
                # A caller-controlled stream must not become a second source
                # of bytes after the first authentication pass.
                self.__init__(substituted)
                return super().seek(*args)
        output=[]
        read_verified_artifact(self.backend, ChangingStream(encoded), kek_ref="storage", sink=output.append)
        self.assertEqual(b"".join(output), b"authenticated original")

    def test_kwp_label_and_authenticated_legacy_reader(self):
        _, current=self.artifact(b"new bytes")
        self.assertEqual((current["header"]["version"],current["header"]["wrap"]),(2,"AES-256-KWP"))
        original_dumps=canonical.dumps
        def historical(value, **kwargs):
            if isinstance(value,dict) and "wrapped_key_b64" in value:
                value=dict(value,version=1,wrap="AES-256-KW")
            return original_dumps(value,**kwargs)
        with patch("btx_cryptocore.migration.canonical.dumps",side_effect=historical):
            encoded,_=self.artifact(b"historical KWP bytes")
        output=[]
        result=read_verified_artifact(self.backend,io.BytesIO(encoded),kek_ref="storage",sink=output.append)
        self.assertEqual(result["header"]["version"],1)
        self.assertEqual(b"".join(output),b"historical KWP bytes")

    def test_wrong_kek_and_repeated_iv(self):
        encoded, _ = self.artifact(b"payload")
        self.backend.keks["storage"] = b"z" * 32
        with self.assertRaises(Exception):
            verify_artifact(self.backend, io.BytesIO(encoded), kek_ref="storage")
        original = self.backend.seal
        self.backend.seal = lambda key, plain, aad: (b"n"*12, *original(key,plain,aad)[1:])
        with self.assertRaises(MigrationError):
            self.artifact(b"x" * (CHUNK + 1))

    def write_source(self, name="source"):
        path = Path(self.temp.name) / name
        path.write_bytes(b"historical encrypted bytes")
        path.chmod(0o600)
        return path

    def test_crash_recovery_every_commit_boundary(self):
        for stage in ["WRITING","STAGED","SOURCE_RENAMED","BACKED_UP","DESTINATION_RENAMED","COMMITTED"]:
            with self.subTest(stage=stage), tempfile.TemporaryDirectory(dir=self.temp.name) as root:
                os.chmod(root,0o700)
                source = Path(root)/"source"
                source.write_bytes(b"old-encrypted")
                source.chmod(0o600)
                def fail(actual):
                    if actual == stage:
                        raise RuntimeError("simulated process stop")
                manager = MigrationManager(root,self.backend,kek_ref="storage",checkpoint=fail)
                with self.assertRaises(RuntimeError):
                    manager.migrate("source",lambda stream:[b"plaintext"],source_format="BTXENC2")
                migration_id = manager.db.execute("SELECT id FROM migrations").fetchone()[0]
                manager.close()
                manager = MigrationManager(root,self.backend,kek_ref="storage")
                result = manager.recover(migration_id)
                if stage == "WRITING":
                    self.assertEqual(result["state"],"ABORTED")
                    self.assertEqual(source.read_bytes(),b"old-encrypted")
                else:
                    self.assertEqual(result["state"],"COMMITTED")
                    self.assertTrue(result["backup_retained"])
                    result = manager.rollback(migration_id)
                    self.assertEqual(result["state"],"ROLLED_BACK")
                    self.assertEqual(source.read_bytes(),b"old-encrypted")
                manager.close()

    def test_links_and_traversal_rejected(self):
        source = self.write_source()
        manager = MigrationManager(self.temp.name,self.backend,kek_ref="storage")
        for name in ["../source","/source","a/b"]:
            with self.assertRaises(MigrationError):
                manager.migrate(name,lambda stream:[b"data"],source_format="BTXENC2")
        os.link(source,Path(self.temp.name)/"hardlink")
        with self.assertRaises(MigrationError):
            manager.migrate("source",lambda stream:[b"data"],source_format="BTXENC2")
        (Path(self.temp.name)/"hardlink").unlink()
        (Path(self.temp.name)/"symlink").symlink_to(source)
        with self.assertRaises(OSError):
            manager.migrate("symlink",lambda stream:[b"data"],source_format="BTXENC2")
        manager.close()

    def test_backup_retirement_requires_recovery_evidence(self):
        self.write_source()
        manager=MigrationManager(self.temp.name,self.backend,kek_ref="storage")
        result=manager.migrate("source",lambda stream:[b"data"],source_format="BTXENC2")
        with self.assertRaises(MigrationError):
            manager.retire_backup(result["migration_id"],independently_verified_recovery=False)
        self.assertEqual(manager.retire_backup(result["migration_id"],independently_verified_recovery=True)["state"],"RETIRED")
        manager.close()

    def test_source_change_prevents_replacement(self):
        source = self.write_source()
        original=source.read_bytes()
        def decoder(stream):
            source.write_bytes(b"unrelated new data")
            yield b"data"
        manager=MigrationManager(self.temp.name,self.backend,kek_ref="storage")
        with self.assertRaises(MigrationError):
            manager.migrate("source",decoder,source_format="BTXENC2")
        self.assertEqual(source.read_bytes(),b"unrelated new data")
        manager.close()

    def test_rollback_survives_each_rename_boundary(self):
        for stage in ["ROLLING_BACK","ROLLBACK_NEW_RENAMED","ROLLBACK_SOURCE_RESTORED"]:
            with self.subTest(stage=stage), tempfile.TemporaryDirectory(dir=self.temp.name) as root:
                os.chmod(root,0o700)
                source=Path(root)/"source"
                source.write_bytes(b"old encrypted bytes")
                source.chmod(0o600)
                manager=MigrationManager(root,self.backend,kek_ref="storage")
                result=manager.migrate("source",lambda _:[b"payload"],source_format="BTXENC2")
                def stop(actual):
                    if actual==stage:raise RuntimeError("simulated rollback process stop")
                manager.checkpoint=stop
                with self.assertRaises(RuntimeError):manager.rollback(result["migration_id"])
                manager.close()
                manager=MigrationManager(root,self.backend,kek_ref="storage")
                self.assertEqual(manager.recover(result["migration_id"])["state"],"ROLLED_BACK")
                self.assertEqual(source.read_bytes(),b"old encrypted bytes")
                manager.close()


class LegacyDecoderTests(unittest.TestCase):
    def test_exact_btxenc2_xchacha_conversion(self):
        candidates=list(Path("/usr/lib/x86_64-linux-gnu").glob("libsodium.so.23*"))
        if not candidates:
            self.skipTest("libsodium test dependency absent")
        path=str(candidates[0].resolve())
        key=b"k"*32
        plain=b"historical ModelNet artifact"
        nonce=b"n"*24
        prk=hmac.new(b"",key,hashlib.sha384).digest()
        cipher_key=hmac.new(prk,b"BTX/ReleaseCipher/v1\x01",hashlib.sha384).digest()[:32]
        lib=ctypes.CDLL(path)
        encrypt=lib.crypto_aead_xchacha20poly1305_ietf_encrypt
        encrypt.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulonglong),ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_ulonglong,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
        encrypt.restype=ctypes.c_int
        out=ctypes.create_string_buffer(len(plain)+16)
        length=ctypes.c_ulonglong()
        self.assertEqual(encrypt(out,ctypes.byref(length),plain,len(plain),None,0,None,nonce,cipher_key),0)
        encoded=b"BTXENC2\x00"+nonce+out.raw
        decoder=BtxEnc2Decoder(key,sodium_library=path)
        self.assertEqual(b"".join(decoder(io.BytesIO(encoded))),plain)
        with self.assertRaises(MigrationError):
            b"".join(decoder(io.BytesIO(encoded[:-1]+bytes([encoded[-1]^1]))))

    def test_exact_authenticated_wallet_secret(self):
        master=b"m"*32
        iv=bytes(range(32))
        purpose="pq-private-key"
        plain=b"native secret bytes"
        padder=padding.PKCS7(128).padder()
        padded=padder.update(plain)+padder.finalize()
        encryptor=Cipher(algorithms.AES(master),modes.CBC(iv[:16])).encryptor()
        raw=encryptor.update(padded)+encryptor.finalize()
        prk=hmac.new(b"BTX-Wallet-Secret-MAC-V1",master,hashlib.sha256).digest()
        mac=hmac.new(prk,b"wallet-secret-mac:"+purpose.encode()+b"\x01",hashlib.sha256).digest()
        tag=hmac.new(mac,b"BTXAUTH1"+purpose.encode()+iv+raw,hashlib.sha256).digest()
        record={"format":"BTXAUTH1-EXPORT","purpose":purpose,"iv_b64":canonical.b64(iv),"ciphertext_b64":canonical.b64(b"BTXAUTH1"+tag+raw)}
        decoder=WalletAuthenticatedDecoder(master)
        self.assertEqual(b"".join(decoder(io.BytesIO(canonical.dumps(record)))),plain)
        record["purpose"]="different-purpose"
        with self.assertRaises(MigrationError):
            b"".join(decoder(io.BytesIO(canonical.dumps(record))))


if __name__ == "__main__":
    unittest.main()
