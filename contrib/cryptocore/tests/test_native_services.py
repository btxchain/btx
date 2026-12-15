"""Real native OpenSSL integration; requires a compiled tool explicitly selected.

PUBLIC_TEST is used here and is never counted as an approved deployment test.
"""
import copy
import io
import os
import shutil
import tempfile
import unittest
import time
from pathlib import Path

from btx_cryptocore import canonical
from btx_cryptocore.backend import CryptoError,NativeBackend,content_digest
from btx_cryptocore.evidence import CONTEXT,HistoricalKey,ReceiptLedger,verify_chain
from btx_cryptocore.management import dispatch
from btx_cryptocore.migration import MigrationManager,read_verified_artifact,write_artifact
from btx_cryptocore.provider_policy import ALGORITHM,policy_digest
from btx_cryptocore.release import RELEASE_CONTEXT,ReleaseKey,ReleaseState,sign_release

@unittest.skipUnless(os.environ.get('BTX_CRYPTOCORE_TOOL'),'compiled native tool not selected')
class NativeServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='btxcc-native-',dir=str(Path.home()))
        self.root=Path(self.temp.name)
        self.root.chmod(0o700)
        self.tool=self.root/'btx-cryptocore-tool'
        shutil.copyfile(os.environ['BTX_CRYPTOCORE_TOOL'],self.tool)
        self.tool.chmod(0o700)
        self.keydir=self.root/'keys'
        self.keydir.mkdir(mode=0o700)
        self.master=self.root/'master.key'
        self.master.write_bytes(os.urandom(32))
        self.master.chmod(0o600)
        self.manifest=self.root/'manifest.json'
        self.manifest.write_bytes(canonical.dumps({'version':1,'mode':'PUBLIC_TEST','key_directory':str(self.keydir),'vault_kek_file':str(self.master),'keks':{'storage':str(self.master)}}))
        self.manifest.chmod(0o600)
        self.backend=NativeBackend(str(self.tool),str(self.manifest),require_approved=False)

    def tearDown(self):
        self.temp.cleanup()

    def test_real_mldsa_receipts_and_approval_rejection(self):
        created=self.backend.create_key('receipt','ML-DSA-44',purpose='RECEIPT',allowed_contexts=[CONTEXT])
        public=canonical.unb64(created['public_key_b64'])
        key=HistoricalKey('receipt','ML-DSA-44',public,0,1000)
        ledger=ReceiptLedger(str(self.root/'receipts.db'),self.backend,ledger_id='native-ledger',key_ref='receipt',key_id='receipt',clock=lambda:100)
        ledger.append('op1',{'amount_atoms':'12345'})
        ledger.append('op2',{'outcome':'AUTHORIZED'})
        records=ledger.export()
        verify_chain(self.backend,records,lambda _:key,now_ms=200,ledger_id='native-ledger')
        tampered=copy.deepcopy(records)
        tampered[0]['body']['event']['amount_atoms']='1'
        with self.assertRaises(ValueError):
            verify_chain(self.backend,tampered,lambda _:key,now_ms=200,ledger_id='native-ledger')
        with self.assertRaises(CryptoError):
            NativeBackend(str(self.tool),str(self.manifest)).service_evidence()
        with self.assertRaises(CryptoError):
            self.backend.sign('receipt','ML-DSA-44',b'wrong-key-purpose',RELEASE_CONTEXT)
        self.assertFalse(self.backend.service_evidence()['approved'])
        ledger.close()

    def test_real_aes_wrapping_authenticated_migration_and_corruption(self):
        output=io.BytesIO()
        data=b'native provider protected payload'*1000
        write_artifact(self.backend,output,[data],kek_ref='storage',artifact_id='native-artifact',source_digest='0'*96,source_format='PLAINTEXT_IMPORT',key_origin='DATA_ONLY')
        received=[]
        read_verified_artifact(self.backend,io.BytesIO(output.getvalue()),kek_ref='storage',sink=received.append)
        self.assertEqual(b''.join(received),data)
        altered=bytearray(output.getvalue())
        altered[-1]^=1
        received=[]
        with self.assertRaises(CryptoError):
            read_verified_artifact(self.backend,io.BytesIO(altered),kek_ref='storage',sink=received.append)
        self.assertEqual(received,[])
        source=self.root/'legacy'
        source.write_bytes(b'old encrypted source')
        source.chmod(0o600)
        manager=MigrationManager(str(self.root),self.backend,kek_ref='storage')
        result=manager.migrate('legacy',lambda _:iter([data]),source_format='BTXENC2')
        self.assertEqual(result['state'],'COMMITTED')
        manager.rollback(result['migration_id'])
        self.assertEqual(source.read_bytes(),b'old encrypted source')
        manager.close()

    def test_real_threshold_release_and_persisted_rollback(self):
        keys={}
        for name in ['release-a','release-b']:
            created=self.backend.create_key(name,'ML-DSA-44',purpose='RELEASE',allowed_contexts=[RELEASE_CONTEXT])
            keys[name]=ReleaseKey(name,'ML-DSA-44',canonical.unb64(created['public_key_raw_b64']),0,1000)
        stage=self.root/'stage'
        stage.mkdir(mode=0o700)
        data=b'verified application image'
        (stage/'application').write_bytes(data)
        (stage/'application').chmod(0o700)
        digest,length=content_digest(self.backend,[data])
        manifest={'format':'BTXCC-RELEASE-1','product':'btx-cryptocore','channel':'stable','version_counter':2,'version_label':'2','created_at_ms':100,'expires_at_ms':1000,'minimum_loader_version':1,'provider_manifest_digest':'0'*96,'files':[{'path':'application','length':length,'digest_algorithm':'BTXCC-CONTENT-1','digest':digest,'executable':True}]}
        def envelope(m):
            return {'manifest':m,'signatures':[sign_release(self.backend,m,key_ref=name,key_id=name,algorithm='ML-DSA-44',now_ms=200) for name in keys]}
        state=ReleaseState(str(self.root/'release.db'),self.backend)
        args={'staging_root':str(stage),'trusted_keys':keys,'threshold':2,'now_ms':200,'loader_version':1,'product':'btx-cryptocore','channel':'stable','expected_provider_manifest_digest':'0'*96}
        self.assertTrue(state.accept(envelope(manifest),**args)['accepted'])
        manifest['version_counter']=1
        with self.assertRaises(ValueError):state.accept(envelope(manifest),**args)
        state.close()

    def test_real_management_release_v2_policy_binding(self):
        now = time.time_ns() // 1_000_000
        keys = []
        for name in ['release-a', 'release-b']:
            created = self.backend.create_key(name, 'ML-DSA-44', purpose='RELEASE', allowed_contexts=[RELEASE_CONTEXT])
            keys.append({'key_id': name, 'algorithm': 'ML-DSA-44',
                         'public_key_b64': created['public_key_raw_b64'],
                         'not_before_ms': now - 60_000, 'not_after_ms': now + 600_000, 'revoked': False})
        stage = self.root / 'signed-stage'
        stage.mkdir(mode=0o700)
        data = b'accepted release application fixture'
        (stage / 'application').write_bytes(data)
        (stage / 'application').chmod(0o500)
        digest, length = content_digest(self.backend, [data])
        policy = {'version': 1, 'mode': 'APPROVED', 'deployment_qualified': True,
                  'qualification_claim_file': str(self.root / 'claim.json'),
                  'qualification_claim_sha384': '0' * 96, 'profile_id': 'BTX-ENTERPRISE-1'}
        target = self.root / 'candidate.json'
        target.write_bytes(canonical.dumps(policy)); target.chmod(0o600)
        manifest = {'format': 'BTXCC-RELEASE-2', 'provider_policy_digest_algorithm': ALGORITHM,
                    'product': 'btx-cryptocore', 'channel': 'stable', 'version_counter': 2,
                    'version_label': '1.1.0', 'created_at_ms': now - 60_000, 'expires_at_ms': now + 600_000,
                    'minimum_loader_version': 1, 'provider_manifest_digest': policy_digest(self.backend, policy),
                    'files': [{'path': 'application', 'length': length, 'digest_algorithm': 'BTXCC-CONTENT-1',
                               'digest': digest, 'executable': True}]}
        envelope = {'manifest': manifest, 'signatures': [sign_release(self.backend, manifest,
                    key_ref=key['key_id'], key_id=key['key_id'], algorithm='ML-DSA-44', now_ms=now) for key in keys]}
        parameters = {'envelope': envelope, 'trusted_keys': keys, 'threshold': 2, 'loader_version': 1,
                      'product': 'btx-cryptocore', 'channel': 'stable', 'staging_root': str(stage),
                      'target_provider_manifest': str(target)}
        request = {'version': 1, 'operation': 'release-verify', 'parameters': parameters}
        self.assertTrue(dispatch(self.backend, request)['verified'])
        # Completing the independently issued claim hash cannot create a cycle.
        policy['qualification_claim_sha384'] = 'f' * 96
        target.write_bytes(canonical.dumps(policy))
        self.assertTrue(dispatch(self.backend, request)['verified'])
        policy['profile_id'] = 'unauthorized-policy-change'
        target.write_bytes(canonical.dumps(policy))
        with self.assertRaisesRegex(ValueError, 'provider manifest binding'):
            dispatch(self.backend, request)
        policy['profile_id'] = 'BTX-ENTERPRISE-1'
        target.write_bytes(canonical.dumps(policy))
        parameters['database'] = str(self.root / 'managed-release.sqlite')
        request['operation'] = 'release-accept'
        self.assertFalse(dispatch(self.backend, request)['replayed'])
        self.assertTrue(dispatch(self.backend, request)['replayed'])
        # General management acceptance is not a native deployment claim.
        self.assertFalse(self.backend.service_evidence()['approved'])

    def test_real_management_receipt_dispatch(self):
        created=dispatch(self.backend,{'version':1,'operation':'key-create','parameters':{
            'key_ref':'managed-receipt','algorithm':'ML-DSA-44','purpose':'RECEIPT',
            'allowed_contexts_b64':[canonical.b64(CONTEXT)]}})
        ledger={'database':str(self.root/'managed-receipts.db'),'ledger_id':'managed-ledger',
                'key_ref':'managed-receipt','key_id':'managed-receipt','algorithm':'ML-DSA-44'}
        request={'version':1,'operation':'receipt-append','parameters':{'ledger':ledger,
                 'operation_id':'managed-operation','event':{'outcome':'READY'}}}
        first=dispatch(self.backend,request)
        self.assertEqual(first,dispatch(self.backend,request))
        records=dispatch(self.backend,{'version':1,'operation':'receipt-export',
            'parameters':{'ledger':ledger,'first':1,'last':None}})['receipts']
        now=time.time_ns()//1_000_000
        key=HistoricalKey('managed-receipt','ML-DSA-44',canonical.unb64(created['public_key_raw_b64']),0,now+60000)
        verify_chain(self.backend,records,lambda _:key,now_ms=now,ledger_id='managed-ledger')
        with self.assertRaises(ValueError):
            dispatch(self.backend,{'version':1,'operation':'sendrawtransaction','parameters':{}})

    def test_real_key_import_retirement_and_provenance(self):
        created=self.backend.create_key('source-key','ML-DSA-44',purpose='RECEIPT',allowed_contexts=[CONTEXT])
        encrypted=canonical.loads((self.keydir/'source-key.key').read_bytes())
        private=self.backend.open(self.master.read_bytes(),canonical.unb64(encrypted['nonce_b64']),
                                  canonical.unb64(encrypted['ciphertext_b64']),canonical.unb64(encrypted['tag_b64']),
                                  canonical.dumps(encrypted['metadata']))
        imported=self.backend.import_key('imported-key','ML-DSA-44',private,encoding='DER',purpose='RECEIPT',allowed_contexts=[CONTEXT],origin_ref='historical-key-import-test')
        self.assertEqual(imported['metadata']['generation_mode'],'IMPORTED_UNQUALIFIED')
        signature=self.backend.sign('imported-key','ML-DSA-44',b'proof of imported possession',CONTEXT)
        self.assertTrue(self.backend.verify('ML-DSA-44',canonical.unb64(created['public_key_b64']),b'proof of imported possession',signature,CONTEXT))
        retired=self.backend.destroy_key('imported-key',reason='test rotation complete')
        self.assertTrue(retired['retired'])
        self.assertFalse(retired['backup_erasure_claimed'])
        with self.assertRaises(CryptoError):self.backend.sign('imported-key','ML-DSA-44',b'after retirement',CONTEXT)
        with self.assertRaises(CryptoError):self.backend.create_key('imported-key','ML-DSA-44',purpose='RECEIPT',allowed_contexts=[CONTEXT])
        self.assertTrue(self.backend.destroy_key('imported-key',reason='idempotent retry')['retired'])

if __name__=='__main__':unittest.main()
