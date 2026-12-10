import threading
import unittest

from btx_cryptocore import canonical
from btx_cryptocore.backend import NativeBackend


class BackendEvidenceTests(unittest.TestCase):
    def test_concurrent_signer_evidence_is_thread_local(self):
        class BridgeFixture(NativeBackend):
            def __init__(self):
                self._local=threading.local()
            def _call(self, operation, **arguments):
                # Protocol evidence fixture, not a cryptographic operation.
                key=arguments['key_ref']
                self._evidence={'approved':False,'provider_name':'TEST_ONLY'}
                return {'signature_b64':canonical.b64(b'fixture'), 'signer_evidence':{
                    'kind':'HSM','qualification_id':key,'qualification_sha384':'a'*96,
                    'certificate':'TEST_ONLY','provider_name':'TEST_ONLY','provider_version':'0',
                    'public_key_sha384':'b'*96,'revocation_epoch':1,'approved_service_reference':'TEST_ONLY'}}
        backend=BridgeFixture()
        barrier=threading.Barrier(8)
        results={}
        errors=[]
        def run(number):
            try:
                key='key-'+str(number)
                backend.sign(key,'ML-DSA-44',b'message')
                barrier.wait(timeout=3)
                results[key]=backend.signer_evidence()['qualification_id']
            except BaseException as exc:errors.append(exc)
        workers=[threading.Thread(target=run,args=(i,)) for i in range(8)]
        for worker in workers:worker.start()
        for worker in workers:worker.join()
        self.assertFalse(errors,errors)
        self.assertEqual(results,{f'key-{i}':f'key-{i}' for i in range(8)})


if __name__=='__main__':unittest.main()
