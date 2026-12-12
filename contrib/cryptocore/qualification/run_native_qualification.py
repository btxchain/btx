#!/usr/bin/env python3
"""Qualification enforcement tests with synthetic records in an isolated CI fixture.
The records authorize TEST EXECUTION ONLY. No result qualifies a deployment.
Run as an isolated test identity whose fixture paths meet root ownership checks.
"""
import argparse
import base64
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True)
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    module, config = args.fixture/'fips.so', args.fixture/'fipsmodule.cnf'
    sha = lambda p, name='sha256': hashlib.new(name, p.read_bytes()).hexdigest()
    cases = []
    with tempfile.TemporaryDirectory(prefix='native-qualification-', dir=args.fixture) as temp:
        root = Path(temp)
        # Observe file locations in explicit PUBLIC_TEST mode, then operate
        # only copied, independently mapped ELF objects in the isolated fixture.
        # Build the supplied binary with CMAKE_BUILD_RPATH='$ORIGIN/../lib'.
        discovery = root/'public-observation.json'
        discovery.write_text('{"version":1,"mode":"PUBLIC_TEST"}')
        result = subprocess.run([binary, 'rpc', '--manifest', str(discovery)],
            input=json.dumps({'version':1,'op':'build_identity','args':{}}),
            capture_output=True, text=True, timeout=45)
        if result.returncode:
            raise RuntimeError('test binary object discovery failed: '+result.stderr[:500])
        files = json.loads(result.stdout)['result']['files']
        (root/'bin').mkdir(mode=0o700); (root/'lib').mkdir(mode=0o700)
        shutil.copyfile(binary, root/'bin/btx-cryptocore-tool')
        (root/'bin/btx-cryptocore-tool').chmod(0o500)
        for role in ['libcrypto', 'libssl']:
            observed = next(row for row in files if row['role']==role)
            shutil.copyfile(observed['path'], root/'lib'/(role+'.so.3'))
            (root/'lib'/(role+'.so.3')).chmod(0o400)
        binary = str(root/'bin/btx-cryptocore-tool')
        keys = root/'keys'
        keys.mkdir(mode=0o700)
        master = root/'master'
        master.write_bytes(os.urandom(32))  # Synthetic fixture, never a production key.
        master.chmod(0o600)
        manifest = {'version': 1, 'mode': 'APPROVED', 'provider_version': '3.5.9',
                    'module_file': str(module), 'module_sha256': sha(module),
                    'integrity_config_file': str(config), 'config_sha256': sha(config),
                    'operating_environment': '|'.join((platform.system(), platform.release(), platform.machine())),
                    'qualification_id': 'SYNTHETIC_TEST_RECORD_NOT_DEPLOYMENT_QUALIFICATION',
                    'deployment_qualified': False, 'key_directory': str(keys),
                    'vault_kek_file': str(master), 'keks': {'storage': str(master)}}
        mf, qf, af = root/'manifest.json', root/'qualification.json', root/'accepted-test-release.json'
        def save_manifest():
            mf.write_text(json.dumps(manifest, separators=(',', ':')))
        def request(case, op, arguments, ok=True):
            save_manifest()
            result = subprocess.run([binary, 'rpc', '--manifest', str(mf)],
                                    input=json.dumps({'version': 1, 'op': op, 'args': arguments}),
                                    capture_output=True, text=True, timeout=45)
            good = (result.returncode == 0) == ok
            cases.append({'case': case, 'pass': good})
            if not good:
                raise RuntimeError(case + ': ' + result.stderr[:1000])
            return json.loads(result.stdout) if ok else None
        create = {'key_ref': 'treasury', 'algorithm': 'ML-DSA-44', 'purpose': 'TREASURY_BCP1', 'allowed_contexts_b64': ['']}
        status = request('unqualified-status-readable', 'status', {})
        assert status['evidence']['deployment_qualified'] is False
        build_binding = request('unqualified-build-identity-observable', 'build_identity', {})['result']
        assert [row['path'] for row in build_binding['files']] == [binary, str(root/'lib/libcrypto.so.3'), str(root/'lib/libssl.so.3')], \
            "fixture binary must be built with CMAKE_BUILD_RPATH='$ORIGIN/../lib'"
        request('unqualified-mutation-rejected', 'key_create', create, False)
        assert not (keys/'treasury.key').exists()
        now = int(time.time())
        manifest.update(deployment_qualified=True, qualification_claim_file=str(qf), qualification_claim_sha384='0'*96)
        def policy_hash():
            projected={key:value for key,value in manifest.items() if key!='qualification_claim_sha384'}
            return hashlib.sha384(b'BTXCC-PROVIDER-POLICY-1\x00'+json.dumps(projected,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        release_digest = hashlib.sha384(json.dumps({'synthetic_test_only': True, 'build_binding': build_binding},
                                                   sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        accepted = {'format': 'BTXCC-ACCEPTED-RELEASE-2', 'product': 'btx-cryptocore', 'channel': 'TEST-ONLY',
                    'version_counter': 1, 'manifest_sha384': release_digest, 'accepted_at_ms': (now-30)*1000,
                    'expires_at_ms': (now+600)*1000, 'approved_verifier': True, 'build_bindings': [build_binding],
                    'provider_policy_digest_algorithm':'BTXCC-PROVIDER-POLICY-1', 'provider_policy_sha384':policy_hash()}
        af.write_text(json.dumps(accepted, separators=(',', ':')))
        claim = {'version': 2, 'qualification_id': manifest['qualification_id'], 'product': 'btx-cryptocore',
                 'profile_id': 'BTX-APPROVED-1', 'certificate': '5586', 'provider_version': '3.5.9',
                 'module_sha256': manifest['module_sha256'], 'config_sha256': manifest['config_sha256'],
                 'operating_environment': manifest['operating_environment'], 'not_before_utc': now-60,
                 'expires_utc': now+600, 'status': 'QUALIFIED', 'scope': 'provider-services',
                 'build_binding': build_binding, 'release_manifest_sha384': release_digest, 'release_counter': 1,
                 'release_acceptance_file': str(af), 'release_acceptance_sha384': sha(af, 'sha384'),
                 'services': [{'operation': operation, 'approved_service_reference': 'SYNTHETIC-TEST-ONLY',
                               'key_provenance_policy': 'GENERATED_OR_EXPLICITLY_QUALIFIED'}
                              for operation in ['key_create', 'sign', 'verify', 'key_destroy']]}
        def save_claim():
            qf.write_text(json.dumps(claim, separators=(',', ':')))
            manifest.update(deployment_qualified=True, qualification_claim_file=str(qf), qualification_claim_sha384=sha(qf, 'sha384'))
        save_claim()
        created = request('synthetic-qualified-create', 'key_create', create)
        payload = base64.b64encode(bytes(range(32))).decode()
        sign = {'key_ref': 'treasury', 'algorithm': 'ML-DSA-44', 'message_b64': payload, 'context_b64': ''}
        signed = request('synthetic-qualified-sign', 'sign', sign)
        verify = {'algorithm': 'ML-DSA-44', 'public_key_b64': created['result']['public_key_raw_b64'],
                  'message_b64': payload, 'context_b64': '', 'signature_b64': signed['result']['signature_b64']}
        assert request('synthetic-qualified-independent-verify', 'verify', verify)['result']['valid']
        for name, field, value in [('revoked', 'status', 'REVOKED'), ('expired', 'expires_utc', now-1),
                                   ('wrong-environment', 'operating_environment', 'wrong'),
                                   ('wrong-module', 'module_sha256', '0'*64)]:
            old = claim[field]; claim[field] = value; save_claim()
            request(name+'-sign-rejected', 'sign', sign, False)
            new = dict(create, key_ref=name)
            request(name+'-mutation-rejected-before-file', 'key_create', new, False)
            assert not (keys/(name+'.key')).exists()
            claim[field] = old
        save_claim()
        manifest['qualification_claim_sha384'] = '0'*96
        request('qualification-hash-tamper', 'sign', sign, False)
        save_claim()
        manifest['external_signers'] = {'treasury': {}}
        accepted['provider_policy_sha384']=policy_hash();af.write_text(json.dumps(accepted,separators=(',',':')))
        claim['release_acceptance_sha384']=sha(af,'sha384');save_claim()
        request('external-reference-never-falls-back-to-software', 'sign', sign, False)
        del manifest['external_signers']
        accepted['provider_policy_sha384']=policy_hash();af.write_text(json.dumps(accepted,separators=(',',':')))
        claim['release_acceptance_sha384']=sha(af,'sha384');save_claim()
        retired = request('qualified-retirement', 'key_destroy', {'key_ref': 'treasury', 'reason': 'synthetic test complete'})
        assert retired['result']['retired'] and not retired['result']['backup_erasure_claimed']
        request('retired-reference-unusable', 'sign', sign, False)
        request('retired-reference-not-recreated', 'key_create', create, False)
    print(json.dumps({'deployment_qualification': False, 'synthetic_qualification_records': True,
                      'cases': cases}, indent=2))

if __name__ == '__main__':
    main()
