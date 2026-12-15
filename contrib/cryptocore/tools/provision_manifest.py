#!/usr/bin/env python3
"""Create a pinned configuration from exact installed files; never assert qualification.
Run offline as the deployment administrator. A claim supplied here must already
have been independently reviewed; this tool does not create that claim.
"""
import argparse
import hashlib
import json
import os
import platform
import stat
import time
from pathlib import Path


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ['module','integrity-config','key-directory','vault-kek-file','output']:
        p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--qualification-record',type=Path)
    p.add_argument('--qualification-id',default='QUALIFICATION_REQUIRED')
    p.add_argument('--storage-kek-file',required=True,type=Path)
    a=p.parse_args()
    for item in [a.module,a.integrity_config,a.key_directory,a.vault_kek_file,a.output,a.storage_kek_file]:
        if not item.is_absolute() or '..' in item.parts or item.is_symlink():p.error('canonical absolute nonsymlink paths required')
    def trusted(path):
        if not path.is_absolute() or '..' in path.parts:p.error('canonical absolute administrator path required')
        for item in [path,*path.parents]:
            info=item.lstat()
            if stat.S_ISLNK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
                p.error('module, integrity configuration and qualification paths must be administrator owned')
    for item in [a.module,a.integrity_config,a.output.parent]:trusted(item)
    def digest(path,algorithm):
        result=hashlib.new(algorithm)
        with path.open('rb') as stream:
            for block in iter(lambda:stream.read(1<<20),b''):result.update(block)
        return result.hexdigest()
    m={'version':1,'mode':'APPROVED','provider_version':'3.5.9','module_file':str(a.module),
       'module_sha256':digest(a.module,'sha256'),'integrity_config_file':str(a.integrity_config),
       'config_sha256':digest(a.integrity_config,'sha256'),
       'operating_environment':'|'.join((platform.system(),platform.release(),platform.machine())),
       'qualification_id':a.qualification_id,'deployment_qualified':False,
       'key_directory':str(a.key_directory),'vault_kek_file':str(a.vault_kek_file),
       'keks':{'storage':str(a.storage_kek_file)}}
    if a.qualification_record:
        trusted(a.qualification_record)
        q=json.loads(a.qualification_record.read_text())
        expected={'version':2,'qualification_id':a.qualification_id,'module_sha256':m['module_sha256'],
                  'config_sha256':m['config_sha256'],'operating_environment':m['operating_environment'],
                  'provider_version':'3.5.9','certificate':'5586','profile_id':'BTX-APPROVED-1',
                  'product':'btx-cryptocore','status':'QUALIFIED','scope':'provider-services'}
        if any(q.get(k)!=v for k,v in expected.items()):p.error('qualification record does not match this installation')
        required=set(expected)|{'not_before_utc','expires_utc','build_binding','release_manifest_sha384','release_counter','release_acceptance_file','release_acceptance_sha384','services'}
        if set(q)!=required:p.error('version-2 build and per-service qualification record required')
        now=int(time.time())
        if (type(q['not_before_utc']) is not int or type(q['expires_utc']) is not int
                or not q['not_before_utc']<=now<q['expires_utc']
                or q['expires_utc']-q['not_before_utc']>366*86400):p.error('qualification validity period')
        accepted_path=Path(q['release_acceptance_file']);trusted(accepted_path)
        if digest(accepted_path,'sha384')!=q['release_acceptance_sha384']:p.error('release acceptance integrity')
        accepted=json.loads(accepted_path.read_text())
        if (accepted.get('format')!='BTXCC-ACCEPTED-RELEASE-2' or accepted.get('approved_verifier') is not True
                or accepted.get('product')!='btx-cryptocore'
                or type(accepted.get('accepted_at_ms')) is not int or type(accepted.get('expires_at_ms')) is not int
                or not accepted['accepted_at_ms']<=now*1000<accepted['expires_at_ms']
                or accepted.get('manifest_sha384')!=q['release_manifest_sha384']
                or accepted.get('version_counter')!=q['release_counter'] or type(q['release_counter']) is not int
                or q['release_counter']<1 or q['build_binding'] not in accepted.get('build_bindings',[])):
            p.error('qualified build is not in an authenticated accepted release')
        files=q['build_binding'].get('files',[])
        if [row.get('role') for row in files]!=['application','libcrypto','libssl']:p.error('exact application/library binding required')
        identities=set()
        for row in files:
            obj=Path(row['path']);trusted(obj)
            info=obj.stat();identity=(info.st_dev,info.st_ino)
            if identity in identities or info.st_nlink!=1:p.error('distinct application and library files required')
            identities.add(identity)
            with obj.open('rb') as stream:header=stream.read(64)
            if len(header)!=64 or header[:4]!=b'\x7fELF' or header[5] not in (1,2):p.error('qualified Linux ELF layout required')
            kind=int.from_bytes(header[16:18],'little' if header[5]==1 else 'big')
            if kind not in ((2,3) if row['role']=='application' else (3,)):p.error('qualified ELF object type')
            if digest(obj,'sha384')!=row['sha384']:p.error('qualified executable or library differs from installed bytes')
        if not q['services'] or any(set(row)!={'operation','approved_service_reference','key_provenance_policy'} or
              row['key_provenance_policy']!='GENERATED_OR_EXPLICITLY_QUALIFIED' or
              type(row['operation']) is not str or not row['operation'] or
              type(row['approved_service_reference']) is not str or not row['approved_service_reference'] for row in q['services']):
            p.error('per-service qualification and provenance required')
        if len({row['operation'] for row in q['services']})!=len(q['services']):p.error('duplicate service qualification')
        m.update(deployment_qualified=True,qualification_claim_file=str(a.qualification_record),qualification_claim_sha384=digest(a.qualification_record,'sha384'))
        projected={key:value for key,value in m.items() if key!='qualification_claim_sha384'}
        policy_hash=hashlib.sha384(b'BTXCC-PROVIDER-POLICY-1\x00'+json.dumps(projected,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        if (accepted.get('provider_policy_digest_algorithm')!='BTXCC-PROVIDER-POLICY-1'
                or accepted.get('provider_policy_sha384')!=policy_hash):p.error('installed provider policy differs from the accepted release')
    data=(json.dumps(m,indent=2)+'\n').encode()
    fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
    parent=os.open(a.output.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(parent)
    finally:os.close(parent)
    print(json.dumps({'written':str(a.output),'qualification_record_attached':m['deployment_qualified'],
                      'runtime_validation_still_required':True}))
if __name__=='__main__':main()
