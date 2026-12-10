#!/usr/bin/env python3
"""Reproducible source-reference inventory; text matches are discovery, not assurance.
Includes every matching line in configured source/build roots, records each scanned
file hash, and does not inspect private wallet data or execute source files.
"""
import argparse
import csv
import hashlib
import json
import re
from pathlib import Path

RULES = {
 'ML-KEM':r'(?i)ml[_-]?kem|kyber',
 'ML-DSA':r'(?i)ml[_-]?dsa|dilithium',
 'SLH-DSA/historical':r'(?i)slh[_-]?dsa|sphincs|spx_',
 'classical-EC':r'(?i)secp256k1|ellswift|x25519|ed25519|ecdsa|ecdh',
 'AES':r'(?i)aes[_-]?(128|192|256)?|AESGCM',
 'ChaCha/Poly1305':r'(?i)chacha|poly1305',
 'hash/KDF/MAC':r'(?i)\bsha[_-]?(256|384|512)\b|shake(128|256)|hkdf|pbkdf2|scrypt|\bhmac\b',
 'entropy':r'(?i)RAND_priv_bytes|RAND_bytes|randombytes|GetStrongRandBytes|\bDRBG\b',
 'provider/TLS':r'OSSL_PROVIDER|OSSL_LIB_CTX|SSL_CTX_new|fips=yes|FIPS_APPROVED_INDICATOR',
 'specialized-proof':r'(?i)lattice|rangeproof|range_proof|ring_signature|ringct',
}
EXTENSIONS={'.c','.cc','.cpp','.h','.hpp','.py','.cmake','.mk','.rs'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--repo',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--csv',type=Path);a=p.parse_args()
    repo=a.repo.resolve();rules={k:re.compile(v) for k,v in RULES.items()};files=[];matches=[]
    for root in ['src','contrib','cmake','depends']:
        for path in sorted((repo/root).rglob('*')):
            if not path.is_file() or path.is_symlink() or (path.suffix not in EXTENSIONS and path.name!='CMakeLists.txt'):continue
            data=path.read_bytes();name=path.relative_to(repo).as_posix();files.append({'path':name,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
            for number,line in enumerate(data.decode('utf-8',errors='replace').splitlines(),1):
                found=[name for name,pattern in rules.items() if pattern.search(line)]
                if found:matches.append({'path':name,'line':number,'families':found,'source':line.strip()[:320]})
    result={'format':'BTXCC-INVENTORY-1','roots':['src','contrib','cmake','depends'],'classification':'SOURCE_TEXT_REFERENCES_NOT_RUNTIME_ASSURANCE','rules':RULES,'scanned_files':files,'references':matches}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n')
    if a.csv:
        with a.csv.open('w',newline='') as stream:
            out=csv.writer(stream);out.writerow(['path','line','families','source'])
            for row in matches:out.writerow([row['path'],row['line'],';'.join(row['families']),row['source']])
    print(json.dumps({'scanned_files':len(files),'reference_lines':len(matches)}))
if __name__=='__main__':main()
