#!/usr/bin/env python3
"""Measure the actual configured backend; never substitute a mock provider."""
from __future__ import annotations
import argparse
import math
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from btx_cryptocore import canonical
from btx_cryptocore.backend import NativeBackend

CONTEXT=b'BTX/CryptoCore/Benchmark/v1'

def measure(operation, rounds, payload_bytes):
    durations=[]
    start=time.perf_counter_ns()
    for _ in range(rounds):
        before=time.perf_counter_ns()
        operation()
        durations.append(time.perf_counter_ns()-before)
    total=time.perf_counter_ns()-start
    ordered=sorted(durations)
    return {'rounds':rounds,'payload_bytes':payload_bytes,'total_ns':total,
            'minimum_ns':ordered[0],'median_ns':ordered[len(ordered)//2],
            'p95_ns':ordered[min(len(ordered)-1,math.ceil(len(ordered)*0.95)-1)],
            'maximum_ns':ordered[-1],
            'operations_per_second_milli':rounds*10**12//max(total,1),
            'bytes_per_second':rounds*payload_bytes*10**9//max(total,1)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--executable',required=True)
    parser.add_argument('--manifest',required=True)
    parser.add_argument('--key-ref',required=True)
    parser.add_argument('--public-key-der',required=True)
    parser.add_argument('--algorithm',choices=['ML-DSA-44','ML-DSA-87','SLH-DSA-SHAKE-128s'],default='ML-DSA-44')
    parser.add_argument('--rounds',type=int,default=30)
    parser.add_argument('--unqualified-test',action='store_true')
    args=parser.parse_args()
    if not 1<=args.rounds<=10000:parser.error('rounds must be 1..10000')
    backend=NativeBackend(args.executable,args.manifest,require_approved=not args.unqualified_test)
    public_key=Path(args.public_key_der).read_bytes()
    if not 1<=len(public_key)<=65536:parser.error('public key size')
    evidence=backend.service_evidence()
    message=b'benchmark only: no financial authority'
    signature=backend.sign(args.key_ref,args.algorithm,message,CONTEXT)
    if not backend.verify(args.algorithm,public_key,message,signature,CONTEXT):
        raise RuntimeError('configured key did not verify')
    key=backend.random(32)
    payload=b'x'*(1<<20)
    nonce,ciphertext,tag=backend.seal(key,payload,b'benchmark only')
    operations={
        'sign':lambda:backend.sign(args.key_ref,args.algorithm,message,CONTEXT),
        'verify':lambda:backend.verify(args.algorithm,public_key,message,signature,CONTEXT),
        'seal_1mib':lambda:backend.seal(key,payload,b'benchmark only'),
        'open_1mib':lambda:backend.open(key,nonce,ciphertext,tag,b'benchmark only'),
        'sha384_1mib':lambda:backend.digest(payload),
    }
    result={'format':'BTXCC-BENCHMARK-1','timestamp_ms':time.time_ns()//1000000,
            'algorithm':args.algorithm,'backend':'native-subprocess','provider_evidence':evidence,
            'includes_process_startup':True,'includes_provider_self_tests':True,
            'results':{name:measure(op,args.rounds,len(payload) if '1mib' in name else len(message)) for name,op in operations.items()}}
    sys.stdout.buffer.write(canonical.dumps(result)+b'\n')
    return 0

if __name__=='__main__':
    raise SystemExit(main())
