"""An HTLC claim that is standard and relayable but padded with many outputs has a
verbose JSON form above the 4 MiB RPC cap. On the native plane the embedded bridge
reports that as NATIVE_RPC (it throws before returning), on an external plane as
RPC_RESPONSE_LIMIT. _spending must still recover the spend, and the preimage, by
reading the bounded raw hex and parsing inputs and witnesses locally; it must not
return a silent 'not found' and must not advance the cursor on a genuine failure.
Run with unittest or pytest; no daemon required.
"""
import hashlib
import unittest
from types import SimpleNamespace
from swapnet.bitcoin import Transaction,TxInput,TxOutput
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError

REF={'txid':'ab'*32,'vout':1}
BLOCK='ef'*32
PREIMAGE=bytes(range(32))
HASHLOCK=hashlib.sha256(PREIMAGE).hexdigest()

def _claim_hex(ref):
    tx=Transaction([TxInput(ref['txid'],ref['vout'])],[TxOutput(1000,bytes.fromhex('0014'+'11'*20))],0)
    tx.inputs[0].witness=[b'\x30'*72,PREIMAGE,b'\x01',b'\x51'*35]  # [sig, preimage, selector, leaf]
    return tx.encode().hex()

SPEND_HEX=_claim_hex(REF)
SPEND='cd'*32

def _driver():
    d=UTXODriver.__new__(UTXODriver)
    d.asset=SimpleNamespace(id='btx:'+'11'*32)
    saved={}
    d.journal=SimpleNamespace(setting=lambda k,default=None:saved.get(k,{} if default is None else default),
                              set_setting=lambda k,v:saved.__setitem__(k,v))
    d.wallet=d.watch=None
    return d,saved

def _found_preimage(tx):
    for i in (tx.get('vin') or []):
        if (i.get('txid'),i.get('vout'))==(REF['txid'],REF['vout']):
            for w in (i.get('txinwitness') or []):
                if isinstance(w,str) and len(w)==64 and hashlib.sha256(bytes.fromhex(w)).hexdigest()==HASHLOCK:
                    return True
    return False

def _is_verbose(args):
    return len(args)>=2 and args[1] in (True,2)

class OversizedNativeClaimTests(unittest.TestCase):
    def test_gettxspendingprevout_oversized_verbose_reads_hex(self):
        d,_=_driver()
        def rpc(method,*a):
            if method=='gettxspendingprevout':return [{'spendingtxid':SPEND}]
            if method=='getrawtransaction':
                if _is_verbose(a):raise SwapError('NATIVE_RPC','Native operation rejected')
                return SPEND_HEX
            if method=='getmempoolentry':return None
            if method=='getblockcount':return 120
            if method=='getblockhash':return 'aa'*32
            if method=='getblockheader':return {'confirmations':2}
            if method=='getblock':
                if a[1]==2:return {'tx':[{'txid':'99'*32,'vin':[{'txid':'77'*32,'vout':0}]}]}
                if a[1]==1:return {'tx':['99'*32]}
            self.fail(f'{method} {a}')
        d.rpc=rpc
        self.assertTrue(_found_preimage(d._spending(REF,None,100)))

    def test_block_walk_oversized_native_reads_hex(self):
        d,_=_driver()
        txids=[f'{i:064x}' for i in range(70)];txids[66]=SPEND
        def rpc(method,*a):
            if method=='gettxspendingprevout':return []
            if method=='getblockcount':return 120
            if method=='getblockhash':return BLOCK if a[0]==100 else 'aa'*32
            if method=='getblockheader':return {'confirmations':21}
            if method=='getblock':
                if a[1]==2:raise SwapError('NATIVE_RPC','Native operation rejected')
                if a[1]==1:return {'tx':txids}
            if method=='getrawtransaction':
                if _is_verbose(a):raise SwapError('NATIVE_RPC','Native operation rejected')
                return SPEND_HEX if a[0]==SPEND else _claim_hex({'txid':'77'*32,'vout':9})
            self.fail(f'{method} {a}')
        d.rpc=rpc
        self.assertIsNone(d._spending(REF,None,100))          # tick 1 scans txids[0:64]
        self.assertTrue(_found_preimage(d._spending(REF,None,100)))  # tick 2 finds it at 66

    def test_silent_mempool_oversized_is_not_missed(self):
        d,_=_driver()
        def rpc(method,*a):
            if method=='gettxspendingprevout':return [{'spendingtxid':SPEND}]
            if method=='getrawtransaction':
                if _is_verbose(a):raise SwapError('NATIVE_RPC','Native operation rejected')
                return SPEND_HEX
            if method=='getmempoolentry':return {'height':119}
            if method=='getblockcount':return 120
            if method=='getblockhash':return 'aa'*32
            if method=='getblockheader':return {'confirmations':0}
            if method=='getblock':
                if a[1]==2:return {'tx':[{'txid':'99'*32,'vin':[{'txid':'77'*32,'vout':0}]}]}
                if a[1]==1:return {'tx':['99'*32]}
            self.fail(f'{method} {a}')
        d.rpc=rpc
        self.assertTrue(_found_preimage(d._spending(REF,None,100)))

    def test_genuine_failure_reraises_without_advancing(self):
        d,saved=_driver()
        key='spend:'+d.asset.id+':'+REF['txid']+':'+str(REF['vout'])
        def rpc(method,*a):
            if method=='gettxspendingprevout':return []
            if method=='getblockcount':return 120
            if method=='getblockhash':return BLOCK if a[0]==100 else 'aa'*32
            if method=='getblockheader':return {'confirmations':21}
            if method=='getblock':raise SwapError('NATIVE_RPC','node down')
            self.fail(f'{method} {a}')
        d.rpc=rpc
        with self.assertRaises(SwapError):
            d._spending(REF,None,100)
        self.assertNotIn(key,saved)

if __name__=='__main__':unittest.main(verbosity=2)
