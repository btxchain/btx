"""A failed verbose block read must not be stored as an empty height.
Run with unittest or pytest; no daemon required.
"""
import unittest
from types import SimpleNamespace
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError

REF={'txid':'ab'*32,'vout':1}
SPEND='cd'*32
BLOCK='ef'*32

class SpendingBlockReadTests(unittest.TestCase):
    def test_swaperror_from_getblock_does_not_advance_the_cursor(self):
        driver=UTXODriver.__new__(UTXODriver)
        driver.asset=SimpleNamespace(id='btc:'+'11'*32)
        saved={}
        class Journal:
            def setting(self,key,default=None):
                return saved.get(key,{} if default is None else default)
            def set_setting(self,key,value):
                saved[key]=value
        driver.journal=Journal()
        def miss(*args):raise SwapError('CHAIN_RPC','unavailable')
        driver.wallet=driver.watch=miss
        heights=[]
        state={'oversized':True}
        key='spend:'+driver.asset.id+':'+REF['txid']+':'+str(REF['vout'])
        def rpc(method,*args):
            if method=='gettxspendingprevout':raise SwapError('CHAIN_RPC','none')
            if method=='getblockcount':return 120
            if method=='getblockhash':
                heights.append(args[0])
                return BLOCK if args[0]==100 else 'ff'*32
            if method=='getblock':
                self.assertEqual(args[1],2)
                if args[0]!=BLOCK:return {'tx':[]}
                if state['oversized']:
                    state['oversized']=False
                    raise SwapError('CHAIN_RPC','temporary block read error')
                return {'tx':[{'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}]}]}
            self.fail(method)
        driver.rpc=rpc
        with self.assertRaises(SwapError):
            driver._spending(REF,None,100)
        self.assertNotIn(key,saved)
        self.assertNotIn({'height':101},saved.values())
        found=driver._spending(REF,None,100)
        self.assertEqual(found['txid'],SPEND)
        self.assertEqual(saved[key],{'txid':SPEND,'height':100})
        self.assertNotIn({'height':101},saved.values())
        self.assertEqual(heights,[99,100,99,100])

    def test_rpc_response_limit_falls_back_to_bounded_verbosity1_scan(self):
        from swapnet.embedded import NATIVE_METHODS
        self.assertIn('listsinceblock', NATIVE_METHODS)
        driver=UTXODriver.__new__(UTXODriver)
        driver.asset=SimpleNamespace(id='btx:'+'11'*32)
        saved={}
        class Journal:
            def setting(self,key,default=None):
                return saved.get(key,{} if default is None else default)
            def set_setting(self,key,value):
                saved[key]=value
        driver.journal=Journal()
        driver.wallet=driver.watch=lambda *a:{'transactions':[]}
        # 70 txs in the oversized block, with the HTLC spend at index 66 (second bounded slice).
        txids=[f'{i:064x}' for i in range(70)]
        txids[66]=SPEND
        key='spend:'+driver.asset.id+':'+REF['txid']+':'+str(REF['vout'])
        def rpc(method,*args):
            if method=='gettxspendingprevout':return []
            if method=='getblockcount':return 120
            if method=='getblockhash':return BLOCK if args[0]==100 else 'aa'*32
            if method=='getblockheader':return {'confirmations':21}
            if method=='getblock':
                if args[1]==2:raise SwapError('RPC_RESPONSE_LIMIT','RPC response too large')
                if args[1]==1:return {'tx':txids}
            if method=='getrawtransaction':
                txid=args[0]
                self.assertEqual(args,(txid,True,BLOCK))
                if txid==SPEND:
                    return {'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}]}
                return {'txid':txid,'vin':[{'txid':'00'*32,'vout':0}]}
            self.fail(f'{method} {args}')
        driver.rpc=rpc
        # Tick 1 scans txids[0:64] and checkpoints tx_index=64 without skipping height 100.
        self.assertIsNone(driver._spending(REF,None,100))
        self.assertEqual(saved[key],{'height':100,'hash':BLOCK,'tx_index':64})
        # Tick 2 resumes at tx_index=64 and finds SPEND at index 66.
        found=driver._spending(REF,None,100)
        self.assertIsNotNone(found)
        self.assertEqual(found['txid'],SPEND)
        self.assertEqual(saved[key],{'txid':SPEND,'height':100})

    def test_oversized_block_fallback_succeeds_without_txindex(self):
        driver=UTXODriver.__new__(UTXODriver)
        driver.asset=SimpleNamespace(id='btx:'+'11'*32)
        saved={}
        class Journal:
            def setting(self,key,default=None):
                return saved.get(key,{} if default is None else default)
            def set_setting(self,key,value):
                saved[key]=value
        driver.journal=Journal()
        driver.wallet=driver.watch=lambda *a:{'transactions':[]}
        def rpc(method,*args):
            if method=='gettxspendingprevout':return []
            if method=='getblockcount':return 120
            if method=='getblockhash':return BLOCK if args[0]==100 else 'aa'*32
            if method=='getblockheader':return {'confirmations':21}
            if method=='getblock':
                if args[1]==2:raise SwapError('RPC_RESPONSE_LIMIT','RPC response too large')
                if args[1]==1:return {'tx':[SPEND]}
            if method=='getrawtransaction':
                if len(args)<3 or args[2]!=BLOCK:
                    raise SwapError('CHAIN_RPC','No such mempool transaction. Use -txindex or provide a block hash')
                return {'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}]}
            self.fail(f'{method} {args}')
        driver.rpc=rpc
        found=driver._spending(REF,None,100)
        self.assertIsNotNone(found)
        self.assertEqual(found['txid'],SPEND)
        self.assertEqual(found['blockhash'],BLOCK)

    def test_missing_vin_does_not_advance_the_cursor(self):
        driver=UTXODriver.__new__(UTXODriver)
        driver.asset=SimpleNamespace(id='btx:'+'11'*32)
        saved={}
        class Journal:
            def setting(self,key,default=None):
                return saved.get(key,{} if default is None else default)
            def set_setting(self,key,value):
                saved[key]=value
        driver.journal=Journal()
        driver.wallet=driver.watch=lambda *a:{'transactions':[]}
        key='spend:'+driver.asset.id+':'+REF['txid']+':'+str(REF['vout'])
        state={'broken':True}
        def rpc(method,*args):
            if method=='gettxspendingprevout':return []
            if method=='getblockcount':return 120
            if method=='getblockhash':return BLOCK if args[0]==100 else 'aa'*32
            if method=='getblockheader':return {'confirmations':21}
            if method=='getblock':
                if args[1]==2:raise SwapError('RPC_RESPONSE_LIMIT','RPC response too large')
                if args[1]==1:return {'tx':[SPEND]}
            if method=='getrawtransaction':
                if state['broken']:
                    state['broken']=False
                    return {'txid':SPEND}
                return {'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}]}
            self.fail(f'{method} {args}')
        driver.rpc=rpc
        with self.assertRaises(SwapError) as raised:
            driver._spending(REF,None,100)
        self.assertEqual(raised.exception.code,'CHAIN_RESPONSE')
        self.assertNotIn(key,saved)
        found=driver._spending(REF,None,100)
        self.assertEqual(found['txid'],SPEND)
        self.assertEqual(saved[key],{'txid':SPEND,'height':100})

if __name__=='__main__':unittest.main(verbosity=2)
