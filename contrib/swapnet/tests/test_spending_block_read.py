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
                    raise SwapError('RPC_RESPONSE_LIMIT','RPC response too large')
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
        self.assertEqual(heights,[100,100,100,100])

if __name__=='__main__':unittest.main(verbosity=2)
