"""A mined claim is visible from the watch wallet without a block scan.
Run with unittest. No daemon.
"""
import unittest
from swapnet.assets import Asset
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError

FUND='11'*32
SPEND='22'*32

class WatchSpendLookupTests(unittest.TestCase):
    def test_listsinceblock_returns_the_claim_without_getblock(self):
        driver=UTXODriver.__new__(UTXODriver)
        driver.asset=Asset.parse('btx:'+'ab'*32+':0:native')
        stored={}
        class Journal:
            def setting(self,key,default):return {}
            def set_setting(self,key,value):stored['value']=value
        driver.journal=Journal()
        driver._read_tx=lambda txid:{'txid':SPEND,'vin':[{'txid':FUND,'vout':1}],'blockhash':'bb'*32}
        calls=[]
        def rpc(method,*args):
            calls.append(method)
            if method=='gettxspendingprevout':raise SwapError('CHAIN_RPC','spender index unavailable')
            if method=='getblockhash':return 'aa'*32
            raise AssertionError(method)
        driver.rpc=rpc
        def watch(method,*args):
            calls.append(method)
            self.assertEqual((method,args),('listsinceblock',('aa'*32,1,True)))
            return {'transactions':[{'txid':SPEND}]}
        driver.watch=watch
        driver.wallet=lambda *a:self.fail('the funding wallet is not consulted after the watch hit')
        found=driver._spending({'txid':FUND,'vout':1},None,10)
        self.assertEqual(found['txid'],SPEND)
        self.assertEqual(stored['value'],{'txid':SPEND})
        self.assertNotIn('getblock',calls)
        self.assertNotIn('getblockcount',calls)

    def test_a_wallet_miss_still_reaches_the_block_walk(self):
        driver=UTXODriver.__new__(UTXODriver)
        driver.asset=Asset.parse('btx:'+'ab'*32+':0:native')
        class Journal:
            def setting(self,key,default):return {}
            def set_setting(self,key,value):pass
        driver.journal=Journal()
        driver._read_tx=lambda txid:self.fail('no wallet row to read')
        def rpc(method,*args):
            if method=='gettxspendingprevout':raise SwapError('CHAIN_RPC','spender index unavailable')
            if method=='getblockhash' and args in ((9,),(10,)):return 'aa'*32
            if method=='getblockcount':return 10
            if method=='getblock':return {'tx':[]}
            raise AssertionError(method)
        driver.rpc=rpc
        driver.watch=lambda *a:{'transactions':[]}
        driver.wallet=lambda *a:{'transactions':[]}
        self.assertIsNone(driver._spending({'txid':FUND,'vout':0},None,10))

if __name__=='__main__':unittest.main(verbosity=2)
