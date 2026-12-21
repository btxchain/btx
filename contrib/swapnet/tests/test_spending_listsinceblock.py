"""A listsinceblock hit names an HTLC spend before any block walk.
Run with unittest or pytest; no daemon required.
"""
import unittest
from types import SimpleNamespace
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError

REF={'txid':'ab'*32,'vout':1}
SPEND='cd'*32
BLOCK='ef'*32

class SpendingHistoryTests(unittest.TestCase):
    def test_listsinceblock_hit_skips_getblock(self):
        d=UTXODriver.__new__(UTXODriver)
        d.asset=SimpleNamespace(id='btc:'+'11'*32)
        saved={}
        d.journal=SimpleNamespace(setting=lambda key,default=None:{},
                                  set_setting=lambda key,value:saved.__setitem__(key,value))
        spend={'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}],'vout':[]}
        calls=[]
        def rpc(method,*args):
            calls.append(method)
            if method=='gettxspendingprevout':return []
            if method=='getblockhash':
                self.assertEqual(args,(99,))
                return BLOCK
            if method=='decoderawtransaction':return spend
            if method=='getrawtransaction':return spend
            self.fail(method)
        def watch(method,*args):
            calls.append(method)
            if method=='listsinceblock':
                self.assertEqual(args,(BLOCK,1,True))
                return {'transactions':[{'txid':SPEND}]}
            if method=='gettransaction':return {'hex':'00','txid':SPEND}
            raise SwapError('CHAIN_RPC','unavailable')
        def wallet(*args):raise SwapError('CHAIN_RPC','funding wallet has no history')
        d.rpc,d.watch,d.wallet=rpc,watch,wallet
        found=d._spending(REF,None,100)
        self.assertEqual(found['txid'],SPEND)
        self.assertEqual(found['vin'],[{'txid':REF['txid'],'vout':REF['vout']}])
        self.assertNotIn('getblock',calls)
        self.assertEqual(saved['spend:'+d.asset.id+':'+REF['txid']+':1'],{'txid':SPEND})

    def test_conflicted_wallet_row_does_not_hide_the_claim(self):
        d=UTXODriver.__new__(UTXODriver)
        d.asset=SimpleNamespace(id='btc:'+'11'*32)
        saved={}
        d.journal=SimpleNamespace(setting=lambda key,default=None:{},
                                  set_setting=lambda key,value:saved.__setitem__(key,value))
        claim={'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}],'vout':[]}
        calls=[]
        def rpc(method,*args):
            calls.append(method)
            if method=='gettxspendingprevout':return []
            if method=='getblockhash':return BLOCK
            if method=='getblockcount':return 100
            if method=='getblock':
                return {'tx':[{'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}]}]}
            if method=='getrawtransaction':return claim
            self.fail(method)
        def watch(method,*args):
            if method=='listsinceblock':
                return {'transactions':[{'txid':'99'*32,'confirmations':-1}]}
            raise SwapError('CHAIN_RPC','unavailable')
        def wallet(*args):raise SwapError('CHAIN_RPC','funding wallet has no history')
        d.rpc,d.watch,d.wallet=rpc,watch,wallet
        found=d._spending(REF,None,100)
        self.assertEqual(found['txid'],SPEND)
        self.assertIn('getblock',calls)

    def test_wrong_type_wallet_vin_does_not_abort_the_scan(self):
        d=UTXODriver.__new__(UTXODriver)
        d.asset=SimpleNamespace(id='btc:'+'11'*32)
        saved={}
        d.journal=SimpleNamespace(setting=lambda key,default=None:{},
                                  set_setting=lambda key,value:saved.__setitem__(key,value))
        spend={'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}],'vout':[]}
        def rpc(method,*args):
            if method=='gettxspendingprevout':return []
            if method=='getblockhash':return BLOCK
            if method=='getblockcount':return 100
            if method=='getblock':
                return {'tx':[{'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}]}]}
            if method=='getrawtransaction':return spend
            self.fail(method)
        def watch(method,*args):
            if method=='listsinceblock':
                return {'transactions':[{'txid':'99'*32,'confirmations':1}]}
            if method=='gettransaction':
                return {'hex':'00','txid':'99'*32}
            raise SwapError('CHAIN_RPC','unavailable')
        def wallet(*args):raise SwapError('CHAIN_RPC','funding wallet has no history')
        d.rpc,d.watch,d.wallet=rpc,watch,wallet
        d._read_tx=lambda txid:{'txid':txid,'vin':'not-a-list'}
        found=d._spending(REF,None,100)
        self.assertEqual(found['txid'],SPEND)

if __name__=='__main__':unittest.main(verbosity=2)
