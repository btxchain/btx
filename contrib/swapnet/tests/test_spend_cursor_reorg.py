"""The one-block spend walk must not stay past blocks that a reorg replaced.
Run with unittest or pytest; no daemon required.
"""
import unittest
from types import SimpleNamespace
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError

REF={'txid':'ab'*32,'vout':1}
SPEND='cd'*32
FUNDING_HEIGHT=100

class FakeChain:
    """Heights to block hashes and verbose blocks; the mempool and both wallets stay empty."""
    def __init__(self,forget_replaced=False):
        self.blocks={}
        # A node that no longer has the replaced header answers getblockheader with an error.
        self.forget_replaced=forget_replaced
        self.read=[];self.header_calls=0
        self.extend(FUNDING_HEIGHT,104,'a')
    def extend(self,first,last,tag,spend_at=None):
        for h in range(first,last+1):
            txs=[{'txid':('%02x'%h)*32,'vin':[{'txid':'00'*32,'vout':0}]}]
            if h==spend_at:txs.append({'txid':SPEND,'vin':[{'txid':REF['txid'],'vout':REF['vout']}]})
            self.blocks[h]=(tag+'%063x'%h,txs)
    def reorg(self,fork,new_tip,spend_at):
        for h in [h for h in self.blocks if h>fork]:del self.blocks[h]
        self.extend(fork+1,new_tip,'b',spend_at)
    def tip(self):return max(self.blocks)
    def rpc(self,method,*args):
        if method=='gettxspendingprevout':return [{}]
        if method=='getblockcount':return self.tip()
        if method=='getblockhash':
            if args[0] not in self.blocks:raise SwapError('CHAIN_RPC','Block height out of range')
            return self.blocks[args[0]][0]
        if method=='getblockheader':
            self.header_calls+=1
            # A block of the replaced branch stays known with confirmations -1.
            on_chain=any(blockhash==args[0] for blockhash,_ in self.blocks.values())
            if not on_chain and self.forget_replaced:raise SwapError('CHAIN_RPC','Block not found')
            return {'confirmations':1 if on_chain else -1}
        if method=='getblock':
            for height,(blockhash,txs) in self.blocks.items():
                if blockhash==args[0]:
                    self.read.append(height)
                    return {'tx':txs}
            raise SwapError('CHAIN_RPC','Block not found')
        raise AssertionError(method)

def driver(chain,saved):
    d=UTXODriver.__new__(UTXODriver)
    d.asset=SimpleNamespace(id='btc:'+'11'*32)
    d.journal=SimpleNamespace(setting=lambda key,default=None:saved.get(key,default if default is not None else {}),
                              set_setting=lambda key,value:saved.__setitem__(key,value))
    def empty_wallet(method,*args):
        if method=='listsinceblock':return {'transactions':[]}
        raise SwapError('CHAIN_RPC','unavailable')
    d.rpc,d.watch,d.wallet=chain.rpc,empty_wallet,empty_wallet
    return d

class SpendCursorReorgTests(unittest.TestCase):
    def walk(self,d,calls):
        for _ in range(calls):
            found=d._spending(REF,None,FUNDING_HEIGHT)
            if found:return found
        return None

    def test_spend_mined_below_the_cursor_after_a_reorg_is_found(self):
        chain=FakeChain();saved={}
        d=driver(chain,saved)
        # Blocks 100..104 hold no spend; the cursor moves past the tip.
        self.assertIsNone(self.walk(d,10))
        key='spend:'+d.asset.id+':'+REF['txid']+':1'
        self.assertEqual(saved[key]['height'],105)
        # 102..104 are replaced by 102'..106'; the claim is mined in 103'.
        chain.reorg(101,106,spend_at=103)
        chain.read.clear()
        found=self.walk(d,20)
        self.assertIsNotNone(found,'claim in a replaced block below the cursor was never found')
        self.assertEqual(found['txid'],SPEND)
        self.assertEqual(saved[key]['txid'],SPEND)
        # The walk starts again at the funding block.
        self.assertEqual(chain.read[:4],[100,101,102,103])

    def test_a_shorter_chain_after_a_reorg_restarts_the_walk(self):
        chain=FakeChain();saved={}
        d=driver(chain,saved)
        self.assertIsNone(self.walk(d,10))
        # The new branch is shorter than the old cursor and holds the claim.
        chain.reorg(100,103,spend_at=102)
        found=self.walk(d,20)
        self.assertIsNotNone(found,'claim on a shorter branch was never found')
        self.assertEqual(found['txid'],SPEND)

    def test_an_unknown_walked_block_restarts_the_walk(self):
        chain=FakeChain(forget_replaced=True);saved={}
        d=driver(chain,saved)
        self.assertIsNone(self.walk(d,10))
        chain.reorg(101,106,spend_at=103)
        found=self.walk(d,20)
        self.assertIsNotNone(found,'claim was never found after the walked header became unknown')
        self.assertEqual(found['txid'],SPEND)

    def test_a_reorg_while_the_walk_is_below_the_tip_restarts_it(self):
        chain=FakeChain();saved={}
        chain.extend(105,110,'a')
        d=driver(chain,saved)
        key='spend:'+d.asset.id+':'+REF['txid']+':1'
        # Four calls read 100..103; the cursor (104) is still below the tip (110).
        self.assertIsNone(self.walk(d,4))
        self.assertEqual(saved[key]['height'],104)
        chain.reorg(101,112,spend_at=102)
        found=self.walk(d,20)
        self.assertIsNotNone(found,'claim below a cursor that had not reached the tip was never found')
        self.assertEqual(found['txid'],SPEND)

    def test_a_cursor_saved_without_a_hash_is_read_as_before(self):
        chain=FakeChain();saved={}
        d=driver(chain,saved)
        key='spend:'+d.asset.id+':'+REF['txid']+':1'
        saved[key]={'height':103}
        self.assertIsNone(d._spending(REF,None,FUNDING_HEIGHT))
        self.assertEqual(chain.read,[103])
        self.assertEqual(chain.header_calls,0)
        self.assertEqual(saved[key]['height'],104)

    def test_no_reorg_keeps_one_block_per_call(self):
        chain=FakeChain();saved={}
        d=driver(chain,saved)
        key='spend:'+d.asset.id+':'+REF['txid']+':1'
        for expected in range(101,106):
            self.assertIsNone(d._spending(REF,None,FUNDING_HEIGHT))
            self.assertEqual(saved[key]['height'],expected)
        chain.extend(105,106,'a',spend_at=106)
        self.assertIsNone(d._spending(REF,None,FUNDING_HEIGHT))
        self.assertEqual(d._spending(REF,None,FUNDING_HEIGHT)['txid'],SPEND)

if __name__=='__main__':unittest.main(verbosity=2)
