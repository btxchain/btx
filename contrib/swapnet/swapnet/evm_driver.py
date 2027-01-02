"""Native-ETH execution with nonce-safe recovery intents and finalized-state checks.

An EVM refund is NOT presigned with a speculative future nonce. Its immutable
contract call, beneficiary, signer handle, and gas cap are journaled before
funding; an actual nonce is reserved only when the refund is executable. ETH is
credited by the contract and then withdrawn to the agreed local beneficiary.
"""
from dataclasses import asdict
import re
import time
from .assets import Asset
from .canonical import atoms,digest,hashlock,hex32
from .errors import require,SwapError
from .policy import ChainClock
from .machine import LegObservation
from .drivers import Prepared,Report
from .evm import EVMAdapter,Eip1559Transaction,abi_word,address_bytes,address_from_key,calldata,keccak256,lock_id

ZERO='0x'+'00'*20
# Stay under the block-range cap common eth_getLogs nodes enforce (often 1k–5k).
# One read covers at most this many blocks, both ends included. Finalized
# storage says Claimed but does not keep the preimage; only the Claimed log
# does. An older claim is found by paging from the funding block, one window
# per observation, with the position kept in the journal.
CLAIM_LOG_RANGE=1024

class EVMDriver:
    family='evm'
    def __init__(self,asset,rpc,journal,vault,contract,runtime_hash,*,clock=None):
        self.asset=Asset.parse(asset);require(self.asset.family=='evm' and self.asset.token=='native','ASSET_DISABLED','Automatic EVM execution is native ETH only')
        self.rpc,self.journal,self.vault=rpc,journal,vault
        self.now=clock or (lambda:int(time.time()))
        self.adapter=EVMAdapter(rpc,self.asset.genesis,self.asset.chain_id,contract,runtime_hash)
        self.contract,self.runtime_hash=contract,runtime_hash
    def _account(self):
        setting='evm-account:'+self.asset.id;kid=self.journal.setting(setting)
        if not kid:
            kid=self.vault.create_key('evm',self.asset.genesis,'funding');self.journal.set_setting(setting,kid)
        key=self.vault.key(kid,family='evm',genesis=self.asset.genesis,role='funding')
        return kid,key,address_from_key(key)
    def ready(self):self.adapter.check_chain();self._account();return True
    def claim_account_can_cover(self,cap_atoms):
        cap=atoms(cap_atoms,positive=True)
        _,_,sender=self._account()
        balance=int(self.rpc('eth_getBalance',sender,'pending'),16)
        require(balance>=cap,'INSUFFICIENT_GAS','Claim account cannot cover the signed claim cap')
    def inventory(self):
        # Quotes reserve against the local latest balance. A freshly funded
        # account is still 0 at finalized, which is not the same as a reservation.
        # Settlement still requires the configured finality tag.
        self.adapter.check_chain();return int(self.rpc('eth_getBalance',self._account()[2],'latest'),16)
    def new_key(self,role):
        require(role in {'claim','refund'},'KEY_ROLE','Invalid role')
        kid,key,address=self._account()
        return {'public':address,'handle':kid,'payout':address,'role':'funding'}
    def clock(self):
        self.adapter.check_chain();b=self.rpc('eth_getBlockByNumber','latest',False)
        require(b and b.get('hash'),'CHAIN_SYNC','EVM chain tip unavailable')
        now=self.now();timestamp=int(b['timestamp'],16)
        return ChainClock('evm',int(b['number'],16),timestamp,now,1,24,now-timestamp>7200)
    def finality_lag(self):
        # How far the finalized block, which settlement reads, trails the tip.
        latest=self.rpc('eth_getBlockByNumber','latest',False)
        finalized=self.rpc('eth_getBlockByNumber','finalized',False)
        require(latest and latest.get('hash'),'CHAIN_SYNC','EVM chain tip unavailable')
        require(finalized and finalized.get('hash'),'FINALITY_UNAVAILABLE','Finalized tag required; no silent latest fallback')
        return max(0,int(latest['timestamp'],16)-int(finalized['timestamp'],16))
    def commitment(self,h,claim,refund,deadline):
        address_bytes(claim);address_bytes(refund);hex32(h)
        return digest('BTX/SWAPNET/EVM-CONTRACT/2',{'asset':self.asset.id,'contract':self.contract,'runtime_hash':self.runtime_hash,
                      'hashlock':h,'claim_to':claim,'refund_to':refund,'refund_at':deadline})
    def verify_terms(self,t):
        require(t.asset==self.asset.id and t.lock_domain=='timestamp','CHAIN','EVM terms use wrong chain or lock domain')
        require(t.lock_commitment==self.commitment(t.hashlock,t.claim_key,t.refund_key,t.lock_value),'CONTRACT_TERMS','EVM commitment changed')
        require(t.claim_key==t.payout and t.refund_key==t.refund_payout,'PAYOUT','Initial ETH profile pays directly to the approved account')
        require(t.claim_key!=t.refund_key,'SELF_SWAP','Same account cannot fund and claim')
        return {'contract':self.contract,'script_pubkey':t.lock_commitment}
    def watch_terms(self,t,local_key=None):
        self.adapter.check_chain();self.verify_terms(t)
        if local_key:require(local_key['public'] in (t.claim_key,t.refund_key) and local_key['public']==self._account()[2],
                             'SIGNER_SCOPE','EVM key handle is not the local account')
        return {'contract':self.contract}
    def _fees(self,gas_cap):
        latest=self.rpc('eth_getBlockByNumber','latest',False)
        require('baseFeePerGas' in latest,'EVM_FEE_MARKET','EIP-1559 base fee unavailable')
        base=int(latest['baseFeePerGas'],16)
        priority=int(self.rpc('eth_maxPriorityFeePerGas'),16)
        return priority,max(priority,base*2+priority)
    def _prepare(self,sid,kind,key_handle,to,value,data,cap,*,fixed_nonce=None,replacement_of=None):
        self.adapter.check_chain();cap=atoms(cap,positive=True)
        key=self.vault.key(key_handle,family='evm',genesis=self.asset.genesis,role='funding');sender=address_from_key(key)
        require(sender==self._account()[2],'SIGNER_SCOPE','Unexpected ETH signing account')
        req={'from':sender,'to':to,'value':hex(value),'data':'0x'+data.hex()}
        estimated=int(self.rpc('eth_estimateGas',req),16);gas=max(21000,(estimated*12+9)//10)
        priority,maximum=self._fees(cap)
        require(gas*maximum<=cap,'FEE_CAP','Estimated EVM transaction exceeds approved gas cap')
        # Reject insufficient balance before allocating a durable nonce.
        balance=int(self.rpc('eth_getBalance',sender,'pending'),16)
        require(balance>=value+gas*maximum,'INSUFFICIENT_GAS','Local ETH account cannot fund value plus approved gas')
        pending=int(self.rpc('eth_getTransactionCount',sender,'pending'),16)
        operation=digest('BTX/SWAPNET/EVM-NONCE/2',{'swap_id':sid,'kind':kind,'data_hash':keccak256(data).hex()})
        nonce=(self.journal.reserve_nonce(self.asset.id,sender,operation,pending) if fixed_nonce is None else fixed_nonce)
        tx=Eip1559Transaction(self.asset.chain_id,nonce,priority,maximum,gas,address_bytes(to),value,data)
        raw=tx.sign(key,sender);txid=tx.validate_signed(raw,sender)
        metadata={'nonce':nonce,'gas':gas,'max_fee_per_gas':str(maximum),'priority_fee_per_gas':str(priority),'sender':sender,
                  'to':to,'value':str(value),'data':data.hex(),'key_handle':key_handle}
        if replacement_of:metadata['replacement_of']=replacement_of
        return Prepared(txid,'0x'+raw.hex(),{},str(gas*maximum),metadata)
    def reference(self,sid,t,txid):
        salt=digest('BTX/SWAPNET/EVM-SALT/2',{'swap_id':sid,'asset':self.asset.id})
        return {'txid':txid,'lock_id':lock_id(self.asset.chain_id,self.contract,t.refund_key,salt),'salt':salt}
    def verify_reference(self,sid,t,ref):
        require(ref==self.reference(sid,t,ref['txid']),'CONTRACT_ID','Counterparty changed sender-scoped contract identifier')
    def check_funding_budget(self,max_fee_atoms,refund_fee_atoms):
        # prepare_funding holds the refund allowance back and funds with the rest, so a
        # budget equal to the allowance can never fund. Refuse it before anything commits.
        require(atoms(max_fee_atoms)>atoms(refund_fee_atoms),'FEE_CAP',
                'EVM funding needs max_local_fee_atoms above refund_fee_atoms, which is held back for the refund')
    def prepare_funding(self,sid,t,key,reservation_id,max_fee_atoms):
        self.watch_terms(t,key)
        require(key['public']==t.refund_key,'SIGNER_SCOPE','Wrong ETH funder')
        ref=self.reference(sid,t,'0x'+'00'*32)
        data=self.adapter.funding_data(ref['salt'],t.hashlock,t.claim_key,t.lock_value)
        # Reserve enough owner-approved fee capacity for refund plus withdrawal.
        cap=atoms(max_fee_atoms)-atoms(t.max_refund_fee_atoms)
        require(cap>0,'FEE_CAP','No EVM funding gas allowance after recovery reserve')
        prepared=self._prepare(sid,'fund',key['handle'],self.contract,atoms(t.amount_atoms),data,str(cap))
        return Prepared(prepared.txid,prepared.raw,self.reference(sid,t,prepared.txid),prepared.fee_atoms,prepared.metadata)
    def refund_plan(self,sid,t,ref,key,cap):
        self.watch_terms(t,key);self.verify_reference(sid,t,ref)
        require(atoms(cap)>=atoms(t.max_refund_fee_atoms)>0,'FEE_CAP','Insufficient EVM recovery reserve')
        return {'swap_id':sid,'asset':self.asset.id,'key_handle':key['handle'],'lock_id':ref['lock_id'],
                'reference':dict(ref),'beneficiary':t.refund_payout,'refund_at':t.lock_value,
                'fee_cap_atoms':t.max_refund_fee_atoms}
    def materialize_refund(self,plan):
        require(plan['asset']==self.asset.id and plan['beneficiary']==self._account()[2],'SIGNER_SCOPE','Recovery intent changed')
        require(self.clock().timestamp>=plan['refund_at'],'REFUND_EARLY','EVM refund deadline not reached')
        cap=atoms(plan['fee_cap_atoms'])//2
        prepared=self._prepare(plan['swap_id'],'refund',plan['key_handle'],self.contract,0,
                               calldata('refund(bytes32)',bytes.fromhex(plan['lock_id'])),str(cap))
        ref=plan.get('reference')
        if ref is not None:
            require(isinstance(ref,dict) and ref.get('lock_id')==plan['lock_id'],'SIGNER_SCOPE','Recovery intent changed')
            return Prepared(prepared.txid,prepared.raw,dict(ref),prepared.fee_atoms,prepared.metadata)
        return prepared
    def prepare_claim_template(self,sid,t,ref,key):
        self.watch_terms(t,key);self.verify_reference(sid,t,ref)
        require(key['public']==t.claim_key,'SIGNER_SCOPE','Wrong ETH claimant')
        report=self.observe(t,ref)
        require(report.observation.present and report.observation.exact_terms and report.observation.canonical and report.observation.finalized,
                'FUNDING_UNVERIFIED','ETH funding has not finalized')
        return {'family':'evm','swap_id':sid,'lock_id':ref['lock_id'],'key_handle':key['handle'],
                'beneficiary':t.payout,'fee_atoms':t.max_claim_fee_atoms}
    def finish_claim(self,t,ref,template,secret):
        require(hashlock(secret)==t.hashlock,'PREIMAGE','Incorrect EVM preimage')
        require(template['beneficiary']==t.payout==self._account()[2],'SIGNER_SCOPE','ETH claim beneficiary changed')
        require(template['lock_id']==ref['lock_id'],'CONTRACT_ID','Claim contract changed')
        cap=atoms(t.max_claim_fee_atoms)//2
        return self._prepare(template['swap_id'],'claim',template['key_handle'],self.contract,0,
                             calldata('claim(bytes32,bytes32)',bytes.fromhex(ref['lock_id']),secret),str(cap))
    def ensure_withdrawal(self,sid,t,key,*,refund=False):
        """Return True only after the agreed ETH payout is finalized and withdrawable."""
        beneficiary=t.refund_payout if refund else t.payout
        require(key['public']==beneficiary==self._account()[2],'SIGNER_SCOPE','Wrong withdrawal beneficiary')
        cap=atoms(t.max_refund_fee_atoms if refund else t.max_claim_fee_atoms)//2
        tag=self.rpc('eth_getBlockByNumber','finalized',False)
        credit=int(self.rpc('eth_call',{'to':self.contract,'data':'0x'+calldata('credits(address,address)',
                       address_bytes(beneficiary),address_bytes(ZERO)).hex()},tag['number']),16)
        ops=[o for o in self.journal.operations(sid,private=True) if o['asset']==self.asset.id and o['kind']=='withdraw']
        if ops:
            for sibling in ops:
                receipt=self.rpc('eth_getTransactionReceipt',sibling['txid'])
                if receipt and int(receipt['status'],16)==1:
                    return (int(receipt['blockNumber'],16)<=int(tag['number'],16)
                            and self.rpc('eth_getBlockByNumber',receipt['blockNumber'],False)['hash']==receipt['blockHash'])
            op=ops[-1]
            if not self.has_transaction(op['txid']):
                if 'retry_of' in op['metadata']:
                    # A prepared retry can survive a crash before sending. Recheck
                    # its authorization on the current chain before replaying it.
                    orig=next((o for o in ops if o['txid']==op['metadata']['retry_of']),None)
                    require(orig is not None,
                            'WITHDRAW_SCOPE','Original withdrawal record is unavailable')
                    replacing_nonce=(
                        op['metadata']['nonce']
                        if 'replacement_of' in op['metadata'] and any(
                            s['txid']!=op['txid']
                            and s['metadata'].get('nonce')==op['metadata']['nonce']
                            and self.has_transaction(s['txid'])
                            for s in ops[:-1])
                        else None)
                    remaining,nonce,finalized,latest=self._withdrawal_retry_budget(
                        sid,t,op['metadata']['retry_reference'],beneficiary,orig,
                        refund=refund,replacing_nonce=replacing_nonce)
                    require(op['metadata']['nonce']==nonce and atoms(op['metadata']['fee_atoms'])<=remaining,
                            'WITHDRAW_SCOPE','Prepared withdrawal retry no longer fits')
                    self._require_withdrawal_snapshot(finalized,latest)
                self.journal.broadcast(op['id'],self)
            receipt=self.rpc('eth_getTransactionReceipt',op['txid'])
            if not receipt:return False
            require(int(receipt['status'],16)==1,'WITHDRAW_REVERTED','ETH withdrawal transaction reverted')
            return int(receipt['blockNumber'],16)<=int(tag['number'],16) and self.rpc('eth_getBlockByNumber',receipt['blockNumber'],False)['hash']==receipt['blockHash']
        require(credit>=atoms(t.amount_atoms),'CREDIT_MISSING','Finalized ETH credit is insufficient')
        p=self._prepare(sid,'withdraw',key['handle'],self.contract,0,
                        calldata('withdrawAmount(address,address,uint256)',address_bytes(ZERO),address_bytes(beneficiary),atoms(t.amount_atoms)),str(cap))
        oid=self.journal.prepare(sid,self.asset.id,'withdraw',p.txid,p.raw,{**p.metadata,'fee_atoms':p.fee_atoms})
        self.journal.broadcast(oid,self);return False
    def _retry_fee(self,op,failed_txid,finalized,sender,data,cap):
        m=op['metadata']
        require(m['sender']==sender and m['to']==self.contract and m['value']=='0'
                and m['data']==data.hex(),'WITHDRAW_SCOPE','Saved withdrawal differs from approved payout')
        gas,maximum=m['gas'],int(m['max_fee_per_gas'])
        require(0<gas*maximum<=cap and gas*maximum==atoms(m['fee_atoms']),
                'WITHDRAW_FEE_UNKNOWN','Saved withdrawal fee ceiling is invalid')
        signed=Eip1559Transaction(self.asset.chain_id,m['nonce'],int(m['priority_fee_per_gas']),
                                  maximum,gas,address_bytes(self.contract),0,data)
        require(signed.validate_signed(bytes.fromhex(op['raw'].removeprefix('0x')),sender)==failed_txid,
                'WITHDRAW_SCOPE','Signed withdrawal differs from journal')
        receipt=self.rpc('eth_getTransactionReceipt',failed_txid)
        require(receipt and receipt['transactionHash']==failed_txid and receipt['status']=='0x0'
                and int(receipt['blockNumber'],16)<=int(finalized['number'],16),
                'WITHDRAW_NOT_FINAL','Named withdrawal is not a finalized failure')
        block=self.rpc('eth_getBlockByNumber',receipt['blockNumber'],False)
        require(block and block['hash']==receipt['blockHash'],
                'WITHDRAW_NOT_FINAL','Named withdrawal is not canonical')
        fee_fields=(receipt.get('gasUsed'),receipt.get('effectiveGasPrice'))
        require(all(isinstance(x,str) and re.fullmatch(r'0x[0-9a-f]{1,64}',x) for x in fee_fields),
                'WITHDRAW_FEE_UNKNOWN','Finalized receipt lacks an exact gas charge')
        used,price=(int(x,16) for x in fee_fields)
        require(0<used<=gas and 0<price<=maximum
                and price==min(maximum,int(block['baseFeePerGas'],16)+signed.priority_fee),
                'WITHDRAW_FEE_UNKNOWN','Receipt gas differs from the signed terms and block price')
        return used*price

    def _verify_retry_credit(self,sid,t,ref,beneficiary,finalized,latest,*,refund):
        require(ref is not None,'WITHDRAW_CREDIT_UNKNOWN','Original funding reference is unavailable')
        self.verify_terms(t);self.verify_reference(sid,t,ref)
        funding=self._funding_receipt(ref)
        require(funding and int(funding['blockNumber'],16)<=int(finalized['number'],16)
                and self.rpc('eth_getBlockByNumber',funding['blockNumber'],False)['hash']==funding['blockHash'],
                'WITHDRAW_CREDIT_UNKNOWN','Original funding is not canonical and finalized')
        expected=(bytes.fromhex(t.hashlock)+abi_word(address_bytes(ZERO))+
                  abi_word(address_bytes(t.refund_key))+abi_word(address_bytes(t.claim_key))+
                  abi_word(atoms(t.amount_atoms))+abi_word(t.lock_value)+abi_word(3 if refund else 2))
        view='0x'+calldata('getSwap(bytes32)',bytes.fromhex(ref['lock_id'])).hex()
        credit='0x'+calldata('credits(address,address)',address_bytes(beneficiary),address_bytes(ZERO)).hex()
        for block in (finalized,latest):
            self.adapter._runtime_at_block(block['number'],block['hash'])
            require(self.rpc('eth_call',{'to':self.contract,'data':view},block['number'])=='0x'+expected.hex()
                    and int(self.rpc('eth_call',{'to':self.contract,'data':credit},block['number']),16)==atoms(t.amount_atoms),
                    'WITHDRAW_CREDIT_UNKNOWN','Cannot attribute the exact credit to the original settled lock')
        require(int(latest['number'],16)-int(funding['blockNumber'],16)<=20_000,
                'WITHDRAW_CREDIT_UNKNOWN','Original withdrawal history exceeds the supported scan range')
        # One read per CLAIM_LOG_RANGE window, as for claim logs: one call over the
        # whole history fails on nodes that cap the eth_getLogs block range.
        topics=['0x'+keccak256(b'Withdrawn(address,address,address,uint256)').hex(),
                '0x'+abi_word(address_bytes(beneficiary)).hex(),'0x'+abi_word(address_bytes(ZERO)).hex()]
        start,tip=int(funding['blockNumber'],16),int(latest['number'],16)
        while start<=tip:
            stop=min(tip,start+CLAIM_LOG_RANGE-1)
            spends=self.rpc('eth_getLogs',{'address':self.contract,'fromBlock':hex(start),'toBlock':hex(stop),'topics':topics})
            require(spends==[],'WITHDRAW_CREDIT_UNKNOWN','Beneficiary has withdrawals in the original lock history')
            start=stop+1

    def _withdrawal_retry_budget(self,sid,t,ref,beneficiary,original,*,refund,replacing_nonce=None):
        self.adapter.check_chain(force=True)
        data=calldata('withdrawAmount(address,address,uint256)',address_bytes(ZERO),
                      address_bytes(beneficiary),atoms(t.amount_atoms))
        cap=atoms(t.max_refund_fee_atoms if refund else t.max_claim_fee_atoms)//2
        finalized=self.rpc('eth_getBlockByNumber','finalized',False)
        latest=self.rpc('eth_getBlockByNumber','latest',False)
        require(finalized and latest and int(finalized['number'],16)<=int(latest['number'],16),
                'FINALITY_UNAVAILABLE','Withdrawal retry requires finalized chain state')
        remaining=cap-self._retry_fee(original,original['txid'],finalized,beneficiary,data,cap)
        require(remaining>0,'FEE_CAP','Finalized withdrawal exhausted its approved budget')
        self._verify_retry_credit(sid,t,ref,beneficiary,finalized,latest,refund=refund)
        pending=int(self.rpc('eth_getTransactionCount',beneficiary,'pending'),16)
        finalized_nonce=int(self.rpc('eth_getTransactionCount',beneficiary,finalized['number']),16)
        latest_nonce=int(self.rpc('eth_getTransactionCount',beneficiary,latest['number']),16)
        if (replacing_nonce is not None
                and pending==replacing_nonce+1
                and finalized_nonce==latest_nonce==replacing_nonce>original['metadata']['nonce']):
            nonce=replacing_nonce
        else:
            nonce=pending
            require(nonce>original['metadata']['nonce'] and finalized_nonce==nonce and latest_nonce==nonce,
                    'NONCE_HELD','Withdrawal signer has unresolved transactions')
        return remaining,nonce,finalized,latest

    def withdrawal_retry_remaining_cap(self,t,original,*,refund):
        """Return remaining withdrawal gas budget after deducting a reverted original's burned gas."""
        beneficiary=t.refund_payout if refund else t.payout
        data=calldata('withdrawAmount(address,address,uint256)',address_bytes(ZERO),
                      address_bytes(beneficiary),atoms(t.amount_atoms))
        cap=atoms(t.max_refund_fee_atoms if refund else t.max_claim_fee_atoms)//2
        finalized=self.rpc('eth_getBlockByNumber','finalized',False)
        require(finalized,'FINALITY_UNAVAILABLE','Withdrawal replacement requires finalized chain state')
        remaining=cap-self._retry_fee(original,original['txid'],finalized,beneficiary,data,cap)
        require(remaining>0,'FEE_CAP','Finalized withdrawal exhausted its approved budget')
        return remaining

    def _require_withdrawal_snapshot(self,finalized,latest):
        require(all(self.rpc('eth_getBlockByNumber',tag,False)['hash']==block['hash']
                    for tag,block in (('latest',latest),('finalized',finalized))),
                'CHAIN_CONFLICT','Chain view changed during withdrawal preparation')

    def retry_withdrawal(self,sid,t,ref,key,failed_txid,*,refund,allow_new):
        beneficiary=t.refund_payout if refund else t.payout
        require(key['public']==beneficiary==self._account()[2],'SIGNER_SCOPE','Wrong withdrawal beneficiary')
        ops=[op for op in self.journal.operations(sid,private=True)
             if op['asset']==self.asset.id and op['kind']=='withdraw']
        orig=next((o for o in ops if o['txid']==failed_txid and 'retry_of' not in o['metadata']),None)
        require(orig is not None,'WITHDRAW_SCOPE','Name the original recorded withdrawal')
        retries=[o for o in ops if o['metadata'].get('retry_of')==failed_txid]
        if retries:
            return retries[-1]['txid']
        require(allow_new and not any('retry_of' in o['metadata'] for o in ops),'WITHDRAW_SCOPE','No new retry is authorized for this withdrawal')
        remaining,nonce,finalized,latest=self._withdrawal_retry_budget(sid,t,ref,beneficiary,orig,
                                                                       refund=refund)
        data=calldata('withdrawAmount(address,address,uint256)',address_bytes(ZERO),
                      address_bytes(beneficiary),atoms(t.amount_atoms))
        prepared=self._prepare(sid,'withdraw',key['handle'],self.contract,0,data,str(remaining),
                               fixed_nonce=nonce)
        self._require_withdrawal_snapshot(finalized,latest)
        operation=digest('BTX/SWAPNET/WITHDRAW-RETRY/1',{'swap_id':sid,'failed_txid':failed_txid})
        with self.journal.store.transaction() as db:
            latest_ops=[op for op in self.journal.operations(sid,private=True)
                        if op['asset']==self.asset.id and op['kind']=='withdraw']
            latest_retries=[o for o in latest_ops if o['metadata'].get('retry_of')==failed_txid]
            if latest_retries:
                return latest_retries[-1]['txid']
            require(latest_ops==ops,'WITHDRAW_SCOPE','Withdrawal journal changed during preparation')
            require(self.journal.reserve_nonce(self.asset.id,beneficiary,operation,nonce,db=db)==nonce,
                    'NONCE_HELD','Recorded withdrawal retry nonce differs')
            oid=self.journal.prepare(sid,self.asset.id,'withdraw',prepared.txid,prepared.raw,
                                     {**prepared.metadata,'fee_atoms':prepared.fee_atoms,
                                      'retry_of':failed_txid,'retry_reference':ref},db=db)
        self.journal.broadcast(oid,self)
        return prepared.txid

    def replace(self,old,new_cap):
        self.adapter.check_chain();m=old['metadata'];cap=atoms(new_cap,positive=True)
        require(m['to']==self.contract and m['value']=='0','REPLACEMENT_SCOPE','Only contract recovery calls may be replaced')
        key=self.vault.key(m['key_handle'],family='evm',genesis=self.asset.genesis,role='funding')
        priority,maximum=self._fees(cap)
        priority=max(priority,(int(m['priority_fee_per_gas'])*113+99)//100)
        maximum=max(maximum,(int(m['max_fee_per_gas'])*113+99)//100,priority)
        require(m['gas']*maximum<=cap,'FEE_CAP','Replacement gas prices exceed the absolute fee cap')
        tx=Eip1559Transaction(self.asset.chain_id,m['nonce'],priority,maximum,m['gas'],address_bytes(m['to']),0,bytes.fromhex(m['data']))
        raw=tx.sign(key,m['sender']);txid=tx.validate_signed(raw,m['sender'])
        metadata={**m,'max_fee_per_gas':str(maximum),'priority_fee_per_gas':str(priority),'replacement_of':old['txid']}
        return Prepared(txid,'0x'+raw.hex(),m.get('reference',{}),str(m['gas']*maximum),metadata)
    def has_transaction(self,txid):
        tx=self.rpc('eth_getTransactionByHash',txid)
        if tx is None:
            return False
        require(isinstance(tx, dict) and tx.get('hash') == txid,
                'CHAIN_RESPONSE', 'Unexpected EVM transaction lookup result')
        return True
    def broadcast(self,raw):return self.adapter.broadcast(bytes.fromhex(raw.removeprefix('0x')))
    def observe(self,t,ref):
        clock=self.clock();now=self.now();self.verify_terms(t)
        if ref is None:return Report(LegObservation(observed_at=now),clock)
        expected={'hashlock':t.hashlock,'token':ZERO,'refund_to':t.refund_key,'claim_to':t.claim_key,
                  'amount':atoms(t.amount_atoms),'refund_at':t.lock_value}
        obs=self.adapter.observe(ref['lock_id'],expected,now)
        # The peer-supplied txid is not proof of this lock. A successful but
        # unrelated transaction must not count, and a reverted one must not
        # abort observation of the other leg.
        receipt=self._funding_receipt(ref)
        preimage=None;blockhash=''
        if receipt:
            blockhash=receipt['blockHash']
            canonical=self.rpc('eth_getBlockByNumber',receipt['blockNumber'],False)['hash']==blockhash
            if not canonical:obs=LegObservation(observed_at=now)
            else:
                # A mined but not finalized reveal is already public. Preserve it even
                # while finalized storage still reports Locked.
                preimage=self._claim_preimage(self._claimed_logs(ref['lock_id'],receipt['blockNumber']),t.hashlock)
                if preimage is None and obs.claimed:
                    # Claimed in storage, but the claim is older than the recent
                    # window. Without its log the long leg could not be claimed.
                    preimage=self._claim_preimage(self._older_claimed_logs(ref['lock_id'],receipt['blockNumber'],t.hashlock),t.hashlock)
        elif obs.present and obs.exact_terms and not obs.conflicting:
            # An adopted lock whose Locked event aged past the adoption scan
            # window carries no funding receipt. Contract storage still proves
            # the lock, so keep reading Claimed logs to recover the preimage.
            preimage=self._claim_preimage(self._claimed_logs(ref['lock_id'],'0x0'),t.hashlock)
            if preimage is None and obs.claimed:
                preimage=self._claim_preimage(self._older_claimed_logs_without_funding(ref['lock_id'],t.hashlock),t.hashlock)
        return Report(obs,clock,preimage,blockhash)
    @staticmethod
    def _claim_preimage(logs,hashlock_hex):
        found=None
        for log in logs:
            if not isinstance(log,dict) or not isinstance(log.get('data'),str):continue
            try:raw=bytes.fromhex(log['data'].removeprefix('0x'))
            except ValueError:continue
            if len(raw)==32 and hashlock(raw)==hashlock_hex:found=raw.hex()
        return found
    def _log_tip(self):
        latest=self.rpc('eth_getBlockByNumber','latest',False)
        require(latest and isinstance(latest.get('number'),str),'CHAIN_SYNC','EVM chain tip unavailable')
        return int(latest['number'],16)
    def _logs_between(self,lock_id,start,stop):
        logs=self.rpc('eth_getLogs',{'address':self.contract,'fromBlock':hex(start),'toBlock':hex(stop),
                        'topics':['0x'+keccak256(b'Claimed(bytes32,bytes32)').hex(),'0x'+lock_id]})
        require(type(logs) is list and len(logs)<=64,'LOG_LIMIT','Excessive claim logs')
        return logs
    def _claimed_logs(self,lock_id,funding_block):
        tip=self._log_tip()
        start=int(funding_block,16)
        if start>tip:start=tip
        if tip-start>=CLAIM_LOG_RANGE:start=tip-CLAIM_LOG_RANGE+1
        return self._logs_between(lock_id,start,tip)
    def _older_claimed_logs(self,lock_id,funding_block,hashlock_hex):
        # One window per call, from the funding block forward. A window that
        # held the claim is read again next time, so the preimage stays known.
        # Once paging reaches the recent window, which _claimed_logs reads on
        # every call, it starts over at the funding block: a node that once
        # answered the claim's window empty (load balancer, log index still
        # building) must not lose the preimage for good.
        key='evm-claim-scan:'+self.asset.id+':'+lock_id
        first=int(funding_block,16)
        cursor=self.journal.setting(key,{}).get('from')
        start=cursor if type(cursor) is int and cursor>=first else first
        tip=self._log_tip()
        if start>tip-CLAIM_LOG_RANGE:start=first
        if start>tip:return []
        stop=min(tip,start+CLAIM_LOG_RANGE-1)
        logs=self._logs_between(lock_id,start,stop)
        found=self._claim_preimage(logs,hashlock_hex) is not None
        self.journal.set_setting(key,{'from':start if found else stop+1})
        return logs
    def _older_claimed_logs_without_funding(self,lock_id,hashlock_hex):
        # Without a funding block, page backward one window per call from just
        # before the recent window so high-height chains find recent claims fast.
        tip=self._log_tip()
        older_top=tip-CLAIM_LOG_RANGE
        if older_top<0:return []
        key='evm-claim-scan:'+self.asset.id+':'+lock_id
        cursor=self.journal.setting(key,{}).get('to')
        stop=cursor if type(cursor) is int and 0<=cursor<=older_top else older_top
        start=max(0,stop-CLAIM_LOG_RANGE+1)
        logs=self._logs_between(lock_id,start,stop)
        found=self._claim_preimage(logs,hashlock_hex) is not None
        next_to=stop if found else (start-1 if start>0 else older_top)
        self.journal.set_setting(key,{'to':next_to})
        return logs
    def _funding_receipt(self,ref):
        receipt=self.rpc('eth_getTransactionReceipt',ref['txid'])
        if not receipt or not receipt.get('blockNumber') or int(receipt.get('status','0x0'),16)!=1:return None
        locked='0x'+keccak256(b'Locked(bytes32,bytes32,address,address,address,uint256,uint64)').hex()
        want='0x'+ref['lock_id']
        for log in receipt.get('logs') or []:
            topics=log.get('topics') or []
            if str(log.get('address','')).lower()==self.contract.lower() and topics and topics[0]==locked and len(topics)>1 and topics[1]==want:
                return receipt
        return None
    def relock(self):
        # No UTXOs; nonces are durably reserved in sn_nonces and never guessed.
        self.adapter.check_chain()
