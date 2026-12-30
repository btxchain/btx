"""Operational BTX/Bitcoin drivers used by the native in-process coordinator.

RPC URLs and key handles are local owner state; peer messages contain neither.
Every funding output, input amount, change script, and spending branch is checked
before signing. Counterparty hints only identify a transaction to independently
read from the relevant full node.
"""
from dataclasses import dataclass,asdict
from decimal import Decimal
import hashlib
import math
import statistics
import time
from .assets import Asset
from .adapters import BTXAdapter,BitcoinAdapter,UtxoLock,create_funded_psbt,to_atoms,coin_string
from .bitcoin import Transaction,build_spend,sign_digest,TxInput,TxOutput,parse_htlc_script,spend_fields
from .canonical import atoms,hex32,integer,hashlock,digest
from .errors import require,SwapError
from .machine import LegObservation
from .policy import ChainClock
from .plans import FundingPlan
from .psbt import add_witness_utxo

def _recovery_amount_atoms(value):
    from decimal import InvalidOperation
    from .canonical import MAX_ATOMS
    require(type(value) in {str,int,Decimal},'RPC_AMOUNT','Recovery amount must be exact')
    try:amount=Decimal(value)
    except InvalidOperation:
        raise SwapError('RPC_AMOUNT','Invalid recovery amount') from None
    require(amount.is_finite() and amount>=0,'RPC_AMOUNT','Invalid recovery amount')
    # Work from decimal digits, not context-rounded multiplication: even a
    # fractional atom beyond the default Decimal precision must be refused.
    _,digits,exponent=amount.as_tuple()
    text=''.join(str(d) for d in digits)
    if not any(digits):return 0
    shift=exponent+8
    if shift<0:
        places=-shift
        require(places<len(text) and not any(c!='0' for c in text[-places:]),
                'RPC_AMOUNT','Non-integral recovery amount')
        text=text[:-places];shift=0
    require(len(text)+shift<=len(str(MAX_ATOMS)),'RPC_AMOUNT','Recovery amount out of range')
    fee=int(text)*10**shift
    require(fee<=MAX_ATOMS,'RPC_AMOUNT','Recovery amount out of range')
    return fee

@dataclass(frozen=True)
class Prepared:
    txid:str
    raw:str
    reference:dict
    fee_atoms:str
    metadata:dict

@dataclass(frozen=True)
class Report:
    observation:LegObservation
    clock:ChainClock
    preimage:str|None=None
    blockhash:str=''

def _single_address(info):
    # Litecoin Core 0.21, like Bitcoin Core before v22, lists addresses instead of one address.
    if info.get('address'):return info['address']
    listed=info.get('addresses')
    return listed[0] if isinstance(listed,list) and len(listed)==1 else None

class UTXODriver:
    def __init__(self,asset,rpc,wallet,watch,journal,vault,*,network,hrp=None,fee_rate=2,
                 confirmations=None,clock=None):
        self.asset=Asset.parse(asset);require(self.asset.family in {'btx','btc','ltc'},'CHAIN','UTXO chain required')
        self.rpc,self.wallet,self.watch,self.journal,self.vault=rpc,wallet,watch,journal,vault
        self.network=network;self.now=clock or (lambda:int(time.time()))
        self.fee_rate=integer(fee_rate,lo=1,hi=10000)
        self.confirmations=confirmations or {'btx':20,'btc':6,'ltc':12}[self.asset.family]
        self.adapter=(BTXAdapter(rpc,wallet,self.asset.genesis) if self.asset.family=='btx'
                      else BitcoinAdapter(rpc,wallet,self.asset.genesis,hrp or 'bc',self.asset.family))
    @property
    def family(self):return self.asset.family
    def ready(self):
        self.adapter.check_chain();info=self.wallet('getwalletinfo')
        require(info.get('private_keys_enabled',True),'WALLET_READONLY','Funding wallet cannot sign')
        return True
    def status_ready(self):
        self.ready()
        if self.family in ('btc', 'ltc') and self.watch is not self.wallet:
            try:
                self.watch('getwalletinfo')
            except SwapError as error:
                if error.code != 'CHAIN_RPC':
                    raise
                name = 'Bitcoin' if self.family == 'btc' else 'Litecoin'
                raise SwapError('WATCH_WALLET', f'Cannot read the configured {name} watch wallet') from error
        return True
    def _watch_descriptors(self):
        if not hasattr(self,'_watch_desc'):
            self._watch_desc=self.watch('getwalletinfo').get('descriptors') is not False
        return self._watch_desc
    def clock(self):
        now=self.now();info=self.adapter.check_chain();height=self.rpc('getblockcount');tip=self.rpc('getbestblockhash')
        header=self.rpc('getblockheader',tip)
        blocks, headers = info.get('blocks'), info.get('headers')
        behind = headers - blocks if type(blocks) is int and type(headers) is int and headers >= blocks else 0
        # Planning uses the chain's target spacing, not the last 24 headers.
        # A stall must not shrink the long-leg height, and a one-second sample
        # must not demand hundreds of thousands of blocks. Half the target is
        # the fast bound; twice the target is the slow bound.
        target={'btc':600,'ltc':150}.get(self.family,90)
        fastest,slowest=target//2,target*2
        return ChainClock(self.family,height,header.get('mediantime',header['time']),now,
                          fastest,slowest,now-header['time']>max(7200,target*12),behind,
                          tip_time=header['time'])
    def inventory(self):
        self.adapter.check_chain()
        coins=self.wallet('listunspent',self.confirmations,9999999)
        return sum(to_atoms(c['amount']) for c in coins if c.get('spendable') and c.get('safe',True))
    def new_key(self,role):
        require(role in {'claim','refund'},'KEY_ROLE','Unknown contract key role')
        if self.family=='btx':
            address=self.wallet('getnewaddress','swapnet-'+role,'p2mr')
            pub=self.wallet('exportpqkey',address)['pubkey']
            require(len(pub)==2624,'BTX_KEY','Expected ML-DSA-44 key')
            return {'public':pub,'handle':address,'payout':self.wallet('getnewaddress','swapnet-payout','p2mr'),'role':role}
        kid=self.vault.create_key(self.family,self.asset.genesis,role)
        pub=self.vault.public_key(kid,family=self.family,genesis=self.asset.genesis,role=role).hex()
        return {'public':pub,'handle':kid,'payout':self.wallet('getnewaddress','swapnet-payout','bech32'),'role':role}
    def contract(self,terms):
        require(terms.asset==self.asset.id,'CHAIN','Terms for a different chain')
        if self.family=='btx':
            return self.adapter.descriptor(terms.hashlock,terms.claim_key,terms.refund_key,terms.lock_value)
        return self.adapter.contract(terms.hashlock,bytes.fromhex(terms.claim_key),bytes.fromhex(terms.refund_key),terms.lock_value)
    def commitment(self,hashlock_,claim,refund,deadline):
        if self.family=='btx':return self.adapter.descriptor(hashlock_,claim,refund,deadline)['script_pubkey']
        return self.adapter.contract(hashlock_,bytes.fromhex(claim),bytes.fromhex(refund),deadline)['script_pubkey']
    def verify_terms(self,terms):
        c=self.contract(terms)
        require(c['script_pubkey']==terms.lock_commitment,'SCRIPT_MISMATCH','Contract script differs from signed agreement')
        for dest in (terms.payout,terms.refund_payout):
            require(self.rpc('validateaddress',dest).get('isvalid') is True,'PAYOUT','Invalid chain payout address')
        return c
    def watch_terms(self,terms,local_key=None):
        c=self.verify_terms(terms)
        if self.family=='btx' and local_key:
            # Implemented by src/swapnet/wallet_bridge.cpp. Private providers are
            # merged inside CWallet; no pqhd seed or private descriptor is exported.
            self.wallet('_swapnet_import_htlc',terms.hashlock,terms.claim_key,terms.refund_key,
                        terms.lock_value,local_key['handle'])
        else:
            desc='addr('+c['address']+')'
            info=self.rpc('getdescriptorinfo',desc)
            checked=desc+'#'+info['checksum']
            if self.family!='ltc' or self._watch_descriptors():
                result=self.watch('importdescriptors',[{'desc':checked,'timestamp':'now','active':False}])
            else:
                # A legacy watch-only wallet (Litecoin Core 0.21 has no descriptor wallets).
                result=self.watch('importmulti',[{'scriptPubKey':{'address':c['address']},'timestamp':'now',
                                                  'watchonly':True}],{'rescan':False})
            require(result and result[0].get('success') is True,'WATCH_FAILED','HTLC watch import failed')
        return c
    def _owned(self,script,address=None):
        if address:
            info=self.wallet('getaddressinfo',address)
            return info.get('ismine') is True and info.get('scriptPubKey')==script
        # Native decode usually supplies an address. Fall back to decodescript.
        info=self.rpc('decodescript',script);a=_single_address(info)
        return bool(a and self._owned(script,a))
    def prepare_funding(self,sid,terms,local_key,reservation_id,max_fee_atoms):
        c=self.watch_terms(terms,local_key);self.ready()
        result=create_funded_psbt(self.wallet,[],[{c['address']:coin_string(atoms(terms.amount_atoms))}],0,
                           {'lockUnspents':False,'replaceable':False,'include_unsafe':False,
                            'fee_rate':self.fee_rate,'minconf':self.confirmations},True,
                           request_v0=self.family!='btx',legacy_options=self.family=='ltc')
        fee=to_atoms(result['fee']);require(0<=fee<=atoms(max_fee_atoms),'FEE_CAP','Funding fee exceeds authorization')
        psbt=self.rpc('decodepsbt',result['psbt'])
        decoded=psbt.get('tx') if type(psbt) is dict else None
        require(type(decoded) is dict,'PSBT_VERSION','decodepsbt has no unsigned transaction')
        expected=[];match=[];input_total=0
        for i in decoded['vin']:
            prev=self.rpc('gettxout',i['txid'],i['vout'],True)
            require(prev and prev['confirmations']>=self.confirmations,'INPUT_UNCONFIRMED','Funding input is unconfirmed or spent')
            require(not prev.get('coinbase') or prev['confirmations']>=100,'COINBASE_IMMATURE','Immature input')
            input_total+=to_atoms(prev['value'])
        for i,o in enumerate(decoded['vout']):
            spk=o['scriptPubKey'];value=to_atoms(o['value'])
            if spk['hex']==terms.lock_commitment and value==atoms(terms.amount_atoms):role='htlc';match.append(i)
            else:
                require(self._owned(spk['hex'],_single_address(spk)),'CHANGE_AUTHORITY','Non-wallet output in funding transaction')
                role='change'
            expected.append((spk['hex'],str(value),role))
        require(len(match)==1,'FUNDING_OUTPUT','Expected exactly one exact HTLC output')
        require(input_total-sum(int(o[1]) for o in expected)==fee,'FEE_MISMATCH','Wallet fee does not match chain inputs')
        refund_cap=getattr(terms,'max_refund_fee_atoms',None)
        if refund_cap is not None:
            require(fee+self.initial_spend_fee(refund_cap)<=atoms(max_fee_atoms),
                    'FEE_CAP','Combined funding and refund fees exceed authorization')
        plan=FundingPlan(self.network,sid,reservation_id,self.asset.id,
                         tuple(f"{v['txid']}:{v['vout']}" for v in decoded['vin']),str(input_total),tuple(expected),max_fee_atoms)
        coins=[{'txid':v['txid'],'vout':v['vout']} for v in decoded['vin']]
        # Native lockunspent rejects already-locked inputs. Until this point,
        # decoding and all fee/output checks have no wallet-lock side effects.
        require(self.wallet('lockunspent',False,coins) is True,'COINLOCK','Wallet could not reserve selected inputs')
        try:
            owned={o[0] for o in expected if o[2]=='change'}
            raw=self.adapter.sign_funding(result['psbt'],approved_plan=plan,is_owned_change=lambda x:x in owned)
            tx=self.rpc('decoderawtransaction',raw)
            require(tx['txid']==decoded['txid'],'FUNDING_MALLEATED','Witness signing changed the funding txid')
            ref={'txid':tx['txid'],'vout':match[0]}
            prepared=Prepared(tx['txid'],raw,ref,str(fee),{'plan_id':plan.id,'inputs':list(plan.inputs)})
            self.journal.store.lock_coins(reservation_id,self.asset.id,list(plan.inputs))
            return prepared
        except Exception as error:
            # Only these successfully acquired inputs belong to this attempt.
            # Never unlock every wallet coin or an earlier reservation.
            try:
                require(self.wallet('lockunspent',True,coins) is True,'COINLOCK_CLEANUP','Wallet could not release failed preparation inputs')
            except Exception as cleanup:
                raise SwapError('COINLOCK_CLEANUP','Failed preparation input cleanup needs attention') from cleanup
            raise
    def _dest_script(self,address):
        valid=self.rpc('validateaddress',address)
        require(valid.get('isvalid') is True,'PAYOUT','Invalid payout')
        return valid['scriptPubKey']
    def _single_psbt(self,terms,ref,destination,fee,locktime=0):
        require(0<fee<atoms(terms.amount_atoms),'FEE_CAP','Fee consumes contract')
        psbt=self.rpc('createpsbt',[{'txid':ref['txid'],'vout':ref['vout'],'sequence':0xfffffffd}],
                      [{destination:coin_string(atoms(terms.amount_atoms)-fee)}],locktime,True)
        return add_witness_utxo(psbt,atoms(terms.amount_atoms),terms.lock_commitment)
    def initial_spend_fee(self,cap):
        # PQ witnesses are materially larger than ECDSA. This conservative size
        # estimate is local policy, not a consensus rule; all final fees stay capped.
        target=self.fee_rate*(4500 if self.family=='btx' else 220)
        value=min(atoms(cap),target)
        require(value>0,'FEE_CAP','A positive fee cap is required')
        return value
    def prepare_refund(self,sid,terms,ref,key,fee_atoms=None):
        c=self.watch_terms(terms,key);fee=atoms(fee_atoms) if fee_atoms is not None else self.initial_spend_fee(terms.max_refund_fee_atoms)
        require(fee<=atoms(terms.max_refund_fee_atoms),'FEE_CAP','Refund exceeds agreement fee')
        if self.family=='btx':
            psbt=self._single_psbt(terms,ref,terms.refund_payout,fee,terms.lock_value)
            signed=self.wallet('walletprocesspsbt',psbt,{'p2mr_leaf':{f"{ref['txid']}:{ref['vout']}":1},'finalize':True})
            final=self.rpc('finalizepsbt',signed['psbt'],True)
            require(final.get('complete') is True,'REFUND_UNSIGNED','Native refund could not be presigned')
            raw=final['hex']
        else:
            priv=self.vault.key(key['handle'],family=self.family,genesis=self.asset.genesis,role='refund')
            tx=build_spend(ref['txid'],ref['vout'],atoms(terms.amount_atoms),fee,bytes.fromhex(self._dest_script(terms.refund_payout)),
                           bytes.fromhex(c['script']),priv,refund_height=terms.lock_value,expected_pubkey=bytes.fromhex(terms.refund_key))
            raw=tx.encode().hex()
        dec=self.rpc('decoderawtransaction',raw)
        self._check_spend(dec,terms,ref,terms.refund_payout,fee,refund=True)
        return Prepared(dec['txid'],raw,ref,str(fee),{})
    def prepare_claim_template(self,sid,terms,ref,key,fee_atoms=None,*,replacing=False,allow_late_claim=False):
        c=self.watch_terms(terms,key);fee=atoms(fee_atoms) if fee_atoms is not None else self.initial_spend_fee(terms.max_claim_fee_atoms)
        require(fee<=atoms(terms.max_claim_fee_atoms),'FEE_CAP','Claim exceeds signed fee cap')
        require(fee>0,'FEE_CAP','A positive UTXO claim fee is required')
        report=self.observe(terms,ref)
        # A replacement is built while our own claim is still unconfirmed, so
        # the spend's confirmation count is not the funding depth.
        if replacing:
            obs=report.observation
            require(obs.present and obs.exact_terms and not obs.conflicting,
                    'FUNDING_UNVERIFIED','Claim funding is not available to replace')
            # An unconfirmed claim or refund can still be replaced. A confirmed
            # spend is final. Evicted claims reuse the settled funding check.
            if obs.claimed or obs.refunded:
                require(obs.confirmations==0,'FUNDING_UNVERIFIED','Claim funding is not available to replace')
            else:
                require(obs.settled(self.family,self._policy(),self.now()),
                        'FUNDING_UNVERIFIED','Claim funding is not sufficiently confirmed')
        else:
            require(report.observation.settled(self.family,self._policy(),self.now()) and not report.observation.refunded,
                    'FUNDING_UNVERIFIED','Claim funding is not sufficiently confirmed')
        if self.family=='btx':
            psbt=self._single_psbt(terms,ref,terms.payout,fee)
            presign_opts={'htlc_presign':True,'p2mr_leaf':{f"{ref['txid']}:{ref['vout']}":0},
                          'min_confirmations':self.confirmations,'finalize':False}
            if replacing:
                presign_opts['allow_mempool_spent_funding']=True
                # A late replacement is only for a claim whose preimage is already
                # visible. The first reveal still has to beat the refund lock.
                if report.observation.claimed or allow_late_claim:
                    presign_opts['allow_late_claim']=True
            elif allow_late_claim:
                presign_opts['allow_late_claim']=True
            signed=self.wallet('walletprocesspsbt',psbt,presign_opts)
            require(not signed.get('complete'),'CLAIM_TEMPLATE','Unexpected finalized claim without secret')
            return {'family':'btx','psbt':signed['psbt'],'fee_atoms':str(fee)}
        priv=self.vault.key(key['handle'],family=self.family,genesis=self.asset.genesis,role='claim')
        script=bytes.fromhex(c['script']);tx=Transaction([TxInput(ref['txid'],ref['vout'])],
              [TxOutput(atoms(terms.amount_atoms)-fee,bytes.fromhex(self._dest_script(terms.payout)))])
        signature=sign_digest(priv,tx.sighash_all(0,script,atoms(terms.amount_atoms)))+b'\x01'
        return {'family':self.family,'unsigned':tx.encode().hex(),'signature':signature.hex(),'script':script.hex(),'fee_atoms':str(fee)}
    def finish_claim(self,terms,ref,template,secret):
        require(hashlock(secret)==terms.hashlock,'PREIMAGE','Wrong contract secret')
        fee=atoms(template['fee_atoms']);require(fee<=atoms(terms.max_claim_fee_atoms),'FEE_CAP','Claim fee exceeds agreement')
        if self.family=='btx':
            final=self.rpc('finalizepsbt',template['psbt'],True,[secret.hex()])
            require(final.get('complete') is True,'CLAIM_UNSIGNED','Presigned BTX claim did not finalize')
            raw=final['hex']
        else:
            tx=Transaction.decode(bytes.fromhex(template['unsigned']))
            tx.inputs[0].witness=[bytes.fromhex(template['signature']),secret,b'\x01',bytes.fromhex(template['script'])]
            raw=tx.encode().hex()
        dec=self.rpc('decoderawtransaction',raw);self._check_spend(dec,terms,ref,terms.payout,fee)
        return Prepared(dec['txid'],raw,ref,str(fee),{})
    def _check_spend(self,tx,terms,ref,payout,fee,refund=False):
        require(len(tx['vin'])==1 and len(tx['vout'])==1,'SPEND_SHAPE','Unexpected spending transaction shape')
        i=tx['vin'][0];o=tx['vout'][0]
        require(i['txid']==ref['txid'] and i['vout']==ref['vout'],'SIGNER_SCOPE','Wrong contract input')
        if not refund:require(i.get('sequence',0xffffffff)<=0xfffffffd,'NOT_REPLACEABLE','Claim must signal replacement')
        require(o['scriptPubKey']['hex']==self._dest_script(payout) and to_atoms(o['value'])==atoms(terms.amount_atoms)-fee,
                'SIGNER_SCOPE','Spend payout or amount changed')
        if refund:require(tx['locktime']==terms.lock_value and i['sequence']<0xffffffff,'REFUND_LOCK','Incorrect refund locktime')
    def _policy(self):
        from .policy import SafetyPolicy
        return SafetyPolicy(btx_confirmations=self.confirmations if self.family=='btx' else 20,
                            btc_confirmations=self.confirmations if self.family=='btc' else 6,
                            ltc_confirmations=self.confirmations if self.family=='ltc' else 12)
    def _read_tx(self,txid):
        for fn in (self.wallet,self.watch):
            try:
                w=fn('gettransaction',txid,True)
                d=self.rpc('decoderawtransaction',w['hex'])
                return {**d,**{k:w[k] for k in ('blockhash','confirmations') if k in w}}
            except SwapError:pass
        return self.rpc('getrawtransaction',txid,True)
    def historical_funding_fee(self,terms,ref):
        """Read an adopted transaction's full node fee; never infer missing as zero."""
        require(terms.asset==self.asset.id,'CHAIN','Terms for a different chain')
        self.adapter.check_chain()
        txid=hex32(ref['txid']);vout=integer(ref['vout'],hi=0xffffffff)
        try:tx=self.rpc('getrawtransaction',txid,2)
        except SwapError as error:
            if error.code!='CHAIN_RPC':raise
            tx=None
        # A wallet can locate a confirmed block without txindex. Its signed fee
        # field is deliberately not used as an alternate fee authority.
        if tx is None or (isinstance(tx,dict) and 'fee' not in tx):
            for caller in (self.wallet,self.watch):
                try:hint=caller('gettransaction',txid,True)
                except SwapError as error:
                    if error.code!='CHAIN_RPC':raise
                    continue
                if not isinstance(hint,dict) or hint.get('txid')!=txid or not hint.get('blockhash'):continue
                block=hex32(hint['blockhash'])
                require(self.rpc('getblockheader',block).get('confirmations',0)>0,
                        'CHAIN_CONFLICT','Original funding block is not canonical')
                try:tx=self.rpc('getrawtransaction',txid,2,block)
                except SwapError as error:
                    if error.code!='CHAIN_RPC':raise
                    tx=None
                break  # At most one explicit-block lookup; never scan history.
        require(isinstance(tx,dict),'FUNDING_FEE_UNKNOWN','Original funding fee is unavailable')
        require(tx.get('txid')==txid,'RECOVERY_CONFLICT','Funding transaction identity changed')
        require(tx.get('confirmations',0)>=0,'CHAIN_CONFLICT','Original funding transaction is conflicted')
        if tx.get('blockhash'):
            block=hex32(tx['blockhash'])
            require(self.rpc('getblockheader',block).get('confirmations',0)>0,
                    'CHAIN_CONFLICT','Original funding block is not canonical')
        outputs=tx.get('vout')
        require(isinstance(outputs,list) and vout<len(outputs),'RECOVERY_CONFLICT','Original funding output is unavailable')
        output=outputs[vout]
        require(isinstance(output,dict) and output.get('n')==vout
                and isinstance(output.get('scriptPubKey'),dict)
                and output['scriptPubKey'].get('hex')==terms.lock_commitment
                and _recovery_amount_atoms(output.get('value'))==atoms(terms.amount_atoms),
                'RECOVERY_CONFLICT','Original funding output changed')
        if tx.get('hex'):
            decoded=self.rpc('decoderawtransaction',tx['hex'])
            require(isinstance(decoded,dict) and decoded.get('txid')==txid,
                    'RECOVERY_CONFLICT','Original funding bytes changed')
        value=tx.get('fee')
        require(value is not None,'FUNDING_FEE_UNKNOWN','Node cannot verify the original funding fee')
        return str(_recovery_amount_atoms(value))

    def has_transaction(self,txid):
        # Wallet history survives eviction and reorgs; it is not broadcast proof.
        try:
            entry=self.rpc('getmempoolentry',txid)
        except SwapError as error:
            if error.code!='CHAIN_RPC':raise
        else:
            require(isinstance(entry,dict) and bool(entry),'CHAIN_RESPONSE','Invalid mempool entry')
            return True
        try:tx=self._read_tx(txid)
        except SwapError as error:
            if error.code!='CHAIN_RPC':raise
            return False
        if tx.get('txid')!=txid or not tx.get('blockhash'):return False
        return self.rpc('getblockheader',tx['blockhash']).get('confirmations',0)>0
    def reannounce(self,txid,raw):
        """Have the node announce a transaction that is only in its mempool.

        After a crash the wallet puts its unconfirmed transactions back into
        the local mempool without relaying them, so finding one there does not
        show that any peer has it. Returns False when it is not in the mempool.
        """
        try:self.rpc('getmempoolentry',txid)
        except SwapError as error:
            if error.code!='CHAIN_RPC':raise
            return False
        require(self.broadcast(raw)==txid,'TXID_MISMATCH','Broadcast returned a different transaction id')
        return True
    def broadcast(self,raw):
        # sendrawtransaction has its own fee-rate sanity check. Never bypass it.
        return self.rpc('sendrawtransaction',raw)
    def _wallet_spend(self,ref,funding_height):
        # listsinceblock returns transactions strictly after the anchor block;
        # use the parent block so spends mined in funding_height are included.
        try:since=self.rpc('getblockhash',max(0,funding_height-1))
        except SwapError:return None
        for caller in (getattr(self,'watch',None),self.wallet):
            if not caller:continue
            try:page=caller('listsinceblock',since,1,True)
            except SwapError:continue
            rows=page.get('transactions') if isinstance(page,dict) else None
            if not isinstance(rows,list):continue
            for row in rows:
                txid=row.get('txid') if isinstance(row,dict) else None
                if not isinstance(txid,str):continue
                # A conflicted wallet row stays listed after a claim replaces it.
                # Skipping it lets the block walk see the claim.
                confirmations=row.get('confirmations')
                if type(confirmations) is int and confirmations < 0:continue
                try:tx=self._read_tx(txid)
                except SwapError:continue
                vins=tx.get('vin') if isinstance(tx,dict) else None
                if not isinstance(vins,list):continue
                if any(isinstance(i,dict) and i.get('txid')==ref['txid'] and i.get('vout')==ref['vout'] for i in vins):
                    return tx
        return None
    def _spender_tx(self,txid,blockhash=None):
        # A standard claim padded with many outputs can exceed the 4 MiB RPC cap
        # in verbose form. The embedded bridge reports that as NATIVE_RPC, an
        # external node as RPC_RESPONSE_LIMIT. The hex of any standard
        # transaction fits, so read that and parse inputs and witnesses here.
        args=(txid,True,blockhash) if blockhash else (txid,True)
        try:
            tx=self.rpc('getrawtransaction',*args)
            if isinstance(tx,dict) and isinstance(tx.get('vin'),list) and isinstance(tx.get('txid'),str):return tx
        except SwapError as err:
            if err.code not in ('RPC_RESPONSE_LIMIT','NATIVE_RPC'):
                if blockhash:raise
                tx=self._read_tx(txid)
                if isinstance(tx,dict) and isinstance(tx.get('vin'),list):return tx
                raise
        raw=None
        if not blockhash:
            for caller in (getattr(self,'wallet',None),getattr(self,'watch',None)):
                if not caller:continue
                try:w=caller('gettransaction',txid,True)
                except SwapError:continue
                if isinstance(w,dict) and isinstance(w.get('hex'),str):
                    raw=w['hex'];blockhash=w.get('blockhash') or blockhash;break
        if raw is None:
            rawargs=(txid,False,blockhash) if blockhash else (txid,False)
            raw=self.rpc('getrawtransaction',*rawargs)
        require(isinstance(raw,str),'CHAIN_RESPONSE','Spending transaction hex is unavailable')
        fields=spend_fields(bytes.fromhex(raw))
        tx={'txid':txid,'vin':fields['vin'],'locktime':fields['locktime']}
        if blockhash:tx['blockhash']=blockhash
        return tx
    def _spending(self,ref,terms,funding_height):
        key='spend:'+self.asset.id+':'+ref['txid']+':'+str(ref['vout'])
        cached=self.journal.setting(key,{})
        if not isinstance(cached,dict):cached={}
        if cached.get('txid'):
            try:
                tx=self._spender_tx(cached['txid'])
                if tx.get('blockhash'):
                    if self.rpc('getblockheader',tx['blockhash']).get('confirmations',0)>0:return tx
                elif self.rpc('getmempoolentry',cached['txid']):return tx
            except SwapError:pass
            cached={}
        try:
            rows=self.rpc('gettxspendingprevout',[{'txid':ref['txid'],'vout':ref['vout']}])
            if isinstance(rows,list) and rows and isinstance(rows[0],dict) and rows[0].get('spendingtxid'):
                tx=self._spender_tx(rows[0]['spendingtxid'])
                self.journal.set_setting(key,{'txid':tx['txid']});return tx
        except SwapError:pass
        # Wallet history from the funding block, before one block of full
        # transactions. Never one RPC per transaction, and never 64 blocks
        # on the worker that also has to refund.
        seen=self._wallet_spend(ref,funding_height)
        if seen:self.journal.set_setting(key,{'txid':seen['txid']});return seen
        tip=self.rpc('getblockcount')
        cursor=cached.get('height')
        # A reorg can replace the blocks already walked, and the spend can then be
        # mined below the cursor. Walk again from the funding block, as after a
        # stored spend that is no longer canonical.
        walked=cached.get('hash')
        if type(cursor) is int and type(walked) is str:
            try:canonical=self.rpc('getblockheader',walked).get('confirmations',0)>0
            except SwapError:canonical=False
            if not canonical:cursor=None
        if type(cursor) is int and cursor>tip:return None
        start=cursor if type(cursor) is int and cursor>=funding_height else funding_height
        if start>tip:return None
        blockhash=self.rpc('getblockhash',start)
        tx_index=cached.get('tx_index') if (cursor==start and walked==blockhash and type(cached.get('tx_index')) is int and cached.get('tx_index')>=0) else None
        if tx_index is None:
            try:
                listed=self.rpc('getblock',blockhash,2)
            except SwapError as err:
                # NATIVE_RPC is also how the embedded bridge reports an oversized
                # result. If the node really failed, the next read raises again.
                if err.code not in ('RPC_RESPONSE_LIMIT','NATIVE_RPC'):raise
                tx_index=0
                listed=None
        else:
            listed=None
        if listed is None:
            # Verbose block JSON exceeded the 4 MiB RPC cap. Fall back to verbosity 1
            # (txid list only) and scan a bounded slice per tick so oversized blocks
            # make forward progress without starving the worker or skipping the height.
            summary=self.rpc('getblock',blockhash,1)
            txids=summary.get('tx') if isinstance(summary,dict) else None
            require(isinstance(txids,list),'CHAIN_RESPONSE','Block txid list is unavailable')
            end_index=min(len(txids),tx_index+64)
            for txid in txids[tx_index:end_index]:
                require(isinstance(txid,str),'CHAIN_RESPONSE','Invalid block txid entry')
                tx=self._spender_tx(txid,blockhash)
                vins=tx.get('vin')
                require(isinstance(vins,list),'CHAIN_RESPONSE','Block transaction inputs are unavailable')
                if any(isinstance(i,dict) and i.get('txid')==ref['txid'] and i.get('vout')==ref['vout'] for i in vins):
                    found={**tx,'blockhash':blockhash,'confirmations':tip-start+1}
                    self.journal.set_setting(key,{'txid':txid,'height':start});return found
            if end_index<len(txids):
                self.journal.set_setting(key,{'height':start,'hash':blockhash,'tx_index':end_index})
            else:
                self.journal.set_setting(key,{'height':start+1,'hash':blockhash})
            return None
        txs=listed.get('tx') if isinstance(listed,dict) else None
        require(isinstance(txs,list),'CHAIN_RESPONSE','Block transaction list is unavailable')
        for tx in txs:
            require(isinstance(tx,dict),'CHAIN_RESPONSE','Block transaction is unavailable')
            vins=tx.get('vin')
            require(isinstance(vins,list),'CHAIN_RESPONSE','Block transaction inputs are unavailable')
            if not any(isinstance(i,dict) and i.get('txid')==ref['txid'] and i.get('vout')==ref['vout'] for i in vins):continue
            txid=tx.get('txid')
            require(isinstance(txid,str),'CHAIN_RESPONSE','Block transaction identity is unavailable')
            found={**tx,'blockhash':blockhash,'confirmations':tip-start+1}
            self.journal.set_setting(key,{'txid':txid,'height':start});return found
        self.journal.set_setting(key,{'height':start+1,'hash':blockhash})
        return None
    def observe(self,terms,ref,*,seek_spend=True):
        clock=self.clock();now=self.now()
        if ref is None:return Report(LegObservation(observed_at=now),clock)
        hex32(ref['txid']);integer(ref['vout'],hi=0xffffffff);self.verify_terms(terms)
        try:funding=self._read_tx(ref['txid'])
        except SwapError:
            # A failed history read (bound wallet unloaded, no txindex) is not
            # proof of absence: the UTXO set still shows an unspent lock.
            try:coin=self.rpc('gettxout',ref['txid'],ref['vout'],True)
            except SwapError:coin=None
            if not coin:return Report(LegObservation(observed_at=now),clock)
            return self._unspent_report(terms,coin,clock,now,True,'')
        if ref['vout']>=len(funding['vout']):return Report(LegObservation(conflicting=True,observed_at=now),clock)
        output=funding['vout'][ref['vout']]
        exact=output['scriptPubKey']['hex']==terms.lock_commitment and to_atoms(output['value'])==atoms(terms.amount_atoms)
        conf=0;canonical=True;fund_height=max(0,clock.height-144);blockhash=funding.get('blockhash','')
        if blockhash:
            header=self.rpc('getblockheader',blockhash);conf=max(0,header.get('confirmations',0));canonical=conf>0
            fund_height=header.get('height',fund_height)
        if funding.get('confirmations',0)<0:canonical=False
        coin=self.rpc('gettxout',ref['txid'],ref['vout'],True)
        if coin:return self._unspent_report(terms,coin,clock,now,exact,blockhash)
        # A funding receipt is only a hint. Do not walk blocks for it, and do
        # not call a missing coin a live fund.
        if not seek_spend:
            return Report(LegObservation(conflicting=True,observed_at=now),clock,None,blockhash)
        spending=self._spending(ref,terms,fund_height)
        if not spending:
            if conf==0:
                return Report(LegObservation(observed_at=now),clock,None,'')
            return Report(LegObservation(True,exact,canonical,conf,False,False,False,not exact,now,spend_pending=True),clock,None,blockhash)
        require(isinstance(spending,dict),'CHAIN_RESPONSE','Spending transaction is unavailable')
        vins=spending.get('vin')
        require(isinstance(vins,list),'CHAIN_RESPONSE','Spending inputs are unavailable')
        preimage=None
        for i in vins:
            if not isinstance(i,dict):continue
            if (i.get('txid'),i.get('vout'))==(ref['txid'],ref['vout']):
                witness=i.get('txinwitness',[])
                if not isinstance(witness,list):continue
                for value in witness:
                    if type(value) is str and len(value)==64:
                        try:raw=bytes.fromhex(value)
                        except ValueError:continue
                        if hashlib.sha256(raw).hexdigest()==terms.hashlock:preimage=value
        sconf=0;scanonical=True;sblock=spending.get('blockhash','')
        if sblock:
            h=self.rpc('getblockheader',sblock);sconf=max(0,h.get('confirmations',0));scanonical=sconf>0
        claimed=preimage is not None
        refunded=not claimed and spending.get('locktime',0)>=terms.lock_value
        return Report(LegObservation(True,exact,canonical and scanonical,sconf,False,claimed,refunded,
                                     not exact or not(claimed or refunded),now),clock,preimage,sblock)
    def observe_receipt(self,terms,ref):
        """Counterparty funding hint. Never scans blocks on the worker thread."""
        return self.observe(terms,ref,seek_spend=False)
    def _unspent_report(self,terms,coin,clock,now,exact,blockhash):
        exact=exact and coin['scriptPubKey']['hex']==terms.lock_commitment and to_atoms(coin['value'])==atoms(terms.amount_atoms)
        canonical=coin.get('bestblock')==self.rpc('getbestblockhash')
        conf=coin.get('confirmations',0)
        if coin.get('coinbase') and conf<100:exact=False
        return Report(LegObservation(True,exact,canonical,conf,False,False,False,not exact,now),clock,None,blockhash)
    def _relock_resolved(self, coin):
        locked = self.wallet('listlockunspent')
        if type(locked) is not list:
            return False
        if coin in locked:
            return True

        # A missing UTXO alone does not distinguish a spend from missing history.
        tip = self.rpc('getbestblockhash')
        parent = self.wallet('gettransaction', coin['txid'], True, True)
        if type(parent) is not dict:
            return False
        confirmations = parent.get('confirmations')
        decoded = parent.get('decoded')
        if type(confirmations) is not int or confirmations < 1 or type(decoded) is not dict:
            return False
        outputs = decoded.get('vout')
        if decoded.get('txid') != coin['txid'] or type(outputs) is not list:
            return False
        if not any(type(output) is dict and output.get('n') == coin['vout'] for output in outputs):
            return False
        # Without the mempool overlay, a null result here requires a chain spend.
        return (type(tip) is str and len(tip) == 64
                and self.rpc('gettxout', coin['txid'], coin['vout'], False) is None
                and self.rpc('getbestblockhash') == tip)

    def release_inputs(self, reservation_id):
        """Unlock exactly the wallet inputs recorded for one reservation."""
        with self.journal.store.lock:
            rows = self.journal.store.db.execute(
                'SELECT outpoint FROM coinlocks WHERE chain=? AND reservation_id=?',
                (self.asset.id, reservation_id)).fetchall()
        if not rows:
            return
        locked = self.wallet('listlockunspent')
        require(type(locked) is list, 'COINLOCK', 'Invalid wallet lock list')
        coins = [{'txid': o.rsplit(':', 1)[0], 'vout': int(o.rsplit(':', 1)[1])} for (o,) in rows]
        coins = [coin for coin in coins if coin in locked]
        if coins:
            require(self.wallet('lockunspent', True, coins) is True, 'COINLOCK', 'Wallet could not release unsent inputs')

    def relock(self):
        with self.journal.store.lock:
            rows=self.journal.store.db.execute('SELECT outpoint FROM coinlocks WHERE chain=?',(self.asset.id,)).fetchall()
        if not rows:
            return
        self.wallet('getwalletinfo')
        unresolved = False
        for (outpoint,) in rows:
            txid, vout = outpoint.rsplit(':', 1)
            coin = {'txid': txid, 'vout': int(vout)}
            try:
                if self.wallet('lockunspent', False, [coin]) is True:
                    continue
            except SwapError:
                pass
            try:
                if self._relock_resolved(coin):
                    continue
            except SwapError:
                pass
            unresolved = True
        require(not unresolved, 'COINLOCK', 'Reserved wallet outputs need another lock attempt')
