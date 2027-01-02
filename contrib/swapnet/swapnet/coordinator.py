"""Two-party HTLC execution, including restart/reorg/timeout recovery.

Long leg: initiator funds, responder claims. Short leg: responder funds,
initiator claims. Only independent local chain observations advance settlement.
"""
from dataclasses import asdict
import hashlib
import math
import secrets
import time
from .authorization import Principal,Grant
from .assets import Asset
from .canonical import atoms,hex32,hashlock,digest,exact_fields,integer,loads
from .errors import require,SwapError,RPCConnectionRefused,RPCTransportTimeout
from .machine import Session,decide,_lock_expired
from .policy import SafetyPolicy,Deadline,Mandate
from .quote import Quote,SignedQuote
from .terms import Agreement,LegTerms

TERMINAL={'complete','refunded','cancelled','rejected'}

class Coordinator:
    def __init__(self,journal,authority,drivers,identity,vault,emit,*,clock=None,policy=None,route_guard=None,sign=None):
        self.journal,self.authority,self.drivers,self.identity,self.vault,self.emit=journal,authority,drivers,identity,vault,emit
        self._sign=sign or (lambda message,counterpart_signature:self.identity.sign(message))
        self.now=clock or (lambda:int(time.time()));self.policy=policy or SafetyPolicy();self._cursor='';self._terminal_cursor=''
        self._terminal_due=0;self._retry={};self.route_guard=route_guard
        self._announce_next=0;self._announce=[]
    def _driver(self,asset):
        require(asset in self.drivers,'ASSET_UNAVAILABLE','No qualified local chain driver for this asset')
        return self.drivers[asset]
    def check_funding_budget(self,asset,max_local_fee_atoms,refund_fee_atoms):
        # Only drivers that reserve the refund allowance out of the funding budget check it.
        guard=getattr(self.drivers.get(asset),'check_funding_budget',None)
        if guard is not None:guard(max_local_fee_atoms,refund_fee_atoms)
    def check_route(self,*assets):
        if self.route_guard is not None:self.route_guard(*assets)
    def check_finality(self,*assets):
        self.check_route(*assets)
        # Claims and refunds on an EVM leg are seen at the finalized tag. A lag
        # near the settlement margin lets a deadline pass before they are seen.
        limit=self.policy.max_evm_finality_lag_seconds
        for asset in assets:
            driver=self.drivers.get(asset)
            if driver is not None:
                guard=getattr(driver,'new_trade_ready',None)
                if guard is not None:guard()
            if driver is not None and driver.family=='evm':
                lag=driver.finality_lag()
                require(lag<=limit,'FINALITY_LAG','EVM finality is %d s behind the tip; the limit is %d s'%(lag,limit))
    def _save(self,sid,s,rev):return self.journal.save(sid,s,rev)
    def _save_new(self,sid,body,ctx,budget_quote,mandate_id,maxfee):
        # Driver and vault setup has finished. Keep the debit, quote claim and
        # session in one transaction so failed initialization leaves no hold.
        with self.journal.store.transaction() as db:
            body['reservation_id']=self.authority.reserve(ctx,budget_quote,mandate_id,maxfee,db=db)
            self.journal.claim_quote(body['quote_id'],sid,db=db)
            self.journal.save(sid,body,-1,db=db)
    def _owned(self,ctx,sid):
        require(type(ctx) is Principal,'AUTH','Authenticated RPC principal required')
        rev,s=self.journal.load(sid)
        require(s['principal']==ctx.name or ctx.owner,'FORBIDDEN','Swap belongs to a different principal')
        return rev,s
    def _safe_view(self,sid,s):
        # No private key handles, signed raw transactions, PSBTs or preimages.
        keys=('role','stage','principal','peer','quote_id','agreement_id','secret_exposed','recovery_ready','funding_prepared',
              'funding_broadcast','created_at','updated_at','last_error','last_action','refs','observations','grant_id')
        out={'swap_id':sid,**{k:s[k] for k in keys if k in s}}
        if 'agreement' in s:out['agreement']=s['agreement']
        if s.get('recovery_facts',{}).get('mode')=='observation_only':
            f=s['recovery_facts'];out['recovery']={k:f[k] for k in
                ('mode','status','reason','original','checked_height','checked_at') if k in f}
            if f.get('last_verified'):
                out['recovery']['last_verified']={k:f['last_verified'][k] for k in
                    ('status','original','checked_height','checked_at') if k in f['last_verified']}
            out['recovery']['actions_enabled']=False
        return out
    def get(self,ctx,sid):return self._safe_view(sid,self._owned(ctx,sid)[1])
    def list(self,ctx,limit=100):
        require(type(ctx) is Principal,'AUTH','Authenticated principal required')
        return [self._safe_view(sid,s) for sid,rev,s in self.journal.all(None if ctx.owner else ctx.name,limit,active_first=True)]
    def _deadlines(self,a,b):
        ca,cb=a.clock(),b.clock();now=self.now();self.policy.check_clocks(now,ca,cb)
        target=max(21600,self.policy.reveal_margin_seconds*4)
        short=(Deadline('timestamp',cb.timestamp+target) if b.family=='evm' else
               Deadline('height',cb.height+math.ceil(target/cb.fastest_block_seconds)))
        _,worst=short.remaining(cb)
        # Headroom is planned into the long leg only. Validation stays a strict
        # settlement margin, so a later clock reading still has to clear it.
        span=self.policy.settlement_margin_seconds+self.policy.planning_headroom_seconds
        long=(Deadline('timestamp',ca.timestamp+worst+span) if a.family=='evm' else
              Deadline('height',ca.height+math.ceil((worst+span)/ca.fastest_block_seconds)))
        self.policy.validate_deadlines(long,short,ca,cb,now)
        if a.family=='evm':require(long.value-ca.timestamp<30*86400,'TIMEOUT_RANGE','Long lock exceeds contract duration')
        return long,short
    def start(self,ctx,envelope,rfq,mandate_id,max_local_fee_atoms,refund_fee_atoms,claim_fee_atoms=None):
        require(type(ctx) is Principal,'AUTH','Authenticated principal required')
        q=Quote.parse(envelope['quote']);now=self.now()
        identity=self.identity.address()
        requester=digest('BTX/SWAPNET/REQUESTER/2',{'identity':identity,'nonce':rfq['nonce']})
        SignedQuote(q,envelope['signature']).verify(self.identity.verify,q.network,requester,now)
        require(q.network==self.identity.network,'NETWORK','Quote targets a different BTX network')
        sid=digest('BTX/SWAPNET/SWAP/2',{'quote_id':q.id,'initiator':identity})
        try:_,existing=self._owned(ctx,sid)
        except SwapError as e:
            if e.code!='NOT_FOUND':raise
        else:
            self._retry_proposal(sid,existing,(rfq,mandate_id,max_local_fee_atoms,refund_fee_atoms,
                                             claim_fee_atoms or q.max_receive_network_fee_atoms))
            return self._safe_view(sid,existing)
        self.journal.ensure_capacity()
        a,b=self._driver(q.sell_asset),self._driver(q.buy_asset)
        self.check_funding_budget(q.sell_asset,max_local_fee_atoms,refund_fee_atoms)
        a.ready();b.ready();self.check_finality(q.sell_asset,q.buy_asset)
        self.authority.reserve(ctx,q,mandate_id,max_local_fee_atoms,check_only=True)
        long,short=self._deadlines(a,b)
        ak=a.new_key('refund');bk=b.new_key('claim')
        # A retry after interrupted setup reuses the already-created secret.
        secret_id='secret_'+sid
        if secret_id in self.vault.entries:
            # The entry can be a cache left by a failed new_secret() save, and
            # new_key() above need not write the vault. Persist before proposing.
            self.vault.save()
            h=hashlib.sha256(bytes.fromhex(self.vault.entries[secret_id]['preimage'])).hexdigest()
        else:h=self.vault.new_secret(sid)
        proposal={'quote':envelope,'rfq':rfq,'hashlock':h,'nonce':secrets.token_hex(32),
                  'long_refund_key':ak['public'],'long_refund_payout':ak['payout'],
                  'short_claim_key':bk['public'],'short_claim_payout':bk['payout'],
                  'long_deadline':asdict(long),'short_deadline':asdict(short),
                  'long_refund_fee_atoms':refund_fee_atoms,
                  'short_claim_fee_atoms':claim_fee_atoms or q.max_receive_network_fee_atoms}
        require(atoms(proposal['short_claim_fee_atoms'])<=atoms(q.max_receive_network_fee_atoms),'FEE_CAP','Claim fee exceeds signed quote')
        require(atoms(refund_fee_atoms)<=atoms(max_local_fee_atoms),'FEE_CAP','Refund fee exceeds local authorization')
        s={'principal':ctx.name,'wallet':ctx.wallet,'peer':q.provider,'role':'initiator','stage':'proposed',
           'quote_id':q.id,'quote':envelope,'proposal':proposal,
           'keys':{'refund':ak,'claim':bk},'max_local_fee_atoms':max_local_fee_atoms,
           'secret_exposed':False,'funding_prepared':False,'funding_broadcast':False,'recovery_ready':False,
           'refs':{},'created_at':now,'updated_at':now}
        self._save_new(sid,s,ctx,q,mandate_id,max_local_fee_atoms)
        self.emit(q.provider,'proposal',sid,proposal)
        return self._safe_view(sid,s)
    def _retry_proposal(self,sid,s,requested=None):
        if s['role']!='initiator' or s['stage']!='proposed':return
        p=s['proposal'];now=self.now()
        self.check_route(p['quote']['quote']['sell_asset'],p['quote']['quote']['buy_asset'])
        if self.journal.has_proposal(sid,s['peer'],p,now):return
        require(not self.journal.setting('restored_session:'+sid,False) and not s.get('recovery_facts'),
                'RECOVERY_READ_ONLY','Restored initial intent requires separate recovery')
        require(not any(s.get(k) for k in ('agreement','grant_id','fund_op','refund_op','claim_op',
                    'funding_prepared','funding_broadcast','recovery_ready','secret_exposed','refs'))
                and not self.journal.operations(sid),
                'RECOVERY_CONFLICT','Initial proposal has financial recovery state')
        q=Quote.parse(s['quote']['quote']);rfq=p['rfq']
        requester=digest('BTX/SWAPNET/REQUESTER/2',{'identity':self.identity.address(),'nonce':rfq['nonce']})
        SignedQuote(q,s['quote']['signature']).verify(self.identity.verify,self.identity.network,requester,now)
        require(q.id==s['quote_id'] and q.provider==s['peer'] and p['quote']==s['quote']
                and (rfq['network'],rfq['sell_asset'],rfq['buy_asset'],rfq['sell_atoms'])==
                    (q.network,q.sell_asset,q.buy_asset,q.sell_atoms),
                'RECOVERY_CONFLICT','Saved proposal no longer matches its quote')
        with self.journal.store.lock:
            r=self.journal.store.db.execute(
                'SELECT r.principal,r.quote_id,r.cost,r.state,r.mandate_id,m.body,m.revoked,m.held,m.used '
                'FROM reservations r JOIN mandates m ON m.id=r.mandate_id WHERE r.id=?',
                (s['reservation_id'],)).fetchone()
            grant=self.journal.store.db.execute('SELECT 1 FROM sn_grants WHERE swap_id=?',(sid,)).fetchone()
        require(r and r[0]==s['principal'] and r[1]==q.id and r[3]=='held' and not grant,
                'RESERVATION','Original held reservation is unavailable')
        if requested is not None:
            require(requested==(rfq,r[4],s['max_local_fee_atoms'],p['long_refund_fee_atoms'],p['short_claim_fee_atoms']),
                    'IDEMPOTENCY_CONFLICT','Retry cannot replace the original proposal parameters')
        mandate=Mandate(**loads(r[5]));cost=atoms(q.sell_atoms)+atoms(s['max_local_fee_atoms'])
        require(mandate.id==r[4] and mandate.principal==s['principal'] and mandate.asset==q.sell_asset,
                'MANDATE_SCOPE','Original mandate scope changed')
        require(not r[6] and self.now()<mandate.expires_at,'MANDATE_EXPIRED','Original mandate expired or revoked')
        require(atoms(r[2])==cost and atoms(r[7])>=cost
                and atoms(r[7])+atoms(r[8])<=atoms(mandate.max_total_atoms)
                and atoms(q.sell_atoms)<=atoms(mandate.max_trade_atoms)
                and atoms(s['max_local_fee_atoms'])<=atoms(mandate.max_fee_atoms),
                'BUDGET_LIMIT','Original reservation no longer covers the proposal')
        a,b=self._driver(q.sell_asset),self._driver(q.buy_asset);a.ready();b.ready()
        self.policy.validate_deadlines(Deadline(**p['long_deadline']),Deadline(**p['short_deadline']),
                                       a.clock(),b.clock(),self.now())
        require(q.live(self.now()),'QUOTE_EXPIRED','Original quote expired during retry')
        require(self.now()<mandate.expires_at,'MANDATE_EXPIRED','Original mandate expired during retry')
        self.emit(s['peer'],'proposal',sid,p)
    def receive_proposal(self,sender,sid,p,market):
        exact_fields(p,{'quote','rfq','hashlock','nonce','long_refund_key','long_refund_payout',
                        'short_claim_key','short_claim_payout','long_deadline','short_deadline',
                        'long_refund_fee_atoms','short_claim_fee_atoms'})
        q=Quote.parse(p['quote']['quote']);now=self.now();me=self.identity.address()
        require(q.network==self.identity.network and q.provider==me,'QUOTE_BINDING','Quote belongs to another maker/network')
        require(sid==digest('BTX/SWAPNET/SWAP/2',{'quote_id':q.id,'initiator':sender}),'SESSION_BINDING','Wrong swap id')
        requester=digest('BTX/SWAPNET/REQUESTER/2',{'identity':sender,'nonce':p['rfq']['nonce']})
        SignedQuote(q,p['quote']['signature']).verify(self.identity.verify,q.network,requester,now)
        require((q.sell_asset,q.buy_asset,q.sell_atoms)==(p['rfq']['sell_asset'],p['rfq']['buy_asset'],p['rfq']['sell_atoms']),
                'RFQ_BINDING','Quote differs from request')
        try:
            _,old=self.journal.load(sid)
            require(old['peer']==sender,'SESSION_BINDING','Session peer mismatch')
            if old['stage']=='offered':self.emit(sender,'agreement',sid,{'agreement':old['agreement'],'responder_signature':old['signatures']['responder']})
            return
        except SwapError as e:
            if e.code!='NOT_FOUND':raise
        self.journal.ensure_capacity()
        # market comes from a local, owner-authenticated persistent policy, not p.
        require(market['market']['sell_asset']==q.sell_asset and market['market']['buy_asset']==q.buy_asset,'MARKET','Market pair changed')
        require(now<market['market']['expires_at'],'MARKET_EXPIRED','Maker policy expired')
        from .marketmaker import Market
        pricing=Market(**market['market'])
        require(pricing.output(q.sell_atoms)==atoms(q.buy_atoms) and pricing.maker_fee_atoms==q.maker_fee_atoms,
                'MARKET_PRICE','Quoted price is not currently authorized')
        ctx=Principal(market['principal'],False,market.get('wallet',''))
        maxfee=market['max_local_fee_atoms']
        # A policy saved before this check can still carry an unfundable budget.
        self.check_funding_budget(q.buy_asset,maxfee,market['refund_fee_atoms'])
        # Reverse quote solely represents the maker's own mandate debit; the
        # bilateral agreement remains bound to the original signed quote.
        reverse=Quote(q.network,sender,digest('BTX/SWAPNET/MAKER/2',{'swap_id':sid}),q.nonce,q.sequence,
                      q.buy_asset,q.sell_asset,str(atoms(q.buy_atoms)-atoms(q.maker_fee_atoms)),q.sell_atoms,'0','0',q.issued_at,q.expires_at)
        self.authority.reserve(ctx,reverse,market['mandate_id'],maxfee,check_only=True)
        a,b=self._driver(q.sell_asset),self._driver(q.buy_asset);a.ready();b.ready()
        self.check_finality(q.sell_asset,q.buy_asset)
        long,short=Deadline(**p['long_deadline']),Deadline(**p['short_deadline'])
        # ready() and clock() are RPCs. Their observed_at is after the now
        # captured for the quote, so the deadline check has to read the clock again.
        self.policy.validate_deadlines(long,short,a.clock(),b.clock(),self.now())
        ak=a.new_key('claim');bk=b.new_key('refund')
        long_fee=market['claim_fee_atoms'];short_fee=market['refund_fee_atoms']
        h=hex32(p['hashlock'])
        la=LegTerms(q.sell_asset,q.sell_atoms,h,ak['public'],p['long_refund_key'],ak['payout'],p['long_refund_payout'],
                    long.domain,long.value,a.commitment(h,ak['public'],p['long_refund_key'],long.value),long_fee,p['long_refund_fee_atoms'])
        lb=LegTerms(q.buy_asset,str(atoms(q.buy_atoms)-atoms(q.maker_fee_atoms)),h,p['short_claim_key'],bk['public'],
                    p['short_claim_payout'],bk['payout'],short.domain,short.value,
                    b.commitment(h,p['short_claim_key'],bk['public'],short.value),p['short_claim_fee_atoms'],short_fee)
        agr=Agreement(q.network,q.id,sender,me,hex32(p['nonce']),la,lb)
        require(atoms(lb.max_claim_fee_atoms)<=atoms(q.max_receive_network_fee_atoms),'FEE_CAP','Claim fee changed')
        a.watch_terms(la,ak);b.watch_terms(lb,bk)
        sig=self._sign(agr.signing_message,p['quote']['signature'])
        s={'principal':ctx.name,'wallet':ctx.wallet,'peer':sender,'role':'responder','stage':'offered',
           'quote_id':q.id,'quote':p['quote'],'proposal':p,
           'keys':{'refund':bk,'claim':ak},'max_local_fee_atoms':maxfee,'agreement':asdict(agr),'agreement_id':agr.id,
           'signatures':{'responder':sig},'secret_exposed':False,'funding_prepared':False,'funding_broadcast':False,
           'recovery_ready':False,'refs':{},'created_at':now,'updated_at':now}
        self._save_new(sid,s,ctx,reverse,market['mandate_id'],maxfee)
        self.emit(sender,'agreement',sid,{'agreement':asdict(agr),'responder_signature':sig})
    def receive_agreement(self,sender,sid,body):
        exact_fields(body,{'agreement','responder_signature'});rev,s=self.journal.load(sid)
        require(s['role']=='initiator' and s['peer']==sender and s['stage'] not in TERMINAL,'SESSION_BINDING','Unexpected agreement')
        agr=Agreement.parse(body['agreement']);p=s['proposal'];q=Quote.parse(s['quote']['quote'])
        if s.get('agreement_id'):
            require(s['agreement_id']==agr.id,'AGREEMENT_CHANGED','Committed agreement cannot be replaced')
            self.emit(sender,'commit',sid,{'agreement_id':agr.id,'signatures':s['signatures']})
            return
        require(agr.initiator==self.identity.address() and agr.responder==sender,'AGREEMENT_BINDING','Wrong counterparties')
        require(agr.nonce==p['nonce'] and agr.long_leg.hashlock==p['hashlock'],'AGREEMENT_BINDING','Secret/nonce changed')
        la,lb=agr.long_leg,agr.short_leg
        self.check_route(la.asset,lb.asset)
        require((la.refund_key,la.refund_payout,lb.claim_key,lb.payout)==
                (p['long_refund_key'],p['long_refund_payout'],p['short_claim_key'],p['short_claim_payout']),
                'PAYOUT_CHANGED','Counterparty changed initiator-controlled keys or payouts')
        require((la.lock_domain,la.lock_value)==(p['long_deadline']['domain'],p['long_deadline']['value']) and
                (lb.lock_domain,lb.lock_value)==(p['short_deadline']['domain'],p['short_deadline']['value']),
                'TIMEOUT_CHANGED','Counterparty changed proposed deadlines')
        require(la.max_refund_fee_atoms==p['long_refund_fee_atoms'] and lb.max_claim_fee_atoms==p['short_claim_fee_atoms'],
                'FEE_CAP','Counterparty changed authorized fee limits')
        a,b=self._driver(la.asset),self._driver(lb.asset)
        a.verify_terms(la);b.verify_terms(lb)
        self.policy.validate_deadlines(Deadline(la.lock_domain,la.lock_value),Deadline(lb.lock_domain,lb.lock_value),a.clock(),b.clock(),self.now())
        require(self.identity.verify(sender,body['responder_signature'],agr.signing_message),'BAD_SIGNATURE','Maker agreement signature invalid')
        sigs={'initiator':self._sign(agr.signing_message,s['quote']['signature']),'responder':body['responder_signature']}
        agr.verify(q,sigs,self.identity.verify)
        a.watch_terms(la,s['keys']['refund']);b.watch_terms(lb,s['keys']['claim'])
        s.update(agreement=asdict(agr),agreement_id=agr.id,signatures=sigs,stage='committed',updated_at=self.now())
        s['grant_id']=self._grant(sid,s,agr);self._save(sid,s,rev)
        self.emit(sender,'commit',sid,{'agreement_id':agr.id,'signatures':sigs})
    def receive_commit(self,sender,sid,body):
        exact_fields(body,{'agreement_id','signatures'});rev,s=self.journal.load(sid)
        require(s['role']=='responder' and s['peer']==sender and s['stage'] not in {'cancelled','rejected'},'SESSION_BINDING','Unexpected commit')
        agr=Agreement.parse(s['agreement']);require(body['agreement_id']==agr.id,'AGREEMENT_BINDING','Wrong commit')
        agr.verify(Quote.parse(s['quote']['quote']),body['signatures'],self.identity.verify)
        if s['stage']!='offered':return
        self.check_route(agr.long_leg.asset,agr.short_leg.asset)
        s.update(signatures=body['signatures'],stage='committed',updated_at=self.now())
        s['grant_id']=self._grant(sid,s,agr);self._save(sid,s,rev)
    def _grant(self,sid,s,agr):
        own=agr.long_leg if s['role']=='initiator' else agr.short_leg
        incoming=agr.short_leg if s['role']=='initiator' else agr.long_leg
        g=Grant(s['principal'],sid,agr.id,s['reservation_id'],own.asset,own.amount_atoms,s['max_local_fee_atoms'],
                own.lock_commitment,own.refund_payout,incoming.payout,self.authority.reservation_expiry(s['reservation_id']))
        return self.authority.grant(Principal(s['principal'],False,s.get('wallet','')),g)
    def receive_reference(self,sender,sid,body):
        exact_fields(body,{'agreement_id','leg','reference'});rev,s=self.journal.load(sid)
        require(s['peer']==sender and s.get('agreement_id')==body['agreement_id'],'SESSION_BINDING','Wrong funding receipt')
        expected='b' if s['role']=='initiator' else 'a'
        require(body['leg']==expected,'LEG_SCOPE','Peer cannot supply local funding reference')
        ref=body['reference'];require(type(ref) is dict,'REFERENCE','Invalid transaction reference')
        agr=Agreement.parse(s['agreement']);leg=agr.short_leg if expected=='b' else agr.long_leg
        if Asset.parse(leg.asset).family in {'btx','btc','ltc'}:
            exact_fields(ref,{'txid','vout'});hex32(ref['txid']);integer(ref['vout'],hi=0xffffffff)
        else:
            exact_fields(ref,{'txid','lock_id','salt'});hex32(ref['txid'].removeprefix('0x'));hex32(ref['lock_id']);hex32(ref['salt'])
            self._driver(leg.asset).verify_reference(sid,leg,ref)
        # A repeated receipt for the reference already stored is a replay. The
        # output may have been claimed or refunded since. A new or replaced
        # reference must still be the live agreed output.
        if expected in s['refs']:
            require(s['refs'][expected]==ref,'FUNDING_REPLACED','Counterparty attempted to change funding reference')
            return
        report=self._funding_report(self._driver(leg.asset),leg,ref)
        obs=report.observation
        # A receipt is not itself a fund. It must already be the live agreed
        # output: present, exact, canonical, and neither claimed nor refunded.
        require(obs.present and obs.exact_terms and obs.canonical and not obs.conflicting
                and not obs.claimed and not obs.refunded,
                'FUNDING_UNVERIFIED','Funding receipt does not match the agreed output')
        s['refs'][expected]=ref;s['updated_at']=self.now();self._save(sid,s,rev)
    def _funding_report(self,driver,leg,ref):
        receipt=getattr(driver,'observe_receipt',None)
        if callable(receipt):return receipt(leg,ref)
        return driver.observe(leg,ref)
    def _before_short_funding(self,s,agr):
        """Responder funding only. Refuse a short leg the initiator can no longer claim,
        and refuse a long leg that is not a settled unspent lock. A receipt is not enough."""
        long,short=agr.long_leg,agr.short_leg
        a,b=self._driver(long.asset),self._driver(short.asset)
        now=self.now();ca,cb=a.clock(),b.clock()
        self.policy.validate_deadlines(Deadline(long.lock_domain,long.lock_value),
                                       Deadline(short.lock_domain,short.lock_value),ca,cb,now)
        if b.family=='evm':
            # A stuck tip overstates the time left, as in validate_deadlines: spend its age.
            remain=Deadline(short.lock_domain,short.lock_value).remaining(cb)[0]-cb.tip_age(now)
            confirm_wait=self.policy.confirmations('evm')*cb.fastest_block_seconds
            require(remain>b.finality_lag()+self.policy.reveal_margin_seconds+confirm_wait,
                    'LATE_REVEAL','Short leg would be funded too late for the initiator to claim')
        ref=s['refs'].get('a')
        require(ref,'FUNDING_UNVERIFIED','Initiator funding receipt is not a settled unspent lock')
        report=self._funding_report(a,long,ref);obs=report.observation
        require(obs.settled(a.family,self.policy,now) and not obs.claimed and not obs.refunded,
                'FUNDING_UNVERIFIED','Initiator funding receipt is not a settled unspent lock')
    def _may_resend_funding(self,s,agr):
        """A funding no peer may have yet is new money at risk each time it is sent.

        The claim path of a UTXO lock never expires. A short leg that appears
        after the long leg is gone can be claimed with nothing given in return.
        """
        a,b=self._driver(agr.long_leg.asset),self._driver(agr.short_leg.asset)
        try:
            if s['role']=='responder':
                # The EVM contract refuses a claim past the lock, and a held nonce blocks later payments.
                if b.family!='evm':self._before_short_funding(s,agr)
            elif s['secret_exposed'] and not s.get('observations',{}).get('b',{}).get('claimed'):
                self.policy.validate_deadlines(Deadline(agr.long_leg.lock_domain,agr.long_leg.lock_value),
                    Deadline(agr.short_leg.lock_domain,agr.short_leg.lock_value),a.clock(),b.clock(),self.now())
        except SwapError:return False
        return True
    def cancel(self,ctx,sid):
        rev,s=self._owned(ctx,sid)
        require(not self._imported_unknown(sid,s),'RECOVERY_READ_ONLY','Imported payment state is unresolved')
        if self._funding_never_sent(sid,s):return self._close_unsent(sid,s,rev,'cancelled_unsent_funding')
        require(not s['funding_prepared'] and not s['funding_broadcast'],'FUNDS_LOCKED','Prepared/funded swaps require refund recovery')
        if s['stage']=='cancelled':return self._safe_view(sid,s)
        s['stage']='cancelled';s['updated_at']=self.now()
        self.journal.close_unfunded_terminal(sid,s,rev)
        self.emit(s['peer'],'cancel',sid,{'quote_id':s['quote_id']})
        return self._safe_view(sid,s)
    @staticmethod
    def _unfundable(s):
        return s['stage']=='committed' and not s['funding_prepared'] and not s['funding_broadcast']
    def _may_close_unfunded(self,sid,s):
        # A restored initiator has lost its local funding flags; its lock may
        # already be on chain. Leave it to the restore and adoption path
        # instead of cancelling it and losing track of the refund. (A restored
        # responder past its short lock is already in the discovery path.)
        return self._unfundable(s) and not self.journal.setting('restored_session:'+sid,False)
    def _close_unfunded(self,sid,s,rev,reason):
        # cancel() keeps last_error, so the funding error that led here stays visible.
        s['last_action']=reason;s['updated_at']=self.now();self._save(sid,s,rev)
        self.cancel(Principal(s['principal'],False,s.get('wallet','')),sid)
    def _funding_never_sent(self,sid,s):
        """Signed UTXO funding that did not leave this process and never can."""
        if (s['stage'] not in {'committed','prepared'} or s['funding_broadcast'] or s['secret_exposed']
                or not s.get('grant_id') or 'agreement' not in s
                or self.journal.setting('restored_session:'+sid,False)):return False
        _,own,_,_=self._own(s,Agreement.parse(s['agreement']))
        # An EVM funding also holds an account nonce; it keeps the old path.
        if Asset.parse(own.asset).family=='evm':return False
        return (self.journal.has_unsent_funding(sid,s['reservation_id'])
                and (self.authority.funding_unsendable(s['grant_id'])
                     or s['funding_prepared'] and not self.authority.permit_existing_funding(s['grant_id'])
                     and self._own_lock_expired(own)))
    def _own_lock_expired(self,own):
        clock=self._driver(own.asset).clock();self.policy.check_clocks(self.now(),clock)
        return _lock_expired(clock,Deadline(own.lock_domain,own.lock_value))
    def _close_unsent(self,sid,s,rev,reason):
        name,own,_,_=self._own(s,Agreement.parse(s['agreement']));driver=self._driver(own.asset)
        for op in self.journal.operations(sid):
            require(not driver.has_transaction(op['txid']),'FUNDS_LOCKED','Prepared transaction is on the network')
        # Unlock first: the coin locks in the journal are the record of what to
        # unlock, and a crash in between only repeats this step.
        driver.release_inputs(s['reservation_id'])
        s['refs'].pop(name,None);s.pop('fund_op',None);s.pop('refund_op',None)
        s.update(stage='cancelled',funding_prepared=False,recovery_ready=False,last_action=reason,updated_at=self.now())
        self.journal.close_unsent_funding(sid,s,rev,self.now(),
            lock_expired=not self.authority.funding_unsendable(s['grant_id']))
        self.emit(s['peer'],'cancel',sid,{'quote_id':s['quote_id']})
        return self._safe_view(sid,s)
    def receive_cancel(self,sender,sid,body):
        rev,s=self.journal.load(sid);require(s['peer']==sender,'SESSION_BINDING','Wrong cancelling peer')
        if not s['funding_prepared'] and s['stage'] not in TERMINAL:self.cancel(Principal(s['principal']),sid)
    def receive_decline(self,sender,sid,body):
        try:rev,s=self.journal.load(sid)
        except SwapError:return
        if s['peer']!=sender or s['funding_prepared'] or s['funding_broadcast'] or s['stage'] in TERMINAL:return
        if self._imported_unknown(sid,s):return
        s['stage']='rejected';s['decline']={'code':body['code'],'message':body['message']}
        s['updated_at']=self.now();self.journal.close_unfunded_terminal(sid,s,rev)
    def _persist_prepared(self,sid,asset,kind,prepared,*,reference=None):
        ref=prepared.reference if prepared.reference else (reference if reference is not None else prepared.reference)
        return self.journal.prepare(sid,asset,kind,prepared.txid,prepared.raw,
                                    {**prepared.metadata,'reference':ref,'fee_atoms':prepared.fee_atoms})
    def _own(self,s,agr):
        return (('a',agr.long_leg,'b',agr.short_leg) if s['role']=='initiator' else ('b',agr.short_leg,'a',agr.long_leg))
    def _prepare(self,sid,s,rev,agr):
        self._require_effect(sid,s)
        if s['role']=='responder':self._before_short_funding(s,agr)
        own_name,own,incoming_name,incoming=self._own(s,agr)
        driver=self._driver(own.asset);incoming_driver=self._driver(incoming.asset)
        if incoming_driver.family=='evm' and hasattr(incoming_driver,'claim_account_can_cover'):
            incoming_driver.claim_account_can_cover(incoming.max_claim_fee_atoms)
        if s['role']=='responder' and 'claim_template' not in s:
            s['claim_template']=incoming_driver.prepare_claim_template(sid,incoming,s['refs'][incoming_name],s['keys']['claim'])
            rev=self._save(sid,s,rev)
        # The operation WAL is the recovery authority if a crash happened after a
        # signed transaction was committed but before its session pointer was saved.
        prior=[o for o in self.journal.operations(sid,private=True) if o['kind']=='fund' and o['asset']==own.asset]
        require(len(prior)<=1,'RECOVERY_CONFLICT','Multiple prepared funding records; refuse alternate spend')
        adopted=None
        if prior:
            from .drivers import Prepared
            op=prior[0];m=op['metadata']
            funded=Prepared(op['txid'],op['raw'],m['reference'],m['fee_atoms'],m)
        else:
            from .funding_scan import find_funding_output
            # A committed restore has no funding record. Adopt an exact unspent
            # lock, or the EVM lock already stored under its deterministic id,
            # instead of building a second one. A restored BTX or Bitcoin session
            # also adopts a lock that is no longer unspent. A failed lookup raises.
            adopted=find_funding_output(driver,own,sid, recover_history=(
                driver.family in ('btc', 'ltc', 'btx') and self.journal.setting('restored_session:'+sid, False)))
            if adopted:
                if 'lock_id' in adopted:
                    ref={'txid':adopted['txid'],'lock_id':adopted['lock_id'],'salt':adopted['salt']}
                    funded=None
                else:
                    ref={'txid':adopted['txid'],'vout':adopted['vout']}
                    if adopted.get('raw'):
                        from .drivers import Prepared
                        funded=Prepared(adopted['txid'],adopted['raw'],ref,'0',{'adopted_output':True})
                    else:
                        funded=None
            else:
                # Only new funding needs live funding authority. A lock that is
                # already on chain is adopted and given its refund even after the
                # grant or mandate has expired or been revoked.
                self.authority.check(s['grant_id'],agr.id,kind='fund',asset=own.asset,amount_atoms=own.amount_atoms,
                                     fee_atoms=s['max_local_fee_atoms'],funding_script=own.lock_commitment)
                funded=driver.prepare_funding(sid,own,s['keys']['refund'],s['reservation_id'],s['max_local_fee_atoms'])
        # No broadcast until BOTH immutable funding and refund records are durable.
        # An adopted output has no new funding transaction to persist or broadcast.
        if funded is not None:
            s['fund_op']=self._persist_prepared(sid,own.asset,'fund',funded)
            s['refs'][own_name]=funded.reference
        else:
            s['refs'][own_name]=ref
        funding_fee=funded.fee_atoms if funded is not None else '0'
        self.authority.check(s['grant_id'],agr.id,kind='refund',asset=own.asset,
                             fee_atoms=own.max_refund_fee_atoms,destination=own.refund_payout)
        if driver.family=='evm':
            s['evm_refund_plan']=driver.refund_plan(sid,own,s['refs'][own_name],s['keys']['refund'],str(atoms(s['max_local_fee_atoms'])-atoms(funding_fee)))
        else:
            previous=[o for o in self.journal.operations(sid,private=True) if o['kind']=='refund' and o['asset']==own.asset]
            if previous:
                from .drivers import Prepared
                op=previous[-1];m=op['metadata'];refund=Prepared(op['txid'],op['raw'],m['reference'],m['fee_atoms'],m)
            else:refund=driver.prepare_refund(sid,own,s['refs'][own_name],s['keys']['refund'])
            require(atoms(funding_fee)+atoms(refund.fee_atoms)<=atoms(s['max_local_fee_atoms']),
                    'FEE_CAP','Combined funding/refund exposure exceeds local fee budget')
            s['refund_op']=self._persist_prepared(sid,own.asset,'refund',refund)
        s.update(funding_prepared=True,recovery_ready=True,stage='prepared',updated_at=self.now())
        if adopted:
            s['funding_broadcast']=True
            s['stage']='funded'
            self.authority.mark_consumed(s['grant_id'])
            self.emit(s['peer'],'funded',sid,{'agreement_id':agr.id,'leg':own_name,'reference':s['refs'][own_name]})
        rev=self._save(sid,s,rev);self.journal.checkpoint();return rev
    def _fund(self,sid,s,rev,agr):
        self._require_effect(sid,s)
        if s['role']=='responder':self._before_short_funding(s,agr)
        own_name,own,_,_=self._own(s,agr)
        require(s.get('fund_op') and (s.get('refund_op') or s.get('evm_refund_plan')) and s['recovery_ready'],'RECOVERY_MISSING','Durable refund missing')
        # Consumption is durable before bytes can escape. Revocation cannot cancel
        # this already-prepared recovery obligation or cause alternate funding.
        if not self.authority.permit_existing_funding(s['grant_id']):
            self.authority.check(s['grant_id'],agr.id,kind='fund',asset=own.asset,
                                 amount_atoms=own.amount_atoms,fee_atoms=s['max_local_fee_atoms'],funding_script=own.lock_commitment)
        # Persist the authenticated reference before funding can escape. It is only
        # a hint: the counterparty still reads and validates its own full node.
        self.emit(s['peer'],'funded',sid,{'agreement_id':agr.id,'leg':own_name,'reference':s['refs'][own_name]})
        self.authority.mark_consumed(s['grant_id'])
        self.journal.broadcast(s['fund_op'],self._driver(own.asset))
        s.update(funding_broadcast=True,stage='funded',updated_at=self.now());rev=self._save(sid,s,rev)
        self.emit(s['peer'],'funded',sid,{'agreement_id':agr.id,'leg':own_name,'reference':s['refs'][own_name]})
        return rev
    def _claim(self,sid,s,rev,agr):
        self._require_effect(sid,s)
        _,_,incoming_name,incoming=self._own(s,agr);driver=self._driver(incoming.asset)
        if 'claim_template' not in s:
            # Rebuild after exposure may skip the refund-final check only when a
            # claim transaction was already prepared. A first reveal still refuses
            # once the refund path is final.
            if driver.family=='btx' and s.get('secret_exposed') and (s.get('claim_op') or s.get('role')=='responder'):
                s['claim_template']=driver.prepare_claim_template(sid,incoming,s['refs'][incoming_name],s['keys']['claim'],allow_late_claim=True)
            else:
                s['claim_template']=driver.prepare_claim_template(sid,incoming,s['refs'][incoming_name],s['keys']['claim'])
            rev=self._save(sid,s,rev)
        secret=(self.vault.secret(sid,incoming.hashlock) if s['role']=='initiator' else
                self.vault.secret(sid,incoming.hashlock))
        if not s['secret_exposed']:
            s['secret_exposed']=True;s['stage']='secret_exposed';rev=self._save(sid,s,rev);self.journal.checkpoint()
        if not s.get('claim_op'):
            previous=[o for o in self.journal.operations(sid,private=True) if o['kind']=='claim' and o['asset']==incoming.asset]
            if previous:
                from .drivers import Prepared
                op=previous[-1];m=op['metadata'];claim=Prepared(op['txid'],op['raw'],m['reference'],m['fee_atoms'],m)
            else:claim=driver.finish_claim(incoming,s['refs'][incoming_name],s['claim_template'],secret)
            s['claim_op']=self._persist_prepared(sid,incoming.asset,'claim',claim);rev=self._save(sid,s,rev)
        self.journal.broadcast(s['claim_op'],driver)
        s['claim_broadcast']=True;s['stage']='claim_broadcast';s['updated_at']=self.now();return self._save(sid,s,rev)
    def _imported_unknown(self,sid,s):
        if s.get('recovery_facts',{}).get('mode')=='observation_only':return True
        if (not self.journal.setting('restored_session:'+sid,False)
                or s.get('stage')!='committed' or not s.get('agreement')):return False
        agr=Agreement.parse(s['agreement']);name,own,_,_=self._own(s,agr)
        if Asset.parse(own.asset).family not in {'btc','ltc'}:return False
        if (s.get('funding_prepared') or s.get('funding_broadcast') or s.get('recovery_ready')
                or s['refs'].get(name)):return False
        return not any(o['asset']==own.asset and o['kind'] in {'fund','refund'}
                       for o in self.journal.operations(sid))
    def _observation_only(self,sid,s):
        if s.get('recovery_facts',{}).get('mode')=='observation_only':return True
        if not self._imported_unknown(sid,s):return False
        agr=Agreement.parse(s['agreement']);_,own,_,_=self._own(s,agr)
        clock=self._driver(own.asset).clock();self.policy.check_clocks(self.now(),clock)
        return own.lock_domain=='height' and clock.height>=own.lock_value
    def _require_effect(self,sid,s):
        require(not self._observation_only(sid,s),'RECOVERY_READ_ONLY',
                'Expired restored session is observation-only')
    def _discover_only(self,sid,s,rev,agr):
        from .funding_scan import find_funding_output
        from .adapters import to_atoms
        name,own,_,_=self._own(s,agr);driver=self._driver(own.asset)
        old=s.get('recovery_facts',{})
        require(not old or old.get('agreement_id')==agr.id,'RECOVERY_CONFLICT','Recovery agreement changed')
        if not old:
            old={'mode':'observation_only','agreement_id':agr.id,'status':'unresolved',
                 'reason':'EXPIRED_BACKUP_READ_ONLY'}
            s['recovery_facts']=old;s['last_action']='read_only_recovery'
            rev=self._save(sid,s,rev) # Fail before I/O; never fall through to spending.
        facts=dict(old)
        try:
            clock=driver.clock();self.policy.check_clocks(self.now(),clock)
            facts['checked_height']=clock.height
            ref=facts.get('original')
            if ref is None:
                ref=find_funding_output(driver,own,sid,recover_history=True)
                require(ref is not None,'RECOVERY_UNRESOLVED','Original payment is unresolved')
                facts['original']={'txid':ref['txid'],'vout':ref['vout']}
            report=driver.observe(own,facts['original']);obs=report.observation
            self.policy.check_clocks(self.now(),report.clock)
            if not obs.present:
                facts.update(status='unresolved',reason='ORIGINAL_UNAVAILABLE')
            elif not obs.exact_terms or not obs.canonical or obs.conflicting:
                facts.update(status='conflicting',reason='ORIGINAL_CONFLICT')
            elif (obs.claimed or obs.refunded) and obs.settled(driver.family,self.policy,self.now()):
                facts.update(status='original_claimed' if obs.claimed else 'original_refunded',
                             reason='EXPIRED_BACKUP_READ_ONLY')
            else:
                coin=driver.rpc('gettxout',ref['txid'],ref['vout'],True)
                if coin:
                    require(coin['scriptPubKey']['hex']==own.lock_commitment
                            and to_atoms(coin['value'])==atoms(own.amount_atoms),
                            'RECOVERY_CONFLICT','Live output changed')
                facts.update(status='original_unspent' if coin else 'spend_lookup_pending',
                             reason='EXPIRED_BACKUP_READ_ONLY')
        except SwapError as error:
            facts.update(status='unresolved',reason=error.code)
        if facts.get('status') in {'original_unspent','original_claimed','original_refunded'}:
            verified={k:facts[k] for k in ('status','original','checked_height') if k in facts}
            previous=old.get('last_verified',{})
            if verified!={k:v for k,v in previous.items() if k!='checked_at'}:
                verified['checked_at']=self.now();facts['last_verified']=verified
        if facts!=old:
            facts['checked_at']=self.now();s['recovery_facts']=facts
            s['last_action']='read_only_recovery';self._save(sid,s,rev)
        # No normal execution refs/flags, secret, operation or financial mutation.

    def tick_one(self,sid):
        rev,s=self.journal.load(sid)
        if s['stage'] in {'proposed','offered'}:
            # Sessions before commitment expire without funding; release held budget.
            q=Quote.parse(s['quote']['quote'])
            if self.now()>q.expires_at+600:
                self.cancel(Principal(s['principal']),sid)
            return
        if s['stage'] in {'cancelled','rejected'} or 'agreement' not in s:return
        require(type(s.get('refs')) is dict,'SESSION','Invalid session refs')
        agr=Agreement.parse(s['agreement'])
        if self._observation_only(sid,s):
            self._discover_only(sid,s,rev,agr);return
        if self._funding_never_sent(sid,s):
            self._close_unsent(sid,s,rev,'closed_unsent_funding');return
        if s['role']=='initiator' and self._may_close_unfunded(sid,s) and self.authority.funding_closed(s['grant_id']):
            # The initiator funds first. Without a valid grant it never will, and a grant is
            # never renewed. Close and tell the responder, which then releases its budget.
            return self._close_unfunded(sid,s,rev,'funding_authorization_expired')
        a,b=self._driver(agr.long_leg.asset),self._driver(agr.short_leg.asset)
        # The counterparty leg must not block a mature local refund or claim.
        if s['role']=='initiator':
            ra=self._observe(a,agr.long_leg,s['refs'].get('a'),required=True)
            rev=self._note_own_funding(sid,s,rev,ra)
            try:
                rb=self._observe(b,agr.short_leg,s['refs'].get('b'),required=False)
            except SwapError as error:
                if not self._unavailable_rpc_error(error) or not self._refund_without_bitcoin(sid,s,rev,agr,a,ra):
                    raise
                return
        else:
            try:
                ra=self._observe(a,agr.long_leg,s['refs'].get('a'),required=False)
            except SwapError as error:
                if not self._unavailable_rpc_error(error):
                    raise
                return self._tick_responder_without_counterparty(sid,s,rev,agr,b,error)
            rb=self._observe(b,agr.short_leg,s['refs'].get('b'),required=True)
            rev=self._note_own_funding(sid,s,rev,rb)
        rev=self._record_preimage(sid,s,rev,agr,ra,rb)
        if self._close_unfunded_short_if_expired(sid,s,rev,agr,rb):
            return
        if self._lost_funding_is_refundable(s,agr,ra):
            self._send_lost_funding(sid,s,rev,a,ra);return
        claim_op=self.journal.operation(s['claim_op']) if s.get('claim_op') else None
        if s['role']=='initiator' and claim_op is not None and (ra.observation.claimed or rb.observation.claimed):
            # Either spend shows the secret, so a claim did reach the network even
            # if its reply was lost. Keep sending it. A replacement that was not
            # sent stays prepared, so its owner can still retry it at the same fee.
            s['claim_broadcast']=True
            if claim_op.get('state')=='prepared' and 'replacement_of' not in claim_op.get('metadata',{}):
                self.journal.note_broadcast(claim_op['id'],claim_op['txid'])
        op_broadcast=claim_op is not None and claim_op.get('state')=='broadcast'
        raw_claim_broadcast=s.get('claim_broadcast')
        if raw_claim_broadcast is None:
            claim_broadcast=op_broadcast
        else:
            require(type(raw_claim_broadcast) is bool,'SESSION','Invalid session flag')
            claim_broadcast=raw_claim_broadcast or op_broadcast
        state=Session(sid,s['role'],s['stage'],True,s['secret_exposed'],s['funding_prepared'],s['funding_broadcast'],s['recovery_ready'],claim_broadcast=claim_broadcast)
        action=decide(state,ra.observation,rb.observation,ra.clock,rb.clock,
                      Deadline(agr.long_leg.lock_domain,agr.long_leg.lock_value),Deadline(agr.short_leg.lock_domain,agr.short_leg.lock_value),self.policy,self.now())
        s['last_action']=action;s['last_error']=None;s['observations']={'a':asdict(ra.observation),'b':asdict(rb.observation)}
        s['updated_at']=self.now()
        if (action == 'wait_for_chain' and s['role'] == 'responder' and s['stage'] == 'committed'
                and not rb.observation.present
                and ra.observation.refunded
                and ra.observation.settled(ra.clock.family, self.policy, self.now())
                and self.journal.close_unfunded_responder(sid, s, rev)):
            # No local funds can need recovery. Cancelling also prevents a
            # later remote reorg from authorizing funding on this agreement.
            return
        rev=self._save(sid,s,rev)
        if action in {'prepare_long_funding_and_recovery','prepare_short_funding_and_recovery'}:
            self._prepare(sid,s,rev,agr)
        elif action in {'broadcast_prepared_long_funding','broadcast_prepared_short_funding'}:
            self._fund(sid,s,rev,agr)
        elif action in {'persist_secret_exposure_then_claim_short_leg','claim_long_leg','rebroadcast_short_claim'}:
            self._claim(sid,s,rev,agr)
        elif action=='wait_or_refund_without_revealing' and s.get('secret_exposed') and s.get('claim_op') and s['role']=='initiator':
            # The short lock may already be expired. Rebroadcast only when a claim
            # was already handed to the network; do not finish a new reveal.
            if claim_broadcast and not rb.observation.refunded:
                _,_,incoming_name,incoming=self._own(s,agr)
                incoming_driver=self._driver(incoming.asset)
                short_expired=(rb.clock.height>=agr.short_leg.lock_value if agr.short_leg.lock_domain=='height'
                               else rb.clock.timestamp>=agr.short_leg.lock_value)
                if not (incoming_driver.family=='evm' and short_expired):
                    self.journal.broadcast(s['claim_op'],incoming_driver)
        elif action=='refund_local_leg':
            own_name,own,_,_=self._own(s,agr)
            if not s.get('refund_op'):
                previous=[o for o in self.journal.operations(sid,private=True) if o['kind']=='refund' and o['asset']==own.asset]
                if previous:
                    s['refund_op']=previous[-1]['id'];rev=self._save(sid,s,rev)
                elif s.get('evm_refund_plan'):
                    prepared=self._driver(own.asset).materialize_refund(s['evm_refund_plan'])
                    s['refund_op']=self._persist_prepared(sid,own.asset,'refund',prepared,reference=s['refs'].get(own_name));rev=self._save(sid,s,rev)
            require(s.get('refund_op'),'RECOVERY_MISSING','No durable refund transaction')
            self.journal.broadcast(s['refund_op'],self._driver(own.asset))
            s['stage']='refund_broadcast';self._save(sid,s,rev)
        elif action in {'complete','refunded'}:
            _,own,in_name,incoming=self._own(s,agr)
            in_report=ra if in_name=='a' else rb
            incoming_evm_claimed=(self._driver(incoming.asset).family=='evm'
                                  and in_report.observation.claimed
                                  and in_report.observation.settled(in_report.clock.family,self.policy,self.now()))
            withdrawals=[]
            if action=='refunded':
                if self._driver(own.asset).family=='evm':
                    withdrawals.append((own,s['keys']['refund'],True))
                if incoming_evm_claimed:
                    withdrawals.append((incoming,s['keys']['claim'],False))
            else:
                if self._driver(incoming.asset).family=='evm':
                    withdrawals.append((incoming,s['keys']['claim'],False))
            for leg,localkey,is_refund in withdrawals:
                if not self._driver(leg.asset).ensure_withdrawal(sid,leg,localkey,refund=is_refund):
                    s['stage']='withdrawing';s['withdrawing_refund']=is_refund;self._save(sid,s,rev);return
            s.pop('withdrawing_refund',None)
            s['stage']=action;self._save(sid,s,rev);self.authority.terminal(s['grant_id'])
        elif action=='wait_for_chain':
            _,_,in_name,incoming=self._own(s,agr)
            in_report=ra if in_name=='a' else rb
            if (self._driver(incoming.asset).family=='evm'
                    and in_report.observation.claimed
                    and in_report.observation.settled(in_report.clock.family,self.policy,self.now())):
                self._driver(incoming.asset).ensure_withdrawal(sid,incoming,s['keys']['claim'],refund=False)
        elif action=='freeze_and_reconcile':
            s['stage']='reconciling';self._save(sid,s,rev)
        elif action=='reconcile_existing_funding':
            own_name,own,in_name,incoming=self._own(s,agr)
            report=ra if own_name=='a' else rb
            in_report=ra if in_name=='a' else rb
            if (self._driver(incoming.asset).family=='evm'
                    and in_report.observation.claimed
                    and in_report.observation.settled(in_report.clock.family,self.policy,self.now())):
                self._driver(incoming.asset).ensure_withdrawal(sid,incoming,s['keys']['claim'],refund=False)
            if not report.observation.present and s.get('fund_op') and self._may_resend_funding(s,agr):
                self.journal.broadcast(s['fund_op'],self._driver(own.asset))
            # Repeat a lost receipt after restart/reconnection; recipients deduplicate.
            if s['refs'].get(own_name) and self.now()-s.get('last_receipt',0)>=30:
                self.emit(s['peer'],'funded',sid,{'agreement_id':agr.id,'leg':own_name,'reference':s['refs'][own_name]})
                s['last_receipt']=self.now();self._save(sid,s,rev)
        elif s['stage'] in {'complete','refunded'}:
            # Continue observing terminal sessions. A deep reorg reopens recovery,
            # but does not replenish a consumed mandate or erase secret exposure.
            s['stage']='reconciling';self._save(sid,s,rev)
    def _refund_without_bitcoin(self,sid,s,rev,agr,driver,report):
        # Limit offline recovery to the original, authorized BTX refund before
        # the counterparty leg was recorded or the secret was exposed. Nothing
        # below reads the counterparty chain, so a Bitcoin, Litecoin or EVM
        # counterparty leg whose local client is down qualifies alike.
        own=agr.long_leg
        if (s['role']!='initiator' or driver.family!='btx'
                or Asset.parse(agr.short_leg.asset).family not in {'btc','ltc','evm'}
                or own.lock_domain!='height' or s['secret_exposed'] or s['refs'].get('b')
                or s.get('observations',{}).get('b',{}).get('conflicting')
                or not (s['funding_prepared'] and s['funding_broadcast'] and s['recovery_ready'] and s.get('refund_op'))):
            return False
        now=self.now()
        self.policy.check_clocks(now,report.clock)
        obs=report.observation
        if (report.clock.height<own.lock_value or obs.claimed
                or not obs.settled(driver.family,self.policy,now)):
            return False
        ops=self.journal.operations(sid,private=True)
        op=next((item for item in ops if item['id']==s['refund_op']),None)
        require(op and op['kind']=='refund' and op['asset']==own.asset
                and op['metadata'].get('reference')==s['refs']['a'],'RECOVERY_CONFLICT','Saved refund does not match local funding')
        if obs.refunded:
            read_tx=getattr(driver,'_read_tx',None)
            needed=self.policy.confirmations(driver.family)
            confirmed=False
            for cand in ops:
                if cand['kind']!='refund' or cand['asset']!=own.asset or cand['metadata'].get('reference')!=s['refs']['a']:
                    continue
                try:
                    tx=read_tx(cand['txid']) if callable(read_tx) else driver.rpc('getrawtransaction',cand['txid'],True)
                    if not isinstance(tx,dict) or tx.get('confirmations',0)<needed:
                        continue
                    if tx.get('blockhash'):
                        header=driver.rpc('getblockheader',tx['blockhash'])
                        if not isinstance(header,dict) or header.get('confirmations',0)<=0:
                            continue
                except SwapError as error:
                    if error.code!='CHAIN_RPC':raise
                    continue
                confirmed=True
                break
            if not confirmed:
                return False
            if s['stage']=='refunded':
                # Stage persistence can precede terminal budget cleanup across a crash.
                # Retry the idempotent cleanup after revalidating the local refund.
                self.authority.terminal(s['grant_id'])
                return True
            s['stage']='refunded'
        else:
            if s['stage']=='refund_broadcast' and driver.has_transaction(op['txid']):
                return True
            ref=s['refs']['a']
            coin=driver.rpc('gettxout',ref['txid'],ref['vout'],True)
            if not coin or coin['bestblock']!=driver.rpc('getbestblockhash'):
                return False
            require(coin['scriptPubKey']['hex']==own.lock_commitment,'RECOVERY_CONFLICT','Local refund output changed')
            self.journal.broadcast(s['refund_op'],driver)
            s['stage']='refund_broadcast'
        s.update(last_action='refund_local_leg',last_error=None,updated_at=now)
        s.setdefault('observations',{})['a']=asdict(obs)
        self._save(sid,s,rev)
        if s['stage']=='refunded':
            self.authority.terminal(s['grant_id'])
        return True

    @staticmethod
    def _unavailable_rpc_error(error):
        return (isinstance(error,(RPCConnectionRefused,RPCTransportTimeout))
                or (error.code=='RPC_COOKIE' and error.message=='RPC cookie unavailable'))

    def _lost_funding_is_refundable(self,s,agr,report):
        """Funding was released for sending, a crash hid whether it was sent, and its lock is over.

        The signed bytes may be out, so the inputs cannot be released. Nobody but this
        node knows the secret, so sending them now only makes the stored refund valid.
        A responder must not do this: the initiator knows the secret and could claim.
        """
        own=agr.long_leg
        if (s['role']!='initiator' or s['stage']!='prepared' or s['funding_broadcast'] or s['secret_exposed']
                or not (s['funding_prepared'] and s['recovery_ready'] and s.get('fund_op') and s.get('refund_op'))
                or Asset.parse(own.asset).family=='evm'
                or not self.authority.permit_existing_funding(s['grant_id'])):return False
        self.policy.check_clocks(self.now(),report.clock)
        return _lock_expired(report.clock,Deadline(own.lock_domain,own.lock_value))
    def _send_lost_funding(self,sid,s,rev,driver,report):
        self._require_effect(sid,s)
        self.journal.broadcast(s['fund_op'],driver)
        s.setdefault('observations',{})['a']=asdict(report.observation)
        s.update(funding_broadcast=True,stage='funded',last_action='send_lost_funding_for_refund',last_error=None,updated_at=self.now())
        self._save(sid,s,rev)

    def _note_own_funding(self,sid,s,rev,report):
        # Funding seen on the local chain did leave this process, even if the reply
        # was lost. The refund and the repeated receipt both depend on this flag.
        if s['funding_prepared'] and not s['funding_broadcast'] and report.observation.present:
            s['funding_broadcast']=True
            if s['stage']=='prepared':s['stage']='funded'
            rev=self._save(sid,s,rev)
        return rev

    def _record_preimage(self,sid,s,rev,agr,*reports):
        # Valid preimages read from either local chain remain public forever,
        # even if the revealing transaction later leaves the canonical chain.
        for report in reports:
            if report.preimage:
                secret=bytes.fromhex(report.preimage)
                require(hashlock(secret)==agr.long_leg.hashlock,'PREIMAGE','Chain preimage does not match agreement')
                key='secret_'+sid
                if key not in self.vault.entries:
                    self.vault.entries[key]={'swap_id':sid,'preimage':secret.hex()}
                    try:self.vault.save()
                    except Exception:
                        # An unsaved cache entry must not let retry publish exposure.
                        # This is a newly observed public preimage, not a new key.
                        self.vault.entries.pop(key,None)
                        raise
                if not s['secret_exposed']:s['secret_exposed']=True;s['stage']='secret_exposed';rev=self._save(sid,s,rev)
        return rev

    def _close_unfunded_short_if_expired(self,sid,s,rev,agr,rb):
        short=agr.short_leg
        if (s['role']=='responder' and self._unfundable(s) and not s['refs'].get('a')
                and not rb.observation.present and
                (rb.clock.height>=short.lock_value if short.lock_domain=='height' else rb.clock.timestamp>=short.lock_value)):
            # The initiator committed and never reported funding, and past its short lock the
            # responder would not fund anyway. Close instead of holding the budget for good.
            # A reported long leg still waits for its verified refund, as before.
            self._close_unfunded(sid,s,rev,'short_lock_passed_unfunded')
            return True
        return False

    def _tick_responder_without_counterparty(self,sid,s,rev,agr,b,error):
        rb=self._observe(b,agr.short_leg,s['refs'].get('b'),required=True)
        rev=self._note_own_funding(sid,s,rev,rb)
        rev=self._record_preimage(sid,s,rev,agr,rb)
        if self._close_unfunded_short_if_expired(sid,s,rev,agr,rb):
            return
        if not self._refund_short_without_counterparty(sid,s,rev,agr,b,rb):
            raise error

    @staticmethod
    def _evm_legacy_refund_matches(driver,op,ref):
        if driver.family!='evm' or op['metadata'].get('reference')!={}:
            return False
        contract=getattr(driver,'contract',None)
        to=op['metadata'].get('to')
        data=op['metadata'].get('data')
        lock_id_hex=ref.get('lock_id') if isinstance(ref,dict) else None
        if not (isinstance(contract,str) and contract and isinstance(to,str)
                and isinstance(data,str) and isinstance(lock_id_hex,str)):
            return False
        if to.lower()!=contract.lower():
            return False
        try:
            lock_bytes=bytes.fromhex(hex32(lock_id_hex))
        except (SwapError,ValueError):
            return False
        from .evm import calldata
        expected=calldata('refund(bytes32)',lock_bytes).hex()
        return data.removeprefix('0x').lower()==expected

    def _refund_short_without_counterparty(self,sid,s,rev,agr,driver,report):
        short=agr.short_leg
        if (s['role']!='responder' or s['secret_exposed']
                or not (s['funding_prepared'] and s['funding_broadcast'] and s['recovery_ready']
                        and (s.get('refund_op') or s.get('evm_refund_plan')))):
            return False
        now=self.now()
        self.policy.check_clocks(now,report.clock)
        obs=report.observation
        if not obs.settled(driver.family,self.policy,now) or obs.claimed:
            return False
        if obs.refunded:
            if driver.family=='evm':
                localkey=s['keys']['refund']
                if not driver.ensure_withdrawal(sid,short,localkey,refund=True):
                    s.update(stage='withdrawing',last_action='refunded',last_error=None,updated_at=now)
                    s.setdefault('observations',{})['b']=asdict(obs)
                    self._save(sid,s,rev)
                    return True
            if s['stage']=='refunded':
                self.authority.terminal(s['grant_id'])
                return True
            s['stage']='refunded'
            s.update(last_action='refunded',last_error=None,updated_at=now)
            s.setdefault('observations',{})['b']=asdict(obs)
            self._save(sid,s,rev)
            self.authority.terminal(s['grant_id'])
            return True
        expired=(report.clock.height>=short.lock_value if short.lock_domain=='height'
                 else report.clock.timestamp>=short.lock_value)
        if not expired:
            return False
        if s.get('refund_op'):
            op=next((item for item in self.journal.operations(sid,private=True) if item['id']==s['refund_op']),None)
            ref=s['refs'].get('b')
            require(op and op['kind']=='refund' and op['asset']==short.asset and ref
                    and (op['metadata'].get('reference')==ref or self._evm_legacy_refund_matches(driver,op,ref)),
                    'RECOVERY_CONFLICT','Saved refund does not match local funding')
            if s['stage']=='refund_broadcast' and driver.has_transaction(op['txid']):
                return True
        else:
            previous=[o for o in self.journal.operations(sid,private=True) if o['kind']=='refund' and o['asset']==short.asset]
            if previous:
                op=previous[-1]
                ref=s['refs'].get('b')
                require(ref and (op['metadata'].get('reference')==ref or self._evm_legacy_refund_matches(driver,op,ref)),
                        'RECOVERY_CONFLICT','Saved refund does not match local funding')
                s['refund_op']=op['id']
                rev=self._save(sid,s,rev)
            elif s.get('evm_refund_plan'):
                prepared=driver.materialize_refund(s['evm_refund_plan'])
                s['refund_op']=self._persist_prepared(sid,short.asset,'refund',prepared,reference=s['refs'].get('b'))
                rev=self._save(sid,s,rev)
        require(s.get('refund_op'),'RECOVERY_MISSING','No durable refund transaction')
        self.journal.broadcast(s['refund_op'],driver)
        s['stage']='refund_broadcast'
        s.update(last_action='refund_local_leg',last_error=None,updated_at=now)
        s.setdefault('observations',{})['b']=asdict(obs)
        self._save(sid,s,rev)
        return True

    def _observe(self,driver,terms,ref,*,required):
        try:return driver.observe(terms,ref)
        except SwapError:
            if required:raise
            from .drivers import Report
            from .machine import LegObservation
            return Report(LegObservation(observed_at=self.now()),driver.clock())
    def reannounce(self):
        """Hand unconfirmed transactions of open swaps to their node again.

        After a crash a wallet puts them back into the local mempool without
        relaying them. The swap then looks sent although no peer may have it.
        """
        now=self.now()
        if not self._announce:
            if 0<self._announce_next-now<=60:return
            self._announce_next=now+60;self._announce=self.journal.live_operations()
        batch,self._announce=self._announce[:4],self._announce[4:]
        for sid,oid in batch:
            try:self._reannounce_one(sid,oid)
            except (SwapError,KeyError,TypeError,ValueError,AttributeError):pass  # the next round tries again
    def _reannounce_one(self,sid,oid):
        _,s=self.journal.load(sid);op=self.journal.operation(oid);driver=self._driver(op['asset'])
        if Asset.parse(op['asset']).family=='evm':return
        if op['kind']=='claim' and s['role']=='initiator':
            # Nobody may have seen the secret yet. Past the short lock the other
            # side could refund and still use it, unless it has claimed already.
            short=Agreement.parse(s['agreement']).short_leg;seen=s.get('observations',{}).get('a',{})
            if (not (seen.get('claimed') or seen.get('spend_pending'))
                    and _lock_expired(driver.clock(),Deadline(short.lock_domain,short.lock_value))):return
        if op['kind']=='fund' and not self._may_resend_funding(s,Agreement.parse(s['agreement'])):return
        driver.reannounce(op['txid'],op['raw'])
    def tick(self):
        # Bounded work per pass; terminal sessions remain monitored for deep reorgs.
        selected=self.journal.scheduled(terminal=False,after=self._cursor,limit=4)
        if selected:self._cursor=selected[-1][0]
        # Closed unsigned history must not hide live work or terminal reorg watch.
        if self.now()>=self._terminal_due:
            terminal=self.journal.scheduled(terminal=True,after=self._terminal_cursor,limit=1)
            if terminal:
                selected+=terminal
                self._terminal_cursor=terminal[-1][0]
                self._terminal_due=self.now()+self.policy.terminal_recheck_seconds
        for sid,_,s in selected:
            # A swap whose endpoint keeps failing is not retried on every tick, so a rate-limited provider can
            # recover. The delay is per swap: one failing swap never holds up the others.
            retry=self._retry.get(sid);cap=self.policy.rpc_retry_max_seconds
            if retry and 0<retry[1]-self.now()<=cap:continue
            try:
                self.tick_one(sid);self._retry.pop(sid,None)
            except SwapError as e:
                if cap and e.code in ('RPC_UNAVAILABLE','CHAIN_RPC'):
                    n=retry[0] if retry else 0;self._retry[sid]=(n+1,self.now()+min(cap,2**min(n,12)))
                else:self._retry.pop(sid,None)
                rev,current=self.journal.load(sid)
                current['last_error']={'code':e.code,'message':e.message};current['updated_at']=self.now()
                self._save(sid,current,rev)
            except (KeyError,TypeError,ValueError,AttributeError):
                # A stored field of the wrong type must not abort the rest of the scan.
                try:
                    rev,current=self.journal.load(sid)
                    if type(current) is dict:
                        current['last_error']={'code':'SESSION','message':'Swap state could not be read'}
                        current['updated_at']=self.now()
                        self._save(sid,current,rev)
                except Exception:
                    pass
    def resume(self,ctx,sid):
        self._owned(ctx,sid);self.tick_one(sid);_,s=self._owned(ctx,sid)
        if s['stage']=='proposed' and Quote.parse(s['quote']['quote']).live(self.now()):
            self._retry_proposal(sid,s)
        return self._safe_view(sid,s)
    def retry_withdrawal(self,ctx,sid,failed_txid):
        _,s=self._owned(ctx,sid)
        self.authority.owner(ctx)
        self._require_effect(sid,s)
        require(s['stage'] in {'withdrawing','complete','refunded'},'WITHDRAW_SCOPE',
                'Swap has no recorded withdrawal to recover')
        agr=Agreement.parse(s['agreement'])
        own_name,own,in_name,incoming=self._own(s,agr)
        action=s['last_action'] if s['stage']=='withdrawing' else s['stage']
        require(action in {'complete','refunded'},'WITHDRAW_SCOPE','No settled local payout')
        refund=s['withdrawing_refund'] if 'withdrawing_refund' in s else (action=='refunded')
        if refund and self._driver(own.asset).family!='evm' and self._driver(incoming.asset).family=='evm':
            refund=False
        name,leg,role=(own_name,own,'refund') if refund else (in_name,incoming,'claim')
        driver=self._driver(leg.asset)
        require(driver.family=='evm','WITHDRAW_SCOPE','Only native ETH withdrawals can be retried')
        txid=driver.retry_withdrawal(sid,leg,s['refs'].get(name),s['keys'][role],failed_txid,
                                    refund=refund,allow_new=s['stage']=='withdrawing')
        return {**self._safe_view(sid,s),'withdrawal_retry_txid':txid}
    def request_refund(self,ctx,sid):
        _,s=self._owned(ctx,sid)
        self._require_effect(sid,s)
        require(s['funding_prepared'],'NOT_FUNDED','Swap has no prepared funding')
        agr=Agreement.parse(s['agreement']);_,own,_,_=self._own(s,agr);clock=self._driver(own.asset).clock()
        mature=(clock.height>=own.lock_value if own.lock_domain=='height' else clock.timestamp>=own.lock_value)
        require(mature,'REFUND_EARLY','Refund timelock has not matured')
        return self.resume(ctx,sid)
