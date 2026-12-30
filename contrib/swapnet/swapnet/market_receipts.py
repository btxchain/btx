"""Opt-in signed receipts with independent configured-node reobservation.

An exporter signature authenticates an account of execution, not consensus.
Verification checks the original two-party terms and asks this verifier's own
chain drivers. Timeout observations never become proof of malicious refusal.
No raw claim transaction, secret, private handle, or wallet credential is exported.
"""
from __future__ import annotations
from dataclasses import asdict
from .canonical import digest,exact_fields,hex32,integer,dumps
from .quote import Quote,SignedQuote
from .terms import Agreement
from .errors import require,SwapError

DOMAIN='BTX/SWAPNET/SETTLEMENT-RECEIPT/1'
FIELDS={'version','network','exporter','swap_id','issued_at','quote','agreement','signatures','references','reported_outcome','observations'}


def message(body):return DOMAIN+':'+digest(DOMAIN,body)


def export_receipt(app,ctx,swap_id):
    _,state=app.coordinator._owned(ctx,hex32(swap_id))
    require(state.get('agreement') and state.get('signatures'),'AGREEMENT_MISSING','No bilateral agreement yet')
    quote=state['quote'];agreement=state['agreement']
    # Select explicit safe fields, never copy the whole financial session.
    refs={}
    for leg,ref in state.get('refs',{}).items():
        if leg in {'a','b'} and type(ref) is dict:
            refs[leg]={k:v for k,v in ref.items() if k in {'txid','vout','lock_id','salt','blockhash','height'}}
    body={'version':1,'network':app.network,'exporter':app.identity.address(),'swap_id':swap_id,
          'issued_at':app.now(),'quote':quote,'agreement':agreement,'signatures':state['signatures'],
          'references':refs,'reported_outcome':state['stage'],'observations':state.get('observations',{})}
    require(len(dumps(body))<=60000,'RECEIPT_SIZE','Receipt exceeds export bound')
    return {'body':body,'signature':app.identity.sign(message(body)),
            'assurance':'signed account; reobserve with independent chain clients',
            'privacy':'explicit local export; no network publication'}


def verify_receipt(app,receipt):
    exact_fields(receipt,{'body','signature','assurance','privacy'})
    b=receipt['body'];exact_fields(b,FIELDS)
    require(type(b['version']) is int and b['version']==1,'RECEIPT_VERSION','Unsupported receipt')
    require(hex32(b['network'])==app.network,'NETWORK','Wrong receipt chain')
    integer(b['issued_at']);hex32(b['swap_id'])
    require(b['issued_at']<=app.now()+60,'RECEIPT_TIME','Receipt is future-dated')
    require(type(receipt['signature']) is str and len(receipt['signature'])<=32768,
            'SIGNATURE','Invalid receipt signature')
    # Historical signature validity and live execution authorization are
    # different predicates. Receipt inspection must remain possible after a
    # credential expires/revokes or a public session is moved to private mode.
    # This verifier is deliberately scoped to this read-only evidence path;
    # coordinator/packet admission still use identity.verify and current trust.
    signatures=[]
    def verify_evidence(role,address,signature,value):
        historical=getattr(app.identity,'verify_evidence',None)
        if historical is not None:
            evidence=historical(address,signature,value)
            require(type(evidence) is dict and evidence.get('authorization') is False
                    and evidence.get('historical_only') is True,
                    'EVIDENCE_SCOPE','Historical verifier must not assert execution authorization')
            valid=evidence.get('verified') is True
            profile=evidence.get('signature_profile')
            require(type(profile) is str and 0<len(profile)<=96,
                    'EVIDENCE_PROFILE','Historical verification profile is missing')
            require(evidence.get('credential_current') is None or type(evidence['credential_current']) is bool,
                    'EVIDENCE_PROFILE','Invalid credential-current evidence')
        else:
            valid=app.identity.verify(address,signature,value) is True
            evidence={'signature_profile':'APPLICATION_VERIFIER_UNQUALIFIED',
                      'credential_current':None,
                      'assurance':'Application signature verifier; no validated-module or credential-status assertion'}
        if not valid:return False
        # Copy only public, bounded provenance. Never echo provider documents,
        # key material or arbitrary verifier fields into a portable receipt view.
        result={'role':role,'identity':address,'verified':True,
                'signature_profile':evidence['signature_profile'],
                'credential_current':evidence.get('credential_current'),
                'authorization':False,'historical_only':True}
        for name in ('key_id','key_sha384','algorithm','organization','enrollment_proof_sha384','assurance'):
            if name in evidence:
                require(type(evidence[name]) is str and len(evidence[name])<=1024,
                        'EVIDENCE_PROFILE','Invalid historical provenance text')
                result[name]=evidence[name]
        for name in ('credential_version','enrollment_epoch','revocation_epoch','credential_not_before',
                     'credential_not_after','not_before','not_after'):
            if name in evidence:result[name]=integer(evidence[name])
        if 'approved_verification_service' in evidence:
            require(type(evidence['approved_verification_service']) is bool,
                    'EVIDENCE_PROFILE','Invalid verification-service classification')
            result['approved_verification_service']=evidence['approved_verification_service']
        result['original_signing_service_qualified']=False
        result['trusted_signing_time']=False
        signatures.append(result)
        return True
    require(verify_evidence('receipt',b['exporter'],receipt['signature'],message(b)),
            'BAD_SIGNATURE','Receipt signature rejected')
    q=Quote.parse(b['quote']['quote'])
    require(q.network==app.network,'NETWORK','Receipt quote belongs to another chain')
    require(verify_evidence('quote',q.provider,b['quote']['signature'],q.signing_message),
            'BAD_SIGNATURE','Original quote signature rejected')
    agreement=Agreement.parse(b['agreement'])
    require(agreement.network==app.network,'NETWORK','Receipt agreement belongs to another chain')
    agreement.verify(q,b['signatures'],lambda address,signature,value:
        verify_evidence('agreement_initiator' if address==agreement.initiator else 'agreement_responder',
                        address,signature,value))
    require(b['swap_id']==digest('BTX/SWAPNET/SWAP/2',{'quote_id':q.id,'initiator':agreement.initiator}),
            'RECEIPT_BINDING','Receipt swap identifier differs from agreement')
    results={}
    for name,terms in (('a',agreement.long_leg),('b',agreement.short_leg)):
        try:
            driver=app.coordinator._driver(terms.asset)
            ref=b['references'].get(name)
            require(ref is not None,'REFERENCE_MISSING','Receipt omits funding reference')
            verify_reference=getattr(driver,'verify_reference',None)
            if verify_reference is not None:verify_reference(b['swap_id'],terms,ref)
            report=driver.observe(terms,ref)
            observation=report.observation
            results[name]={'available':True,'asset':terms.asset,
                           'observation':asdict(observation),
                           'settled':observation.settled(driver.family,app.coordinator.policy,app.now())}
        except (SwapError,KeyError,ValueError,TypeError,AttributeError) as error:
            results[name]={'available':False,'asset':terms.asset,
                           'error':getattr(error,'code','VERIFICATION_UNAVAILABLE')}
    independently_claimed = all(leg['available'] and leg['settled'] and leg['observation']['claimed']
                                for leg in results.values())
    has_evm=any(str(x.get('asset','')).startswith('evm:') for x in results.values())
    return {'receipt_signature_verified':True,'bilateral_terms_verified':True,
            'signature_evidence':signatures,
            'historical_evidence_only':True,'authorizes_financial_action':False,
            # Receipt issue times are signed assertions, not trusted timestamp
            # evidence. A valid old key signature does not prove that it was
            # created before a compromise, expiry, or revocation.
            'trusted_signing_time_verified':False,
            'independently_claimed_htlcs':independently_claimed,
            # Chain observations establish the contract spends, not the receiving wallet's credit.
            'wallet_delivery_verified':False,
            'evm_withdrawal_assurance':'contract credits are fungible; separate wallet reconciliation is required' if has_evm else None,
            'reported_outcome':b['reported_outcome'],
            'legs':results,'checked_at':app.now(),
            'assurance':'current observations from locally configured independent drivers; not a portable consensus proof',
            'reorg_sensitive':True}
