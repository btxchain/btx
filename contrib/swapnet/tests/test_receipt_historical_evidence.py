"""Read-only historical receipts must never become live authorization.

Cryptography and chains here are explicit fixtures; the native private identity
suite separately tests ML-DSA keys, archived enrollment and approved providers.
"""
import copy
from pathlib import Path
import json

import pytest
from jsonschema import Draft202012Validator

from swapnet.application import NativeIdentity
from swapnet.authorization import Principal
from swapnet.canonical import digest
from swapnet.errors import SwapError
from swapnet.market_receipts import message
from test_execution_v2 import NETWORK, pair
from test_market_receipt_reobservation import completed_receipt_app


def install_identity(app, original, *, private_signatures=False):
    calls=[]
    class Journal:
        def setting(self, name):
            return 'alice' if name=='identity' else None
    def core(method, *args):
        calls.append(method)
        if method=='_swapnet_private_verify':
            return False  # Both archived credentials have been revoked.
        if method=='verifymessage':
            return original.verify(*args)
        if method=='_swapnet_private_verify_evidence':
            address,signature,value=args
            valid=signature.startswith('BTXCCSIG1:ARCHIVED_FIXTURE:') and original.verify(
                address,signature.removeprefix('BTXCCSIG1:ARCHIVED_FIXTURE:'),value)
            return {'verified':valid,'authorization':False,'historical_only':True,
                    'signature_profile':'BTX-SWAPNET-SIG1','algorithm':'ML-DSA-44',
                    'key_sha384':'a'*96,'organization':'historical-org',
                    'credential_version':2,'enrollment_epoch':7,
                    'enrollment_proof_sha384':'b'*96,
                    'credential_not_before':1,'credential_not_after':2,
                    'credential_current':False,'approved_verification_service':False,
                    'original_signing_service_qualified':False,'trusted_signing_time':False}
        raise AssertionError(method)
    def no_wallet(*args):
        raise AssertionError('receipt verification cannot sign or access a wallet')
    app.identity=NativeIdentity(NETWORK,Journal(),core,no_wallet,private=True)
    return calls


def wrap_historical(receipt, original):
    result=copy.deepcopy(receipt)
    prefix='BTXCCSIG1:ARCHIVED_FIXTURE:'
    result['body']['quote']['signature']=prefix+result['body']['quote']['signature']
    for role in ('initiator','responder'):
        result['body']['signatures'][role]=prefix+result['body']['signatures'][role]
    result['signature']=prefix+original.sign(message(result['body']))
    return result


def assert_evidence(result, profile):
    assert result['receipt_signature_verified'] and result['bilateral_terms_verified']
    assert result['historical_evidence_only'] is True
    assert result['authorizes_financial_action'] is False
    assert result['trusted_signing_time_verified'] is False
    signatures=result['signature_evidence']
    assert [item['role'] for item in signatures]==[
        'receipt','quote','agreement_initiator','agreement_responder']
    assert all(item['signature_profile']==profile and item['verified'] is True
               and item['credential_current'] is False and item['authorization'] is False
               and item['historical_only'] is True and item['trusted_signing_time'] is False
               and item['original_signing_service_qualified'] is False for item in signatures)
    schema=Path(__file__).resolve().parents[1]/'schemas'/'rpc-verifyswapreceipt-result.schema.json'
    Draft202012Validator(json.loads(schema.read_text())).validate(result)


def test_public_history_verifies_after_enabling_private_mode(pair, completed_receipt_app):
    app,_=completed_receipt_app
    original=app.identity
    receipt=app.rpc(Principal('alice',True),'exportswapreceipt',{'swap_id':pair.sid})
    calls=install_identity(app,original)
    before=list(app.store.db.iterdump())
    result=app.rpc(Principal('alice',True),'verifyswapreceipt',{'receipt':receipt})
    assert_evidence(result,'HISTORICAL_NATIVE_UNQUALIFIED')
    assert calls==['verifymessage']*4
    assert list(app.store.db.iterdump())==before
    assert app.identity.verify('alice',receipt['signature'],message(receipt['body'])) is False
    # The same identity still refuses a new legacy financial packet.
    now=app.now()
    body={'version':2,'network':NETWORK,'sender':'alice','recipient':'bob','kind':'ack',
          'swap_id':pair.sid,'sequence':99,'issued_at':now,'expires_at':now+60,
          'payload':{'message_id':'a'*64}}
    packet={'body':body,'signature':original.sign('BTX/SWAPNET/ENVELOPE/2:'+digest('BTX/SWAPNET/ENVELOPE/2',body))}
    with pytest.raises(SwapError,match='BAD_SIGNATURE'):
        app._validate_packet(packet,'swreceipt')


def test_revoked_private_key_can_verify_evidence_without_current_authority(pair, completed_receipt_app):
    app,_=completed_receipt_app
    original=app.identity
    receipt=wrap_historical(app.rpc(Principal('alice',True),'exportswapreceipt',{'swap_id':pair.sid}),original)
    calls=install_identity(app,original,private_signatures=True)
    before=list(app.store.db.iterdump())
    result=app.rpc(Principal('alice',True),'verifyswapreceipt',{'receipt':receipt})
    assert_evidence(result,'BTX-SWAPNET-SIG1')
    assert calls==['_swapnet_private_verify_evidence']*4
    assert all(item['enrollment_epoch']==7 and item['enrollment_proof_sha384']=='b'*96
               for item in result['signature_evidence'])
    assert list(app.store.db.iterdump())==before
    assert app.identity.verify('alice',receipt['signature'],message(receipt['body'])) is False


@pytest.mark.parametrize('field',['receipt','quote','initiator','responder'])
def test_historical_signature_tamper_never_passes(pair,completed_receipt_app,field):
    app,_=completed_receipt_app
    original=app.identity
    receipt=app.rpc(Principal('alice',True),'exportswapreceipt',{'swap_id':pair.sid})
    if field=='receipt':receipt['signature']='00'
    else:
        if field=='quote':receipt['body']['quote']['signature']='00'
        else:receipt['body']['signatures'][field]='00'
        receipt['signature']=original.sign(message(receipt['body']))
    install_identity(app,original)
    with pytest.raises(SwapError,match='BAD_SIGNATURE'):
        app.rpc(Principal('alice',True),'verifyswapreceipt',{'receipt':receipt})


def test_historical_verifier_cannot_claim_live_authorization(pair,completed_receipt_app):
    app,_=completed_receipt_app
    receipt=app.rpc(Principal('alice',True),'exportswapreceipt',{'swap_id':pair.sid})
    class InvalidVerifier:
        def verify_evidence(self,*args):
            return {'verified':True,'authorization':True,'historical_only':True,
                    'signature_profile':'INVALID','credential_current':True}
    app.identity=InvalidVerifier()
    with pytest.raises(SwapError,match='EVIDENCE_SCOPE'):
        app.rpc(Principal('alice',True),'verifyswapreceipt',{'receipt':receipt})
