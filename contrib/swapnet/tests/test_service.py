from dataclasses import asdict,replace
import hashlib,hmac
import pytest
from swapnet import discovery
from swapnet.discovery import Catalog
from swapnet.canonical import digest
from swapnet.service import Service,Context,METHODS
from swapnet.quote import SignedQuote
from swapnet.errors import SwapError
from conftest import NOW,NET,BTX,BTC
# TEST ONLY identity stand-in. Runtime MUST use btxd BIP-322 verification.
def signature(identity,message):return hmac.new(b'test-only-fixture',f'{identity}:{message}'.encode(),hashlib.sha256).hexdigest()
def verify(identity,sig,message):return hmac.compare_digest(sig,signature(identity,message))
def provider(seq=1):
    b={'version':1,'network':NET,'identity':'maker','sequence':seq,'issued_at':NOW,'expires_at':NOW+300,
       'pairs':[{'sell':BTX,'buy':BTC}],'settlement':['sha256-htlc-v1']}
    return {'body':b,'signature':signature('maker','BTX/SWAPNET/PROVIDER/1:'+digest('BTX/SWAPNET/PROVIDER/1',b))}
def test_catalog_ingest_does_not_fsync_the_journal_connection(store):
    flags=[]
    original=store.transaction
    def wrapped(*, durable=True):
        flags.append(durable)
        return original(durable=durable)
    store.transaction=wrapped
    try:
        assert Catalog(store,NET,verify).ingest(provider(),NOW)=='maker'
    finally:
        store.transaction=original
    assert flags==[False]
    assert store.db.execute('PRAGMA synchronous').fetchone()[0]==2

def test_catalog_replay_and_search(store):
    c=Catalog(store,NET,verify);assert c.ingest(provider(),NOW)=='maker'
    assert len(c.search(NOW,BTX,BTC)['providers'])==1
    with pytest.raises(SwapError):c.ingest(provider(),NOW)
    c.ingest(provider(2),NOW)
    assert c.search(NOW+301)['providers']==[]
def ad(identity,seq,issued,ttl=600):
    b={'version':1,'network':NET,'identity':identity,'sequence':seq,'issued_at':issued,'expires_at':issued+ttl,
       'pairs':[{'sell':BTX,'buy':BTC}],'settlement':['sha256-htlc-v1']}
    return {'body':b,'signature':signature(identity,'BTX/SWAPNET/PROVIDER/1:'+digest('BTX/SWAPNET/PROVIDER/1',b))}
def test_catalog_prunes_sequences(store,monkeypatch):
    # Cap of 8 sequence rows and 2 cached providers, the production 4:1 ratio.
    monkeypatch.setattr(discovery,'MAX_PROVIDERS',2)
    c=Catalog(store,NET,verify)
    for i in range(7):c.ingest(ad(f'sybil-{i}',1,NOW+10*i,ttl=10),NOW+10*i)
    first=ad('maker',1,NOW+600);c.ingest(first,NOW+600);c.ingest(ad('maker',2,NOW+601),NOW+601)
    # Every sybil ad has expired, but not yet for a full lifetime: the cap holds.
    with pytest.raises(SwapError) as e:c.ingest(ad('fresh',1,NOW+601),NOW+601)
    assert e.value.code=='IDENTITY_LIMIT'
    later=NOW+671  # the last sybil ad expired at NOW+70, more than 600 s ago
    with pytest.raises(SwapError) as e:c.ingest(first,later)
    assert e.value.code=='REPLAY'
    assert c.ingest(ad('fresh',1,later),later)=='fresh'
    for table in ('peer_sequences','peer_sequence_expiry'):
        assert [r[0] for r in store.db.execute(f'SELECT identity FROM {table} ORDER BY identity')]==['fresh','maker']
def test_old_build_sequence_rows(store):
    c=Catalog(store,NET,verify);c.ingest(ad('maker',1,NOW),NOW)
    # The statement an older build runs still works on this database, and
    # its rows carry no expiry.
    with store.transaction() as db:
        db.execute('INSERT INTO peer_sequences VALUES(?,?) ON CONFLICT(identity) DO UPDATE SET sequence=excluded.sequence',('gone',1))
    # The next ingest gives such a row the current time as its expiry.
    c.ingest(ad('other',1,NOW+10),NOW+10)
    with pytest.raises(SwapError) as e:c.ingest(ad('gone',1,NOW+610),NOW+610)
    assert e.value.code=='REPLAY'
    assert c.ingest(ad('gone',1,NOW+611),NOW+611)=='gone'
def test_bad_identity_signature(store):
    c=Catalog(store,NET,verify);e=provider();e['signature']='wrong'
    with pytest.raises(SwapError):c.ingest(e,NOW)
def test_rpc_workflow_and_default_guard(store,quote,mandate):
    out=[];s=Service(store,NET,verify,clock=lambda:NOW,enqueue=lambda *v:out.append(v))
    ctx=Context('agent',frozenset({'owner','read','quote','trade','audit'}))
    mid=s.dispatch(ctx,'createswapmandate',{'mandate':asdict(mandate)})['mandate_id']
    rfq=s.dispatch(ctx,'requestswapquote',{'sell_asset':BTX,'buy_asset':BTC,'sell_atoms':'10000','nonce':'1'*64})
    q=replace(quote,requester=rfq['requester']);env=SignedQuote(q,signature(q.provider,q.signing_message)).as_dict()
    s.ingest_quote(env,rfq['request_id'])
    assert s.dispatch(ctx,'getswapquotes',{'request_id':rfq['request_id']})['quotes'][0]['minimum_receive_atoms']=='19700'
    params={'quote_id':q.id,'mandate_id':mid,'max_local_fee_atoms':'100'}
    accepted=s.dispatch(ctx,'acceptswapquote',params)
    assert s.dispatch(ctx,'acceptswapquote',params)==accepted
    sid=accepted['id'];assert accepted['state']['funding_broadcast'] is False
    with pytest.raises(SwapError):s.dispatch(ctx,'resumeswap',{'swap_id':sid})
    s.dispatch(ctx,'cancelswap',{'swap_id':sid});assert store.db.execute('SELECT held FROM mandates').fetchone()[0]=='0'
    assert out[0][0]=='swrfq'
def test_read_scope_cannot_create_budget(store,mandate):
    s=Service(store,NET,verify);ctx=Context('agent',frozenset({'read'}))
    with pytest.raises(SwapError):s.dispatch(ctx,'createswapmandate',{'mandate':asdict(mandate)})
    assert s.dispatch(ctx,'getswapnetworkinfo')['automatic_spend_atoms']=='0'
def test_rpc_json_owner_flag_does_not_grant_authority(store,mandate):
    s=Service(store,NET,verify)
    with pytest.raises(SwapError):s.dispatch({'principal':'owner','capabilities':['owner']},'createswapmandate',{'mandate':asdict(mandate)})
def test_all_rpcs_have_concrete_handler(store):
    s=Service(store,NET,verify)
    for method in METHODS:assert callable(getattr(s,'rpc_'+method))
