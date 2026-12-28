"""Signed provider catalog over existing BTX peers; no invented seed endpoints."""
from .canonical import exact_fields, integer, hex32, dumps, loads, digest
from .assets import Asset
from .errors import require
from .store import apply_script

MAX_PROVIDERS=2048
MAX_PAIRS=16
MAX_TTL=600
MAX_PROVIDERS_PER_SOURCE=512
MAX_SEQUENCES_PER_SOURCE=2048
MAX_LOCAL_PROVIDERS=16
MAX_LOCAL_SEQUENCES=64
SEQUENCE_GC_BATCH=256
LOCAL_SOURCE='local'
SOURCE_SCHEMA='''
CREATE TABLE IF NOT EXISTS provider_sources(identity TEXT PRIMARY KEY,source TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS provider_source_group ON provider_sources(source);
CREATE INDEX IF NOT EXISTS provider_sequence_expiry ON peer_sequence_expiry(expires,identity);
CREATE INDEX IF NOT EXISTS provider_expiry ON providers(expires,identity);
'''

def _source_count(db,table,source,identity):
    # table is one of the two internal catalog table names below. Starting from
    # the source index avoids scanning every attributed identity for each share.
    assert table in ('providers','peer_sequences')
    count=db.execute(
        'SELECT count(*) FROM provider_sources s JOIN '+table+' p ON p.identity=s.identity '
        'WHERE s.source=? AND p.identity!=?',(source,identity)).fetchone()[0]
    if source=='unattributed':
        count+=db.execute(
            'SELECT count(*) FROM '+table+' p LEFT JOIN provider_sources s ON s.identity=p.identity '
            'WHERE s.identity IS NULL AND p.identity!=?',(identity,)).fetchone()[0]
    return count

def _remote_count(db,table,identity):
    assert table in ('providers','peer_sequences')
    total=db.execute('SELECT count(*) FROM '+table+' WHERE identity!=?',(identity,)).fetchone()[0]
    return total-_source_count(db,table,LOCAL_SOURCE,identity)

def _evict_provider(db,incoming,identity):
    """Expire the earliest remote record in a most crowded source share.

    The signed provider's replay watermark and source ownership stay intact.
    Owner-published local records are never eviction candidates.
    """
    rows=db.execute(
        "SELECT COALESCE(s.source,'unattributed'),count(*) FROM providers p "
        "LEFT JOIN provider_sources s ON s.identity=p.identity "
        "WHERE COALESCE(s.source,'unattributed')!=? AND p.identity!=? GROUP BY COALESCE(s.source,'unattributed')",
        (LOCAL_SOURCE,identity)).fetchall()
    if not rows:return None
    counts=dict(rows);largest=max(counts.values())
    crowded=[group for group,count in rows if count==largest and count>counts.get(incoming,0)]
    group=sorted(crowded or [group for group,count in rows if count==largest])[0]
    return db.execute(
        "SELECT p.identity FROM providers p LEFT JOIN provider_sources s ON s.identity=p.identity "
        "WHERE COALESCE(s.source,'unattributed')=? AND p.identity!=? ORDER BY p.expires,p.identity LIMIT 1",
        (group,identity)).fetchone()

class Catalog:
    def __init__(self,store,network,verify):
        self.store,self.network,self.verify=store,hex32(network),verify
        with store.lock:apply_script(store.db,SOURCE_SCHEMA)

    def validate_envelope(self,envelope,now):
        exact_fields(envelope,{'body','signature'})
        b=envelope['body']
        exact_fields(b,{'version','network','identity','sequence','issued_at','expires_at','pairs','settlement'})
        require(b['version'] == 1 and type(b['version']) is int,"VERSION","Unsupported provider version")
        require(b['network'] == self.network,"NETWORK","Provider belongs to a different BTX network")
        require(type(b['identity']) is str and 1 <= len(b['identity']) <= 256,"IDENTITY","Invalid provider identity")
        integer(b['sequence'],lo=1); integer(b['issued_at']); integer(b['expires_at'])
        require(b['issued_at'] <= now < b['expires_at'] <= b['issued_at']+MAX_TTL,"ADVERTISEMENT_TTL","Advertisement stale or future-dated")
        require(b['settlement'] == ['sha256-htlc-v1'],"SETTLEMENT","Unknown settlement protocol")
        require(type(b['pairs']) is list and 0 < len(b['pairs']) <= MAX_PAIRS,"PAIRS","Invalid pair list")
        unique=set()
        for pair in b['pairs']:
            exact_fields(pair,{'sell','buy'})
            Asset.parse(pair['sell']); Asset.parse(pair['buy'])
            require(pair['sell'] != pair['buy'],"PAIR","Identical assets")
            key=(pair['sell'],pair['buy'])
            require(key not in unique,"PAIR","Duplicate pair")
            unique.add(key)
        msg='BTX/SWAPNET/PROVIDER/1:'+digest('BTX/SWAPNET/PROVIDER/1',b)
        sig=envelope['signature']
        require(type(sig) is str and 1 <= len(sig) <= 32768,"SIGNATURE","Invalid provider signature")
        require(self.verify(b['identity'],sig,msg) is True,"BAD_SIGNATURE","Provider signature rejected")
        return b

    def ingest(self,envelope,now,*,source=None,local=False):
        if local is True:source=LOCAL_SOURCE
        elif type(source) is not str or not 1<=len(source)<=256 or source==LOCAL_SOURCE:source='unattributed'
        b=self.validate_envelope(envelope,now)
        raw=dumps(envelope)
        with self.store.transaction(durable=False) as db:
            # The expiry lives in its own table so an older build can still write
            # peer_sequences. A row without one (older database, or written by an
            # older build) keeps its watermark for at least one more lifetime.
            db.execute('INSERT OR IGNORE INTO peer_sequence_expiry SELECT s.identity,MAX(?,COALESCE(p.expires,0)) '
                       'FROM peer_sequences s LEFT JOIN providers p ON p.identity=s.identity',(now,))
            # A watermark outlives every advertisement it can reject. Removing it
            # only after the maximum valid lifetime cannot resurrect an old one.
            stale=db.execute('SELECT identity FROM peer_sequence_expiry WHERE expires<? '
                             'ORDER BY expires,identity LIMIT ?',(now-MAX_TTL,SEQUENCE_GC_BATCH)).fetchall()
            db.executemany('DELETE FROM peer_sequences WHERE identity=?',stale)
            db.executemany('DELETE FROM peer_sequence_expiry WHERE identity=?',stale)
            db.executemany('DELETE FROM provider_sources WHERE identity=?',stale)
            row=db.execute('SELECT sequence FROM peer_sequences WHERE identity=?',(b['identity'],)).fetchone()
            require(row is None or b['sequence'] > row[0],"REPLAY","Provider sequence did not increase")
            db.execute('DELETE FROM providers WHERE expires<=?',(now,))
            stored=db.execute('SELECT source FROM provider_sources WHERE identity=?',(b['identity'],)).fetchone()
            # Signed revisions keep the source first assigned to their replay
            # row. Only an authenticated local publication can promote it.
            if stored and local is not True:source=stored[0]
            owned=source==LOCAL_SOURCE
            # Exclude this identity, so a revision never consumes a second slot.
            # LEFT JOIN counts legacy rows too; attributing a previously untagged
            # live record must pass the destination group's limits.
            sequence_share=_source_count(db,'peer_sequences',source,b['identity'])
            provider_share=_source_count(db,'providers',source,b['identity'])
            if owned:
                # Keep a finite, separate owner reserve even when remote replay
                # barriers are full. local=True is never a wire field.
                require(sequence_share<MAX_LOCAL_SEQUENCES and provider_share<MAX_LOCAL_PROVIDERS,
                        'LOCAL_SOURCE_LIMIT','Local provider reserve is full')
            else:
                require(sequence_share<MAX_SEQUENCES_PER_SOURCE,
                        'SOURCE_LIMIT','Provider watermark share of this source is full')
                require(provider_share<MAX_PROVIDERS_PER_SOURCE,
                        'SOURCE_LIMIT','Provider share of this source is full')
                remote_sequences=_remote_count(db,'peer_sequences',b['identity'])
                require(remote_sequences<MAX_PROVIDERS*4,'IDENTITY_LIMIT','Persistent identity limit reached')
                remote_providers=_remote_count(db,'providers',b['identity'])
                require(remote_providers<=MAX_PROVIDERS,'CATALOG_FULL','Remote provider cache exceeds its bound')
                if remote_providers==MAX_PROVIDERS:
                    victim=_evict_provider(db,source,b['identity'])
                    require(victim is not None,'CATALOG_FULL','Provider cache full')
                    db.execute('DELETE FROM providers WHERE identity=?',victim)
            db.execute('INSERT INTO provider_sources VALUES(?,?) ON CONFLICT(identity) DO UPDATE SET source=excluded.source',
                       (b['identity'],source))
            db.execute('INSERT INTO peer_sequences VALUES(?,?) ON CONFLICT(identity) DO UPDATE SET sequence=excluded.sequence',(b['identity'],b['sequence']))
            db.execute('INSERT INTO peer_sequence_expiry VALUES(?,?) ON CONFLICT(identity) DO UPDATE SET expires=excluded.expires',(b['identity'],b['expires_at']))
            db.execute('INSERT INTO providers VALUES(?,?,?) ON CONFLICT(identity) DO UPDATE SET expires=excluded.expires,body=excluded.body',(b['identity'],b['expires_at'],raw))
        return b['identity']

    def search(self,now,sell=None,buy=None,after='',limit=50):
        integer(limit,lo=1,hi=100)
        if sell is not None: Asset.parse(sell)
        if buy is not None: Asset.parse(buy)
        with self.store.lock:
            rows=self.store.db.execute('SELECT identity,body FROM providers WHERE expires>? AND identity>? ORDER BY identity',(now,after)).fetchall()
        result=[]
        for identity,raw in rows:
            env=loads(raw)
            if any((sell is None or p['sell']==sell) and (buy is None or p['buy']==buy) for p in env['body']['pairs']):
                result.append(env)
                if len(result)==limit: break
        return {'providers':result,'next_cursor':result[-1]['body']['identity'] if len(result)==limit else None,
                'liquidity_guaranteed':False}
