"""Signed provider catalog over existing BTX peers; no invented seed endpoints."""
from .canonical import exact_fields, integer, hex32, dumps, loads, digest
from .assets import Asset
from .errors import require
from .store import apply_script

MAX_PROVIDERS=2048
MAX_PAIRS=16
MAX_TTL=600
# Remote shares per sending peer group, as for directory records and public
# offers. Provider identities are free keys, so these bound one group.
MAX_PROVIDERS_PER_SOURCE=512
MAX_SEQUENCES_PER_SOURCE=2048
LOCAL_SOURCE='local'
SOURCE_SCHEMA='''
CREATE TABLE IF NOT EXISTS provider_sources(identity TEXT PRIMARY KEY,source TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS provider_source_group ON provider_sources(source);
'''

def _evict_provider(db,incoming):
    """Pick a remote provider from the most crowded group, as directory eviction
    (evict_key) does: a group larger than the incoming one first, otherwise one
    of the largest. Within it, the record that expires first. Local providers
    are never chosen. None when no remote provider remains."""
    rows=db.execute("SELECT COALESCE(s.source,'unattributed'),count(*) FROM providers p "
                    "LEFT JOIN provider_sources s ON s.identity=p.identity "
                    "WHERE COALESCE(s.source,'unattributed')!=? GROUP BY COALESCE(s.source,'unattributed')",
                    (LOCAL_SOURCE,)).fetchall()
    if not rows:return None
    counts=dict(rows);largest=max(counts.values())
    crowded=[g for g,n in counts.items() if n==largest and n>counts.get(incoming,0)] or \
            [g for g,n in counts.items() if n==largest]
    group=sorted(crowded)[0]
    return db.execute("SELECT p.identity FROM providers p LEFT JOIN provider_sources s ON s.identity=p.identity "
                      "WHERE COALESCE(s.source,'unattributed')=? ORDER BY p.expires,p.identity LIMIT 1",(group,)).fetchone()

class Catalog:
    def __init__(self,store,network,verify):
        self.store,self.network,self.verify=store,hex32(network),verify
        with store.lock:apply_script(store.db,SOURCE_SCHEMA)

    def ingest(self,envelope,now,*,source=None,local=False):
        if local:source=LOCAL_SOURCE
        elif type(source) is not str or not source or source==LOCAL_SOURCE:source='unattributed'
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
        require(type(sig) is str and 1 <= len(sig) <= 16384,"SIGNATURE","Invalid provider signature")
        require(self.verify(b['identity'],sig,msg) is True,"BAD_SIGNATURE","Provider signature rejected")
        raw=dumps(envelope)
        with self.store.transaction() as db:
            # The expiry lives in its own table so an older build can still write
            # peer_sequences. A row without one (older database, or written by an
            # older build) keeps its watermark for at least one more lifetime.
            db.execute('INSERT OR IGNORE INTO peer_sequence_expiry SELECT s.identity,MAX(?,COALESCE(p.expires,0)) '
                       'FROM peer_sequences s LEFT JOIN providers p ON p.identity=s.identity',(now,))
            # A watermark outlives every advertisement it can reject. Removing it
            # only after the maximum valid lifetime cannot resurrect an old one.
            db.execute('DELETE FROM peer_sequences WHERE identity IN (SELECT identity FROM peer_sequence_expiry WHERE expires<?)',(now-MAX_TTL,))
            db.execute('DELETE FROM peer_sequence_expiry WHERE expires<?',(now-MAX_TTL,))
            db.execute('DELETE FROM provider_sources WHERE identity NOT IN (SELECT identity FROM peer_sequences)')
            row=db.execute('SELECT sequence FROM peer_sequences WHERE identity=?',(b['identity'],)).fetchone()
            require(row is None or b['sequence'] > row[0],"REPLAY","Provider sequence did not increase")
            db.execute('DELETE FROM providers WHERE expires<=?',(now,))
            exists=db.execute('SELECT 1 FROM providers WHERE identity=?',(b['identity'],)).fetchone()
            # A record counts against the group that first delivered it, so a
            # second group cannot carry the first one's records past its share.
            stored=db.execute('SELECT source FROM provider_sources WHERE identity=?',(b['identity'],)).fetchone()
            if stored and not local:source=stored[0]
            # The node's own advertisement is bounded by its owner. A remote
            # group keeps its own share of the catalog and of the watermarks.
            if row is None and not local:
                require(db.execute('SELECT COUNT(*) FROM peer_sequences q JOIN provider_sources s ON s.identity=q.identity '
                                   'WHERE s.source=?',(source,)).fetchone()[0] < MAX_SEQUENCES_PER_SOURCE,
                        "SOURCE_LIMIT","Provider watermark share of this source is full")
                # Sequence table is bounded too; refusing new identities beats unbounded Sybil growth.
                require(db.execute('SELECT COUNT(*) FROM peer_sequences').fetchone()[0] < MAX_PROVIDERS*4,
                        "IDENTITY_LIMIT","Persistent identity limit reached")
            if not exists and not local:
                require(db.execute('SELECT COUNT(*) FROM providers p JOIN provider_sources s ON s.identity=p.identity '
                                   'WHERE s.source=?',(source,)).fetchone()[0] < MAX_PROVIDERS_PER_SOURCE,
                        "SOURCE_LIMIT","Provider share of this source is full")
                if db.execute('SELECT COUNT(*) FROM providers').fetchone()[0] >= MAX_PROVIDERS:
                    victim=_evict_provider(db,source)
                    require(victim is not None,"CATALOG_FULL","Provider cache full")
                    db.execute('DELETE FROM providers WHERE identity=?',victim)
            if local:
                db.execute('INSERT INTO provider_sources VALUES(?,?) ON CONFLICT(identity) DO UPDATE SET source=excluded.source',
                           (b['identity'],source))
            else:
                # Also gives a group to a row stored before groups were kept.
                db.execute('INSERT OR IGNORE INTO provider_sources VALUES(?,?)',(b['identity'],source))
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
