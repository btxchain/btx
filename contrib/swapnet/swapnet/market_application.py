"""Integrated SwapNet market application used by the native embedded Host.

The existing coordinator, native signing bridge and chain drivers remain the
settlement authority. This layer adds discovery, public offers and explicit UX.
"""
from __future__ import annotations
from dataclasses import asdict
from itertools import islice
import secrets

from .application import Application as BaseApplication, METHODS as BASE_METHODS
from .authorization import Principal
from .assets import Asset
from .canonical import atoms,digest,dumps,loads,exact_fields,hex32,integer
from .errors import require,SwapError
from .marketmaker import Market
from .quote import Quote,SignedQuote
from .market_lifecycle import Participation
from .public_market import (PublicMarket,MAX_RECORD,STANDING_TTL,STANDING_MAX_SECONDS,
                            STANDING_MIN_EXTENSION,validate_offer)
from .store import apply_script
from . import node_invites,market_receipts
from .directory import (DirectoryBook, ReferenceBook, VerificationBudget, agreeing_cluster, coin_atoms,
                        dial_endpoint, dialable_endpoint, directory_message, https_contact, mark_sequence,
                        reference_cursor, reference_message, representative_rate,
                        MAX_TTL as DIRECTORY_MAX_TTL, MAX_WATERMARKS as DIRECTORY_MAX_WATERMARKS)

MARKET_METHODS={
 'getswapmode':'read','setswapmode':'owner','getswapreadiness':'read','getswapauthinfo':'read',
 'listswappublicoffers':'read','publishswapoffer':'owner','withdrawswapoffer':'owner',
 'requestpublicswapquote':'quote','getswapmakercapacity':'owner',
 'previewswap':'trade','confirmswap':'owner','getswaptradepreview':'owner','createswapinvite':'owner',
 'inspectswapinvite':'read','connectswapinvite':'owner',
 'exportswapreceipt':'owner','verifyswapreceipt':'owner',
 'listswaprefusals':'audit','setswapexecutionpolicy':'owner',
 'getswapexecutionpolicy':'owner','setupswapbitcoin':'owner',
 'setswapmarkets':'owner','getsharedp2pinfo':'read',
 'getswapdirectory':'read','getswappairreference':'read',
 'publishswapdirectory':'owner','setswappairreference':'owner'
}
MARKET_COMMANDS=frozenset({'swcap','swoget','swopage','swoffer','sworeq'})
OFFER_PAGE_INTERVAL = 10
OFFER_PAGE_TIMEOUT = 30
OFFER_PAGE_MAX_ATTEMPTS = 3
OFFER_PAGE_MAX_PAGES = 256
REQUEST_DOMAIN='BTX/SWAPNET/PUBLIC-RFQ/1'
READINESS_PAIR_LIMIT = 100
DIRECTORY_GC_BATCH = 256
# Eight BTXCCPUB1 records do not fit one 64 KiB frame, so a directory page is
# bounded by bytes as well as by count. The largest record is about 19 KB.
DIRECTORY_PAGE_BYTES = 60000
DIRECTORY_RECORD_BYTES = 20000
# A full page spends about half of a peer's inbound burst, which refills at one
# token per second. The next page is asked for after that refill.
DIRECTORY_FOLLOW_DELAY = 10
DIRECTORY_RELAY_LIMIT = 4096
DIRECTORY_RELAY_INTERVAL = 30

def _directory_page(envelopes):
    """Return the leading records that fit one directory frame, at most eight."""
    page,size=[],0
    for envelope in envelopes[:8]:
        size+=len(dumps(envelope))+1
        if size>DIRECTORY_PAGE_BYTES:break
        page.append(envelope)
    return page


class Application(BaseApplication):
    def __init__(self,*args,startup_mode=None,connect_peer=None,note_candidate=None,peer_group=None,
                 setup_bitcoin=None,
                 shared_core=None,directory_bootstrap=True,directory_url='',directory_endpoint='',**kwargs):
        super().__init__(*args,**kwargs)
        self.directory_bootstrap=directory_bootstrap is True or directory_bootstrap is None
        self.directory_url=https_contact(directory_url) if directory_url else ''
        self.directory_endpoint=dial_endpoint(directory_endpoint) if directory_endpoint else ''
        self._verify_budget=VerificationBudget()
        self._directory_follow={};self._reference_follow={};self._directory_next={}
        self._directory_pulls={};self._directory_pending={};self._directory_relay_at={}
        self._own_directory=None
        self.participation=Participation(self.journal,startup_mode)
        self.public=PublicMarket(self.store,self.journal,self.network,self.identity)
        self.connect_peer=connect_peer;self.note_candidate=note_candidate;self.peer_group=peer_group
        self._peer_groups={};self.setup_bitcoin=setup_bitcoin;self.shared_core=shared_core
        self.market_peers=set();self.offer_pages={};self.alternatives={};self.route_attempts={}
        self._incoming_envelope=None;self._next_offer_refresh=0
        with self.store.lock:
            apply_script(self.store.db, '''
CREATE TABLE IF NOT EXISTS sn_trade_previews(
 id TEXT PRIMARY KEY, principal TEXT NOT NULL, wallet TEXT NOT NULL,
 expires INTEGER NOT NULL, body BLOB NOT NULL, swap_id TEXT);
CREATE TABLE IF NOT EXISTS sn_invite_connections(
 id TEXT PRIMARY KEY, principal TEXT NOT NULL, provider TEXT NOT NULL,
 endpoint TEXT NOT NULL, expires INTEGER NOT NULL, requested INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sn_directory_rows(
 book TEXT NOT NULL, rkey TEXT NOT NULL, envelope BLOB,
 source TEXT NOT NULL, is_local INTEGER NOT NULL, sequence INTEGER NOT NULL,
 expires INTEGER NOT NULL, rank TEXT NOT NULL, PRIMARY KEY(book, rkey));
CREATE INDEX IF NOT EXISTS sn_directory_rows_expiry ON sn_directory_rows(book, expires, rkey);
CREATE TABLE IF NOT EXISTS sn_directory_sequences(
 book TEXT NOT NULL, rkey TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(book, rkey));
''')
        self._close_expired_directory_rows(self.now())
        self.directory_book=self._load_directory_book('directory', DirectoryBook)
        self.reference_book=self._load_directory_book('reference', ReferenceBook)

    def rpc(self,ctx,method,params=None):
        require(type(ctx) is Principal,'AUTH','Native authenticated context required')
        require(method in MARKET_METHODS or method in BASE_METHODS,'METHOD_NOT_FOUND','Unknown SwapNet RPC')
        if method not in MARKET_METHODS:return super().rpc(ctx,method,params)
        require(params is None or type(params) is dict,'PARAMS','Expected request object')
        if MARKET_METHODS[method]=='owner':self.authority.owner(ctx)
        try:return getattr(self,'rpc_'+method)(ctx,**(params or {}))
        except TypeError as e:raise SwapError('PARAMS','Unexpected or missing named field') from e

    def rpc_getswapauthinfo(self,ctx):return {'principal':ctx.name,'owner':ctx.owner,'wallet':ctx.wallet}
    def rpc_getswapmode(self,ctx):return self.participation.info()
    def rpc_setswapmode(self,ctx,mode):
        self.authority.owner(ctx)
        was_recovering=self.participation.mode=='recovery'
        result=self.participation.set(mode)
        if self.participation.mode == 'recovery':
            self.offer_pages.clear()
        if not self.participation.may_make():
            self.journal.set_setting('own_advertisement',None)
            # Existing signed quotes/agreements and their reservations are not
            # revoked. Advertisements expire; no new capacity is allocated.
        else:
            self._last_advertisement=0
        if was_recovering and self.participation.mode!='recovery':
            for peer in sorted(self.peers):
                self._announce_market_capability(peer)
                if self.directory_bootstrap:
                    self.send(peer,'swdget',dumps({'version':1}).decode())
                    self.send(peer,'swrget',dumps({'version':1}).decode())
        return {**result,'pending_authorized_swaps_continue':True}

    def rpc_getswaphealth(self,ctx):
        health = super().rpc_getswaphealth(ctx)
        with self.store.lock:
            health['database_schema'] = self.store.db.execute('PRAGMA user_version').fetchone()[0]
        health['downgrade_requires_explicit_migration'] = True
        return health

    def rpc_getswapquotes(self,ctx,request_id):
        result=self.service.rpc_getswapquotes(self._context(ctx),request_id)
        decline=self.journal.setting('decline:'+request_id)
        if decline:result={**result,'declined':decline}
        return result

    def rpc_getswapbootstrapinfo(self,ctx):
        info = super().rpc_getswapbootstrapinfo(ctx)
        if not self.participation.info()['discovery_enabled']:
            info['discovery'] = 'paused'
        info['directory_default']=True
        info['directory_enabled']=bool(self.directory_bootstrap)
        info['directory_contacts']=self.directory_book.count(self.now()) if self.directory_bootstrap else 0
        info['pair_reference']='median of at least three signatures within a factor of two; not an executable quote'
        return info

    def rpc_getswapdirectory(self,ctx):
        now=self.now()
        contacts=[]
        if self.directory_bootstrap:
            for envelope in self.directory_book.live(now,limit=8):
                body=envelope['body']
                contacts.append({'identity':body['identity'],'endpoint':body['endpoint'],'url':body['url'],
                                 'expires_at':body['expires_at'],'signed':True})
        return {'enabled':bool(self.directory_bootstrap),'default_on':True,
                'separate_transport':False,'contacts':contacts,'spend_authority':False}

    def _pair_votes(self, *, sell_asset=None, buy_asset=None):
        votes={}
        if hasattr(self,'public'):
            after=''
            for _ in range(4):
                # Spend the page budget on offers for the requested assets.
                page=self.public.page(self.now(),after=after,limit=32,sell_asset=sell_asset,buy_asset=buy_asset)
                for envelope in page['offers']:
                    body=envelope['body']
                    if body.get('withdrawn'):continue
                    try:coin=coin_atoms(body['sell_asset'])
                    except SwapError:continue
                    rate=representative_rate(body['tiers'],coin)
                    if rate is None:continue
                    pair=(body['sell_asset'],body['buy_asset'])
                    votes.setdefault(pair,{}).setdefault(body['provider'],rate)
                if not page['next_cursor']:break
                after=page['next_cursor']
        for pair,identities in self.reference_book.votes(self.now()).items():
            bucket=votes.setdefault(pair,{})
            bucket.update(identities)
        return votes

    def rpc_getswappairreference(self,ctx,sell_asset=None,buy_asset=None):
        if sell_asset is not None:Asset.parse(sell_asset)
        if buy_asset is not None:Asset.parse(buy_asset)
        ranked=[]
        for (sell,buy),identities in self._pair_votes(sell_asset=sell_asset,buy_asset=buy_asset).items():
            if sell_asset is not None and sell!=sell_asset:continue
            if buy_asset is not None and buy!=buy_asset:continue
            kept=agreeing_cluster(list(identities.values()))
            rate=kept[(len(kept)-1)//2] if kept else None
            ranked.append((rate is not None,sell,buy,len(kept),rate))
        ranked.sort(key=lambda row: (not row[0], row[1], row[2]))
        rows=[]
        for sufficient,sell,buy,count,rate in ranked[:32]:
            rows.append({'sell_asset':sell,'buy_asset':buy,'signatures':count,
                         'buy_atoms_per_coin':str(rate) if rate is not None else None,
                         'sufficient':sufficient})
        return {'pairs':rows,'minimum_signatures':3,'executable_quote':False,'spend_authority':False}

    def _watermark(self,key):
        stored=self.journal.setting(key,{})
        return stored if type(stored) is dict else {}

    def _reserve_publication_sequence(self,name,rkey):
        """Burn the next local sequence before signing, so a crash cannot reuse it."""
        book=self.directory_book if name=='directory' else self.reference_book
        with self.store.transaction() as db:
            row=db.execute('SELECT n FROM sn_directory_sequences WHERE book=? AND rkey=?',(name,rkey)).fetchone()
            sequence=max(row[0] if row else 0, mark_sequence(book.watermarks.get(rkey,0)))+1
            db.execute(
                'INSERT INTO sn_directory_sequences(book,rkey,n) VALUES(?,?,?) '
                'ON CONFLICT(book,rkey) DO UPDATE SET n=excluded.n',
                (name,rkey,sequence))
        return sequence

    def _directory_snapshot(self,book):
        return {key: row.get('sequence') for key, row in book.records.items()}

    def _directory_rkey(self,name,key):
        if name=='directory':return key
        return key[0]+'\n'+key[1]+'\n'+key[2]

    def _save_directory_delta(self,name,book,before):
        """Persist the admitted envelope and any watermark left by an eviction.
        Restoring a row later does not dial, relay, or extend its lifetime."""
        with self.store.transaction(durable=False) as db:
            # Admission also pays down old rows when ticks are delayed. Each
            # call removes a bounded batch and inserts at most one new key.
            self._prune_directory_rows(db,name,self.now())
            for key,sequence in before.items():
                if key in book.records and book.records[key].get('sequence')==sequence:continue
                if key in book.records:continue
                rkey=self._directory_rkey(name,key)
                mark=book.watermarks.get(rkey)
                if type(mark) is not dict:continue
                db.execute(
                    'INSERT INTO sn_directory_rows(book,rkey,envelope,source,is_local,sequence,expires,rank) '
                    'VALUES(?,?,NULL,?,0,?,?,?) ON CONFLICT(book,rkey) DO UPDATE SET '
                    'envelope=NULL,source=excluded.source,is_local=0,sequence=excluded.sequence,expires=excluded.expires',
                    (name,rkey,mark.get('source') or 'unattributed',mark['sequence'],mark['expires_at'],''))
            for key,row in book.records.items():
                if before.get(key)==row.get('sequence'):continue
                rkey=self._directory_rkey(name,key)
                horizon=book.watermarks[rkey]['expires_at']
                db.execute(
                    'INSERT INTO sn_directory_rows(book,rkey,envelope,source,is_local,sequence,expires,rank) '
                    'VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(book,rkey) DO UPDATE SET '
                    'envelope=excluded.envelope,source=excluded.source,is_local=excluded.is_local,'
                    'sequence=excluded.sequence,expires=excluded.expires,rank=excluded.rank',
                    (name,rkey,dumps(row['envelope']),row.get('source') or 'unattributed',
                     1 if row.get('local') else 0,row['sequence'],horizon,row.get('rank') or ''))

    def _prune_directory_rows(self,db,name,now):
        # expires is the replay horizon, which can outlive the signed record.
        # Keep the extra MAX_TTL grace from #1392. Never evict an unexpired
        # high watermark for space; admission fails closed under pressure.
        return db.execute(
            'DELETE FROM sn_directory_rows WHERE rowid IN ('
            'SELECT rowid FROM sn_directory_rows WHERE book=? AND expires<? '
            'ORDER BY expires,rkey LIMIT ?)',
            (name,now-DIRECTORY_MAX_TTL,DIRECTORY_GC_BATCH)).rowcount

    def _close_expired_directory_rows(self,now):
        with self.store.transaction() as db:
            return sum(self._prune_directory_rows(db,name,now) for name in ('directory','reference'))

    def _migrate_directory_retention(self,name,now):
        """Convert old signed-expiry rows to replay horizons exactly once.

        A pre-upgrade short-lived revision may already be expired while an
        earlier, lower sequence is still valid. Its tombstone is needed for
        MAX_TTL after that old expiry. The schema marker and horizon conversion
        commit together, so restarting cannot keep extending the lifetime.
        """
        setting=name+'_retention_format'
        blob_key=name+'_watermarks'
        with self.store.transaction() as db:
            version=self.journal.setting(setting)
            if version==2:return
            require(version is None,'DIRECTORY_RESTORE','Unsupported directory retention format')
            rows=db.execute(
                'SELECT rkey,expires FROM sn_directory_rows WHERE book=? AND expires>? '
                'ORDER BY expires,rkey LIMIT ?',
                (name,now-DIRECTORY_MAX_TTL,DIRECTORY_MAX_WATERMARKS+1)).fetchall()
            require(len(rows)<=DIRECTORY_MAX_WATERMARKS,
                    'DIRECTORY_RESTORE_FULL','Too many legacy replay rows; refusing a partial migration')
            old=self._watermark(blob_key)
            migrated={}
            for key,mark in old.items():
                sequence=mark_sequence(mark)
                expiry=now if type(mark) is int else mark.get('expires_at') if type(mark) is dict else None
                if not sequence or type(expiry) is not int or expiry+DIRECTORY_MAX_TTL<=now:continue
                migrated[key]={'sequence':sequence,'expires_at':expiry+DIRECTORY_MAX_TTL,
                               'source':mark.get('source') or 'unattributed' if type(mark) is dict else 'unattributed'}
            require(len({key for key,_ in rows}|migrated.keys())<=DIRECTORY_MAX_WATERMARKS,
                    'DIRECTORY_RESTORE_FULL','Too many legacy replay rows; refusing a partial migration')
            db.executemany('UPDATE sn_directory_rows SET expires=? WHERE book=? AND rkey=?',
                           [(expires+DIRECTORY_MAX_TTL,name,key) for key,expires in rows])
            if old:self.journal.set_setting(blob_key,migrated,db=db)
            self.journal.set_setting(setting,2,db=db)

    def _load_directory_book(self,name,cls):
        """Restore bounded live replay state; historical rows stay on disk for GC.

        Signatures are still verified. Restoring a cached envelope neither
        renews its replay horizon nor makes an expired envelope discoverable.
        An oversized live cache is refused instead of discarding watermarks.
        """
        now=self.now()
        self._migrate_directory_retention(name,now)
        blob_key='directory_watermarks' if name=='directory' else 'reference_watermarks'
        blob=self._watermark(blob_key)
        with self.store.lock:
            stored=list(self.store.db.execute(
                'SELECT rkey,envelope IS NOT NULL,source,is_local,sequence,expires FROM sn_directory_rows '
                'WHERE book=? AND expires>? ORDER BY expires,rkey LIMIT ?',
                (name,now,DIRECTORY_MAX_WATERMARKS+1)))
        require(len(stored)<=DIRECTORY_MAX_WATERMARKS,
                'DIRECTORY_RESTORE_FULL','Too many live directory replay rows; refusing a partial restore')
        rows={item[0]: item for item in stored}
        marks={}
        for key,mark in blob.items():
            sequence=mark_sequence(mark)
            # Legacy integer watermarks get one bounded migration lifetime.
            # Clearing their old blob atomically below prevents reboot renewal.
            expires=now+DIRECTORY_MAX_TTL if type(mark) is int else mark.get('expires_at') if type(mark) is dict else None
            if not sequence or type(expires) is not int or expires<=now:continue
            marks[key]={'sequence':sequence,'expires_at':expires,
                        'source':mark.get('source') or 'unattributed' if type(mark) is dict else 'unattributed'}
        for key,row in rows.items():
            require(type(row[4]) is int and row[4]>0 and type(row[5]) is int,
                    'DIRECTORY_RESTORE','Invalid persisted directory watermark')
            previous=marks.get(key,{})
            marks[key]={'sequence':max(previous.get('sequence',0),row[4]),
                        'expires_at':max(previous.get('expires_at',0),row[5]),
                        'source':previous.get('source') if previous.get('sequence',0)>row[4] else row[2]}
        require(len(marks)<=DIRECTORY_MAX_WATERMARKS,
                'DIRECTORY_RESTORE_FULL','Too many live directory replay rows; refusing a partial restore')
        book=cls(dict(marks))
        for key,row in rows.items():
            if not row[1] or row[4]!=marks[key]['sequence']:continue
            # Only metadata is collected above. Decode one bounded envelope at
            # a time instead of keeping thousands of signature blobs in a list.
            with self.store.lock:
                raw=self.store.db.execute('SELECT envelope FROM sn_directory_rows WHERE book=? AND rkey=?',
                                          (name,key)).fetchone()[0]
            try:envelope=loads(raw)
            except SwapError:continue
            body=envelope.get('body') if type(envelope) is dict else None
            if type(body) is not dict or body.get('sequence')!=row[4]:continue
            rkey=body.get('identity')
            if name=='reference':
                if not all(type(body.get(field)) is str for field in ('identity','sell_asset','buy_asset')):continue
                rkey=body['identity']+'\n'+body['sell_asset']+'\n'+body['buy_asset']
            if rkey!=key:continue
            # Temporarily remove only this exact sequence so ingest can verify
            # and restore it. Keep every other replay barrier in place.
            book.watermarks.pop(key,None)
            try:book.ingest(envelope,self.network,now,self.identity.verify,source=row[2],local=bool(row[3]))
            except SwapError:pass
            finally:book.watermarks[key]=marks[key]
        with self.store.transaction() as db:
            for key,mark in marks.items():
                record_key=key if name=='directory' else tuple(key.split('\n'))
                row=rows.get(key)
                if record_key in book.records:
                    if row[5]!=mark['expires_at']:
                        db.execute('UPDATE sn_directory_rows SET expires=? WHERE book=? AND rkey=?',
                                   (mark['expires_at'],name,key))
                    continue
                if row and not row[1] and row[4]==mark['sequence'] and row[5]==mark['expires_at']:continue
                db.execute(
                    'INSERT INTO sn_directory_rows(book,rkey,envelope,source,is_local,sequence,expires,rank) '
                    'VALUES(?,?,NULL,?,0,?,?,?) ON CONFLICT(book,rkey) DO UPDATE SET '
                    'envelope=NULL,source=excluded.source,is_local=0,sequence=excluded.sequence,expires=excluded.expires',
                    (name,key,mark.get('source') or 'unattributed',mark['sequence'],mark['expires_at'],''))
            if blob:db.execute('DELETE FROM sn_settings WHERE k=?',(blob_key,))
        return book

    def _refresh_own_directory(self):
        if not self.directory_bootstrap or self.participation.mode=='recovery':return
        if not (self.directory_url or self.directory_endpoint):return
        own=self._own_directory
        if own and own['body']['expires_at']>self.now()+120:return
        try:envelope=self._sign_directory()
        except SwapError:return
        self._send_signed_batch('swdir',[envelope],exclude=None)

    def _sign_directory(self):
        require(self.directory_url or self.directory_endpoint,'DIRECTORY_CONTACT','Set -swapneturl or -swapnetendpoint before publishing')
        now=self.now();ident=self.identity.address()
        sequence=self._reserve_publication_sequence('directory',ident)
        body={'version':1,'network':self.network,'identity':ident,'sequence':sequence,
              'issued_at':now,'expires_at':now+600,'endpoint':self.directory_endpoint,'url':self.directory_url}
        envelope={'body':body,'signature':self.identity.sign(directory_message(body))}
        before=self._directory_snapshot(self.directory_book)
        self.directory_book.ingest(envelope,self.network,now,self.identity.verify,source='local',local=True)
        self._save_directory_delta('directory',self.directory_book,before)
        self._own_directory=envelope
        return envelope

    def _sign_reference(self,sell_asset,buy_asset,buy_atoms):
        now=self.now();ident=self.identity.address()
        sell_asset,buy_asset=Asset.parse(sell_asset).id,Asset.parse(buy_asset).id
        sequence=self._reserve_publication_sequence('reference',ident+'\n'+sell_asset+'\n'+buy_asset)
        body={'version':1,'network':self.network,'identity':ident,'sequence':sequence,
              'issued_at':now,'expires_at':now+600,'sell_asset':sell_asset,'buy_asset':buy_asset,
              'sell_atoms':str(coin_atoms(sell_asset)),'buy_atoms':buy_atoms}
        atoms(buy_atoms,positive=True)
        envelope={'body':body,'signature':self.identity.sign(reference_message(body))}
        before=self._directory_snapshot(self.reference_book)
        self.reference_book.ingest(envelope,self.network,now,self.identity.verify,source='local',local=True)
        self._save_directory_delta('reference',self.reference_book,before)
        return envelope

    def rpc_publishswapdirectory(self,ctx):
        self.authority.owner(ctx)
        require(self.directory_bootstrap,'DIRECTORY_DISABLED','-swapnetdirectory=0 leaves the directory unpublished')
        envelope=self._sign_directory()
        self._send_signed_batch('swdir',[envelope],exclude=None)
        return {'published':True,'endpoint':envelope['body']['endpoint'],'url':envelope['body']['url'],'spend_authority':False}

    def rpc_setswappairreference(self,ctx,sell_asset,buy_asset,buy_atoms):
        self.authority.owner(ctx)
        require(self.directory_bootstrap,'DIRECTORY_DISABLED','-swapnetdirectory=0 does not broadcast pair references')
        envelope=self._sign_reference(sell_asset,buy_asset,buy_atoms)
        self._send_signed_batch('swref',[envelope],exclude=None)
        return {'published':True,'sell_asset':envelope['body']['sell_asset'],'buy_asset':envelope['body']['buy_asset'],
                'buy_atoms_per_coin':envelope['body']['buy_atoms'],'executable_quote':False}

    def _send_signed_batch(self,command,envelopes,exclude):
        envelopes=envelopes[:8]
        if not envelopes:return
        raw=dumps({'version':1,'envelopes':envelopes}).decode()
        for peer in sorted(self.peers):
            if peer!=exclude:self.send(peer,command,raw)

    def _provider_source(self,peer):return self._source_for(peer)

    def _source_for(self,peer):
        cached=self._peer_groups.get(peer)
        if cached:return cached
        group='unattributed'
        if self.peer_group:
            try:
                found=self.peer_group(peer)
                if type(found) is str and found and found!='local':group=found
                elif type(found) is dict and type(found.get('group')) is str and found['group'] and found['group']!='local':
                    group=found['group']
            except SwapError:group='unattributed'
        self._peer_groups[peer]=group
        return group

    def _maybe_dial(self,endpoint):
        # A signed directory record is not authority to open a manual connection.
        # The candidate queue records the endpoint. It does not dial.
        if not dialable_endpoint(endpoint) or not self.note_candidate:return
        try:self.note_candidate(endpoint)
        except SwapError:pass

    def _directory_pull_ok(self,peer,command):
        now=self.now()
        slot=(peer,command)
        stamps=[stamp for stamp in self._directory_pulls.get(slot,()) if now-stamp<600]
        if len(stamps)>=16:
            self._directory_pulls[slot]=stamps
            return False
        stamps.append(now)
        self._directory_pulls[slot]=stamps
        if len(self._directory_pulls)>1024:self._directory_pulls.pop(next(iter(self._directory_pulls)))
        return True

    def _queue_directory_relay(self,command,key,envelope,expires):
        marker=digest('BTX/SWAPNET/DIR-RELAY/1',envelope)
        if not self._remember(marker,expires):return
        slot=(command,key)
        now=self.now()
        last=self._directory_relay_at.get(slot,0)
        earliest=now if now>=last+DIRECTORY_RELAY_INTERVAL else last+DIRECTORY_RELAY_INTERVAL
        self._directory_pending[slot]=(envelope,expires,earliest)
        if len(self._directory_pending)>2048:
            oldest=min(self._directory_pending,key=lambda item:self._directory_pending[item][1])
            self._directory_pending.pop(oldest,None)

    def _flush_directory_relays(self):
        now=self.now()
        self._directory_relay_at={slot:stamp for slot,stamp in self._directory_relay_at.items()
                                  if now<stamp+DIRECTORY_RELAY_INTERVAL}
        batches={'swdir':[],'swref':[]};full=set()
        done=[]
        pending=sorted(self._directory_pending.items(),key=lambda item:item[1][2])
        for slot,(envelope,expires,earliest) in pending:
            if expires<=now:
                done.append(slot);continue
            if earliest>now:continue
            if slot[0] in full:continue
            page=batches[slot[0]]+[envelope]
            if len(_directory_page(page))<len(page):
                full.add(slot[0]);continue
            batches[slot[0]]=page
            done.append(slot)
        for slot in done:
            row=self._directory_pending.pop(slot,None)
            if row and row[1]>now:self._directory_relay_at[slot]=now
        excess=len(self._directory_relay_at)-DIRECTORY_RELAY_LIMIT
        if excess>0:
            oldest=sorted(self._directory_relay_at,key=lambda slot:(self._directory_relay_at[slot],slot))[:excess]
            for slot in oldest:self._directory_relay_at.pop(slot,None)
        for command,envelopes in batches.items():
            self._send_signed_batch(command,envelopes,exclude=None)

    def _on_directory(self,peer,command,raw):
        payload=loads(raw)
        if command in {'swdget','swrget'}:
            if not self._directory_pull_ok(peer,command):return
            exact_fields(payload,{'version'},{'after'})
            require(payload['version']==1,'VERSION','Unsupported directory request')
            after=payload.get('after','')
            require(type(after) is str and len(after)<=580,'CURSOR','Invalid directory cursor')
            book=self.directory_book if command=='swdget' else self.reference_book
            reply='swdir' if command=='swdget' else 'swref'
            envelopes=_directory_page(book.live(self.now(),after=after))
            if envelopes:self.send(peer,reply,dumps({'version':1,'envelopes':envelopes}).decode())
            return
        exact_fields(payload,{'version','envelopes'})
        require(payload['version']==1 and type(payload['envelopes']) is list and 1<=len(payload['envelopes'])<=8,
                'DIRECTORY_PAGE','Invalid directory page')
        book=self.directory_book if command=='swdir' else self.reference_book
        fresh=False;last=None;accepted_tail=None
        for envelope in payload['envelopes']:
            source=self._source_for(peer)
            def verify(identity,signature,message,source=source):
                self._verify_budget.charge(source,self.now())
                return self.identity.verify(identity,signature,message)
            before=self._directory_snapshot(book)
            try:body=book.ingest(envelope,self.network,self.now(),verify,source=source)
            except SwapError as error:
                last=error;continue
            accepted_tail=envelope['body']['identity'] if command=='swdir' else reference_cursor(envelope['body'])
            if body is None:continue
            fresh=True
            self._save_directory_delta('directory' if command=='swdir' else 'reference',book,before)
            if command=='swdir' and dialable_endpoint(body['endpoint']):self._maybe_dial(body['endpoint'])
            self._queue_directory_relay(command,accepted_tail,envelope,body['expires_at'])
        if not fresh and last and accepted_tail is None:raise last
        self._flush_directory_relays()
        # A page cut by its byte bound has fewer than eight records but still has a
        # successor. Forty records per connection is the bound either way.
        full=len(payload['envelopes'])==8 or len(raw)>DIRECTORY_PAGE_BYTES-DIRECTORY_RECORD_BYTES
        if full and type(accepted_tail) is str and accepted_tail:
            follows=self._directory_follow if command=='swdir' else self._reference_follow
            seen=follows.get(peer,0)+len(payload['envelopes'])
            if seen<40:
                follows[peer]=seen
                ask='swdget' if command=='swdir' else 'swrget'
                self._directory_next[peer,ask]=(self.now()+DIRECTORY_FOLLOW_DELAY,
                                                dumps({'version':1,'after':accepted_tail}).decode())

    def _send_due_directory_pulls(self,now):
        for (peer,ask),(due,raw) in list(self._directory_next.items()):
            if due<=now:
                del self._directory_next[peer,ask]
                self.send(peer,ask,raw)

    def rpc_getswapnetworkinfo(self,ctx):
        return {**super().rpc_getswapnetworkinfo(ctx),'participation':self.participation.info(),
                'public_offer_protocol':1,'public_offer_peers':len(self.market_peers),
                'public_offer_catalog_scope':'local signed records; not a complete global order book'}

    def rpc_getswapcapabilities(self,ctx):
        result=super().rpc_getswapcapabilities(ctx)
        result['methods'] += [{'name':k,'scope':v} for k,v in MARKET_METHODS.items()]
        result.update(public_offers=1,invitation_uri=node_invites.PREFIX,
                      firm_offer_assurance='durable local capacity reservation; not collateral or proof of reserves')
        return result

    def rpc_getswapreadiness(self,ctx):
        wallet=self.wallet_info() if self.wallet_info else {}
        assets=super().rpc_listswapassets(ctx)
        ready={a['asset'] for a in assets['assets'] if a['ready']}
        advertised=[]
        pairs = self.public.offer_counts_by_pair(self.now())
        for sell_asset, buy_asset in islice(pairs, READINESS_PAIR_LIMIT):
            advertised.append({'sell_asset': sell_asset, 'buy_asset': buy_asset,
                               'verifiers_ready': sell_asset in ready and buy_asset in ready})
        return {'participation':self.participation.info(),'wallet_loaded':wallet.get('wallet_loaded',False),
                'wallet_warning':wallet.get('wallet_warning'),'assets':assets['assets'],
                'advertised_pairs':advertised,'peer_count':len(self.peers),
                'configured_verifiers_required':True,'public_offer_count':sum(pairs.values()),
                'advertised_pair_count':len(pairs),'advertised_pairs_truncated':len(pairs)>READINESS_PAIR_LIMIT,
                'automatic_spend_atoms':'0','fiat_supported':False}

    def rpc_listswappublicoffers(self,ctx,after='',limit=32,sell_asset=None,buy_asset=None):
        if sell_asset is not None:Asset.parse(sell_asset)
        if buy_asset is not None:Asset.parse(buy_asset)
        return self.public.page(self.now(),after=after,limit=limit,sell_asset=sell_asset,buy_asset=buy_asset)

    def rpc_publishswapoffer(self,ctx,sell_asset,buy_asset,sizes,kind='indicative',slots=1,ttl=None,offer_id=None,
                             renew_until=None):
        self.authority.owner(ctx);self.participation.require_make()
        policies=[p for p in self.markets() if p['principal']==ctx.name and
                  (p['market']['sell_asset'],p['market']['buy_asset'])==(sell_asset,buy_asset)]
        require(len(policies)==1,'MARKET_MISSING','Install one owner-authorized maker policy for this pair first')
        policy=policies[0]
        if renew_until is None and ttl is None:ttl=120
        if renew_until is not None:
            # A standing offer is indicative only: it reserves nothing, and each
            # quote still runs the finality, inventory and mandate checks.
            require(kind=='indicative','RENEW_KIND','Only an indicative offer can stand')
            require(offer_id is None,'RENEW_OFFER_ID','A standing offer starts with a new offer identifier')
            # Every standing offer lives STANDING_TTL; that bounds its local rows.
            if ttl is None:ttl=STANDING_TTL
            require(ttl==STANDING_TTL,'RENEW_TTL','A standing offer uses a ttl of %d seconds'%STANDING_TTL)
            now=self.now()
            integer(renew_until,lo=now+ttl,hi=min(now+STANDING_MAX_SECONDS,policy['market']['expires_at']))
        self.coordinator.check_finality(sell_asset,buy_asset)
        driver=self.coordinator._driver(buy_asset);driver.ready()
        self._maker()  # create the production quote ledger before reserving public capacity
        env=self.public.publish(policy,sizes,kind,slots,ttl,str(driver.inventory()),self.now(),offer_id=offer_id)
        if renew_until is not None:
            self.public.set_standing(policy,sizes,slots,ttl,renew_until,env)
        delivery = self._publish_offer(env)
        return {'offer':env,'advertised':delivery['peers_queued'] > 0,'remote_liquidity_guaranteed':False,
                'committed_locally':True,'dissemination':delivery,'renew_until':renew_until}

    def rpc_withdrawswapoffer(self,ctx,offer_id):
        self.authority.owner(ctx)
        # Stop the renewal first: a crash before the withdrawal then leaves an
        # offer that only runs out, never one that keeps being renewed.
        others=self.public.stop_standing_offer(hex32(offer_id),'WITHDRAWN')
        also=[]
        try:
            env=self.public.withdraw(offer_id,self.now())
        except SwapError as error:
            if error.code!='OFFER_MISSING' or len(others)!=1:
                raise
            # The previous row may have aged out while the maker was offline.
            # Withdraw the linked successor even when only its row remains.
            successor=others.pop()
            env=self.public.withdraw(successor,self.now())
            also.append(successor)
        result={'withdrawal':env,'requester_bound_commitments_preserved':True,
                'committed_locally':True,'dissemination':self._publish_offer(env)}
        for other in others:
            try:
                live=self.public.get(self.identity.address(),other,self.now())
            except SwapError:
                continue
            tombstone=self.public.withdraw(live['body']['offer_id'],self.now())
            self._publish_offer(tombstone);also.append(other)
        if also:result['standing_offers_withdrawn']=also
        return result

    def rpc_getswapmakercapacity(self,ctx):
        self.authority.owner(ctx)
        return {**self.public.local_capacity(self.now()),'standing_offers':self.public.standing_info()}

    def _renew_standing_offers(self):
        """Replace owner-enabled standing indicative offers from journal and
        store state only. No chain driver is called here; a quote on such an
        offer is checked like any RFQ."""
        now=self.now()
        for entry in self.public.standing_due(now):
            try:
                policies=[p for p in self.markets() if p['principal']==entry['principal'] and
                          (p['market']['sell_asset'],p['market']['buy_asset'])==(entry['sell_asset'],entry['buy_asset'])]
                if len(policies)!=1:
                    self.public.standing_stopped(entry,'MARKET_MISSING');continue
                policy=policies[0]
                if not self.public.mandate_live(policy['mandate_id'],now):
                    self.public.standing_stopped(entry,'MANDATE_UNAVAILABLE');continue
                if self.participation.mode!='maker':
                    self.public.standing_held(entry,'MODE_DISABLED',now);continue
                expires=min(now+entry['ttl'],entry['until'],policy['market']['expires_at'])
                if expires-max(entry['expires'],now)<STANDING_MIN_EXTENSION:
                    # Too little left before renew_until or the policy end to be
                    # worth a new offer, also after a node was down past either:
                    # let the last one run out.
                    self.public.standing_stopped(entry,'RENEW_UNTIL_REACHED' if expires==entry['until'] else 'MARKET_ENDING')
                    continue
                env=self.public.publish(policy,entry['sizes'],'indicative',entry['slots'],expires-now,'0',now,
                                        standing_entry=entry)
                self._publish_offer(env)
            except SwapError as error:
                self.public.standing_held(entry,error.code,now)
            except Exception as error:
                # Never let one entry stop the rest of the tick.
                self.public.standing_held(entry,'RENEW_FAILED',now)
                self.last_tick_error={'code':'RENEW_FAILED','message':type(error).__name__}

    def _publish_offer(self,env,exclude=None):
        raw=dumps(env).decode()
        # Local publish and withdrawal have already committed. Return their signed
        # identity even when native dissemination fails. For forwarded records,
        # preserve the existing receive-side error handling.
        peers = self.market_peers.difference({exclude})
        queued = 0
        errors = 0
        for peer in sorted(peers):
            try:
                if self.send(peer, 'swoffer', raw):
                    queued += 1
            except RuntimeError:
                if exclude is not None:
                    raise
                errors += 1
        catalog = 'unavailable'
        if self.shared_core:
            b=env['body']
            try:
                result = self.shared_core('record', {'service':'swapnet','key':b['provider']+'|'+b['offer_id'],
                                                     'sequence':b['sequence'],'expires_at':b['expires_at'],'record':raw})
                catalog = 'recorded' if result.get('recorded') is True else 'refused'
            except SwapError:
                if exclude is not None:
                    raise
                catalog = 'error'
        return {'peers_attempted':len(peers), 'peers_queued':queued, 'peer_errors':errors,
                'shared_catalog':catalog}

    def _announce_market_capability(self,peer):
        self.send(peer,'swcap',dumps({'version':1,'network':self.network,'public_offers':1}).decode())

    def peer_connected(self,peer):
        integer(peer,lo=0,hi=(1<<53)-1)
        if peer in self.peers:return
        require(len(self.peers)<128,'PEER_LIMIT','Peer limit reached');self.peers.add(peer)
        if self.participation.mode!='recovery':
            self.send(peer,'swget',dumps({'after':'','limit':32}).decode())
            self._announce_market_capability(peer)
            if self.directory_bootstrap:
                self.send(peer,'swdget',dumps({'version':1}).decode())
                self.send(peer,'swrget',dumps({'version':1}).decode())
        if self.participation.may_make():
            ad=self.journal.setting('own_advertisement')
            if ad and ad['body']['expires_at']>self.now():self.send(peer,'swprov',dumps(ad).decode())

    def peer_disconnected(self,peer):
        super().peer_disconnected(peer);self.market_peers.discard(peer);self.offer_pages.pop(peer,None)
        for ask in ('swdget','swrget'):self._directory_next.pop((peer,ask),None)
        self._directory_follow.pop(peer,None);self._reference_follow.pop(peer,None);self._peer_groups.pop(peer,None)
        for command in ('swdget','swrget'):self._directory_pulls.pop((peer,command),None)
        for identity in list(self.alternatives):
            self.alternatives[identity].pop(peer,None)
            if not self.alternatives[identity]:del self.alternatives[identity]

    def _learn_route(self,identity,peer,expires):
        if self.shared_core:
            try:self.shared_core('learn',{'identity':identity,'peer':str(peer),'expires_at':expires})
            except SwapError:return False
        super()._learn_route(identity,peer,expires)
        if identity not in self.alternatives and len(self.alternatives)>=8192:
            oldest=next(iter(self.alternatives));del self.alternatives[oldest]
        candidates=self.alternatives.setdefault(identity,{})
        if peer in candidates or len(candidates)<4:candidates[peer]=expires
        return True

    def _maker_peers(self,packet):
        """Peers that delivered a live provider record for the pair of this request."""
        rfq=packet['body']['payload'].get('rfq')
        if type(rfq) is not dict:return set()
        pair=dumps({'sell':rfq.get('sell_asset'),'buy':rfq.get('buy_asset')})
        with self.store.lock:
            rows=self.store.db.execute('SELECT identity FROM providers WHERE expires>? AND instr(body,?)>0 '
                                       'ORDER BY random() LIMIT 64',(self.now(),pair)).fetchall()
        return {p for (identity,) in rows for p,e in self.alternatives.get(identity,{}).items() if e>self.now()}

    def _route(self,recipient,command,packet,hops=4,exclude=None):
        if self.private_transport:return super()._route(recipient,command,packet,0,exclude)
        raw=dumps({'packet':packet,'hops':hops}).decode()
        key=digest('BTX/SWAPNET/ROUTE-ATTEMPT/1',packet)
        attempt=self.route_attempts.get(key,0);self.route_attempts[key]=attempt+1
        if len(self.route_attempts)>4096:self.route_attempts.pop(next(iter(self.route_attempts)))
        candidates=[p for p,e in self.alternatives.get(recipient,{}).items()
                    if e>self.now() and p in self.peers and p!=exclude]
        if self.shared_core and recipient!='*':
            try:
                shared=self.shared_core('routes',{'identity':recipient}).get('routes',[])
                candidates=[int(p) for p in shared if str(p).isdigit() and int(p) in self.peers and int(p)!=exclude]
            except (SwapError,ValueError,TypeError):pass
        if recipient!='*' and candidates and attempt<len(candidates):
            if self.send(candidates[attempt%len(candidates)],command,raw):return True
        # No ACK means queued delivery was not proven. Later retries try another
        # route, then a bounded alternate search. No route is a custody authority.
        targets=[p for p in sorted(self.market_peers if command in MARKET_COMMANDS else self.peers) if p!=exclude]
        if targets:
            start=attempt%len(targets);targets=targets[start:]+targets[:start]
            if recipient=='*':
                # Peers that lead to a maker of the requested pair come first.
                makers=self._maker_peers(packet)
                targets=sorted(targets,key=lambda p:p not in makers)
            targets=targets[:8]
        sent=False
        for p in targets:sent=bool(self.send(p,command,raw)) or sent
        return sent

    def _schedule_offer_page(self, peer, *, after='', pages=0, delay=0):
        if pages >= OFFER_PAGE_MAX_PAGES:
            self.offer_pages.pop(peer, None)
            return
        self.offer_pages[peer] = {
            'after': after, 'pages': pages, 'attempts': 0,
            'token': None, 'due': self.now() + delay,
        }

    def _send_due_offer_pages(self, now):
        for peer, pending in list(self.offer_pages.items()):
            if now < pending['due']:
                continue
            if pending['attempts'] >= OFFER_PAGE_MAX_ATTEMPTS:
                del self.offer_pages[peer]
                continue
            # An unanswered or locally refused request keeps the same cursor.
            # Only an accepted response can move the sweep to the next page.
            pending['attempts'] += 1
            pending['token'] = None
            pending['due'] = now + OFFER_PAGE_INTERVAL
            token = secrets.token_hex(16)
            request = {'version': 1, 'token': token, 'after': pending['after'], 'limit': 8}
            if self.send(peer, 'swoget', dumps(request).decode()):
                pending['token'] = token
                pending['due'] = now + OFFER_PAGE_TIMEOUT + 1

    def on_message(self,peer,command,raw):
        require(peer in self.peers,'PEER_NOT_ADMITTED','Peer handshake is incomplete')
        if self.private_transport:self.private_transport.ingress(peer,command,raw)
        if command in {'swdget','swdir','swrget','swref'}:
            if not self.directory_bootstrap:return
            self._on_directory(peer,command,raw);return
        if command=='swcap':
            p=loads(raw);exact_fields(p,{'version','network','public_offers'})
            require(p['version']==1 and p['network']==self.network and p['public_offers']==1,
                    'CAPABILITY','Unsupported public market capability')
            first=peer not in self.market_peers;self.market_peers.add(peer)
            if first and self.participation.mode!='recovery':
                self._announce_market_capability(peer)
                self._schedule_offer_page(peer)
            return
        if command in {'swoget','swopage','swoffer','sworeq'}:
            require(peer in self.market_peers,'CAPABILITY','Public market capability not negotiated')
        if command=='swoget':
            p=loads(raw);exact_fields(p,{'version','token','after','limit'})
            require(p['version']==1 and type(p['token']) is str and len(p['token'])==32,'PAGE','Invalid page request')
            integer(p['limit'],lo=1,hi=8)
            page=self.public.page(self.now(),after=p['after'],limit=p['limit'],include_withdrawn=True)
            offers=page['offers'];next_cursor=page['next_cursor']
            while offers:
                result={'version':1,'token':p['token'],'offers':offers,'next_cursor':next_cursor}
                try:encoded=dumps(result)
                except SwapError:encoded=b'x'*65536
                if len(encoded)<=60000:break
                offers=offers[:-1]
                if offers:
                    b=offers[-1]['body'];next_cursor=b['provider']+'|'+b['offer_id']
            self.send(peer,'swopage',dumps({'version':1,'token':p['token'],'offers':offers,'next_cursor':next_cursor if offers else None}).decode())
            return
        if command=='swopage':
            p=loads(raw);exact_fields(p,{'version','token','offers','next_cursor'})
            pending=self.offer_pages.get(peer)
            require(pending and pending['token'] is not None and pending['token'] == p['token']
                    and self.now() < pending['due'], 'PAGE', 'Unsolicited or stale page')
            require(type(p['offers']) is list and len(p['offers'])<=8,'PAGE','Too many page records')
            last=pending['after']
            for env in p['offers']:
                b=env['body'];key=b['provider']+'|'+b['offer_id']
                require(key>last,'PAGE','Page is not strictly ordered');last=key
                try:
                    verified=validate_offer(env,self.network,self.now(),self.identity.verify)
                    if self._learn_route(verified['provider'],peer,verified['expires_at']) is False:
                        continue
                    self.public.ingest(env,self.now(),source=self._source_for(peer))
                except SwapError:
                    continue
            cursor=p['next_cursor']
            require(cursor is None or (p['offers'] and cursor==last),'PAGE','Invalid continuation cursor')
            if cursor:
                self._schedule_offer_page(peer, after=cursor, pages=pending['pages'] + 1,
                                          delay=OFFER_PAGE_INTERVAL)
            else:
                self.offer_pages.pop(peer, None)
            return
        if command=='swoffer':
            env=loads(raw)
            verified=validate_offer(env,self.network,self.now(),self.identity.verify)
            if self._learn_route(verified['provider'],peer,verified['expires_at']) is False:
                return
            added=self.public.ingest(env,self.now(),source=self._source_for(peer))
            if added:self._publish_offer(env,exclude=peer)
            return
        if command=='sworeq':
            wrapper=loads(raw);exact_fields(wrapper,{'packet','hops'});integer(wrapper['hops'],lo=0,hi=4)
            p=wrapper['packet'];exact_fields(p,{'body','signature'});b=p['body']
            exact_fields(b,{'version','network','sender','recipient','sequence','issued_at','expires_at','request_id','payload'})
            require(b['version']==1 and b['network']==self.network,'NETWORK','Wrong public RFQ network')
            integer(b['sequence'],lo=1);integer(b['issued_at']);integer(b['expires_at']);hex32(b['request_id'])
            require(b['issued_at']<=self.now()<b['expires_at']<=b['issued_at']+120,'QUOTE_EXPIRED','Public RFQ expired')
            require(type(b['sender']) is str and 0<len(b['sender'])<=256 and type(b['recipient']) is str and 0<len(b['recipient'])<=256,'IDENTITY','Invalid identity')
            require(type(p['signature']) is str and 0<len(p['signature'])<=32768,'SIGNATURE','Invalid signature')
            require(self.identity.verify(b['sender'],p['signature'],REQUEST_DOMAIN+':'+digest(REQUEST_DOMAIN,b)) is True,'BAD_SIGNATURE','Public RFQ signature rejected')
            if self._learn_route(b['sender'],peer,b['expires_at']) is False:
                return
            mid=digest(REQUEST_DOMAIN+'/PACKET',p)
            if b['recipient']!=self._identity():
                if wrapper['hops'] and self._remember(mid,b['expires_at']):self._route(b['recipient'],command,p,wrapper['hops']-1,peer)
                return
            self._incoming_signature=p['signature']
            try:self._receive_public_request(b)
            finally:self._incoming_signature=None
            return
        self._incoming_envelope=None
        if command in {'swquote','swterms'}:
            try:self._incoming_envelope=loads(raw)['packet']
            except (KeyError,TypeError,SwapError):pass
        try:return super().on_message(peer,command,raw)
        finally:self._incoming_envelope=None

    def _receive_public_request(self,body):
        p=body['payload'];exact_fields(p,{'offer_id','sequence','tier','rfq'})
        rfq=p['rfq'];rid=body['request_id'];sender=body['sender']
        exact_fields(rfq,{'network','requester','sell_asset','buy_asset','sell_atoms','nonce','issued_at','expires_at'})
        require(digest('BTX/SWAPNET/RFQ/1',rfq)==rid,'RFQ_BINDING','Wrong request identifier')
        require(rfq['requester']==digest('BTX/SWAPNET/REQUESTER/2',{'identity':sender,'nonce':rfq['nonce']}),'RFQ_BINDING','Wrong requester')
        try:
            self.participation.require_make()
            env,slot=self.public.allocate(hex32(p['offer_id']),p['sequence'],p['tier'],rfq,sender,self.now())
            if slot:policy=self.public.policy_for_slot(slot)
            else:
                policies=[x for x in self.markets() if (x['market']['sell_asset'],x['market']['buy_asset'])==(rfq['sell_asset'],rfq['buy_asset'])]
                require(policies,'MARKET_MISSING','Maker no longer quotes this pair');policy=policies[0]
            maker=None
            signed=None
            newly_bound=False
            try:
                self.coordinator.check_finality(rfq['sell_asset'],rfq['buy_asset'])
                driver=self.coordinator._driver(rfq['buy_asset']);driver.ready()
                inventory=driver.inventory()
                maker=self._maker();maker.set_verified_inventory(rfq['buy_asset'],str(inventory),self.now())
                market=dict(policy['market']);market['expires_at']=min(market['expires_at'],env['body']['expires_at'])
                signed=maker.quote(rfq,Market(**market),self.now(),public_slot=slot,requester_identity=sender)
                # Bind first: the mandate check credits the offer's own hold only
                # to the slot that already names this quote.
                if slot:newly_bound=self.public.bind_quote(slot,signed.quote,self.now())
                self._quote_within_mandate(policy,signed.quote,sender)
            except SwapError:
                if newly_bound:
                    self.public.unbind_quote(slot,signed.quote.id,env['body']['expires_at'])
                if signed is not None and maker is not None:
                    maker.release_uncommitted_quote(rid,signed.quote.id)
                if slot:
                    self.public.release_unquoted(slot,rid,sender,env['body']['provider'],self.now())
                raise
            self.emit(sender,'quote',rid,{'request_id':rid,'quote':signed.as_dict()})
        except SwapError as e:
            self.emit(sender,'decline',rid,{'request_id':rid,'code':e.code,'message':e.message})

    def _process(self,b):
        kind=b['kind'];p=b['payload'];rid=b['swap_id']
        if kind=='rfq' and not self.participation.may_make():return
        if kind=='proposal':
            with self.store.lock:existing=self.store.db.execute('SELECT 1 FROM sn_negotiations WHERE id=?',(rid,)).fetchone()
            if not existing and not self.participation.may_make():
                self.emit(b['sender'],'decline',rid,{'request_id':digest('BTX/SWAPNET/RFQ/1',p['rfq']),'code':'MODE_DISABLED','message':'Maker is not accepting new commitments'})
                return
            q=Quote.parse(p['quote']['quote'])
            policy=self.public.policy_for_quote(q.id)
            if policy:
                try:return self.coordinator.receive_proposal(b['sender'],rid,p,policy)
                except SwapError as e:
                    self.emit(b['sender'],'decline',rid,{'request_id':digest('BTX/SWAPNET/RFQ/1',p['rfq']),'code':e.code,'message':e.message});return
        if kind in {'quote','decline'}:
            request_id=p.get('request_id')
            with self.store.lock:
                target=self.store.db.execute('SELECT provider,body FROM sn_public_requests WHERE request_id=?',(request_id,)).fetchone()
                known=self.store.db.execute('SELECT 1 FROM rfqs WHERE id=?',(request_id,)).fetchone()
            require(known,'RFQ_MISSING','No local request for quote or refusal')
            if target:
                require(target[0]==b['sender'],'QUOTE_BINDING','Reply came from a different provider')
                if kind=='quote':
                    request=loads(target[1]);offer=request['offer'];tier=offer['body']['tiers'][request['tier']]
                    q=Quote.parse(p['quote']['quote'])
                    if offer['body']['kind']=='firm':
                        require((q.buy_atoms,q.maker_fee_atoms,q.max_receive_network_fee_atoms)==(tier['buy_atoms'],tier['maker_fee_atoms'],tier['max_receive_network_fee_atoms']),
                                'OFFER_BINDING','Firm quote changed published consideration')
            result=super()._process(b)
            with self.store.transaction() as db:
                if target:db.execute('UPDATE sn_public_requests SET completed=1 WHERE request_id=?',(request_id,))
                if kind=='decline' and self._incoming_envelope:
                    db.execute('INSERT OR REPLACE INTO sn_market_refusals VALUES(?,?,?,?)',(request_id,b['sender'],dumps(self._incoming_envelope),self.now()))
                    db.execute('DELETE FROM sn_market_refusals WHERE rowid NOT IN (SELECT rowid FROM sn_market_refusals ORDER BY observed DESC LIMIT 1024)')
            return result
        return super()._process(b)

    def rpc_requestpublicswapquote(self,ctx,provider,offer_id,tier=0):
        env=self.public.get(provider,hex32(offer_id),self.now());b=env['body']
        self.coordinator.check_route(b['sell_asset'],b['buy_asset'])
        integer(tier,lo=0,hi=len(b['tiers'])-1);t=b['tiers'][tier]
        nonce=secrets.token_hex(32);identity=self.identity.address();now=self.now()
        rfq={'network':self.network,'requester':digest('BTX/SWAPNET/REQUESTER/2',{'identity':identity,'nonce':nonce}),
             'sell_asset':b['sell_asset'],'buy_asset':b['buy_asset'],'sell_atoms':t['sell_atoms'],
             'nonce':nonce,'issued_at':now,'expires_at':min(now+120,b['expires_at'])}
        rid=digest('BTX/SWAPNET/RFQ/1',rfq)
        with self.store.transaction() as db:
            db.execute('DELETE FROM rfqs WHERE expires<=?',(now,))
            require(db.execute('SELECT count(*) FROM rfqs').fetchone()[0]<256,'RFQ_LIMIT','Too many requests')
            db.execute('INSERT INTO rfqs VALUES(?,?,?,?)',(rid,rfq['expires_at'],ctx.name,dumps(rfq)))
            db.execute('INSERT INTO sn_public_requests VALUES(?,?,?,?,?,?,0,0)',
                       (rid,ctx.name,provider,dumps({'rfq':rfq,'offer':env,'tier':tier}),rfq['expires_at'],now))
        self._send_public_requests()
        return {'request_id':rid,'provider':provider,'expires_at':rfq['expires_at'],
                'spending_authority':False,'privacy':'enrolled direct PQ channel' if self.private_transport else 'addressed request; relays may observe its contents'}

    def _send_public_requests(self):
        now=self.now()
        with self.store.lock:
            rows=self.store.db.execute('SELECT request_id,provider,body,attempts FROM sn_public_requests WHERE completed=0 AND expires>? AND next_try<=? ORDER BY next_try LIMIT 8',(now,now)).fetchall()
        for rid,provider,raw,attempt in rows:
            request=loads(raw);offer=request['offer']['body'];rfq=request['rfq']
            body={'version':1,'network':self.network,'sender':self.identity.address(),'recipient':provider,
                  'sequence':self.journal.next_sequence('public-rfq:'+self.identity.address()),
                  'issued_at':now,'expires_at':rfq['expires_at'],'request_id':rid,
                  'payload':{'offer_id':offer['offer_id'],'sequence':offer['sequence'],'tier':request['tier'],'rfq':rfq}}
            packet={'body':body,'signature':self._sign_for(REQUEST_DOMAIN+':'+digest(REQUEST_DOMAIN,body),request['offer']['signature'])}
            # Directed routes are tried before bounded relay. The original RFQ
            # id remains stable so retries cannot allocate additional capacity.
            candidates=[p for p,e in self.alternatives.get(provider,{}).items() if e>now and p in self.market_peers]
            if self.private_transport:
                self._route(provider,'sworeq',packet,0)
            else:
                targets = []
                if candidates and attempt < len(candidates):
                    targets = [candidates[attempt]]
                elif self.market_peers:
                    peers = sorted(self.market_peers)
                    # After directed attempts, try the next group on each bounded retry.
                    fanout = 8
                    start = (attempt - len(candidates)) * fanout % len(peers)
                    targets = (peers[start:] + peers[:start])[:fanout]
                raw = dumps({'packet':packet,'hops':4}).decode()
                for peer in targets:
                    try:
                        self.send(peer,'sworeq',raw)
                    except RuntimeError:
                        # A native queue exception leaves the saved request eligible
                        # for its usual retry, just like a queue refusal.
                        continue
            with self.store.transaction() as db:
                db.execute('UPDATE sn_public_requests SET attempts=attempts+1,next_try=? WHERE request_id=?',(now+min(20,3*(attempt+1)),rid))

    def advertise(self):
        if not self.participation.may_make():return {'advertised':False,'reason':'maker_mode_disabled'}
        return super().advertise()

    def tick(self):
        # Preserve the maintained coordinator, its per-swap backoff, complete
        # history reader and deep-reorg recovery. No new-offer preflight runs here.
        # A standing indicative offer is replaced here from journal state only.
        super().tick()
        now=self.now()
        self.public.close_expired(now)
        self.directory_book._prune(now)
        self.reference_book._prune(now)
        self._close_expired_directory_rows(now)
        if self.participation.mode!='recovery':
            self._renew_standing_offers()
            self._send_public_requests()
            now = self.now()
            if now >= self._next_offer_refresh:
                for peer in sorted(self.market_peers):
                    if peer not in self.offer_pages:
                        self._schedule_offer_page(peer)
                self._next_offer_refresh = now + 60
            self._send_due_offer_pages(now)
        self._refresh_own_directory()
        self._send_due_directory_pulls(now)
        self._flush_directory_relays()

    def rpc_acceptswapquote(self,ctx,quote_id,mandate_id,max_local_fee_atoms,refund_fee_atoms=None,claim_fee_atoms=None):
        self.participation.require_trade()
        self._check_execution_policy(ctx,quote_id)
        return super().rpc_acceptswapquote(ctx,quote_id,mandate_id,max_local_fee_atoms,refund_fee_atoms,claim_fee_atoms)

    def rpc_setswapmarket(self,ctx,market,mandate_id,max_local_fee_atoms,refund_fee_atoms,claim_fee_atoms,enabled=True):
        self.participation.require_make()
        return super().rpc_setswapmarket(ctx,market,mandate_id,max_local_fee_atoms,refund_fee_atoms,claim_fee_atoms,enabled)

    def rpc_setswapmarkets(self,ctx,markets):
        self.authority.owner(ctx);self.participation.require_make()
        require(type(markets) is list and 1<=len(markets)<=2,'MARKETS','One or two market configurations required')
        # Validate and authorize every policy before persisting either one.
        old=self.markets();updates=[]
        for entry in markets:
            exact_fields(entry,{'market','mandate_id','max_local_fee_atoms','refund_fee_atoms','claim_fee_atoms'})
            m=Market(**entry['market']);mid=hex32(entry['mandate_id'])
            self.coordinator.check_route(m.sell_asset,m.buy_asset)
            self.coordinator._driver(m.sell_asset).ready();self.coordinator._driver(m.buy_asset).ready()
            with self.store.lock:r=self.store.db.execute('SELECT body,revoked FROM mandates WHERE id=?',(mid,)).fetchone()
            require(r and not r[1] and loads(r[0])['principal']==ctx.name and loads(r[0])['asset']==m.buy_asset,'MANDATE_SCOPE','Maker mandate scope mismatch')
            for fee in ('max_local_fee_atoms','refund_fee_atoms','claim_fee_atoms'):atoms(entry[fee],positive=True)
            require(atoms(entry['refund_fee_atoms'])<=atoms(entry['max_local_fee_atoms']),'FEE_CAP','Refund exceeds cap')
            self.coordinator.check_funding_budget(m.buy_asset,entry['max_local_fee_atoms'],entry['refund_fee_atoms'])
            updates.append({**entry,'market':asdict(m),'principal':ctx.name,'wallet':ctx.wallet})
        pairs=[(x['market']['sell_asset'],x['market']['buy_asset']) for x in updates]
        require(len(set(pairs))==len(pairs),'MARKETS','Duplicate pair')
        combined=[x for x in old if (x['market']['sell_asset'],x['market']['buy_asset']) not in pairs]+updates
        require(len(combined)<=16,'MARKET_LIMIT','Too many markets')
        self.journal.set_setting('markets',combined);self.advertise()
        return {'installed':len(updates),'atomic_policy_update':True,'automatic_spend_atoms':'0'}

    def _quote_for(self,ctx,quote_id):
        with self.store.lock:
            row=self.store.db.execute('SELECT body FROM quotes WHERE id=?',(hex32(quote_id),)).fetchone()
            requests=self.store.db.execute('SELECT body FROM rfqs WHERE principal=?',(ctx.name,)).fetchall()
        require(row,'QUOTE_MISSING','Quote unavailable');env=loads(row[0]);q=Quote.parse(env['quote'])
        require(any(loads(r[0])['requester']==q.requester for r in requests),'FORBIDDEN','Quote belongs to another principal')
        SignedQuote(q,env['signature']).verify(self.identity.verify,self.network,q.requester,self.now())
        return env,q

    def rpc_previewswap(self,ctx,quote_id,max_local_fee_atoms,refund_fee_atoms=None,claim_fee_atoms=None,min_receive_atoms=None):
        env,q=self._quote_for(ctx,quote_id);self._check_execution_policy(ctx,quote_id)
        outgoing=atoms(max_local_fee_atoms,positive=True)
        refund=atoms(refund_fee_atoms if refund_fee_atoms is not None else str(outgoing//2),positive=True)
        claim=atoms(claim_fee_atoms if claim_fee_atoms is not None else q.max_receive_network_fee_atoms)
        require(refund<=outgoing and claim<=atoms(q.max_receive_network_fee_atoms),'FEE_CAP','Preview fee exceeds quote or local cap')
        self.coordinator.check_funding_budget(q.sell_asset,str(outgoing),str(refund))
        minimum=atoms(min_receive_atoms if min_receive_atoms is not None else str(q.net_buy),positive=True)
        require(q.net_buy>=minimum,'PRICE_PROTECTION','Quote does not meet minimum consideration')
        now=self.now();token=secrets.token_hex(32)
        mandate={'principal':ctx.name,'asset':q.sell_asset,'max_total_atoms':str(atoms(q.sell_atoms)+outgoing),
                 'max_trade_atoms':q.sell_atoms,'max_fee_atoms':str(outgoing),
                 'expires_at':min(q.expires_at,now+60),'nonce':secrets.token_hex(32)}
        body={'quote':env,'max_local_fee_atoms':str(outgoing),'refund_fee_atoms':str(refund),
              'claim_fee_atoms':str(claim),'minimum_receive_atoms':str(minimum),'mandate':mandate,
              'sell_asset':q.sell_asset,'buy_asset':q.buy_asset,'sell_atoms':q.sell_atoms,
              'maximum_send_atoms':str(atoms(q.sell_atoms)+outgoing),'net_receive_floor_atoms':str(q.net_buy),
              'provider':q.provider,'expires_at':min(q.expires_at,now+30)}
        with self.store.transaction() as db:
            db.execute('DELETE FROM sn_trade_previews WHERE expires<? AND swap_id IS NULL',(now-300,))
            require(db.execute('SELECT count(*) FROM sn_trade_previews WHERE swap_id IS NULL').fetchone()[0]<256,'PREVIEW_LIMIT','Too many previews')
            db.execute('INSERT INTO sn_trade_previews VALUES(?,?,?,?,?,NULL)',(token,ctx.name,ctx.wallet,body['expires_at'],dumps(body)))
        return {'preview_id':token,**{k:v for k,v in body.items() if k not in {'quote','mandate'}},
                'requires_owner_confirmation':True,'funds_reserved':False,'refundable_after_chain_deadline':True}

    def rpc_getswaptradepreview(self,ctx,preview_id):
        """Read exact stored review terms, including an expired prior attempt.

        This is not an admission check: confirmswap retains authority over new
        trades and recovery of an already-started trade after a lost reply.
        """
        self.authority.owner(ctx)
        preview_id=hex32(preview_id)
        with self.store.lock:
            row=self.store.db.execute('SELECT principal,wallet,expires,body FROM sn_trade_previews WHERE id=?',(preview_id,)).fetchone()
        require(row and row[0]==ctx.name and row[1]==ctx.wallet,'FORBIDDEN','Preview does not belong to this principal and wallet')
        try:
            body=loads(row[3]);q=Quote.parse(body['quote']['quote'])
            outgoing=atoms(body['max_local_fee_atoms'],positive=True)
            refund=atoms(body['refund_fee_atoms'],positive=True)
            claim=atoms(body['claim_fee_atoms'])
            minimum=atoms(body['minimum_receive_atoms'],positive=True)
            atoms(body['maximum_send_atoms'],positive=True)
            atoms(body['net_receive_floor_atoms'],positive=True)
            expires=integer(body['expires_at'])
            expected={'sell_asset':q.sell_asset,'buy_asset':q.buy_asset,'sell_atoms':q.sell_atoms,
                      'maximum_send_atoms':str(atoms(q.sell_atoms)+outgoing),
                      'net_receive_floor_atoms':str(q.net_buy),'provider':q.provider}
            require(q.network==self.network and expires==row[2] and expires<=q.expires_at,
                    'PREVIEW_STATE','Stored preview context is inconsistent')
            require(refund<=outgoing and claim<=atoms(q.max_receive_network_fee_atoms) and minimum<=q.net_buy,
                    'PREVIEW_STATE','Stored preview limits are inconsistent')
            require(all(body.get(k)==v for k,v in expected.items()),'PREVIEW_STATE','Stored preview terms are inconsistent')
        except (SwapError,KeyError,TypeError,ValueError) as error:
            raise SwapError('PREVIEW_STATE','Stored preview cannot be displayed consistently') from error
        return {'preview_id':preview_id,'quote_id':q.id,'principal':row[0],'wallet':row[1],
                **expected,'buy_atoms':q.buy_atoms,'maker_fee_atoms':q.maker_fee_atoms,
                'max_receive_network_fee_atoms':q.max_receive_network_fee_atoms,
                'minimum_receive_atoms':body['minimum_receive_atoms'],
                'max_local_fee_atoms':body['max_local_fee_atoms'],'refund_fee_atoms':body['refund_fee_atoms'],
                'claim_fee_atoms':body['claim_fee_atoms'],'expires_at':expires,'quote_expires_at':q.expires_at}

    def rpc_confirmswap(self,ctx,preview_id):
        self.authority.owner(ctx)
        with self.store.lock:row=self.store.db.execute('SELECT principal,wallet,expires,body,swap_id FROM sn_trade_previews WHERE id=?',(hex32(preview_id),)).fetchone()
        require(row and row[0]==ctx.name and row[1]==ctx.wallet,'FORBIDDEN','Preview does not belong to this principal and wallet')
        body=loads(row[3]);q=Quote.parse(body['quote']['quote'])
        sid=digest('BTX/SWAPNET/SWAP/2',{'quote_id':q.id,'initiator':self.identity.address()})
        # Reuse the exact already-started intent after a reply/write failure.
        # Only an unsent initial proposal needs live original authority;
        # live queued proposals and progressed trades remain status-only retries.
        with self.store.lock:existing=self.store.db.execute('SELECT principal FROM sn_negotiations WHERE id=?',(sid,)).fetchone()
        if existing:
            require(existing[0]==ctx.name,'FORBIDDEN','Trade belongs to another principal')
            self.coordinator._retry_proposal(sid,self.coordinator._owned(ctx,sid)[1])
            result=self.coordinator.get(ctx,sid)
        else:
            self.participation.require_trade()
            require(self.now()<row[2],'PREVIEW_EXPIRED','Review a fresh quote')
            self._quote_for(ctx,q.id)
            from .policy import Mandate
            mandate=Mandate(**body['mandate']);mid=mandate.id
            with self.store.lock:installed=self.store.db.execute('SELECT body FROM mandates WHERE id=?',(mid,)).fetchone()
            if not installed:self.authority.install(ctx,body['mandate'])
            else:require(loads(installed[0])==body['mandate'],'MANDATE_SCOPE','Stored one-shot mandate differs')
            result=self.rpc_acceptswapquote(ctx,q.id,mid,body['max_local_fee_atoms'],body['refund_fee_atoms'],body['claim_fee_atoms'])
        with self.store.transaction() as db:db.execute('UPDATE sn_trade_previews SET swap_id=? WHERE id=?',(sid,preview_id))
        return result

    def rpc_createswapinvite(self,ctx,endpoints,ttl=86400,allow_private=False):
        self.authority.owner(ctx);require(type(allow_private) is bool,'PARAMS','Invalid private-network consent')
        return node_invites.create(self.identity,self.network,endpoints,self.now(),ttl,allow_private)

    def rpc_inspectswapinvite(self,ctx,uri,allow_private=False):
        require(type(allow_private) is bool,'PARAMS','Invalid private-network consent')
        return node_invites.inspect(uri,self.network,self.now(),self.identity.verify,allow_private)

    def rpc_connectswapinvite(self,ctx,uri,endpoint_index=0,allow_private=False,allow_dns=False):
        self.authority.owner(ctx)
        require(type(allow_private) is bool and type(allow_dns) is bool,'PARAMS','Explicit network consent must be boolean')
        info=node_invites.inspect(uri,self.network,self.now(),self.identity.verify,allow_private)
        integer(endpoint_index,lo=0,hi=len(info['endpoints'])-1);selected=info['endpoints'][endpoint_index]
        require(selected['kind']!='dns' or allow_dns,'INVITE_DNS','DNS endpoint requires explicit name-resolution consent')
        require(self.connect_peer is not None,'NATIVE_UNAVAILABLE','Native P2P connection adapter unavailable')
        # This callback only permits addnode(onetry), never arbitrary RPC or
        # external-chain verifier configuration. A URI is not a wallet mandate.
        outcome=self.connect_peer(selected['endpoint'])
        with self.store.transaction() as db:
            db.execute('INSERT OR REPLACE INTO sn_invite_connections VALUES(?,?,?,?,?,?)',
                       (info['invitation_id'],ctx.name,info['provider'],selected['endpoint'],info['expires_at'],self.now()))
        return {'invitation_id':info['invitation_id'],'provider':info['provider'],
                'endpoint':selected['endpoint'],'connection_requested':True,'connected':False,
                'identity_verified_on_transport':False,'spending_authority':False,'native_result':outcome}

    def rpc_exportswapreceipt(self,ctx,swap_id):
        self.authority.owner(ctx);return market_receipts.export_receipt(self,ctx,swap_id)
    def rpc_verifyswapreceipt(self,ctx,receipt):
        self.authority.owner(ctx);return market_receipts.verify_receipt(self,receipt)

    def rpc_listswaprefusals(self,ctx,request_id):
        with self.store.lock:
            owner=self.store.db.execute('SELECT principal FROM rfqs WHERE id=?',(hex32(request_id),)).fetchone()
            require(owner and owner[0]==ctx.name,'FORBIDDEN','Request belongs to another principal')
            rows=self.store.db.execute('SELECT provider,envelope,observed FROM sn_market_refusals WHERE request_id=?',(request_id,)).fetchall()
        return {'refusals':[{'provider':p,'signed_envelope':loads(e),'observed_at':t} for p,e,t in rows],
                'no_reply_is_proof_of_refusal':False}

    def rpc_setswapexecutionpolicy(self,ctx,policy):
        self.authority.owner(ctx);exact_fields(policy,{'minimum_receive_atoms','reference','max_deviation_bps'})
        atoms(policy['minimum_receive_atoms']);integer(policy['max_deviation_bps'],lo=0,hi=10000)
        reference=policy['reference']
        if reference is not None:
            exact_fields(reference,{'sell_asset','buy_asset','sell_atoms','net_buy_atoms','expires_at','provenance'})
            Asset.parse(reference['sell_asset']);Asset.parse(reference['buy_asset'])
            atoms(reference['sell_atoms'],positive=True);atoms(reference['net_buy_atoms'],positive=True)
            integer(reference['expires_at']);require(self.now()<reference['expires_at']<=self.now()+300,'REFERENCE_STALE','Reference lifetime exceeds five minutes')
            require(type(reference['provenance']) is str and 0<len(reference['provenance'])<=256,'REFERENCE','Reference needs an owner-supplied provenance label')
        self.journal.set_setting('market.execution:'+ctx.name,policy)
        return {'saved':True,'official_price':False,'reference_is_owner_selected':True}
    def rpc_getswapexecutionpolicy(self,ctx):
        self.authority.owner(ctx);return self.journal.setting('market.execution:'+ctx.name,{'minimum_receive_atoms':'0','reference':None,'max_deviation_bps':10000})
    def _check_execution_policy(self,ctx,quote_id):
        _,q=self._quote_for(ctx,quote_id)
        p=self.journal.setting('market.execution:'+ctx.name,None)
        if not p:return
        require(q.net_buy>=atoms(p['minimum_receive_atoms']),'PRICE_PROTECTION','Quote below owner minimum')
        r=p['reference']
        if r:
            require(self.now()<r['expires_at'],'REFERENCE_STALE','Owner reference expired')
            require((q.sell_asset,q.buy_asset,q.sell_atoms)==(r['sell_asset'],r['buy_asset'],r['sell_atoms']),'REFERENCE_SCOPE','Reference does not cover this exact size and pair')
            require(q.net_buy*10000>=atoms(r['net_buy_atoms'])*(10000-p['max_deviation_bps']),
                    'PRICE_PROTECTION','Quote outside owner-selected tolerance')

    def rpc_setupswapbitcoin(self,ctx,policy):
        self.authority.owner(ctx)
        require(self.setup_bitcoin is not None,'NATIVE_UNAVAILABLE','Bitcoin setup adapter unavailable')
        result=self.setup_bitcoin(policy)
        return self.rpc_setswapassetpolicy(ctx,result)

    def rpc_getsharedp2pinfo(self,ctx):
        if self.shared_core:return self.shared_core('status',{})
        return {'available':False,'reason':'native shared control-plane adapter unavailable',
                'wallet_authority':False}
