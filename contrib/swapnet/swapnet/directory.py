"""Signed SwapNet directory and pair references over peers already connected.

Each directory envelope is one identity's own contact. A later envelope can
name another identity only when that identity signed it. A pair reference is
the median of at least three live rates that sit within a factor of two of
that median. One identity has one vote. The number is not an executable quote
and it does not spend.
"""
import hashlib
import ipaddress
import socket
from .assets import Asset
from .canonical import atoms, digest, exact_fields, integer
from .errors import require, SwapError

UNIT = '100000000'
DIRECTORY_DOMAIN = 'BTX/SWAPNET/DIRECTORY/1'
REFERENCE_DOMAIN = 'BTX/SWAPNET/REFERENCE/1'
MAX_TTL = 600
MAX_DIRECTORY = 2048
MAX_REFERENCES = 2048
MAX_REFERENCES_PER_IDENTITY = 8
MAX_CURSOR = 580

def directory_message(body):
    return DIRECTORY_DOMAIN + ':' + digest(DIRECTORY_DOMAIN, body)

def reference_message(body):
    return REFERENCE_DOMAIN + ':' + digest(REFERENCE_DOMAIN, body)

def _public_unicast(address):
    mapped = getattr(address, 'ipv4_mapped', None)
    if mapped is not None:
        address = mapped
    if (address.is_multicast or address.is_loopback or address.is_link_local or address.is_private
            or address.is_reserved or address.is_unspecified):
        return False
    return address.is_global is True

def _host_ok(host):
    require(type(host) is str and 1 <= len(host) <= 253 and host.isascii() and host == host.lower(),
            'DIRECTORY_CONTACT', 'Invalid contact host')
    if host in {'localhost', 'localhost.localdomain'} or host.endswith(('.local', '.localhost', '.internal', '.arpa')):
        raise SwapError('DIRECTORY_CONTACT', 'Local contact names are not published')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            socket.inet_aton(host)
        except OSError:
            pass
        else:
            raise SwapError('DIRECTORY_CONTACT', 'Invalid contact host')
        labels = host.split('.')
        require(len(labels) >= 2 and not labels[-1].isdigit() and not all(label.isdigit() for label in labels),
                'DIRECTORY_CONTACT', 'Invalid contact host')
        require(all(label and len(label) <= 63 and label.replace('-', '').isalnum()
                    and not label.startswith('-') and not label.endswith('-') for label in labels),
                'DIRECTORY_CONTACT', 'Invalid contact host')
        return
    require(_public_unicast(address), 'DIRECTORY_CONTACT', 'Contact address is not a public unicast address')

def _literal_host(host, code):
    """Unbracket an IPv6 literal. btxd's host:port reader takes an unbracketed
    2606:4700:4700::1111:8333 as one address on its default port, so only
    [address]:port names an IPv6 endpoint."""
    if host.startswith('[') and host.endswith(']'):
        require('%' not in host, code, 'A published IPv6 address carries no zone')
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise SwapError(code, 'Brackets must hold an IPv6 address') from None
        return host[1:-1]
    require(':' not in host, code, 'A host with a colon must be a bracketed IPv6 address')
    return host

def https_contact(url):
    require(type(url) is str and 12 <= len(url) <= 200 and url.startswith('https://'),
            'DIRECTORY_URL', 'Contact URL must be https')
    require(all(32 < ord(c) < 127 for c in url) and not any(c in url for c in ' @?#\\'),
            'DIRECTORY_URL', 'Contact URL has forbidden characters')
    rest = url[len('https://'):]
    hostport, slash, path = rest.partition('/')
    require(not slash or (path and all(c.isalnum() or c in '-._~/' for c in path)),
            'DIRECTORY_URL', 'Contact URL path is not canonical')
    host, sep, port = hostport.rpartition(':')
    if sep and port.isdigit():
        require(1 <= int(port) <= 65535, 'DIRECTORY_URL', 'Contact URL port is out of range')
    else:
        host = hostport
    _host_ok(_literal_host(host, 'DIRECTORY_URL'))
    return url

def dial_endpoint(value):
    require(type(value) is str and 3 <= len(value) <= 253 and ':' in value,
            'DIRECTORY_ENDPOINT', 'Dial endpoint must be host:port')
    require(not any(c in value for c in ' /?#@%\\'), 'DIRECTORY_ENDPOINT', 'Dial endpoint has forbidden characters')
    host, sep, port = value.rpartition(':')
    require(sep and port.isdigit() and 1 <= int(port) <= 65535, 'DIRECTORY_ENDPOINT', 'Dial endpoint port is out of range')
    _host_ok(_literal_host(host, 'DIRECTORY_ENDPOINT'))
    return value

def dialable_endpoint(value):
    """A public unicast literal may be dialed. A hostname is stored and is not dialed."""
    if type(value) is not str:
        return False
    try:
        dial_endpoint(value)
    except SwapError:
        return False
    try:
        address = ipaddress.ip_address(_literal_host(value.rpartition(':')[0], 'DIRECTORY_ENDPOINT'))
    except ValueError:
        return False
    return _public_unicast(address)

def mark_sequence(mark):
    if type(mark) is int and mark > 0:
        return mark
    if type(mark) is dict and type(mark.get('sequence')) is int and mark['sequence'] > 0:
        return mark['sequence']
    return 0

def remember_sequence(watermarks, key, body, now, source=None):
    """Keep the high sequence until every older, already issued envelope dies.

    A newer envelope can have a shorter lifetime than an older one. Using its
    expiry for the watermark would readmit that older envelope after pruning.
    At admission, an already issued envelope expires no later than now+MAX_TTL.
    A restart must restore this horizon, not extend it by calling this helper.
    """
    previous = watermarks.get(key)
    horizon = previous.get('expires_at', 0) if type(previous) is dict else 0
    if type(horizon) is not int:
        horizon = 0
    mark = {'sequence': body['sequence'], 'expires_at': max(horizon, now + MAX_TTL)}
    if source is not None:
        mark['source'] = source
    watermarks[key] = mark

def _prune_marks(watermarks, now):
    for key, mark in list(watermarks.items()):
        if type(mark) is int:
            watermarks[key] = {'sequence': mark, 'expires_at': now + MAX_TTL}
            continue
        expires = mark.get('expires_at') if type(mark) is dict else None
        if type(expires) is not int or expires <= now:
            del watermarks[key]

def reference_cursor(body):
    return body['identity'] + '|' + body['sell_asset'] + '|' + body['buy_asset']

def _signed_body(envelope, network, now, domain, fields, verify):
    exact_fields(envelope, {'body', 'signature'})
    body = envelope['body']
    exact_fields(body, fields)
    require(type(body['version']) is int and body['version'] == 1, 'VERSION', 'Unsupported directory version')
    require(body['network'] == network, 'NETWORK', 'Directory belongs to a different network')
    require(type(body['identity']) is str and 1 <= len(body['identity']) <= 256 and '\n' not in body['identity'] and '|' not in body['identity'],
            'IDENTITY', 'Invalid directory identity')
    integer(body['sequence'], lo=1)
    integer(body['issued_at'])
    integer(body['expires_at'])
    require(body['issued_at'] <= now < body['expires_at'] <= body['issued_at'] + MAX_TTL,
            'DIRECTORY_TTL', 'Directory record is stale or future-dated')
    signature = envelope['signature']
    require(type(signature) is str and 1 <= len(signature) <= 32768, 'SIGNATURE', 'Invalid signature length')
    message = domain + ':' + digest(domain, body)
    require(verify(body['identity'], signature, message) is True, 'BAD_SIGNATURE', 'Directory signature rejected')
    return body

def coin_atoms(asset_id):
    """Atoms in one coin. BTX, BTC and LTC use 10**8. Native EVM uses 10**18 wei.
    An ERC-20 id does not state its decimals, so it has no per-coin unit."""
    asset = Asset.parse(asset_id)
    if asset.family != 'evm':
        return int(UNIT)
    require(asset.token == 'native', 'REFERENCE_UNIT', 'An ERC-20 asset id does not state its decimals')
    return 10 ** 18

def rate_for_unit(sell_atoms, buy_atoms, coin=int(UNIT)):
    sell = atoms(sell_atoms, positive=True)
    buy = atoms(buy_atoms, positive=True)
    return buy * coin // sell

def agreeing_cluster(values):
    """Rates within a factor of two of their lower median. Empty when fewer than three remain."""
    if type(values) is not list:
        return []
    ordered = sorted(value for value in values if type(value) is int and value > 0)
    if len(ordered) < 3:
        return []
    middle = ordered[(len(ordered) - 1) // 2]
    kept = [value for value in ordered if value * 2 >= middle and middle * 2 >= value]
    if len(kept) < 3:
        return []
    return kept

def agreeing_median(values):
    """Lower median of values that agree within a factor of two. Fewer than three do not yield a rate."""
    kept = agreeing_cluster(values)
    if not kept:
        return None
    return kept[(len(kept) - 1) // 2]

def representative_rate(tiers, coin=int(UNIT)):
    """Rate of the tier closest to one coin, when that tier is within a factor of two of one coin."""
    if type(tiers) is not list or not tiers:
        return None
    chosen = None
    distance = None
    for tier in tiers:
        if type(tier) is not dict:
            continue
        try:
            sell = atoms(tier.get('sell_atoms'), positive=True)
            rate = rate_for_unit(tier.get('sell_atoms'), tier.get('buy_atoms'), coin)
        except SwapError:
            continue
        if sell * 2 < coin or coin * 2 < sell:
            continue
        gap = abs(sell - coin)
        if distance is None or gap < distance:
            distance = gap
            chosen = rate
    return chosen

MAX_PER_SOURCE = 512
MAX_WATERMARKS = 8192
LOCAL_SOURCE = 'local'

def admission_rank(key):
    raw = key if type(key) is str else '\n'.join(str(part) for part in key)
    return hashlib.sha256(b'BTX/SWAPNET/DIRECTORY-RANK/1\x00' + raw.encode('utf-8')).hexdigest()

def evict_key(records, incoming_source):
    """Replace a remote row from the most crowded source. None when only local rows remain."""
    counts = {}
    for row in records.values():
        if row.get('local'):
            continue
        source = row.get('source') or 'unattributed'
        counts[source] = counts.get(source, 0) + 1
    if not counts:
        return None
    largest = max(counts.values())
    incoming = counts.get(incoming_source, 0)
    crowded = [source for source, count in counts.items() if count == largest and count > incoming]
    if not crowded:
        crowded = [source for source, count in counts.items() if count == largest]
    source = sorted(crowded)[0]
    ranked = sorted(
        ((row.get('rank', ''), key) for key, row in records.items()
         if not row.get('local') and (row.get('source') or 'unattributed') == source))
    return ranked[0][1]

def make_room(records, watermarks, key, source, local, limit, local_limit, code):
    previous = records.get(key)
    if previous is not None:
        # An existing key can still consume a new source's share. Validate the
        # move before replacing the old row or its replay watermark.
        if local and not previous.get('local'):
            require(sum(1 for row in records.values() if row.get('local')) < local_limit,
                    code, 'Local directory capacity is full')
        elif not local and (previous.get('source') or 'unattributed') != source:
            require(_source_live(records, source) < MAX_PER_SOURCE, code, 'Source capacity is full')
        return
    mark_key = key if type(key) is str else '\n'.join(key)
    require(mark_key in watermarks or len(watermarks) < MAX_WATERMARKS, code, 'Watermark cache is full')
    if local:
        owned = sum(1 for row in records.values() if row.get('local'))
        require(owned < local_limit, code, 'Local directory capacity is full')
    else:
        require(_source_live(records, source) < MAX_PER_SOURCE, code, 'Source capacity is full')
    if len(records) < limit:
        return
    victim = evict_key(records, source)
    require(victim is not None, code, 'Directory cache is full')
    del records[victim]

def _source_live(records, source):
    return sum(1 for row in records.values() if not row.get('local') and (row.get('source') or 'unattributed') == source)

class VerificationBudget:
    """Shared signature budget. Stale and duplicate envelopes never reach it."""

    def __init__(self):
        self.sources = {}
        self.global_stamps = []

    def charge(self, source, now):
        if type(source) is not str or not source or source == LOCAL_SOURCE:
            source = 'unattributed'
        self.sources = {key: [stamp for stamp in stamps if now - stamp < 60]
                        for key, stamps in self.sources.items()}
        self.sources = {key: stamps for key, stamps in self.sources.items() if stamps}
        self.global_stamps = [stamp for stamp in self.global_stamps if now - stamp < 60]
        if source not in self.sources and len(self.sources) >= 1024:
            require(False, 'VERIFY_BUDGET', 'Verification source table is full')
        stamps = self.sources.get(source, [])
        burst = [stamp for stamp in stamps if now - stamp < 15]
        require(len(stamps) < 128 and len(burst) < 32, 'VERIFY_BUDGET', 'Directory verification budget is spent')
        global_burst = [stamp for stamp in self.global_stamps if now - stamp < 15]
        require(len(self.global_stamps) < 512 and len(global_burst) < 128,
                'VERIFY_BUDGET', 'Directory verification budget is spent')
        stamps.append(now)
        self.sources[source] = stamps
        self.global_stamps.append(now)

class DirectoryBook:
    def __init__(self, watermarks=None):
        self.records = {}
        self.watermarks = watermarks if watermarks is not None else {}

    def _prune(self, now):
        stale = [identity for identity, row in self.records.items() if row['expires_at'] <= now]
        for identity in stale:
            del self.records[identity]
        _prune_marks(self.watermarks, now)

    def ingest(self, envelope, network, now, verify, source=None, local=False):
        peeked = envelope.get('body') if type(envelope) is dict else None
        if type(peeked) is dict and type(peeked.get('identity')) is str and type(peeked.get('sequence')) is int:
            if peeked['sequence'] <= mark_sequence(self.watermarks.get(peeked['identity'], 0)):
                return None
            held = self.records.get(peeked['identity'])
            if held and held.get('envelope') == envelope:
                return None
        body = _signed_body(envelope, network, now, DIRECTORY_DOMAIN,
                            {'version', 'network', 'identity', 'sequence', 'issued_at', 'expires_at', 'endpoint', 'url'},
                            verify)
        require(body['endpoint'] == '' or dial_endpoint(body['endpoint']) == body['endpoint'],
                'DIRECTORY_ENDPOINT', 'Invalid published endpoint')
        require(body['url'] == '' or https_contact(body['url']) == body['url'],
                'DIRECTORY_URL', 'Invalid published URL')
        require(body['endpoint'] or body['url'], 'DIRECTORY_CONTACT', 'A directory record names an endpoint or a URL')
        self._prune(now)
        identity = body['identity']
        previous = self.records.get(identity)
        if previous and body['sequence'] <= previous['sequence']:
            return None
        if previous and previous.get('local'):
            local = True  # A relayed signed revision cannot demote an owner's pinned record.
        if source is None and not local:
            require(previous or len(self.records) < MAX_DIRECTORY, 'DIRECTORY_FULL', 'Directory cache is full')
            require(identity in self.watermarks or len(self.watermarks) < MAX_DIRECTORY, 'DIRECTORY_FULL', 'Directory watermark cache is full')
        else:
            self._make_room(identity, LOCAL_SOURCE if local else source, local, MAX_DIRECTORY, 1)
        stored = {**body, 'envelope': envelope, 'rank': admission_rank(identity)}
        if source is not None or local:
            stored['source'] = LOCAL_SOURCE if local else source
            stored['local'] = bool(local)
        self.records[identity] = stored
        remember_sequence(self.watermarks, identity, body, now, LOCAL_SOURCE if local else source)
        return body

    def _make_room(self, key, source, local, limit, local_limit):
        make_room(self.records, self.watermarks, key, source, local, limit, local_limit, 'DIRECTORY_FULL')

    def live(self, now, after='', limit=8):
        integer(limit, lo=1, hi=8)
        require(type(after) is str and len(after) <= MAX_CURSOR, 'CURSOR', 'Invalid directory cursor')
        self._prune(now)
        rows = [row['envelope'] for row in sorted(self.records.values(), key=lambda row: row['identity'])
                if row['identity'] > after]
        return rows[:limit]

    def count(self, now):
        return sum(1 for row in self.records.values() if row['expires_at'] > now)

class ReferenceBook:
    def __init__(self, watermarks=None):
        self.records = {}
        self.watermarks = watermarks if watermarks is not None else {}

    def _prune(self, now):
        stale = [key for key, row in self.records.items() if row['expires_at'] <= now]
        for key in stale:
            del self.records[key]
        _prune_marks(self.watermarks, now)

    def ingest(self, envelope, network, now, verify, source=None, local=False):
        peeked = envelope.get('body') if type(envelope) is dict else None
        if type(peeked) is dict and type(peeked.get('identity')) is str and type(peeked.get('sequence')) is int and type(peeked.get('sell_asset')) is str and type(peeked.get('buy_asset')) is str:
            mark_key = peeked['identity'] + '\n' + peeked['sell_asset'] + '\n' + peeked['buy_asset']
            if peeked['sequence'] <= mark_sequence(self.watermarks.get(mark_key, 0)):
                return None
        body = _signed_body(envelope, network, now, REFERENCE_DOMAIN,
                            {'version', 'network', 'identity', 'sequence', 'issued_at', 'expires_at',
                             'sell_asset', 'buy_asset', 'sell_atoms', 'buy_atoms'},
                            verify)
        sell, buy = Asset.parse(body['sell_asset']), Asset.parse(body['buy_asset'])
        require(sell.id != buy.id and 'btx' in (sell.family, buy.family), 'PAIR', 'Native BTX pair required')
        coin = coin_atoms(sell.id)
        require(body['sell_atoms'] == str(coin), 'REFERENCE_UNIT', 'A pair reference prices one coin of the sell asset')
        atoms(body['buy_atoms'], positive=True)
        key = (body['identity'], sell.id, buy.id)
        mark_key = body['identity'] + '\n' + sell.id + '\n' + buy.id
        self._prune(now)
        previous = self.records.get(key)
        if previous and body['sequence'] <= previous['sequence']:
            return None
        if previous and previous.get('local'):
            local = True
        prefix = body['identity'] + '\n'
        own = sum(1 for item in self.watermarks if type(item) is str and item.startswith(prefix))
        if mark_key not in self.watermarks:
            require(own < MAX_REFERENCES_PER_IDENTITY, 'REFERENCE_FULL', 'Reference cache is full for this identity')
        if source is None and not local:
            require(previous or len(self.records) < MAX_REFERENCES, 'REFERENCE_FULL', 'Reference cache is full')
            require(mark_key in self.watermarks or len(self.watermarks) < MAX_REFERENCES, 'REFERENCE_FULL', 'Reference watermark cache is full')
        else:
            make_room(self.records, self.watermarks, key, LOCAL_SOURCE if local else source, local, MAX_REFERENCES, 8, 'REFERENCE_FULL')
        stored = {**body, 'rate': rate_for_unit(body['sell_atoms'], body['buy_atoms'], coin), 'envelope': envelope, 'rank': admission_rank(mark_key)}
        if source is not None or local:
            stored['source'] = LOCAL_SOURCE if local else source
            stored['local'] = bool(local)
        self.records[key] = stored
        remember_sequence(self.watermarks, mark_key, body, now, LOCAL_SOURCE if local else source)
        return body

    def live(self, now, after='', limit=8):
        integer(limit, lo=1, hi=8)
        require(type(after) is str and len(after) <= MAX_CURSOR, 'CURSOR', 'Invalid directory cursor')
        self._prune(now)
        rows = [(reference_cursor(row), row['envelope']) for row in self.records.values() if reference_cursor(row) > after]
        rows.sort(key=lambda item: item[0])
        return [envelope for _, envelope in rows[:limit]]

    def votes(self, now):
        grouped = {}
        for (identity, sell, buy), row in self.records.items():
            if row['expires_at'] <= now:
                continue
            grouped.setdefault((sell, buy), {})[identity] = row['rate']
        return grouped
