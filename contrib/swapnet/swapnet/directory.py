"""Signed SwapNet directory and pair references over peers already connected.

Each directory envelope is one identity's own contact. A later envelope can
name another identity only when that identity signed it. A pair reference is
the median of at least three live rates that sit within a factor of two of
that median. One identity has one vote. The number is not an executable quote
and it does not spend.
"""
import ipaddress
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
# Records a single sending peer may add to a book. Identities are free keys, so
# without a share one peer could fill a book and every later record, this
# node's own included, would be refused.
MAX_DIRECTORY_PER_SOURCE = MAX_DIRECTORY // 4
MAX_REFERENCES_PER_SOURCE = MAX_REFERENCES // 4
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
        labels = host.split('.')
        require(len(labels) >= 2 and not all(label.isdigit() for label in labels),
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

def _prune_marks(watermarks, now):
    for key, mark in list(watermarks.items()):
        if type(mark) is int:
            watermarks[key] = {'sequence': mark, 'expires_at': now + MAX_TTL}
            continue
        expires = mark.get('expires_at') if type(mark) is dict else None
        if type(expires) is not int or expires <= now:
            del watermarks[key]

def reference_cursor(body):
    return body['identity'] + '\n' + body['sell_asset'] + '\n' + body['buy_asset']

def _signed_body(envelope, network, now, domain, fields, verify):
    exact_fields(envelope, {'body', 'signature'})
    body = envelope['body']
    exact_fields(body, fields)
    require(type(body['version']) is int and body['version'] == 1, 'VERSION', 'Unsupported directory version')
    require(body['network'] == network, 'NETWORK', 'Directory belongs to a different network')
    require(type(body['identity']) is str and 1 <= len(body['identity']) <= 256 and '\n' not in body['identity'],
            'IDENTITY', 'Invalid directory identity')
    integer(body['sequence'], lo=1)
    integer(body['issued_at'])
    integer(body['expires_at'])
    require(body['issued_at'] <= now < body['expires_at'] <= body['issued_at'] + MAX_TTL,
            'DIRECTORY_TTL', 'Directory record is stale or future-dated')
    signature = envelope['signature']
    require(type(signature) is str and 1 <= len(signature) <= 16384, 'SIGNATURE', 'Invalid signature length')
    message = domain + ':' + digest(domain, body)
    require(verify(body['identity'], signature, message) is True, 'BAD_SIGNATURE', 'Directory signature rejected')
    return body

def rate_for_unit(sell_atoms, buy_atoms):
    sell = atoms(sell_atoms, positive=True)
    buy = atoms(buy_atoms, positive=True)
    return buy * int(UNIT) // sell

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

def representative_rate(tiers):
    """Rate of the tier closest to one coin, when that tier is within a factor of two of one coin."""
    if type(tiers) is not list or not tiers:
        return None
    unit = int(UNIT)
    chosen = None
    distance = None
    for tier in tiers:
        if type(tier) is not dict:
            continue
        try:
            sell = atoms(tier.get('sell_atoms'), positive=True)
            rate = rate_for_unit(tier.get('sell_atoms'), tier.get('buy_atoms'))
        except SwapError:
            continue
        if sell * 2 < unit or unit * 2 < sell:
            continue
        gap = abs(sell - unit)
        if distance is None or gap < distance:
            distance = gap
            chosen = rate
    return chosen

class DirectoryBook:
    def __init__(self, watermarks=None):
        self.records = {}
        self.sources = {}
        self.watermarks = watermarks if watermarks is not None else {}

    def _prune(self, now):
        stale = [identity for identity, row in self.records.items() if row['expires_at'] <= now]
        for identity in stale:
            del self.records[identity]
            self.sources.pop(identity, None)
        _prune_marks(self.watermarks, now)

    def ingest(self, envelope, network, now, verify, source=None):
        """source is the sending peer; None is this node's own record, which a full book never refuses."""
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
        if body['sequence'] <= mark_sequence(self.watermarks.get(identity, 0)) or (previous and body['sequence'] <= previous['sequence']):
            return None
        if source is not None:
            require(previous or len(self.records) < MAX_DIRECTORY, 'DIRECTORY_FULL', 'Directory cache is full')
            require(identity in self.watermarks or len(self.watermarks) < MAX_DIRECTORY, 'DIRECTORY_FULL', 'Directory watermark cache is full')
            if not previous:
                share = sum(1 for key, from_peer in self.sources.items() if from_peer == source)
                require(share < MAX_DIRECTORY_PER_SOURCE, 'DIRECTORY_FULL', 'This peer has used its share of the directory cache')
                self.sources[identity] = source
        else:
            self.sources.pop(identity, None)
        self.records[identity] = {**body, 'envelope': envelope}
        self.watermarks[identity] = {'sequence': body['sequence'], 'expires_at': body['expires_at']}
        return body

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
        self.sources = {}
        self.watermarks = watermarks if watermarks is not None else {}

    def _prune(self, now):
        stale = [key for key, row in self.records.items() if row['expires_at'] <= now]
        for key in stale:
            del self.records[key]
            self.sources.pop(key, None)
        _prune_marks(self.watermarks, now)

    def ingest(self, envelope, network, now, verify, source=None):
        """source is the sending peer; None is this node's own reference, which a full book never refuses."""
        body = _signed_body(envelope, network, now, REFERENCE_DOMAIN,
                            {'version', 'network', 'identity', 'sequence', 'issued_at', 'expires_at',
                             'sell_asset', 'buy_asset', 'sell_atoms', 'buy_atoms'},
                            verify)
        sell, buy = Asset.parse(body['sell_asset']), Asset.parse(body['buy_asset'])
        require(sell.id != buy.id and 'btx' in (sell.family, buy.family), 'PAIR', 'Native BTX pair required')
        require(body['sell_atoms'] == UNIT, 'REFERENCE_UNIT', 'A pair reference prices one coin of the sell asset')
        atoms(body['buy_atoms'], positive=True)
        key = (body['identity'], sell.id, buy.id)
        mark_key = body['identity'] + '\n' + sell.id + '\n' + buy.id
        self._prune(now)
        previous = self.records.get(key)
        if body['sequence'] <= mark_sequence(self.watermarks.get(mark_key, 0)) or (previous and body['sequence'] <= previous['sequence']):
            return None
        require(previous or source is None or len(self.records) < MAX_REFERENCES, 'REFERENCE_FULL', 'Reference cache is full')
        if mark_key not in self.watermarks:
            prefix = body['identity'] + '\n'
            own = sum(1 for item in self.watermarks if type(item) is str and item.startswith(prefix))
            require(own < MAX_REFERENCES_PER_IDENTITY, 'REFERENCE_FULL', 'Reference cache is full for this identity')
            require(source is None or len(self.watermarks) < MAX_REFERENCES, 'REFERENCE_FULL', 'Reference watermark cache is full')
        if source is not None and not previous:
            share = sum(1 for item, from_peer in self.sources.items() if from_peer == source)
            require(share < MAX_REFERENCES_PER_SOURCE, 'REFERENCE_FULL', 'This peer has used its share of the reference cache')
            self.sources[key] = source
        elif source is None:
            self.sources.pop(key, None)
        self.records[key] = {**body, 'rate': rate_for_unit(body['sell_atoms'], body['buy_atoms']), 'envelope': envelope}
        self.watermarks[mark_key] = {'sequence': body['sequence'], 'expires_at': body['expires_at']}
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
