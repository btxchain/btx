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

def directory_message(body):
    return DIRECTORY_DOMAIN + ':' + digest(DIRECTORY_DOMAIN, body)

def reference_message(body):
    return REFERENCE_DOMAIN + ':' + digest(REFERENCE_DOMAIN, body)

def _host_ok(host):
    require(type(host) is str and 1 <= len(host) <= 253 and host == host.lower(),
            'DIRECTORY_CONTACT', 'Invalid contact host')
    if host in {'localhost', 'localhost.localdomain'} or host.endswith('.local') or host.endswith('.localhost'):
        raise SwapError('DIRECTORY_CONTACT', 'Local contact names are not published')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        require(len(labels) >= 2 and all(label and len(label) <= 63 and label.replace('-', '').isalnum()
                                         and not label.startswith('-') and not label.endswith('-') for label in labels),
                'DIRECTORY_CONTACT', 'Invalid contact host')
        return
    require(address.is_global, 'DIRECTORY_CONTACT', 'Contact address is not a public unicast address')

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
    _host_ok(host)
    return url

def dial_endpoint(value):
    require(type(value) is str and 3 <= len(value) <= 253 and ':' in value,
            'DIRECTORY_ENDPOINT', 'Dial endpoint must be host:port')
    require(not any(c in value for c in ' /?#@%\\'), 'DIRECTORY_ENDPOINT', 'Dial endpoint has forbidden characters')
    host, sep, port = value.rpartition(':')
    require(sep and port.isdigit() and 1 <= int(port) <= 65535, 'DIRECTORY_ENDPOINT', 'Dial endpoint port is out of range')
    _host_ok(host)
    return value

def _signed_body(envelope, network, now, domain, fields, verify):
    exact_fields(envelope, {'body', 'signature'})
    body = envelope['body']
    exact_fields(body, fields)
    require(type(body['version']) is int and body['version'] == 1, 'VERSION', 'Unsupported directory version')
    require(body['network'] == network, 'NETWORK', 'Directory belongs to a different network')
    require(type(body['identity']) is str and 1 <= len(body['identity']) <= 256, 'IDENTITY', 'Invalid directory identity')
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

def agreeing_median(values):
    """Lower median of values that agree within a factor of two. Fewer than three do not yield a rate."""
    if type(values) is not list or len(values) < 3:
        return None
    ordered = sorted(value for value in values if type(value) is int and value > 0)
    if len(ordered) < 3:
        return None
    middle = ordered[(len(ordered) - 1) // 2]
    kept = [value for value in ordered if value * 2 >= middle and middle * 2 >= value]
    if len(kept) < 3:
        return None
    return kept[(len(kept) - 1) // 2]

def representative_rate(tiers):
    """One rate per offer, from the tier closest to one coin. A dust tier does not set it."""
    require(type(tiers) is list and tiers, 'OFFER_TIERS', 'Offer has no tier')
    unit = int(UNIT)
    chosen = None
    distance = None
    for tier in tiers:
        sell = atoms(tier['sell_atoms'], positive=True)
        gap = abs(sell - unit)
        if distance is None or gap < distance:
            distance = gap
            chosen = rate_for_unit(tier['sell_atoms'], tier['buy_atoms'])
    return chosen

class DirectoryBook:
    def __init__(self, watermarks=None):
        self.records = {}
        self.watermarks = watermarks if watermarks is not None else {}

    def _prune(self, now):
        stale = [identity for identity, row in self.records.items() if row['expires_at'] <= now]
        for identity in stale:
            del self.records[identity]

    def ingest(self, envelope, network, now, verify):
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
        if body['sequence'] <= self.watermarks.get(identity, 0) or (previous and body['sequence'] <= previous['sequence']):
            return None
        require(previous or len(self.records) < MAX_DIRECTORY, 'DIRECTORY_FULL', 'Directory cache is full')
        require(identity in self.watermarks or len(self.watermarks) < MAX_DIRECTORY, 'DIRECTORY_FULL', 'Directory watermark cache is full')
        self.records[identity] = {**body, 'envelope': envelope}
        self.watermarks[identity] = body['sequence']
        return body

    def live(self, now, after='', limit=8):
        integer(limit, lo=1, hi=8)
        require(type(after) is str and len(after) <= 256, 'CURSOR', 'Invalid directory cursor')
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

    def ingest(self, envelope, network, now, verify):
        body = _signed_body(envelope, network, now, REFERENCE_DOMAIN,
                            {'version', 'network', 'identity', 'sequence', 'issued_at', 'expires_at',
                             'sell_asset', 'buy_asset', 'sell_atoms', 'buy_atoms'},
                            verify)
        sell, buy = Asset.parse(body['sell_asset']), Asset.parse(body['buy_asset'])
        require(sell.id != buy.id and 'btx' in (sell.family, buy.family), 'PAIR', 'Native BTX pair required')
        require(body['sell_atoms'] == UNIT, 'REFERENCE_UNIT', 'A pair reference prices one coin of the sell asset')
        atoms(body['buy_atoms'], positive=True)
        key = (body['identity'], sell.id, buy.id)
        self._prune(now)
        previous = self.records.get(key)
        mark = self.watermarks.get(body['identity'] + '\n' + sell.id + '\n' + buy.id, 0)
        if body['sequence'] <= mark or (previous and body['sequence'] <= previous['sequence']):
            return None
        require(previous or len(self.records) < MAX_REFERENCES, 'REFERENCE_FULL', 'Reference cache is full')
        require(key in self.records or len(self.watermarks) < MAX_REFERENCES, 'REFERENCE_FULL', 'Reference watermark cache is full')
        self.records[key] = {**body, 'rate': rate_for_unit(body['sell_atoms'], body['buy_atoms']), 'envelope': envelope}
        self.watermarks[body['identity'] + '\n' + sell.id + '\n' + buy.id] = body['sequence']
        return body

    def live(self, now, after='', limit=8):
        integer(limit, lo=1, hi=8)
        require(type(after) is str and len(after) <= 256, 'CURSOR', 'Invalid directory cursor')
        self._prune(now)
        rows = [row['envelope'] for row in sorted(self.records.values(), key=lambda row: row['identity'])
                if row['identity'] > after]
        return rows[:limit]

    def votes(self, now):
        grouped = {}
        for (identity, sell, buy), row in self.records.items():
            if row['expires_at'] <= now:
                continue
            grouped.setdefault((sell, buy), {})[identity] = row['rate']
        return grouped
