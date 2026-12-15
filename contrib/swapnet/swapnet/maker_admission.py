"""Owner-selected native maker admission limits, without changing signed prices.

The authenticated envelope identity is the quota key. RFQ requester hashes are
per-request pseudonyms and must never be used as a native per-person quota.
These limits reduce repeated requests; they do not establish Sybil resistance.
"""
from dataclasses import asdict, dataclass
from .canonical import atoms, integer
from .errors import require


@dataclass(frozen=True)
class MakerAdmissionPolicy:
    min_input_atoms: str = '1'
    inventory_floor_atoms: str = '0'
    max_quotes_per_requester: int = 8

    def __post_init__(self):
        atoms(self.min_input_atoms, positive=True)
        atoms(self.inventory_floor_atoms)
        integer(self.max_quotes_per_requester, lo=1, hi=256)

    @classmethod
    def parse(cls, value):
        require(type(value) is dict and not (set(value) - set(cls.__dataclass_fields__)),
                'MAKER_POLICY', 'Native maker policy accepts minimum, inventory floor and requester limit only')
        return cls(**value)

    def minimum(self, market):
        # Integer ceil: the gross received amount must exceed both fees.
        fees = atoms(market.maker_fee_atoms) + atoms(market.max_receive_network_fee_atoms)
        n, d = atoms(market.numerator, positive=True), atoms(market.denominator, positive=True)
        return max(atoms(self.min_input_atoms), ((fees + 1) * d + n - 1) // n)

    def as_dict(self):
        return asdict(self)


SCHEMA = '''
CREATE TABLE IF NOT EXISTS sn_maker_admission_policies(
 sell_asset TEXT NOT NULL, buy_asset TEXT NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(sell_asset,buy_asset));
CREATE TABLE IF NOT EXISTS sn_maker_requesters(
 rfq TEXT PRIMARY KEY, identity TEXT NOT NULL, quote_id TEXT NOT NULL,
 expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sn_maker_requester_identity ON sn_maker_requesters(identity,expires);
'''


def outstanding(db, identity, now):
    """Count unfinished relationships plus unconsumed quotes, at most once each.

    The journal already caps active negotiations at 128 and live maker quotes
    at 256. Retained completed history never counts against new admission.
    Maker-only unit users need not construct the native negotiation journal.
    """
    native = db.execute("SELECT 1 FROM sqlite_master WHERE name='sn_negotiations'").fetchone()
    if not native:
        return db.execute('SELECT count(*) FROM sn_maker_requesters WHERE identity=? AND expires>?',
                          (identity, now)).fetchone()[0]
    active = db.execute("SELECT count(*) FROM sn_negotiations WHERE peer=? "
                        "AND stage NOT IN ('complete','refunded','cancelled','rejected')", (identity,)).fetchone()[0]
    quoted = db.execute("SELECT count(*) FROM sn_maker_requesters r WHERE r.identity=? AND r.expires>? "
                        "AND NOT EXISTS (SELECT 1 FROM sn_claimed_quotes c WHERE c.quote_id=r.quote_id)",
                        (identity, now)).fetchone()[0]
    return active + quoted
