import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SCHEMAS = Path(__file__).resolve().parents[1] / 'schemas'
SELL = 'btx:' + 'a' * 64 + ':0:native'
BUY = 'btc:' + 'b' * 64 + ':0:native'
ETH = 'evm:' + 'c' * 64 + ':31337:native'
PAIR = {'sell_asset': SELL, 'buy_asset': BUY}


@pytest.mark.parametrize(('method', 'valid', 'invalid'), [
    ('getswapdirectory', [{}], [{'extra': True}]),
    ('publishswapdirectory', [{}], [{'extra': True}]),
    ('getswappairreference',
     [{}, {'sell_asset': SELL}, {'buy_asset': BUY}, PAIR, {'sell_asset': None}],
     [{'sell_asset': 1}, {'buy_asset': []}, {'sell_asset': 'BTX'}, {**PAIR, 'extra': True}]),
    ('setswappairreference',
     [{**PAIR, 'buy_atoms': '100'},
      {'sell_asset': ETH, 'buy_asset': SELL, 'buy_atoms': '100'}],
     [PAIR, {'sell_asset': SELL, 'buy_atoms': '100'},
      {'sell_asset': ETH, 'buy_asset': BUY, 'buy_atoms': '100'},
      {**PAIR, 'buy_atoms': 100}, {**PAIR, 'buy_atoms': '0'},
      {**PAIR, 'buy_atoms': '01'}, {**PAIR, 'buy_atoms': '100', 'extra': True}]),
])
def test_directory_request_schema(method, valid, invalid):
    schema = json.loads((SCHEMAS / f'rpc-{method}.schema.json').read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    for request in valid:
        validator.validate(request)
    for request in invalid:
        assert not validator.is_valid(request), request
