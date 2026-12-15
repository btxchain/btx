"""Verify the published RPC catalog accepts the same ordinary asset filters as SwapNet."""
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from jsonschema import Draft202012Validator

from swapnet.assets import Asset
from swapnet.authorization import Principal
from swapnet.canonical import dumps
from swapnet.market_application import Application
from swapnet.store import Store


DOCS = Path(__file__).resolve().parents[3] / 'doc' / 'swapnet'
LOCAL_REQUEST = json.loads((DOCS / 'schemas/local_request.schema.json').read_text(encoding='utf-8'))
JSONRPC_REQUEST = json.loads((DOCS / 'schemas/jsonrpc_request.schema.json').read_text(encoding='utf-8'))
CATALOG = {
    entry['name']: entry['params']
    for entry in json.loads((DOCS / 'rpc-catalog.json').read_text(encoding='utf-8'))['methods']
}
NOW = 1_800_000_000
BTX = Asset('btx', '11' * 32).id
ASSETS = {
    'btc': Asset('btc', '22' * 32).id,
    'ltc': Asset('ltc', '33' * 32).id,
    'evm': Asset('evm', '44' * 32, 1).id,
}


@pytest.fixture
def app(tmp_path):
    sender = Mock()
    market = Application(Store(tmp_path / 'catalog.sqlite'), '11' * 32, Mock(),
                         None, {}, sender, clock=lambda: NOW)
    try:
        # Seed local observations directly. There is no peer or wallet activity.
        with market.store.transaction() as db:
            for family, asset in ASSETS.items():
                body = {'identity': f'provider-{family}',
                        'pairs': [{'sell': BTX, 'buy': asset}, {'sell': asset, 'buy': BTX}]}
                db.execute('INSERT INTO providers VALUES(?,?,?)',
                           (body['identity'], NOW + 60, dumps({'body': body})))
        yield market
        sender.assert_not_called()
    finally:
        market.close()


@pytest.mark.parametrize('method', ['listswapproviders', 'searchswaps'])
@pytest.mark.parametrize('direction', ['buy', 'sell'])
@pytest.mark.parametrize('family', ['btc', 'ltc', 'evm'])
def test_catalog_and_native_read_accept_the_same_asset_filter(app, method, direction, family):
    request = {direction: ASSETS[family], 'limit': 1}
    Draft202012Validator(LOCAL_REQUEST).validate({'id': 1, 'method': method, 'params': request})
    Draft202012Validator(JSONRPC_REQUEST).validate({
        'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': [request],
    })

    result = app.rpc(Principal('catalog-reader'), method, request)
    assert [item['body']['identity'] for item in result['providers']] == [f'provider-{family}']
    assert result['liquidity_guaranteed'] is False
    assert Draft202012Validator(CATALOG[method]).is_valid(request), (
        'Both request schemas and the in-process application accept this filter. The RPC catalog rejects it.'
    )


@pytest.mark.parametrize('method', ['listswapproviders', 'searchswaps'])
def test_catalog_rejects_an_unsupported_asset_family(method):
    request = {'sell': 'other:' + '00' * 32 + ':0:native'}
    assert not Draft202012Validator(CATALOG[method]).is_valid(request)


@pytest.mark.parametrize(('method', 'fields'), [
    ('listswapproviders', ('buy',)),
    ('listswapproviders', ('sell',)),
    ('searchswaps', ('buy',)),
    ('searchswaps', ('sell',)),
    ('requestswapquote', ('buy_asset',)),
    ('requestswapquote', ('sell_asset',)),
    ('createswapmandate', ('mandate', 'asset')),
    ('setswapmarket', ('market', 'buy_asset')),
    ('setswapmarket', ('market', 'sell_asset')),
    ('setswapassetpolicy', ('policy', 'asset')),
])
def test_catalog_asset_fields_support_litecoin(method, fields):
    asset_schema = CATALOG[method]
    for field in fields:
        asset_schema = asset_schema['properties'][field]

    if 'anyOf' in asset_schema:
        # The other option is a null filter.
        asset_schema = asset_schema['anyOf'][0]

    assert 'pattern' in asset_schema
    validator = Draft202012Validator(asset_schema)
    assert validator.is_valid(BTX)
    assert validator.is_valid(ASSETS['btc'])
    assert validator.is_valid(ASSETS['evm'])
    assert not validator.is_valid('other:' + '00' * 32 + ':0:native')
    assert validator.is_valid(ASSETS['ltc'])
