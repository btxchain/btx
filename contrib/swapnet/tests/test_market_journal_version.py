"""Report the SQLite version used by live and reopened public-market journals."""
import sqlite3

import pytest

from swapnet.authorization import Principal
from swapnet.journal import Journal
from swapnet.market_application import Application
from swapnet.store import Store
from test_public_market import Identity, NETWORK, NOW


@pytest.mark.parametrize('existing', [False, True], ids=['fresh', 'existing-v2'])
def test_market_health_reports_persisted_schema_after_reopen(tmp_path, existing):
    path = tmp_path / 'state.sqlite'
    if existing:
        store = Store(path)
        try:
            Journal(store).set_setting('version-test', 'retained')
        finally:
            store.close()

    for _ in range(2):
        app = Application(Store(path), NETWORK, Identity('test'), None, {},
                          lambda *args: True, clock=lambda: NOW)
        try:
            health = app.rpc(Principal('owner', True), 'getswaphealth', {})
            reader = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
            try:
                version = reader.execute('PRAGMA user_version').fetchone()[0]
                assert reader.execute(
                    "SELECT name FROM sqlite_master WHERE name='sn_public_offers'").fetchone()
            finally:
                reader.close()
            assert version == 2
            assert health['database_schema'] == version
            assert health['downgrade_requires_explicit_migration'] is True
            if existing:
                assert app.journal.setting('version-test') == 'retained'
        finally:
            app.close()
