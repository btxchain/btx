from swapnet.authorization import Principal
from swapnet.market_application import Application
from swapnet.store import Store
from test_public_market import Identity, NETWORK, NOW


def test_health_counts_unacknowledged_delivery_across_retry_and_reopen(tmp_path):
    owner = Principal('owner', True)
    path = tmp_path / 'state.db'
    identity = Identity('maker')

    def reopen():
        return Application(Store(path), NETWORK, identity, None, {}, lambda *args: True,
                           clock=lambda: NOW)

    def pending(app):
        return app.rpc(owner, 'getswaphealth', {})['pending_outbox']

    app = reopen()
    try:
        assert pending(app) == 0
        message = app.journal.enqueue('taker', 'swterms', {'body': {'expires_at': NOW + 60}}, NOW)
        assert pending(app) == 1
        app.journal.sent(message, NOW)
        # Backoff controls when to retry. The peer has yet to acknowledge the message.
        assert app.journal.due(NOW) == []
        assert pending(app) == 1
    finally:
        app.close()

    app = reopen()
    try:
        assert pending(app) == 1
        app.journal.ack(message, 'taker')
        assert pending(app) == 0
    finally:
        app.close()

    app = reopen()
    try:
        assert pending(app) == 0
    finally:
        app.close()
