"""Recovery export must describe its own SQLite snapshot under live writes."""
from pathlib import Path
import pytest
from swapnet.recovery import export_bundle, restore_bundle
from swapnet.store import Store
from swapnet.journal import Journal
from test_runtime_recovery_v2 import recovery_source, NETWORK


def test_export_restores_after_audit_advances_between_snapshot_and_encryption(tmp_path, monkeypatch):
    source = tmp_path / 'source'
    store, journal, _, _ = recovery_source(source)
    original = Path.read_bytes
    fired = False
    def read_then_advance(path):
        nonlocal fired
        data = original(path)
        if path.name.startswith('.snapshot-') and not fired:
            fired = True
            store.audit({'type': 'concurrent_work_after_snapshot'})
        return data
    try:
        with monkeypatch.context() as scope:
            scope.setattr(Path, 'read_bytes', read_then_advance)
            receipt = export_bundle(journal, source, 'private recovery passphrase 12345', NETWORK)
        assert fired
        destination = tmp_path / 'restored'
        assert restore_bundle(receipt['path'], destination, 'private recovery passphrase 12345', NETWORK)['restored']
        restored = Store(destination / 'state.sqlite')
        try:
            assert Journal(restored).setting('recovery_test') == 'durable'
            assert restored.db.execute("SELECT count(*) FROM audit WHERE CAST(body AS TEXT) LIKE '%concurrent_work%'").fetchone()[0] == 0
        finally:
            restored.close()
    finally:
        store.close()


def test_non_sqlite_audit_exception_also_removes_only_new_export(tmp_path, monkeypatch):
    source = tmp_path / 'source'
    store, journal, _, _ = recovery_source(source)
    password = 'private recovery passphrase 12345'
    try:
        first = export_bundle(journal, source, password, NETWORK)
        prior = Path(first['path']).read_bytes()
        def fail(_event):
            raise RuntimeError('fixture audit provider failed')
        with monkeypatch.context() as scope:
            scope.setattr(store, 'audit', fail)
            with pytest.raises(RuntimeError, match='fixture audit provider failed'):
                export_bundle(journal, source, password, NETWORK)
        assert list((source / 'backups').iterdir()) == [Path(first['path'])]
        assert Path(first['path']).read_bytes() == prior
    finally:
        store.close()
