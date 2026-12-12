import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import pytest
from swapnet.journal import Journal
from swapnet.recovery import export_bundle
from swapnet.store import Store
from swapnet.vault import ForeignKeyVault,atomic_private_write

TOOL=Path(__file__).resolve().parents[1]/'tools'/'restore_recovery.py'
NET='a'*64
PASSWORD='long restore tool fixture passphrase'

def bundle(tmp_path, *, populated=False):
    os.chmod(tmp_path,0o700);folder=tmp_path/'live';folder.mkdir(mode=0o700)
    store=Store(folder/'state.sqlite');journal=Journal(store);key=os.urandom(32)
    atomic_private_write(folder/'vault.key',key)
    vault = ForeignKeyVault(folder/'foreign-vault.json',key)
    if populated:
        journal.set_setting('fixture_recovery_marker', 'original')
        vault.create_key('btc', NET, 'refund')
    else:
        vault.save()
    out=export_bundle(journal,folder,PASSWORD,NET);store.close();return out['path']

def run(*args,stdin=PASSWORD+'\n'):
    return subprocess.run([sys.executable,str(TOOL),*args],input=stdin,capture_output=True,text=True,timeout=120)

@pytest.mark.parametrize('precreated', [False, True])
def test_documented_restore_command(tmp_path, precreated):
    dest=tmp_path/'node'/'swapnet'
    if precreated:
        dest.mkdir(mode=0o700,parents=True)
    r=run('--bundle',bundle(tmp_path),'--destination',str(dest),'--genesis',NET,'--confirm-node-stopped')
    assert r.returncode==0,r.stderr
    assert json.loads(r.stdout)=={'restored':True,'network':NET,'native_wallet_backup_also_required':True}
    assert sorted(p.name for p in dest.iterdir())==['foreign-vault.json','state.sqlite','vault.key']
    store=Store(dest/'state.sqlite')
    try:
        assert store.db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert Journal(store).setting('missing',1)==1
    finally:
        store.close()

@pytest.mark.skipif(os.name=='nt', reason='POSIX directory modes')
def test_restore_command_explains_nonprivate_destination(tmp_path):
    b=bundle(tmp_path);dest=tmp_path/'swapnet'
    dest.mkdir();dest.chmod(0o755)
    r=run('--bundle',b,'--destination',str(dest),'--genesis',NET,'--confirm-node-stopped')
    assert stat.S_IMODE(dest.stat().st_mode)==0o755 and not list(dest.iterdir())
    assert r.returncode==1 and not r.stdout
    error=json.loads(r.stderr)['error']
    assert error['code']=='VAULT_PERMISSIONS'
    assert 'new path' in error['message'] and 'mkdir -m 700' in error['message']

def test_restore_command_explains_file_destination(tmp_path):
    b=bundle(tmp_path);dest=tmp_path/'swapnet'
    dest.write_bytes(b'keep this existing file')
    mode=stat.S_IMODE(dest.stat().st_mode)
    r=run('--bundle',b,'--destination',str(dest),'--genesis',NET,'--confirm-node-stopped')
    assert dest.read_bytes()==b'keep this existing file' and stat.S_IMODE(dest.stat().st_mode)==mode
    assert r.returncode==1 and not r.stdout and 'Traceback' not in r.stderr, r.stderr
    error=json.loads(r.stderr)['error']
    assert error['code']=='RESTORE_NONEMPTY' and 'choose a new path' in error['message']

def test_restore_command_refuses_before_writing(tmp_path):
    b=bundle(tmp_path);dest=tmp_path/'node'/'swapnet'
    assert run('--bundle',b,'--destination',str(dest),'--genesis',NET).returncode!=0
    r=run('--bundle',b,'--destination',str(dest),'--genesis','b'*64,'--confirm-node-stopped')
    assert r.returncode==1 and 'GENESIS_MISMATCH' in r.stderr
    r=run('--bundle',b,'--destination',str(dest),'--genesis',NET,'--confirm-node-stopped',stdin='wrong but long enough passphrase\n')
    assert r.returncode==1 and 'BACKUP_AUTHENTICATION' in r.stderr
    assert not dest.exists() or not any(dest.iterdir())

    truncated=tmp_path/'truncated.snr'
    truncated.write_bytes(Path(b).read_bytes()[:32])
    r=run('--bundle',str(truncated),'--destination',str(dest),'--genesis',NET,'--confirm-node-stopped')
    assert r.returncode==1 and json.loads(r.stderr)['error']['code']=='BACKUP_AUTHENTICATION'
    assert not dest.exists()


@pytest.mark.parametrize('precreated', [False, True])
def test_retry_same_destination_after_publication_failure(tmp_path, monkeypatch, precreated):
    from errno import EIO
    from swapnet.recovery import restore_bundle

    archive = bundle(tmp_path, populated=True)
    dest = tmp_path / 'swapnet'
    if precreated:
        dest.mkdir(mode=0o700)
    original = Path(archive).read_bytes()
    original_dir = dest.stat() if precreated else None
    replace = os.replace
    open_file = os.open
    injected = False

    def fail_key_publication(path):
        nonlocal injected
        if not injected and Path(path) == dest / 'vault.key':
            injected = True
            raise OSError(EIO, 'simulated restore publication failure')

    def replace_file(source, target, *args, **kwargs):
        fail_key_publication(target)
        return replace(source, target, *args, **kwargs)

    def open_destination(path, flags, *args, **kwargs):
        if flags & os.O_CREAT:
            fail_key_publication(path)
        return open_file(path, flags, *args, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(os, 'replace', replace_file)
        fault.setattr(os, 'open', open_destination)
        with pytest.raises(OSError, match='simulated restore publication failure'):
            restore_bundle(archive, dest, PASSWORD, NET)
    assert injected
    if original_dir is not None:
        assert os.path.samestat(original_dir, dest.stat())
        assert dest.stat().st_mode == original_dir.st_mode
    leftover = sorted(path.name for path in dest.iterdir()) if dest.exists() else []
    try:
        result = restore_bundle(archive, dest, PASSWORD, NET)
    except Exception as exc:
        pytest.fail(f'Retrying the same bundle failed with {getattr(exc, "code", type(exc).__name__)} after leaving {leftover}')
    assert leftover == []
    assert result['restored'] and Path(archive).read_bytes() == original
    assert sorted(path.name for path in dest.iterdir()) == ['foreign-vault.json', 'state.sqlite', 'vault.key']
    restored = Store(dest / 'state.sqlite')
    try:
        assert restored.db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        assert restored.verify_audit()
        restored_vault = ForeignKeyVault(dest / 'foreign-vault.json', (dest / 'vault.key').read_bytes())
        assert Journal(restored).setting('fixture_recovery_marker') == 'original'
        source_key = (tmp_path / 'live' / 'vault.key').read_bytes()
        source_vault = ForeignKeyVault(tmp_path / 'live' / 'foreign-vault.json', source_key)
        key_id, = source_vault.entries
        assert restored_vault.public_key(key_id, family='btc', genesis=NET, role='refund') == (
            source_vault.public_key(key_id, family='btc', genesis=NET, role='refund')
        )
    finally:
        restored.close()
