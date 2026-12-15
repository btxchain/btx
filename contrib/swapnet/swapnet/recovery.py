"""Encrypted consistent recovery bundles. No plaintext keys enter an RPC result.

The export contains the SQLite snapshot, foreign vault and its local wrapping key.
BTX wallet backup remains a separate native wallet operation; a SwapNet bundle
cannot recreate native PQ keys without that wallet. Restore is an offline action
and refuses a nonempty destination rather than merging financial state.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from .vault import atomic_private_write
from .errors import require,SwapError

AAD=b'BTX/SWAPNET/RECOVERY/2'
MAX_BUNDLE=128*1024*1024

def _key(passphrase,salt):
    require(type(passphrase) is str and 20<=len(passphrase)<=1024,'BACKUP_PASSPHRASE','Use at least 20 characters for the encrypted recovery bundle')
    return Scrypt(salt=salt,length=32,n=32768,r=8,p=1).derive(passphrase.encode())

def export_bundle(journal,directory,passphrase,network):
    directory=Path(directory);out=directory/'backups';out.mkdir(mode=0o700,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.snapshot-',dir=directory);os.close(fd)
    try:
        with journal.store.lock:
            target=sqlite3.connect(name)
            try:
                journal.store.db.backup(target)
                # Bind the receipt to the snapshot, not to a later live audit
                # head. The node can keep processing work while encryption runs.
                row=target.execute('SELECT digest FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
                snapshot_audit_head=row[0] if row else '0'*64
            finally:target.close()
        paths={'state.sqlite':Path(name),'foreign-vault.json':directory/'foreign-vault.json','vault.key':directory/'vault.key'}
        files={}
        for filename,path in paths.items():
            require(path.is_file() and not path.is_symlink(),'BACKUP_SOURCE','Recovery component is missing or unsafe')
            data=path.read_bytes();require(len(data)<=MAX_BUNDLE//2,'BACKUP_LIMIT','Recovery component too large')
            files[filename]=base64.b64encode(data).decode()
        body={'version':2,'network':network,'audit_head':snapshot_audit_head,'files':files,'native_wallet_required':True}
        plaintext=json.dumps(body,separators=(',',':')).encode();require(len(plaintext)<=MAX_BUNDLE,'BACKUP_LIMIT','Recovery bundle too large')
        salt=os.urandom(16);nonce=os.urandom(12);cipher=AESGCM(_key(passphrase,salt)).encrypt(nonce,plaintext,AAD)
        envelope=json.dumps({'version':2,'salt':salt.hex(),'nonce':nonce.hex(),'ciphertext':base64.b64encode(cipher).decode()},separators=(',',':')).encode()
        sha256=hashlib.sha256(envelope).hexdigest()
        path=out/('swapnet-recovery-'+sha256[:24]+'.snr')
        with journal.store.lock:
            require(not os.path.lexists(path),'BACKUP_EXISTS','Recovery backup already exists')
            atomic_private_write(path,envelope)
            try:
                journal.store.audit({'type':'recovery_exported','sha256':sha256})
            except Exception as audit_error:
                # Only this export created the file while the store was locked.
                try:
                    path.unlink(missing_ok=True)
                except OSError as cleanup_error:
                    raise audit_error from cleanup_error
                raise
        return {'path':str(path),'sha256':sha256,'encrypted':True,
                'native_wallet_backup_also_required':True,'secrets_in_rpc_result':False}
    finally:Path(name).unlink(missing_ok=True)

def restore_bundle(bundle,destination,passphrase,expected_network):
    source=Path(bundle);dest=Path(destination)
    require(source.is_file() and not source.is_symlink() and source.stat().st_size<=MAX_BUNDLE*2,'BACKUP_SOURCE','Invalid recovery bundle')
    require(not dest.is_symlink() and (not dest.exists() or (dest.is_dir() and not any(dest.iterdir()))),
            'RESTORE_NONEMPTY','Restore requires an empty, offline directory; choose a new path or an empty directory')
    try:
        env=json.loads(source.read_bytes());require(set(env)=={'version','salt','nonce','ciphertext'} and env['version']==2,'BACKUP_VERSION','Unsupported recovery format')
        salt=bytes.fromhex(env['salt']);nonce=bytes.fromhex(env['nonce']);require(len(salt)==16 and len(nonce)==12,'BACKUP_FORMAT','Invalid encryption parameters')
        plain=AESGCM(_key(passphrase,salt)).decrypt(nonce,base64.b64decode(env['ciphertext'],validate=True),AAD)
        require(len(plain)<=MAX_BUNDLE,'BACKUP_LIMIT','Decrypted bundle too large');body=json.loads(plain)
    except SwapError:raise
    except Exception as e:raise SwapError('BACKUP_AUTHENTICATION','Recovery bundle authentication failed') from e
    require(body.get('network')==expected_network,'GENESIS_MISMATCH','Recovery bundle belongs to another network')
    require(set(body['files'])=={'state.sqlite','foreign-vault.json','vault.key'},'BACKUP_FORMAT','Unexpected file set')
    # Validate all bytes and DB before publishing any destination content.
    decoded={k:base64.b64decode(v,validate=True) for k,v in body['files'].items()}
    require(len(decoded['vault.key'])==32,'BACKUP_FORMAT','Invalid local vault wrapping key')
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.swapnet-restore-',dir=dest.parent) as temp:
        stage=Path(temp);os.chmod(stage,0o700)
        for name,data in decoded.items():atomic_private_write(stage/name,data)
        from .store import Store
        from .vault import ForeignKeyVault
        db=Store(stage/'state.sqlite')
        try:
            require(db.db.execute('PRAGMA integrity_check').fetchone()[0]=='ok','DATABASE_CORRUPT','SQLite integrity check failed')
            require(db.verify_audit()==body['audit_head'],'AUDIT_CORRUPT','Audit head mismatch')
            ForeignKeyVault(stage/'foreign-vault.json',decoded['vault.key'])
            # Persist the restore boundary before any runnable destination is published.
            from .journal import Journal
            journal = Journal(db)
            for (sid,) in db.db.execute('SELECT id FROM sn_negotiations').fetchall():
                journal.set_setting('restored_session:'+sid, True)
        finally:db.close()
        dest.mkdir(mode=0o700,exist_ok=True)
        require(not dest.is_symlink(),'VAULT_PATH','Restore destination symlink refused')
        if os.name != 'nt':
            existing = dest.stat()
            require(existing.st_uid == os.getuid() and not existing.st_mode & 0o077,
                    'VAULT_PERMISSIONS','Vault directory must be private')
        published = {}
        try:
            for name in decoded:
                data = (stage/name).read_bytes()
                path = dest/name
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
                with os.fdopen(fd, 'wb') as output:
                    published[path] = os.fstat(output.fileno())
                    output.write(data)
                    output.flush()
                    os.fsync(output.fileno())
            if os.name != 'nt':
                parent_fd = os.open(dest, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
                try:
                    os.fsync(parent_fd)
                finally:
                    os.close(parent_fd)
        except OSError:
            # No legitimate destination files are opened for writing. Only
            # remove files belonging to this failed, offline restore attempt.
            for path, created in published.items():
                try:
                    if os.path.samestat(path.lstat(), created):
                        path.unlink()
                except FileNotFoundError:
                    pass
            raise
    return {'restored':True,'network':expected_network,'native_wallet_backup_also_required':True}
