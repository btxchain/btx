"""A retried proposal must not use a swap secret that only exists in memory.

When ForeignKeyVault.new_secret() fails to write the vault, the new entry stays in
the in-memory dict. Coordinator.start() then reuses that entry on retry. With a
driver whose new_key() does not write the vault (the EVM driver once its funding
account exists, and the fixture driver here), nothing persists the secret before
its hashlock is proposed, so a restart loses the preimage of a live swap.
"""
from pathlib import Path
import os
import pytest
from test_execution_v2 import pair
from swapnet.vault import ForeignKeyVault
import swapnet.vault as vault_module

PASSWORD=b'0123456789abcdef0123456789abcdef'

def test_retried_proposal_persists_reused_secret(pair,monkeypatch):
    c=pair.nodes['alice'][3];v=c.vault
    v.save()  # EmbeddedApplication writes an empty vault at startup (embedded.py)
    real=os.replace;state={'fail':True}
    def replace(src,dst):
        if Path(dst)==v.path and state['fail']:
            state['fail']=False;raise OSError('injected vault replacement failure')
        return real(src,dst)
    monkeypatch.setattr(vault_module.os,'replace',replace)
    with pytest.raises(OSError,match='injected vault'):pair.start()
    leftover=[k for k in v.entries if k.startswith('secret_')]
    assert len(leftover)==1
    sid=pair.start()
    key='secret_'+sid
    hashlock=pair.state('alice')['proposal']['hashlock']
    # The hashlock is now proposed to the peer; its preimage must be on disk.
    assert key in ForeignKeyVault(v.path,PASSWORD).entries
    pair.restart('alice')
    assert pair.nodes['alice'][3].vault.secret(sid,hashlock)
