# Provider exchange (PEX-style)

This source is **0.34.20**. v0.34.20 is the shipped release. `v0.34.19` is the previous shipped release. Consensus is unchanged. `automatic_spend_atoms` stays `"0"`.

`POST /btx-model/2/ext/pex` exchanges bounded provider **hints**.

Hints expire, are rate-limited, and cannot advertise wallet/RPC/attestor
ports. They are not written to monetary AddrMan. PQ1 is still required
before any transfer. PEX is acceleration, not an authority.

A message holds at most 16 hints: one for the sending node, then other
providers it knows, then more of its own models. When it knows more
providers than fit, each message names a different part of them.
