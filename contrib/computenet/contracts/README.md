# Native contracts and the supplied proposals

`native/v1` describes the code in this changeset. Regenerate it from the repository root:

```sh
python contrib/computenet/generate_contracts.py
python -m unittest discover -s contrib/computenet/tests -v
```

The input specification's 23 proposed JSON schemas and proposed gateway OpenAPI remain in the immutable `input_spec` package. They are design inputs; they are not deployed REST endpoints. This implementation registers 19 explicit-object native RPC methods and 18 canonical record kinds. The generated catalogs bind the field registry and native RPC registration to source SHA-256 values, so an unreviewed source change fails the drift tests.

`fields` schemas validate the *decoded field view*. Every value is a string, numeric fields use unsigned canonical decimal, keys are exact and extra fields are refused. Native validation also enforces ranges, identity bindings, roles, expiry, policy revisions, arithmetic, and state transitions. JSON Schema cannot establish any of those cryptographic or contextual facts. The field examples contain synthetic IDs and are deliberately unsigned; they cannot authorize jobs or spending.

`rpc` schemas describe the single `request` object in the JSON-RPC positional parameter array. Successful native replies contain `protocol_version: 1`. Numeric transport fields may accept an exact JSON integer or canonical decimal string; atom fields require strings. SDK requests use integer time/count fields and string atom fields. See `doc/computenet/RPC.md` for responses, authority, error and reconciliation semantics.

The native signed representation is bounded canonical binary. Only `envelope_hex` carries its complete bytes over local JSON-RPC. Editing a decoded field does not edit a valid signed record. The Python SDK does not implement a second signature stack: dedicated owner/requester signing uses `btx-computenet-tool` and the existing CryptoCore identity vault.

`proposal_mapping.csv` accounts for all 23 original proposed schemas, including the local-policy and internal-liability views that are not native signed record kinds. The implementation also adds explicit Start, Cancel, Revoke and internal ChannelHello boundaries. ChannelHello is a fresh ephemeral per-connection proof with no durable inbox/outbox or economic effect; callers cannot create it through the signing/RPC business interfaces.

No HTTP gateway, event WebSocket, GPU runtime, confidential-computing attestation or native settlement transaction API is introduced by these schemas. Their original proposals remain explicitly unimplemented until qualified native work is delivered.
