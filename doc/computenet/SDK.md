# Generic consumer SDK and application integration

v0.34.20 is the shipped release. ComputeNet is already in this tree.

`contrib/computenet/sdk/computenet.py` provides a Python standard-library client for the implemented native RPC API. It has no Seicurity imports, model-ranking policy, mandatory application fee, wallet method or production mock fallback. Signing and verification use native ComputeNet/CryptoCore rather than a new Python signature implementation.

## Local use

Add `contrib/computenet/sdk` to your application's module path, then construct the explicit local transport:

```python
from pathlib import Path
from computenet import ComputeNetClient, LocalHTTPTransport, PageRequest

client = ComputeNetClient(LocalHTTPTransport(
    "http://127.0.0.1:18443",
    Path("/absolute/private/regtest/.cookie"),
))
status = client.status()
offers = client.list_offers(PageRequest(limit=16))
assert offers["complete"] is False
```

This example is a local API call, not a deployment receipt. Use your actual node endpoint and credential path. The transport requires numeric loopback and an explicit port. It rejects embedded credentials, wallet paths, URL query/fragment, redirects and proxies. It opens the credential file without following a symlink, checks that it is a private regular file owned by the caller, and never puts its contents in command-line arguments or the URL. Use an explicitly established loopback tunnel for remote administration. Keep that administration channel separate from enrolled native P2P records.

The client limits request/response bytes, JSON depth, array/object sizes and integer ranges; it refuses duplicate JSON keys, fractional/nonfinite numeric amounts, mismatched response IDs and unknown native protocol versions. These checks protect the local consumer boundary and complement native validation. They cannot confer owner authority or make an untrusted local daemon honest.

## Typed calls and explicit authority

`QuoteRequest` supplies exact offer, requester, worker artifact, input digest, duration, atom ceiling and one slot. `quote()` requests a provider-local signed quote. For an enrolled remote provider, `QuoteRequest.as_signed_fields()` produces the string-valued fields for a canonical `quote_request`; sign them with the native tool under the requester's identity, then call `send_record()` with the selected connected peer ID. The provider reply binds the exact request ID.

`ProviderPolicy` defaults to hosting off and zero capacity. `set_policy()` is owner-only in the native service even if a Python caller can instantiate the class. Existing occupied terms permit only the documented drain transition. The client never treats a discovery result or quote as permission to enable hosting, spend funds or choose a new executable.

`SignedEnvelope` is an opaque canonical-hex container. Its constructor checks bounds and spelling, not cryptographic validity. `verify_receipt()` invokes native verification. `verified_result_bytes()` additionally requires the native CryptoCore output-digest check and exact `BATCH_CPU` 32-byte result format before returning bytes. A valid digest proves correspondence to provider-signed bytes; it does not prove that the provider computed the intended function correctly. Independently compare against the pinned evaluator/test vector where required.

`reserve()` takes the exact owner mandate and requester reservation. `start_job()` accepts a signed Job or signed Start; these are separate stages. `cancel_job()` takes a signed Cancel. `import_record()` cannot import arbitrary RPC instructions or synthesize provider observations. The dedicated signing tool derives role/key/nonce from protected configuration and refuses trusted provider evidence kinds.

`send_record()` persists the local signed outbox and queues encrypted delivery. `list_messages("inbox")` reads authenticated evidence; it does not automatically accept terms or usage. `get_lease()`, `get_job()` and `list_receipts()` observe provider state within the configured caller scope. `settlement()` exposes accepted debt as `PAYMENT_UNQUALIFIED`; no wallet transaction is created by any SDK method.

All those queries address the configured local node. They are not forwarded to an arbitrary remote provider. The current private P2P protocol lacks full receipt-history pagination; a gap error does not make the SDK retrieve missing remote usage. The current mandate chain also uses one provider-configured owner identity. Support for unrelated customer owner realms needs a new reviewed authority-enrollment design, not a different value in requester JSON.

## Loss and retry

The SDK never automatically retries a mutation. `TransportError` can mean that the server committed and the response was lost. Preserve the exact envelope, sender sequence, idempotency key, quote/lease/attempt and record IDs before submission. Inspect the outbox/lease/inbox and resend the exact same record when needed. Treat a duplicate response as the original outcome, never as an instruction to create a new hold or add another liability delta.

A signed quota/price/time change requires fresh explicit owner authority. A provider's new offer cannot reprice an existing accepted lease. Do not automatically renew an hour or switch to a different provider under an old mandate. A stale/partial provider list is incomplete discovery, not evidence of complete market liquidity.

## Example application

The generic executable example supports status, bounded offer pages, scoped lease/receipt/settlement inspection and submission of an already approved signer output:

```sh
python contrib/computenet/examples/consumer.py --endpoint http://127.0.0.1:18443 --cookie /absolute/private/regtest/.cookie status
python contrib/computenet/examples/consumer.py --endpoint http://127.0.0.1:18443 --cookie /absolute/private/regtest/.cookie offers --limit 16
```

Its `submit` subcommand reads the native signing tool's JSON output, extracts bounded `envelope_hex` and calls the explicit import method. It has no hidden simulated worker or fallback payment implementation. The unit-test HTTP fixtures are labeled as fixtures and do not count as a native purchase, two-host run or funded settlement.

The example is an inspection and presigned-record submission tool. It does not yet orchestrate a whole purchase, coordinate durable signing sequences, select providers, obtain owner approval, poll and reconcile all lease states, evaluate results or recover every missing message. The separate native requester/provider test demonstrates the implemented fixed CPU protocol. It does not supply that complete application workflow. These software tasks are listed in [IMPLEMENTATION_GAPS.md](IMPLEMENTATION_GAPS.md).

## Seicurity boundary

The supplied Seicurity requirements belong in its application repository: `Environment`, `Benchmark`, `ModelSystem`, `Run` and `Program`, customer grants, hidden canaries, evaluator results, model selection, invoices and supplier allocation. Only scoped immutable references and authorized compute terms cross the generic native boundary. A ModelNet identifier or accepted result cannot grant derivative publication or access to a private customer replica.

`contrib/computenet/examples/seicurity_allocation.py` is an optional external accounting illustration. It computes the requested platform share as `floor(35 * cumulative_accepted_customer_minor_units / 100)` and suppliers receive the residual. Interval deltas subtract two cumulative allocations, avoiding per-interval rounding drift. It contains no wallet, payment submission or native BTX dependency; nothing imports it from the generic SDK or core. It is not a fee imposed on native leases and is not the proprietary Seicurity implementation.

The supplied commercial first-hour/continuation rates, benchmark selection and billing decisions must be shown and authorized in that application. Do not convert BTX atoms to fiat using invented liquidity or label supplier debt paid. Seicurity readiness still requires its own exact model/environment benchmark on independent providers, separately authorized private replica qualification and actual supplier settlement evidence.
