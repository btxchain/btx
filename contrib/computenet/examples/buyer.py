#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Drive one pinned public ComputeNet purchase through the native RPC API.

The buyer lists signed offers, requests one exact quote, and stops until an
owner-signed mandate is supplied. It then reserves with the original operation
id, submits one ``btx-cpu-matmul-v1`` job, requires READY, signs Start, reads
the result and usage, and accepts that one cumulative receipt. Cancel uses the
same lease and attempt. Discovery does not spend. A lost local quote is not
requested again. Signed bytes are journaled before submission. A remote peer id
names one connection; after a new connection, ``reconnect --peer`` continues
the same purchase with the original signed bytes.

This program does not start btxd. Point it at a numeric loopback endpoint only
when an operator has already started the node.
"""
import argparse
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from buyer import Buyer, BuyerError, Journal, NativeToolSigner, PurchaseTerms, cpu_input_digest
from computenet import ComputeNetClient, ComputeNetError, LocalHTTPTransport, PageRequest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    digest = commands.add_parser("input-digest", help="print the pinned public CPU input digest and make no RPC call")
    digest.add_argument("--seed", type=int, required=True)
    digest.add_argument("--dimension", type=int, required=True)
    digest.add_argument("--iterations", type=int, required=True)

    rpc = argparse.ArgumentParser(add_help=False)
    rpc.add_argument("--endpoint", required=True, help="numeric loopback URL with an explicit RPC port")
    rpc.add_argument("--cookie", required=True, type=Path, help="owner-only local RPC credential file")
    rpc.add_argument("--journal", required=True, type=Path, help="owner-only purchase journal file")

    signing = argparse.ArgumentParser(add_help=False)
    signing.add_argument("--tool", required=True, type=Path, help="absolute path of btx-computenet-tool")
    signing.add_argument("--manifest", required=True, type=Path, help="absolute requester manifest path")
    mode = signing.add_mutually_exclusive_group(required=True)
    mode.add_argument("--regtest", action="store_true", help="ask the signer for a PublicTest regtest record")
    mode.add_argument("--production", action="store_true", help="ask the signer for a non-regtest record")

    discover = commands.add_parser("discover", parents=[rpc], help="list one page of signed offers")
    discover.add_argument("--limit", type=int, default=16)
    discover.add_argument("--cursor", default="")

    quote = commands.add_parser("quote", parents=[rpc, signing], help="request one exact quote for one selected offer")
    quote.add_argument("--route", choices=("local", "remote"), required=True)
    quote.add_argument("--peer", type=int, help="explicit remote peer id; omitted on the local route")
    quote.add_argument("--network", required=True)
    quote.add_argument("--provider", required=True)
    quote.add_argument("--requester", required=True)
    quote.add_argument("--offer", required=True)
    quote.add_argument("--artifact", required=True)
    quote.add_argument("--input-digest", required=True)
    quote.add_argument("--seed", type=int, required=True)
    quote.add_argument("--dimension", type=int, required=True)
    quote.add_argument("--iterations", type=int, required=True)
    quote.add_argument("--max-active-ms", type=int, required=True)
    quote.add_argument("--max-atoms", type=int, required=True)
    quote.add_argument("--validity-ms", type=int, default=3_600_000)

    commands.add_parser("mandate-request", parents=[rpc], help="print the owner mandate fields without signing")
    reserve = commands.add_parser("reserve", parents=[rpc, signing], help="reserve with an explicit owner mandate")
    reserve.add_argument("--mandate", required=True, type=Path, help="JSON output from the owner signing tool")
    for name, help_text in (
        ("job", "submit one pinned public job"),
        ("ready", "verify one READY record"),
        ("start", "sign Start for the verified READY record"),
        ("result", "read one result and its cumulative usage"),
    ):
        parents = [rpc, signing] if name in ("job", "start") else [rpc]
        commands.add_parser(name, parents=parents, help=help_text)
    accept = commands.add_parser("accept", parents=[rpc, signing], help="accept one exact cumulative usage receipt")
    accept.add_argument("--expect-output", required=True, help="64 lowercase hex characters of the pinned output")
    cancel = commands.add_parser("cancel", parents=[rpc, signing], help="cancel the original lease and attempt")
    cancel.add_argument("--reason", required=True)
    reconnect = commands.add_parser("reconnect", parents=[rpc], help="continue a remote purchase over a new connection to the same provider")
    reconnect.add_argument("--peer", type=int, required=True, help="peer id of the new connection")
    commands.add_parser("show", help="print journal ids without an RPC call").add_argument("--journal", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "input-digest":
            result = {"profile": "btx-cpu-matmul-v1", "input_digest": cpu_input_digest(args.seed, args.dimension, args.iterations),
                      "payment_confirmed": False}
        elif args.command == "show":
            result = Buyer(_unused_client(), Journal(args.journal), _unused_signer(), now_ms=lambda: 1).show()
        else:
            result = _run(args)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ComputeNetError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"ComputeNet buyer refused: {error}", file=sys.stderr)
        return 1


def _run(args: argparse.Namespace) -> dict:
    journal = Journal(args.journal)
    signer = NativeToolSigner(args.tool, args.manifest) if getattr(args, "tool", None) else _unused_signer()
    buyer = Buyer(ComputeNetClient(LocalHTTPTransport(args.endpoint, args.cookie)), journal, signer)
    if args.command == "discover":
        return buyer.discover(PageRequest(args.limit, args.cursor))
    if getattr(args, "regtest", False) or getattr(args, "production", False):
        if isinstance(journal.data.get("terms"), dict):
            buyer.require_regtest(bool(args.regtest))
    if args.command == "quote":
        terms = PurchaseTerms(
            args.route, args.network, args.provider, args.requester, args.offer, args.artifact, args.input_digest,
            args.seed, args.dimension, args.iterations, args.max_active_ms, args.max_atoms,
            args.peer, bool(args.regtest), args.validity_ms,
        )
        return buyer.request_quote(terms)
    if args.command == "mandate-request":
        return buyer.mandate_template()
    if args.command == "reserve":
        return buyer.reserve(_envelope_hex(args.mandate))
    if args.command == "job":
        return buyer.submit_job()
    if args.command == "ready":
        return buyer.observe_ready()
    if args.command == "start":
        return buyer.sign_start()
    if args.command == "result":
        return buyer.read_result()
    if args.command == "accept":
        if re.fullmatch(r"[0-9a-f]{64}", args.expect_output) is None:
            raise ValueError("pinned output must be 64 lowercase hex characters")
        return buyer.accept(bytes.fromhex(args.expect_output))
    if args.command == "reconnect":
        return buyer.reconnect(args.peer)
    if args.command == "cancel":
        return buyer.cancel(args.reason)
    raise ValueError("unknown buyer command")


def _envelope_hex(path: Path) -> str:
    with path.open("rb") as handle:
        data = handle.read(128 * 1024 + 1)
    if len(data) > 128 * 1024:
        raise ValueError("signed mandate document exceeds bound")
    document = json.loads(data)
    if not isinstance(document, dict) or not isinstance(document.get("envelope_hex"), str):
        raise ValueError("owner signing tool output required")
    return document["envelope_hex"]


class _Unused:
    def sign(self, request):
        raise BuyerError("this command does not sign")

    def request(self, method, body):
        raise BuyerError("this command does not call RPC")


def _unused_signer():
    return _Unused()


def _unused_client():
    return _Unused()


if __name__ == "__main__":
    raise SystemExit(main())
