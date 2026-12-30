#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Generic local consumer of the implemented RPC API; no vendor dependencies.

Run with an explicit loopback RPC endpoint and private credential file. Signing
is a separate CryptoCore tool/owner step. This program never buys on discovery,
automatically retries mutations, downloads executables, or initiates payment.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk"))
from computenet import (ComputeNetClient, ComputeNetError, LocalHTTPTransport,
                        PageRequest, SignedEnvelope)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="numeric loopback URL with explicit RPC port")
    parser.add_argument("--cookie", required=True, type=Path, help="owner-only local RPC credential file")
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("status")
    offers = commands.add_parser("offers")
    offers.add_argument("--limit", type=int, default=16)
    offers.add_argument("--cursor", default="")
    for operation in ("lease", "receipts", "settlement"):
        command = commands.add_parser(operation)
        command.add_argument("lease_id")
    submit = commands.add_parser("submit", help="submit one preapproved canonical non-provider signed record")
    submit.add_argument("record", type=Path, help="JSON output from btx-computenet-tool sign")
    args = parser.parse_args()
    try:
        client = ComputeNetClient(LocalHTTPTransport(args.endpoint, args.cookie))
        if args.operation == "status":
            result = client.status()
        elif args.operation == "offers":
            result = client.list_offers(PageRequest(args.limit, args.cursor))
        elif args.operation == "lease":
            result = client.get_lease(args.lease_id)
        elif args.operation == "receipts":
            result = client.list_receipts(args.lease_id)
        elif args.operation == "settlement":
            result = client.settlement(args.lease_id)
        else:
            with args.record.open("rb") as handle:
                data = handle.read(128 * 1024 + 1)
            if len(data) > 128 * 1024:
                raise ValueError("signed record document exceeds bound")
            document = json.loads(data)
            if not isinstance(document, dict) or not isinstance(document.get("envelope_hex"), str):
                raise ValueError("native signing tool output required")
            result = client.import_record(SignedEnvelope(document["envelope_hex"]))
        print(json.dumps(result, indent=2))
        return 0
    except (ComputeNetError, OSError, ValueError, KeyError) as error:
        # SDK exception strings redact remote messages and credential contents.
        print(f"ComputeNet consumer refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
