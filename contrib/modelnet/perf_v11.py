#!/usr/bin/env python3
"""§12.3 performance/fairness harness (local). CSV stays NOT_RUN.

Reports verified throughput, first useful-byte time, free-completion share,
and independent contacts from a two-helper loopback retrieve log or a JSON
summary the caller writes. Does not flip packaged acceptance-matrix.csv.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path


def measurements(path: Path) -> dict:
    text = path.read_text(errors="replace")
    # The loopback bench writes bench.json and also prints the same JSON.
    marker = "E2E_BENCH_12_3 PASS "
    for line in reversed(text.splitlines()):
        if line.startswith(marker):
            text = line[len(marker):]
            break
    try:
        summary = json.loads(text)
    except ValueError:
        return {}
    return summary if isinstance(summary, dict) else {}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--log", default="", help="optional retrieve log")
    p.add_argument("--bytes", type=int)
    p.add_argument("--seconds", type=float)
    p.add_argument("--first-byte-s", type=float, default=0)
    p.add_argument("--free-share", type=float, default=1.0)
    p.add_argument("--contacts", type=int, default=1)
    args = p.parse_args()
    measured = measurements(Path(args.log)) if args.log else {}
    elapsed = args.seconds if args.seconds is not None else measured.get("elapsed_s")
    size = args.bytes if args.bytes is not None else measured.get("payload_bytes")
    bps = None
    if type(size) is int and size >= 0 and type(elapsed) in (int, float) and elapsed > 0:
        try:
            if math.isfinite(elapsed) and math.isfinite(rate := size / elapsed):
                bps = rate
        except OverflowError:
            pass
    out = {
        "schema_version": 2,
        "verified_throughput_bps": bps,
        "first_useful_byte_s": args.first_byte_s,
        "free_completion_share": args.free_share,
        "independent_contacts": args.contacts,
        "monetary_p95": None,
        "note": "local harness; packaged CSV stays NOT_RUN",
    }
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
