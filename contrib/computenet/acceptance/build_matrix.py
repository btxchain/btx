#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Render reviewed evidence against all 146 original IDs; never infer PASS."""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path)
    parser.add_argument("--assessment", type=Path, default=Path(__file__).with_name("ASSESSMENT.tsv"))
    parser.add_argument("--out", type=Path, default=Path(__file__).parent)
    args = parser.parse_args()
    with args.template.open(newline="", encoding="utf-8") as handle:
        original = list(csv.DictReader(handle))
    with args.assessment.open(newline="", encoding="utf-8") as handle:
        assessed_rows = list(csv.DictReader(handle, delimiter="\t"))
    assessed = {row["id"]: row for row in assessed_rows}
    if len(assessed) != len(assessed_rows) or set(assessed) != {row["id"] for row in original} or len(original) != 146:
        raise SystemExit("Assessment must contain exactly the 146 unique original IDs")
    for row in original:
        value = assessed[row["id"]]
        if value["status"] not in {"PASS", "FAIL", "BLOCKED", "NOT_RUN"} or not value["notes"] or not value["evidence_path"]:
            raise SystemExit(f"Incomplete reviewed assessment: {row['id']}")
        row.update(execution_status=value["status"], evidence_path=value["evidence_path"],
                   owner="BTX ComputeNet release coordinator", notes=value["notes"])
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "ACCEPTANCE_MATRIX.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(original[0]), lineterminator="\n"); writer.writeheader(); writer.writerows(original)
    counts = collections.Counter(row["execution_status"] for row in original)
    summary = {"original_requirements": len(original), "status_counts": {key: counts[key] for key in ("PASS", "FAIL", "BLOCKED", "NOT_RUN")},
               "template_sha256": hashlib.sha256(args.template.read_bytes()).hexdigest(),
               "assessment_sha256": hashlib.sha256(args.assessment.read_bytes()).hexdigest(),
               "production_qualified": False, "crypto_mode_of_local_tests": "PUBLIC_TEST",
               "two_physical_hosts_qualified": False, "gpu_qualified": False,
               "native_payment_qualified": False, "macos_windows_execution_qualified": False,
               "evidence_paths": "src/test/doc/contrib paths relative to BTX source root; evidence/provenance and other package artifact paths relative to package root",
               "assessment_policy": "Human-reviewed evidence; source/docs do not prove execution. Package gates use executed clean candidate proof; delivered external verification must bind the final refreshed archive and identical tested native source."}
    (args.out / "ACCEPTANCE_SUMMARY.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
