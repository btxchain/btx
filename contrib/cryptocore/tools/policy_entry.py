#!/usr/bin/env python3
"""Fixed policy entrypoint for an authenticated release and isolated interpreter.

Install this file at <release>/app/policy_entry.py and the reviewed package at
<release>/app/btx_cryptocore. The launcher verifies the entire payload first.
"""
from pathlib import Path
import sys

if not sys.flags.isolated:
    raise SystemExit("policy entrypoint requires an isolated interpreter")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from btx_cryptocore.cli import main

raise SystemExit(main())
