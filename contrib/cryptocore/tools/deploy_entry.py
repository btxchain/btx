#!/usr/bin/env python3
"""Fixed entrypoint in an independently qualified administrator bootstrap tree."""
from pathlib import Path
import sys

if not sys.flags.isolated:
    raise SystemExit("deployment entrypoint requires an isolated interpreter")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from btx_cryptocore.deployment_cli import main

raise SystemExit(main())
