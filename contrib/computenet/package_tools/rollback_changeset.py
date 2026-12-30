#!/usr/bin/env python3
"""Check or reverse the exact committed integration tree; runtime journals remain.

The applied source must first be reviewed and committed. A user-authored commit
is supported when its entire tree matches the manifest's integration_tree. A
dirty checkout, a staged uncommitted application, or later source changes are
refused. Reversal stages the original base tree without resetting branch history.
"""
import sys
sys.dont_write_bytecode = True
from apply_changeset import main

if __name__ == "__main__":
    main(reverse=True)
