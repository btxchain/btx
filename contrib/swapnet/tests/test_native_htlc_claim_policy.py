"""Compile the production wallet policy with no node/chain dependencies."""
from pathlib import Path
import shutil
import subprocess

import pytest


def test_native_htlc_claim_window(tmp_path):
    compiler = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
    if compiler is None:
        pytest.skip("A C++17 compiler is required for the isolated native policy test")
    root = Path(__file__).resolve().parents[3]
    output = tmp_path / "htlc_claim_policy"
    subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2",
                    "-I", str(root / "src"), str(Path(__file__).with_name("htlc_claim_policy.cpp")),
                    "-o", str(output)], check=True, capture_output=True, text=True)
    result = subprocess.run([str(output)], check=True, capture_output=True, text=True)
    assert result.stdout == "25 HTLC claim window cases passed\n"
