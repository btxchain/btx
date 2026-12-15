"""Cross-language check against production P2MR C++, without a running node."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from swapnet.consumer import btx_htlc


def test_consumer_contract_matches_native_p2mr_builder(tmp_path):
    compiler = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
    if compiler is None:
        pytest.skip("C++20 compiler required for the isolated production P2MR vector")
    root = Path(__file__).resolve().parents[3]
    src = root / "src"
    # The exercised functions use portable SHA256. This isolated configuration
    # deliberately disables architecture acceleration; no consensus function,
    # PQ key-size function, script builder, or hash implementation is stubbed.
    (tmp_path / "bitcoin-build-config.h").write_text("// Isolated portable SHA256 configuration.\n")
    output = tmp_path / "consumer_contract_vector"
    files = [Path(__file__).with_name("consumer_contract_vector.cpp"), src / "script/pqm.cpp",
             src / "pqkey.cpp", src / "hash.cpp", src / "crypto/sha256.cpp", src / "support/cleanse.cpp"]
    # Apple ld rejects --gc-sections. -dead_strip is the same section-gc on Darwin.
    linker = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    command = [compiler, "-std=c++20", "-O2", "-ffunction-sections", "-fdata-sections",
               "-DDISABLE_OPTIMIZED_SHA256", linker, "-I", str(tmp_path),
               "-I", str(src), "-I", str(src / "libbitcoinpqc/include"),
               *map(str, files), "-o", str(output)]
    subprocess.run(command, check=True, capture_output=True, text=True)
    result = subprocess.run([str(output)], check=True, capture_output=True, text=True)
    assert json.loads(result.stdout) == btx_htlc("aa" * 32, "11" * 1312, "22" * 1312, 250)
