"""Exercise the real SwapNet CMake header target without building a node."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest

PACKAGE = Path(__file__).resolve().parents[1]
REPOSITORY = PACKAGE.parents[1]
BUILD_SCRIPT = """
cmake_minimum_required(VERSION 3.22)
project(SwapNetFrozenSourceTest LANGUAGES CXX)
set(BUILD_TESTS OFF)
add_library(bitcoin_node STATIC src/swapnet/node.cpp)
include(cmake/SwapNet.cmake)
add_custom_target(frozen_source_check DEPENDS "${SWAPNET_FROZEN}")
"""
STUBS = ("src/swapnet/embed.cpp", "src/swapnet/runtime.cpp", "src/swapnet/transport.cpp",
         "src/swapnet/node.cpp", "src/rpc/swapnet.cpp")


class FrozenSourceBuildTest(unittest.TestCase):
    def command(self, *args):
        result = subprocess.run(args, capture_output=True, text=True, timeout=40)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def check_generator(self, cmake, generator, build_tool):
        def after_make_timestamp_tick():
            # Older Make versions use whole-second dependency timestamps.
            if generator == "Unix Makefiles":
                time.sleep(1.1)

        with TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            build = Path(temp) / "build"
            (source / "cmake").mkdir(parents=True)
            shutil.copyfile(REPOSITORY / "cmake/SwapNet.cmake", source / "cmake/SwapNet.cmake")
            shutil.copytree(PACKAGE / "swapnet", source / "contrib/swapnet/swapnet",
                            ignore=shutil.ignore_patterns("__pycache__"))
            shutil.copyfile(PACKAGE / "generate_embedded.py", source / "contrib/swapnet/generate_embedded.py")
            (source / "CMakeLists.txt").write_text(BUILD_SCRIPT, encoding="utf-8")
            for name in STUBS:
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()

            self.command(cmake, "-S", str(source), "-B", str(build), "-G", generator,
                         f"-DPython3_EXECUTABLE={sys.executable}", f"-DCMAKE_MAKE_PROGRAM={build_tool}")
            header = build / "swapnet-generated/swapnet/frozen_sources.h"
            fixture = source / "contrib/swapnet/swapnet/fixture_removable.py"
            target = (cmake, "--build", str(build), "--target", "frozen_source_check")

            self.command(*target)
            original = header.read_bytes()
            baseline_stamp = header.stat().st_mtime_ns
            self.command(*target)
            self.assertEqual(header.stat().st_mtime_ns, baseline_stamp)
            print(f"{generator}: initial header and no-op passed")

            after_make_timestamp_tick()
            fixture.write_text("MARKER = 'first_added_member'\n", encoding="utf-8")
            self.command(*target)
            self.assertTrue(b"first_added_member" in header.read_bytes(), "added module was not embedded")
            after_make_timestamp_tick()
            fixture.write_text("MARKER = 'ordinary_content_edit'\n", encoding="utf-8")
            self.command(*target)
            self.assertTrue(b"ordinary_content_edit" in header.read_bytes(), "edited module was not embedded")
            print(f"{generator}: addition and content edit passed")

            after_make_timestamp_tick()
            fixture.unlink()
            rebuild = self.command(*target)
            gone = b"swapnet.fixture_removable" not in header.read_bytes()
            print(f"{generator}: after source removal, generated module absent={gone}")
            self.assertTrue(gone, rebuild)
            self.assertTrue(header.read_bytes() == original, "incremental header differs from the clean header")
            updated_stamp = header.stat().st_mtime_ns
            self.command(*target)
            self.assertEqual(header.stat().st_mtime_ns, updated_stamp)
            print(f"{generator}: removal matches the original clean header and a subsequent no-op")

    def test_incremental_source_membership(self):
        cmake = shutil.which("cmake")
        if not cmake:
            self.skipTest("CMake is required")
        generators = (("Ninja", shutil.which("ninja")),
                      ("Unix Makefiles", shutil.which("make") if os.name != "nt" else None))
        if not any(tool for _, tool in generators):
            self.skipTest("Ninja or Unix Makefiles is required")
        for generator, tool in generators:
            if tool:
                with self.subTest(generator=generator):
                    self.check_generator(cmake, generator, tool)


if __name__ == "__main__":
    unittest.main()
