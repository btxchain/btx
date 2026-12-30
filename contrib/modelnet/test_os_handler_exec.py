#!/usr/bin/env python3
"""Check the command emitted by the ModelNet desktop-handler installer."""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name("install-os-handler.sh")
URI = "btx://modelnet-test"
GIO = shutil.which("gio") if os.environ.get("BTX_TEST_GIO") == "1" else None


class ModelNetHandlerExecTest(unittest.TestCase):
    def check_path(self, folder):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            program = root / (folder or "btx-install") / "btx-open"
            program.parent.mkdir()
            program.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, pathlib, sys\n"
                "output = pathlib.Path(os.environ['BTX_TEST_OUTPUT'])\n"
                "temporary = output.with_suffix('.tmp')\n"
                'temporary.write_text(json.dumps(sys.argv[1:]))\n'
                'temporary.replace(output)\n',
                encoding="utf-8",
            )
            program.chmod(0o755)
            shims = root / "shims"
            shims.mkdir()
            mime = shims / "xdg-mime"
            mime.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            mime.chmod(0o755)
            log = root / "argv.json"
            env = dict(os.environ, HOME=str(root), XDG_DATA_HOME=str(root / "data"),
                       XDG_CONFIG_HOME=str(root / "config"), XDG_CACHE_HOME=str(root / "cache"),
                       PATH=f"{shims}:{program.parent}:/usr/bin:/bin", BTX_TEST_OUTPUT=str(log), INSTALL_SYSTEM="0", BTX_OPEN="")
            options = [f"--btx-open={program}"] if folder else []
            subprocess.run(["/bin/bash", str(SCRIPT), *options], env=env,
                           check=True, capture_output=True, timeout=5)
            desktop = root / "data/applications/btx-open.desktop"
            command = next(line[5:] for line in desktop.read_text(encoding="utf-8").splitlines()
                           if line.startswith("Exec="))
            if os.environ.get("BTX_TEST_GIO") == "1":
                self.assertIsNotNone(GIO, "native gio required for this run")
                launched = subprocess.run([GIO, "launch", str(desktop), URI], env=env,
                                          capture_output=True, text=True, timeout=5)
                self.assertEqual(launched.returncode, 0, launched.stderr)
                for _ in range(50):
                    if log.exists():
                        break
                    time.sleep(0.02)
                self.assertTrue(log.is_file(), "desktop launcher did not reach the preview executable")
                self.assertEqual(json.loads(log.read_text(encoding="utf-8")), [URI])

            self.assertTrue(command.endswith(" %u"), command)
            executable = command[:-3]
            self.assertNotIn("%", executable.replace("%%", ""), executable)
            # A Desktop Entry string unescapes pairs of backslashes before Exec quoting is parsed.
            expected = [str(program.resolve()).replace("%", "%%")] if folder else ["btx-open"]
            if folder and "%" in folder:
                expected.insert(0, "/usr/bin/env")
            self.assertEqual(shlex.split(executable.replace("\\\\", "\\")), expected)

    def test_default_exec(self):
        self.check_path(None)

    def test_backslash_in_path(self):
        self.check_path("BTX\\Desktop")

    def test_normal_explicit_path(self):
        self.check_path("btx-install")

    def test_space_in_path(self):
        self.check_path("BTX Desktop")

    def test_apostrophe_in_path(self):
        self.check_path("O'Connor")

    def test_literal_percent_in_path(self):
        self.check_path("BTX%ready")


if __name__ == "__main__":
    unittest.main()
