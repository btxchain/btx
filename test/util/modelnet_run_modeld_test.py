#!/usr/bin/env python3
"""Exercise the real ModelNet launcher with disposable recording executables."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

LAUNCHER = Path(__file__).resolve().parents[2] / "contrib/modelnet/run-modeld.sh"
RECORD_HELPER = """#!/bin/bash
printf '%s\\n' "$BTX_OPENSSL" "$LD_LIBRARY_PATH" "$PATH" "$@"
exit "${HELPER_EXIT_STATUS:-0}"
"""


class RunModeldTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.env = {"PATH": os.defpath}
        self.args = ["--launch-test", "data with spaces", "", "--literal=*"]

    def executable(self, relative, source=RECORD_HELPER):
        executable = self.root / relative
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_text(source, encoding="utf-8")
        executable.chmod(0o755)
        return executable

    def launch(self, relative):
        launcher = self.root / relative
        launcher.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(LAUNCHER, launcher)
        launcher.chmod(0o755)
        return subprocess.run(
            ["./" + relative, *self.args],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=5,
        )

    def assert_handoff(self, result, openssl, libs, path, exit_status=0):
        diagnostic = result.stderr.replace(str(self.root), "<scratch>")
        self.assertEqual(result.returncode, exit_status, diagnostic)
        self.assertEqual(diagnostic, "")
        self.assertEqual(result.stdout.splitlines(), [str(openssl), str(libs), path, *self.args])

    def test_source_build_with_private_openssl_prefix(self):
        helper = self.executable("build/bin/btx-modeld")
        openssl = self.executable("private prefix/bin/openssl", "#!/bin/bash\nexit 0\n")
        prefix = openssl.parent.parent
        self.env.update(BTX_MODELD_BIN=str(helper), BTX_OPENSSL_PREFIX=str(prefix))
        for libname in ("lib", "lib64"):
            with self.subTest(library_directory=libname):
                libdir = prefix / libname
                libdir.mkdir()
                try:
                    result = self.launch("contrib/modelnet/run-modeld.sh")
                    self.assert_handoff(result, openssl, libdir, os.defpath)
                finally:
                    libdir.rmdir()

    def test_source_build_preserves_overrides_arguments_and_status(self):
        self.executable("-build tree/bin/btx-modeld")
        prefix = self.root / "local prefix"
        libs = prefix / "lib64"
        libs.mkdir(parents=True)
        override = self.executable("other/bin/openssl", "#!/bin/bash\nexit 0\n")
        inherited = self.root / "existing-libraries"
        self.env.update(
            BTX_MODELD_BIN="-build tree/bin/btx-modeld",
            BTX_OPENSSL_PREFIX="local prefix",
            BTX_OPENSSL=str(override),
            LD_LIBRARY_PATH=str(inherited),
            HELPER_EXIT_STATUS="23",
        )
        result = self.launch("contrib/modelnet/run-modeld.sh")
        self.assert_handoff(result, override, f"{libs}:{inherited}", os.defpath, exit_status=23)

    def test_bundle_uses_sibling_and_respects_openssl_override(self):
        self.executable("bundle/bin/btx-modeld")
        openssl = self.executable("bundle/bin/openssl35", "#!/bin/bash\nexit 0\n")
        libs = self.root / "bundle/lib"
        libs.mkdir()
        self.assert_handoff(
            self.launch("bundle/bin/run-modeld.sh"),
            openssl,
            libs,
            f"{openssl.parent}:{os.defpath}",
        )
        self.env["BTX_OPENSSL"] = "custom-openssl"
        self.assert_handoff(
            self.launch("bundle/bin/run-modeld.sh"),
            "custom-openssl",
            libs,
            f"{openssl.parent}:{os.defpath}",
        )

    def test_explicit_binary_does_not_resolve_a_bare_name_via_path(self):
        self.executable("bundle/bin/btx-modeld")
        fallback = self.executable("other/bin/btx-modeld")
        self.env["BTX_MODELD_BIN"] = fallback.name
        self.env["PATH"] = f"{fallback.parent}:{os.defpath}"
        result = self.launch("bundle/bin/run-modeld.sh")
        self.assertEqual(result.returncode, 126)
        self.assertEqual(result.stdout, "")
        self.assertIn("BTX_MODELD_BIN must be a path to an executable file", result.stderr)


if __name__ == "__main__":
    unittest.main()
