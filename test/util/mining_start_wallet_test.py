#!/usr/bin/env python3
"""Exercise mining wallet address-file setup with an inert foreground supervisor."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "contrib/mining/start-live-mining.sh"


class MiningStartWalletTest(unittest.TestCase):
    def test_wallet_address_file_is_passed_to_supervisor(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            launcher = work / SCRIPT.name
            shutil.copyfile(SCRIPT, launcher)
            cli = work / "wallet-cli"
            cli.write_text(
                "#!/bin/sh\n"
                'case "$2" in\n'
                '  getwalletinfo) printf "{}\\n";;\n'
                '  getnewaddress) printf "%s\\n" "$1";;\n'
                '  *) exit 65;;\n'
                "esac\n"
            )
            loop = work / "live-mining-loop.sh"
            loop.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$BTX_TEST_HANDOFF"\n')
            # Only command availability is checked by the launcher. The inert loop never invokes jq.
            jq = work / "jq"
            jq.write_text("#!/bin/sh\nexit 99\n")
            for path in (cli, loop, jq):
                path.chmod(0o700)
            results = work / "results"
            for wallet in ("flat miner", "team A/miner", "team B/miner", "explicit/miner"):
                with self.subTest(wallet=wallet):
                    handoff = work / "handoff.txt"
                    handoff.unlink(missing_ok=True)
                    default = results / f"{wallet}-mining-address.txt"
                    explicit_file = results / "operator-chosen.txt"
                    command = ["bash", str(launcher), "--foreground", f"--wallet={wallet}",
                               f"--results-dir={results}", f"--cli={cli}"]
                    if wallet == "explicit/miner":
                        command.append(f"--address-file={explicit_file}")
                        destination = explicit_file
                    else:
                        destination = default
                    env = {"PATH": str(work) + os.pathsep + os.defpath, "HOME": str(work),
                           "BTX_TEST_HANDOFF": str(handoff)}
                    run = subprocess.run(command, env=env, cwd=work, text=True, capture_output=True, timeout=10)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    address = destination.read_text().strip()
                    self.assertEqual(address, f"-rpcwallet={wallet}")
                    args = handoff.read_text().splitlines()
                    self.assertIn(f"--wallet={wallet}", args)
                    self.assertIn(f"--address-file={destination}", args)
                    self.assertIn(f"--address={address}", args)


if __name__ == "__main__":
    unittest.main()
