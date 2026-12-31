#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Create a canonical BTX binary archive for one release platform.

The generated archive contains the release binaries plus the fast-start and
mining helper scripts needed for a download-and-go operator flow.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
import zipfile
import importlib.util


ROOT = Path(__file__).resolve().parents[2]
SUPPORT_FILES_MANIFEST = Path(__file__).with_name("support_files.txt")


def load_support_files(manifest_path: Path = SUPPORT_FILES_MANIFEST) -> list[str]:
    support_files: list[str] = []
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        support_files.append(line)
    return support_files


PLATFORM_CONFIGS = {
    "linux-x86_64": {
        "triple": "x86_64-linux-gnu",
        "archive_format": "tar.gz",
        "exe_suffix": "",
    },
    "linux-x86_64-cuda12": {
        "triple": "x86_64-linux-gnu-cuda12",
        "archive_format": "tar.gz",
        "exe_suffix": "",
    },
    "linux-x86_64-cuda13": {
        "triple": "x86_64-linux-gnu-cuda13",
        "archive_format": "tar.gz",
        "exe_suffix": "",
    },
    "linux-arm64": {
        "triple": "aarch64-linux-gnu",
        "archive_format": "tar.gz",
        "exe_suffix": "",
    },
    "windows-x86_64": {
        "triple": "x86_64-w64-mingw32",
        "archive_format": "zip",
        "exe_suffix": ".exe",
    },
    "macos-x86_64": {
        "triple": "x86_64-apple-darwin",
        "archive_format": "tar.gz",
        "exe_suffix": "",
    },
    "macos-arm64": {
        "triple": "arm64-apple-darwin",
        "archive_format": "tar.gz",
        "exe_suffix": "",
    },
}
# Operator-facing aliases for the three 0.34.5 ship targets. Same bytes as the
# canonical ids; extra keys so a cut that says linux-x86_64-cpu /
# linux-x86_64-cuda / macos-arm64-metal cannot bypass the gate by using a
# name the packager does not recognize. Bare cuda is the published 0.34 name
# (no 12/13 suffix); it packs the same tree as cuda12.
PLATFORM_CONFIGS["linux-x86_64-cpu"] = dict(PLATFORM_CONFIGS["linux-x86_64"])
PLATFORM_CONFIGS["linux-x86_64-cuda"] = dict(PLATFORM_CONFIGS["linux-x86_64-cuda12"])
PLATFORM_CONFIGS["macos-arm64-metal"] = dict(PLATFORM_CONFIGS["macos-arm64"])
SUPPORT_FILES = load_support_files()
# GUI is optional unless --require-gui. Model helpers are a separate list:
# present in the build means the archive must contain them; absent means a
# logged skip (modelnet configured off), never a silent omission, and a
# failure under --require-model-helpers (0.35.0rc1 shipped none, #235).
OPTIONAL_SIBLING_BINARIES = (
    "btx-qt",
    "btx-atlas",
    "btx-security",
    "btx-guardd",
    "btx-tx",
    "btx-wallet",
    "btx-native-qualify",
)
MODEL_HELPER_BINARIES = (
    "btx-modeld",
    "btx-hcpd",
    "btx-hosted",
    "btx-open",
    "btx-capability",
    "btx-capabilityd",
    "btx-modelcheck",
    "btx-matmul-backend-info",
)

LINUX_WRAPPER = r"""#!/bin/sh
set -eu
SELF_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
REAL="$SELF_DIR/../libexec/@BINARY@.real"
if [ ! -x "$REAL" ]; then
  echo "BTX packaged binary is missing: $REAL" >&2
  exit 127
fi

LIB_DIR="$SELF_DIR/../lib"
if [ -e "$LIB_DIR/libssl.so.3" ]; then
  LD_LIBRARY_PATH="$LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  export LD_LIBRARY_PATH
fi

@SWAPNET_ENV@# Unprivileged newer-userspace prefix (dpkg-deb -x libc6 libstdc++6 libgcc-s1).
# When set, skip the host glibc check: the prefix loader is what will run.
if [ -n "${BTX_GLIBC_PREFIX:-}" ]; then
  BTX_GLIBC_LOADER="${BTX_GLIBC_PREFIX}/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
  BTX_GLIBC_LIBDIR="${BTX_GLIBC_PREFIX}/usr/lib/x86_64-linux-gnu"
  if [ ! -x "$BTX_GLIBC_LOADER" ]; then
    echo "BTX_GLIBC_PREFIX is set but the loader is missing: $BTX_GLIBC_LOADER" >&2
    echo "Expected a dpkg-deb -x of libc6 (and libstdc++6, libgcc-s1) into $BTX_GLIBC_PREFIX" >&2
    exit 127
  fi
  BTX_LIBS="$BTX_GLIBC_LIBDIR"
  if [ -e "$LIB_DIR/libssl.so.3" ]; then
    BTX_LIBS="$LIB_DIR:$BTX_LIBS"
  fi
  exec "$BTX_GLIBC_LOADER" --library-path "$BTX_LIBS" "$REAL" "$@"
fi

btx_max_ver_sym() {
  _file=$1
  _pfx=$2
  _pat="${_pfx}_[0-9]+(\.[0-9]+)+"
  _out=""
  if command -v objdump >/dev/null 2>&1; then
    _out=$(objdump -T "$_file" 2>/dev/null | grep -oE "$_pat" || true)
  fi
  if [ -z "$_out" ] && command -v readelf >/dev/null 2>&1; then
    _out=$(readelf -V "$_file" 2>/dev/null | grep -oE "$_pat" || true)
  fi
  if [ -z "$_out" ]; then
    _out=$(grep -aoE "$_pat" "$_file" 2>/dev/null || true)
  fi
  printf '%s\n' "$_out" | sort -Vu | tail -1
}

btx_ver_lt() {
  [ "$1" = "$2" ] && return 1
  printf '%s\n%s\n' "$1" "$2" | sort -C -V
}

if command -v ldd >/dev/null 2>&1; then
  missing="$(ldd "$REAL" 2>/dev/null | awk '/=> not found/ {print $1}' | tr '\n' ' ')"
  if [ -n "$missing" ]; then
    echo "BTX @BINARY@ is missing runtime libraries: $missing" >&2
    echo "Ubuntu/Debian hint: sudo apt-get install libevent-2.1-7t64 libevent-core-2.1-7t64 libevent-extra-2.1-7t64 libevent-pthreads-2.1-7t64@EXTRA_HINT@" >&2
    echo "  Ubuntu 24.04 / Debian 13 use the t64 spellings above; Ubuntu 22.04 / Debian 12 use libevent-2.1-7 libevent-core-2.1-7 libevent-extra-2.1-7 libevent-pthreads-2.1-7." >&2
    echo "General hint: install the equivalent libevent, sqlite3, and zeromq runtime packages for your distribution." >&2
    echo "A missing soname is not the GLIBC_2.38 / GLIBCXX_3.4.32 case: there the .so is present and only the version node is absent." >&2
    echo "The packaged binary is located at: $REAL" >&2
    exit 127
  fi

  need_glibc=$(btx_max_ver_sym "$REAL" GLIBC)
  host_glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')
  if [ -z "$host_glibc" ]; then
    host_glibc=$(ldd --version 2>/dev/null | awk 'NR==1 {
      for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+\.[0-9]+/) { print $i; exit }
    }')
  fi
  if [ -n "$need_glibc" ] && [ -n "$host_glibc" ]; then
    need_glibc_v=${need_glibc#GLIBC_}
    if btx_ver_lt "$host_glibc" "$need_glibc_v"; then
      echo "BTX @BINARY@ requires $need_glibc (this host provides GLIBC_${host_glibc})." >&2
      echo "Debian 12 (glibc 2.36) and Ubuntu 22.04 (2.35) cannot load a binary that needs GLIBC_2.38." >&2
      echo "Ubuntu 24.04 is glibc 2.39 and Debian 13 is glibc 2.41. Neither can load a binary that needs GLIBC_2.43." >&2
      echo "btx-qt and the bundled Qt and GnuTLS in the Linux archive built on a newer host need GLIBC_2.43. A private prefix of Debian 13 libc6 is glibc 2.41, so it does not satisfy that." >&2
      echo "ldd reported no missing .so files because libc is present; the version nodes are not." >&2
      echo "Build that binary on a host whose glibc is no newer than the machines that will run it. See doc/btx-download-and-go.md." >&2
      echo "The packaged binary is located at: $REAL" >&2
      exit 127
    fi
  fi

  need_cxx=$(btx_max_ver_sym "$REAL" GLIBCXX)
  stdcpp=$(ldd "$REAL" 2>/dev/null | awk '/libstdc\+\+\.so/ {print $3; exit}')
  have_cxx=""
  if [ -n "$stdcpp" ] && [ -e "$stdcpp" ]; then
    have_cxx=$(btx_max_ver_sym "$stdcpp" GLIBCXX)
  fi
  if [ -n "$need_cxx" ] && [ -n "$have_cxx" ]; then
    need_cxx_v=${need_cxx#GLIBCXX_}
    have_cxx_v=${have_cxx#GLIBCXX_}
    if btx_ver_lt "$have_cxx_v" "$need_cxx_v"; then
      echo "BTX @BINARY@ requires $need_cxx (this host libstdc++ provides $have_cxx)." >&2
      echo "GLIBCXX_3.4.32 is libstdc++ from GCC 13; Debian 12 / Ubuntu 22.04 default libstdc++ cannot load this archive." >&2
      echo "ldd reported no missing .so files because libstdc++.so.6 is present; the version nodes are not." >&2
      echo "Build from source on this host, or unpack Debian 13 libc6/libstdc++6/libgcc-s1 into a private prefix and set BTX_GLIBC_PREFIX. See doc/btx-download-and-go.md." >&2
      echo "The packaged binary is located at: $REAL" >&2
      exit 127
    fi
  fi

  need_ssl=$(btx_max_ver_sym "$REAL" OPENSSL)
  ssl_so=$(ldd "$REAL" 2>/dev/null | awk '/libssl\.so/ {print $3; exit}')
  have_ssl=""
  if [ -n "$ssl_so" ] && [ -e "$ssl_so" ]; then
    have_ssl=$(btx_max_ver_sym "$ssl_so" OPENSSL)
  fi
  if [ -n "$need_ssl" ] && [ -n "$have_ssl" ]; then
    need_ssl_v=${need_ssl#OPENSSL_}
    have_ssl_v=${have_ssl#OPENSSL_}
    if btx_ver_lt "$have_ssl_v" "$need_ssl_v"; then
      echo "BTX @BINARY@ requires $need_ssl (this host libssl provides $have_ssl)." >&2
      echo "The model plane needs OpenSSL 3.5+ (ML-KEM-768). Ubuntu 24.04 ships OpenSSL 3.0; Debian 13 / Ubuntu 25.10 work." >&2
      echo "This archive may include lib/libssl.so.3 next to libexec; if that file is missing, build from source against OpenSSL 3.5." >&2
      echo "The packaged binary is located at: $REAL" >&2
      exit 127
    fi
  fi
fi
PLUGIN_DIR="$SELF_DIR/../lib/qt6/plugins"
if [ -d "$PLUGIN_DIR" ]; then
  QT_PLUGIN_PATH="$PLUGIN_DIR${QT_PLUGIN_PATH:+:$QT_PLUGIN_PATH}"
  export QT_PLUGIN_PATH
fi
exec "$REAL" "$@"
"""


# btxd and btx-qt run the SwapNet worker. Its cryptography loads OpenSSL's legacy
# provider by default and refuses to import when that fails. The libcrypto.so.3
# in lib/ looks for providers under the build host's OpenSSL prefix, and the worker
# uses no legacy algorithm (SHA-256, scrypt, AES-GCM, EC). This is cryptography's
# own switch; no OpenSSL search path changes (modelnet clears OPENSSL_MODULES).
# It sits before the BTX_GLIBC_PREFIX exec so the private-loader path gets it too.
LINUX_SWAPNET_ENV = r"""if [ -z "${CRYPTOGRAPHY_OPENSSL_NO_LEGACY+x}" ]; then
  for BTX_PY_LANDMARK in "$LIB_DIR"/python3.*/os.py; do
    if [ -e "$BTX_PY_LANDMARK" ]; then
      CRYPTOGRAPHY_OPENSSL_NO_LEGACY=1
      export CRYPTOGRAPHY_OPENSSL_NO_LEGACY
    fi
    break
  done
fi

"""
SWAPNET_BINARIES = ("btxd", "btx-qt")


def openssl_runtime_libs(btxd_path: Path) -> list[Path]:
    """Copy the OpenSSL 3.x sonames btxd actually links, if ldd can see them."""
    try:
        out = subprocess.check_output(["ldd", str(btxd_path)], text=True, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        return []
    found: list[Path] = []
    seen: set[str] = set()
    for line in out.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        name = parts[0]
        if name not in ("libssl.so.3", "libcrypto.so.3"):
            continue
        if "=>" not in line:
            continue
        path_token = line.split("=>", 1)[1].strip().split()[0]
        path = Path(path_token)
        if not path.is_file() or path.name in seen:
            continue
        seen.add(path.name)
        found.append(path)
    return found


def source_date_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None or not raw.strip():
        return 0
    return int(raw.strip())


def wrapper_payload(binary_name: str, platform_id: str) -> str | None:
    if platform_id.startswith("linux-"):
        extra_hint = ""
        if binary_name == "btxd":
            extra_hint = " libsqlite3-0 libzmq5 libgomp1"
        elif binary_name in ("btx-modeld", "btx-hcpd", "btx-capabilityd"):
            extra_hint = " libgomp1"
        elif binary_name == "btx-atlas":
            extra_hint = " libwebkit2gtk-4.1-0 libgtk-3-0"
        # ldd's "=> not found" only catches missing sonames. Debian 12 / Ubuntu
        # 22.04 have libc.so.6 and libstdc++.so.6, so that check passes, then
        # the loader dies on GLIBC_2.38 / GLIBCXX_3.4.32. Prefer objdump -T
        # (then readelf -V, then a grep of the ELF) against getconf /
        # libstdc++ version nodes. BTX_GLIBC_PREFIX skips the host check and
        # execs through a private loader (unprivileged dpkg-deb -x prefix).
        payload = (LINUX_WRAPPER.replace("@BINARY@", binary_name).replace("@EXTRA_HINT@", extra_hint)
                   .replace("@SWAPNET_ENV@", LINUX_SWAPNET_ENV if binary_name in SWAPNET_BINARIES else ""))
        if binary_name == "btx-qt":
            # Keep Qt's build-time libraries out of Atlas and the node's path.
            payload = payload.replace(
                'if [ -e "$LIB_DIR/libssl.so.3" ]; then\n'
                '  LD_LIBRARY_PATH="$LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
                '  export LD_LIBRARY_PATH\nfi',
                'LD_LIBRARY_PATH="$SELF_DIR/../lib/qt-private:$LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
                'export LD_LIBRARY_PATH',
            ).replace('PLUGIN_DIR="$SELF_DIR/../lib/qt6/plugins"',
                      'PLUGIN_DIR="$SELF_DIR/../lib/qt-private/qt6/plugins"')
        return payload
    if platform_id.startswith("macos-"):
        return f"""#!/bin/sh
set -eu
SELF_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
REAL="$SELF_DIR/../libexec/{binary_name}.real"
if [ ! -x "$REAL" ]; then
  echo "BTX packaged binary is missing: $REAL" >&2
  exit 127
fi
if command -v otool >/dev/null 2>&1; then
  missing=""
  while IFS= read -r dep; do
    case "$dep" in
      ""|@*|/System/*|/usr/lib/*) continue ;;
    esac
    if [ ! -e "$dep" ]; then
      missing="$missing $dep"
    fi
  done <<EOF
$(otool -L "$REAL" | awk 'NR>1 {{print $1}}')
EOF
  if [ -n "$missing" ]; then
    echo "BTX {binary_name} is missing runtime libraries:$missing" >&2
    echo "Install the matching Homebrew runtime packages with: brew install libevent sqlite zeromq" >&2
    echo "Apple Silicon default prefixes: /opt/homebrew/opt/libevent/lib /opt/homebrew/opt/sqlite/lib /opt/homebrew/opt/zeromq/lib" >&2
    echo "Intel default prefixes: /usr/local/opt/libevent/lib /usr/local/opt/sqlite/lib /usr/local/opt/zeromq/lib" >&2
    echo "The packaged binary is located at: $REAL" >&2
    exit 127
  fi
fi
exec "$REAL" "$@"
"""
    return None


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, help="Directory where the archive will be written.")
    parser.add_argument("--version", required=True, help="Release version string, for example 29.2.")
    parser.add_argument(
        "--platform-id",
        required=True,
        choices=sorted(PLATFORM_CONFIGS.keys()),
        help="Canonical release platform id.",
    )
    parser.add_argument(
        "--require-gui",
        action="store_true",
        help="Refuse to pack an archive that does not contain btx-qt and its Qt runtime.",
    )
    parser.add_argument(
        "--require-model-helpers",
        action="store_true",
        help="Refuse to pack an archive that is missing any of: " + ", ".join(MODEL_HELPER_BINARIES) + ".",
    )
    parser.add_argument("--btxd", required=True, help="Path to the btxd binary for this platform.")
    parser.add_argument("--btx-cli", required=True, help="Path to the btx-cli binary for this platform.")
    parser.add_argument(
        "--btx-util",
        help="Path to the btx-util binary for this platform. Defaults to a sibling of btx-cli or btxd.",
    )
    parser.add_argument("--matmul-metallib", help="Optional precompiled MatMul Metal library for macOS archives.")
    parser.add_argument("--oracle-metallib", help="Optional precompiled oracle Metal library for macOS archives.")
    parser.add_argument(
        "--metal-lib-dir",
        help="Directory of precompiled *.metallib files copied to libexec/metal/ on macOS archives.",
    )
    parser.add_argument(
        "--source-root",
        default=str(ROOT),
        help="Repository root used to source helper scripts and docs (default: repo root).",
    )
    parser.add_argument("--windows-openmp-runtime", type=Path,
                        help="Explicit redistributable x64 LLVM OpenMP input directory with licence")
    parser.add_argument("--windows-python-runtime", type=Path,
                        help="Prepared matching x64 embeddable Python distribution with pinned dependencies")
    parser.add_argument(
        "--python",
        help="Interpreter matching the linked Python ABI (Linux shared library or macOS framework).",
    )
    parser.add_argument(
        "--archive-name",
        help="Optional output filename override. Defaults to btx-<version>-<target>.<ext>.",
    )
    return parser.parse_args(argv)


def ensure_input_file(path: Path, label: str) -> Path:
    if not path.is_file():
        raise FileNotFoundError(f"Missing {label}: {path}")
    return path


def _load_verify_module():
    script = Path(__file__).with_name("verify_release_btxd.py")
    spec = importlib.util.spec_from_file_location("verify_release_btxd", script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_shipped_btxd(btxd_path: Path) -> None:
    """Refuse to package a btxd that advertises ZMQ without linking it.

    The path must be the real ELF/Mach-O/PE (build-tree bin/btxd, or already
    libexec/btxd.real). A packaged #!/bin/sh wrapper is not a binary; ldd
    and otool on it pass vacuously. An unrecognized file is FAIL — a skipped
    gate is how issues 111 and 122 shipped twice.
    """
    module = _load_verify_module()
    if module.is_shell_wrapper(btxd_path):
        raise RuntimeError(
            f"{btxd_path}: pass the real ELF/Mach-O (build/bin/btxd or "
            "libexec/btxd.real), not the packaged bin/btxd wrapper"
        )
    kind = module.classify(btxd_path)
    if kind == "other":
        raise RuntimeError(
            f"{btxd_path}: not an ELF, Mach-O, or PE binary; refusing to package "
            "an unrecognized file (a skipped gate is how issues 111 and 122 shipped)"
        )
    module.verify_path_for_ship(btxd_path)


def verify_shipped_cli(btx_cli_path: Path) -> None:
    """Refuse Homebrew dylibs / untyped files in btx-cli (same bar as btxd)."""
    module = _load_verify_module()
    if module.is_shell_wrapper(btx_cli_path):
        raise RuntimeError(
            f"{btx_cli_path}: pass the real ELF/Mach-O, not the packaged bin/btx-cli wrapper"
        )
    kind = module.classify(btx_cli_path)
    if kind == "other":
        raise RuntimeError(
            f"{btx_cli_path}: not an ELF, Mach-O, or PE binary; refusing to package "
            "an unrecognized file"
        )
    module.verify_binary(btx_cli_path)


# Back-compat name used by older tests and comments.
verify_shipped_macos_cli = verify_shipped_cli


def verify_shipped_helper(path: Path) -> None:
    """Portability gate for helpers (modeld, modelcheck, backend-info).

    These binaries are not btxd: they must not load Homebrew dylibs, but they
    do not carry the ENABLE_ZMQ help text. verify_shipped_cli would demand
    ZMQ on any name that is not btx-cli.
    """
    module = _load_verify_module()
    if module.is_shell_wrapper(path):
        raise RuntimeError(
            f"{path}: pass the real ELF/Mach-O, not a packaged bin/ wrapper"
        )
    kind = module.classify(path)
    if kind == "other":
        raise RuntimeError(
            f"{path}: not an ELF, Mach-O, or PE binary; refusing to package "
            "an unrecognized helper"
        )
    if kind == "macho":
        module.verify_macos_portable(path)


def verify_staged_abi_floor(release_root: Path) -> None:
    """Refuse to pack any ELF that needs more than the documented floor.

    verify_shipped_btxd reads btxd alone and prints its version nodes. 0.34.16
    was packed after that note said GLIBC_2.38, while libexec/btx-qt.real,
    lib/qt-private/libQt6Gui.so.6 and lib/qt-private/libgnutls.so.30 need
    GLIBC_2.43, so the GUI cannot start on Ubuntu 24.04 or Debian 13. Read
    every ELF in the staged tree with the `--archive` readers: the GLIBC
    ceiling, and the GLIBCXX/CXXABI/GCC/OPENSSL floor for what a host
    library must provide. The floor stays in verify_release_btxd.py.
    """
    module = _load_verify_module()
    elves = [path for path in sorted(release_root.rglob("*"))
             if not path.is_symlink() and path.is_file() and module.classify(path) == "elf"]
    if not elves:
        return
    problems = module.linux_elf_problems(release_root, elves, dict(module.DEFAULT_ABI_FLOOR))
    try:
        module.verify_glibc_ceiling(release_root)
    except module.VerifyError as exc:
        problems.append(str(exc))
    if problems:
        raise RuntimeError(
            f"refusing to pack: {len(problems)} problem(s) in the staged archive\n  - "
            + "\n  - ".join(problems)
        )
    print(
        f"package_release_archive: read the version needs of {len(elves)} packaged ELF files; "
        "none is above the documented floor",
        file=sys.stderr,
    )


def resolve_optional_sibling_binaries(btxd_path: Path, exe_suffix: str) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    for name in OPTIONAL_SIBLING_BINARIES:
        candidate = btxd_path.parent / f"{name}{exe_suffix}"
        if candidate.is_file():
            found.append((candidate, f"{name}{exe_suffix}"))
    return found


def resolve_model_helper_binaries(
    btxd_path: Path, exe_suffix: str
) -> tuple[list[tuple[Path, str]], list[str]]:
    """Include model tools that the build actually produced.

    CMake writes btxd and btx-matmul-backend-info in src/, and the modelnet
    tools in src/modelnet/. A name in neither place is recorded as skipped.
    That is not a package failure: modelnet may be configured off. The skip
    is not added to included_paths.
    """
    found: list[tuple[Path, str]] = []
    skipped: list[str] = []
    search_dirs = (
        btxd_path.parent,
        btxd_path.parent / "modelnet",
    )
    for name in MODEL_HELPER_BINARIES:
        filename = f"{name}{exe_suffix}"
        match = next((directory / filename for directory in search_dirs if (directory / filename).is_file()), None)
        if match is None:
            skipped.append(name)
            print(
                f"package_release_archive: skip {name} "
                "(absent from the build directory; not shipped)",
                file=sys.stderr,
            )
            continue
        found.append((match, filename))
    return found, skipped


def resolve_btx_util_path(explicit_path: Path | None, btxd_path: Path, btx_cli_path: Path, exe_suffix: str) -> Path:
    if explicit_path is not None:
        return ensure_input_file(explicit_path, "btx-util binary")

    util_name = f"btx-util{exe_suffix}"
    candidates = [
        btx_cli_path.parent / util_name,
        btxd_path.parent / util_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "Missing btx-util binary; release archives must ship btx-util so PQ-signed auto-updates can verify. "
        "Pass --btx-util or place it next to btx-cli/btxd."
    )


def archive_filename(version: str, platform_id: str, override: str | None) -> str:
    if override:
        return override
    config = PLATFORM_CONFIGS[platform_id]
    suffix = ".zip" if config["archive_format"] == "zip" else ".tar.gz"
    return f"btx-{version}-{config['triple']}{suffix}"


def _load_qt_bundle():
    script = Path(__file__).with_name("bundle_qt_gui.py")
    spec = importlib.util.spec_from_file_location("bundle_qt_gui", script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_python_bundle():
    script = Path(__file__).with_name("bundle_python_runtime.py")
    spec = importlib.util.spec_from_file_location("bundle_python_runtime", script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bundle_linux_python_runtime(release_root: Path, source_root: Path, python: str | None) -> list[str]:
    """Ship the libpython, standard library and cryptography that libexec/btxd.real links.

    Without them btxd exits 127 on a host without libpython3.12, and -swapnet=1
    stops at Python start-up on a host whose Python differs. btxd.real is not
    edited: it reaches lib/ through its link-time RUNPATH
    (cmake/module/InstallBinaryComponent.cmake), and verify_staged_abi_floor
    refuses an executable that does not.
    """
    written = _load_python_bundle().bundle_linux_python(
        release_root / "libexec" / "btxd.real", release_root, source_root=source_root, python=python)
    if written:
        print(f"package_release_archive: bundled the Python runtime btxd links ({', '.join(written)})",
              file=sys.stderr)
    return written


# The C library, the C++ runtime and the dynamic loader stay on the host.
# Everything else btxd needs, including the libevent, sqlite, ZeroMQ and
# libgomp packages a clean image does not have, is copied into lib/.
_HOST_SYSTEM_SONAMES = frozenset({
    "linux-vdso.so.1",
    "ld-linux-x86-64.so.2",
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libresolv.so.2",
    "libutil.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
})


def _ldd_shared_objects(path: Path) -> list[tuple[str, Path]]:
    try:
        out = subprocess.check_output(["ldd", str(path)], text=True, stderr=subprocess.DEVNULL)
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []
    found: list[tuple[str, Path]] = []
    for line in out.splitlines():
        if "=>" not in line:
            continue
        soname, rest = line.split("=>", 1)
        soname = soname.strip()
        token = rest.strip().split()
        if not token or token[0] == "not":
            continue
        library = Path(token[0])
        if library.is_file():
            found.append((soname, library))
    return found


def _host_driver_soname(soname: str) -> bool:
    # libcuda is the driver. The CUDA toolkit libraries already sit next to btxd.
    return soname.startswith((
        "libcuda.so", "libnvidia",
        "libcublasLt.so", "libcublas.so", "libcudart.so",
        "libnvJitLink.so", "libnvrtc.so", "libculibos.so",
    ))


def bundle_linux_runtime_closure(release_root: Path) -> list[str]:
    """Copy the shared libraries a base image does not provide into lib/.

    A clean Ubuntu or Debian root can load libc and libstdc++, and then fails
    on libevent, libsqlite3, libzmq and libgomp. Installing those packages
    also installs what ZeroMQ itself needs. The archive carries that closure.
    The NVIDIA driver library is not one of them.
    """
    lib_dir = release_root / "lib"
    libexec_dir = release_root / "libexec"
    qt_private = lib_dir / "qt-private"
    lib_dir.mkdir(parents=True, exist_ok=True)
    pending: list[Path] = []
    if libexec_dir.is_dir():
        pending.extend(path for path in libexec_dir.iterdir() if path.is_file())
    pending.extend(path for path in lib_dir.glob("*.so*") if path.is_file())
    seen: set[Path] = set()
    written: list[str] = []
    bundle = _load_qt_bundle()
    while pending:
        current = pending.pop()
        for soname, source in _ldd_shared_objects(current):
            if soname in _HOST_SYSTEM_SONAMES or _host_driver_soname(soname):
                continue
            # Qt and libraries only the GUI needs already live in lib/qt-private.
            # Copying them into lib/ raises the glibc floor of every helper and
            # puts a private soname where the node looks for shared libraries.
            if qt_private.is_dir() and (
                (qt_private / soname).is_file() or (qt_private / source.name).is_file()
            ):
                continue
            if source in seen:
                continue
            seen.add(source)
            destination = lib_dir / source.name
            if not destination.exists():
                shutil.copy2(source, destination)
                destination.chmod(destination.stat().st_mode | 0o755)
                if bundle._needed(destination):
                    bundle._set_rpath(destination, "$ORIGIN")
                written.append(str(destination.relative_to(release_root)))
            pending.append(destination if destination.exists() else source)
    if written:
        print(
            "package_release_archive: bundled host runtime libraries "
            f"({', '.join(Path(item).name for item in written)})",
            file=sys.stderr,
        )
    return written


def set_linux_bundled_lib_runpath(path: Path) -> None:
    """Point a staged ELF executable at the archive's shared libraries."""
    bundle = _load_qt_bundle()
    if bundle._needed(path):
        bundle._set_rpath(path, "$ORIGIN/../lib")


def stage_release_tree(
    *,
    version: str,
    platform_id: str,
    btxd_path: Path,
    btx_cli_path: Path,
    btx_util_path: Path | None,
    matmul_metallib_path: Path | None,
    oracle_metallib_path: Path | None,
    metal_lib_dir: Path | None,
    source_root: Path,
    temp_root: Path,
    require_gui: bool = False,
    require_model_helpers: bool = False,
    python: str | None = None,
    windows_python_runtime: Path | None = None,
    windows_openmp_runtime: Path | None = None,
) -> tuple[Path, list[str], list[str]]:
    config = PLATFORM_CONFIGS[platform_id]
    release_root = temp_root / f"btx-{version}"
    included: list[str] = []

    bin_dir = release_root / "bin"
    libexec_dir = release_root / "libexec"
    bin_dir.mkdir(parents=True, exist_ok=True)

    model_helpers, skipped_binaries = resolve_model_helper_binaries(
        btxd_path, config["exe_suffix"]
    )
    if require_model_helpers and skipped_binaries:
        raise FileNotFoundError(
            "Release archive requires every model helper next to btxd or in its modelnet/ "
            f"directory; missing: {', '.join(skipped_binaries)}. Build with -DWITH_MODELNET=ON."
        )
    binary_pairs = [
        (ensure_input_file(btxd_path, "btxd binary"), f"btxd{config['exe_suffix']}"),
        (ensure_input_file(btx_cli_path, "btx-cli binary"), f"btx-cli{config['exe_suffix']}"),
        (
            resolve_btx_util_path(btx_util_path, btxd_path, btx_cli_path, config["exe_suffix"]),
            f"btx-util{config['exe_suffix']}",
        ),
        *resolve_optional_sibling_binaries(btxd_path, config["exe_suffix"]),
        *model_helpers,
    ]
    windows_bundle = None
    if platform_id.startswith("windows-"):
        script = Path(__file__).with_name("bundle_windows_python_runtime.py")
        spec = importlib.util.spec_from_file_location("bundle_windows_python_runtime", script)
        windows_bundle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(windows_bundle)
        for source, _ in binary_pairs:
            windows_bundle.require_x64(source)

    # Mac build inputs still name the linked CPython framework. Verify the
    # finished native images after relocation, as the Qt deployment does.
    # Other platforms retain their existing input admission order.
    macos = platform_id.startswith("macos-")
    if not macos:
        verify_shipped_btxd(btxd_path)
        verify_shipped_cli(btx_cli_path)
    qt_source = next((source for source, dest_name in binary_pairs if dest_name.startswith("btx-qt")), None)
    if require_gui and qt_source is None:
        raise FileNotFoundError(
            "Release archive requires btx-qt next to btxd. Build with -DBUILD_GUI=ON "
            "-DWITH_QT_VERSION=6 (Qt 6 on Linux, the host Qt on macOS) and pass --require-gui."
        )
    for helper_path, helper_name in binary_pairs[3:]:
        # macOS input dependencies are relocated during Python/Qt deployment.
        # Verify the final real images below, not the unbundled producers.
        if macos:
            continue
        verify_shipped_helper(helper_path)

    for source, dest_name in binary_pairs:
        if dest_name.startswith("btx-qt") and platform_id.startswith("macos-"):
            qt_bundle = _load_qt_bundle()
            app_binary = qt_bundle.deploy_macos_qt_app(source, release_root, version)
            included.append(str(app_binary.relative_to(release_root)))
            wrapper_path = bin_dir / dest_name
            wrapper_path.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                'SELF_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)\n'
                'exec "$SELF_DIR/../btx-qt.app/Contents/MacOS/btx-qt" "$@"\n',
                encoding="utf-8",
            )
            wrapper_path.chmod(0o755)
            included.append(str(wrapper_path.relative_to(release_root)))
            continue
        wrapper = wrapper_payload(dest_name.removesuffix(config["exe_suffix"]), platform_id)
        if wrapper is None:
            destination = bin_dir / dest_name
            shutil.copy2(source, destination)
            included.append(str(destination.relative_to(release_root)))
            continue

        libexec_dir.mkdir(parents=True, exist_ok=True)
        real_destination = libexec_dir / f"{dest_name.removesuffix(config['exe_suffix'])}.real"
        shutil.copy2(source, real_destination)
        real_destination.chmod(0o755)
        included.append(str(real_destination.relative_to(release_root)))
        if platform_id.startswith("linux-") and qt_source is not None and dest_name in (
            "btx-atlas", "btx-native-qualify", "btx-security",
        ):
            # The Qt bundle can place libraries needed by these tools in lib/.
            set_linux_bundled_lib_runpath(real_destination)
        if platform_id.startswith(("linux-", "macos-")) and dest_name == "btx-guardd":
            # Patch before linking: an ELF editor may replace the inode.
            # Both regular names must resolve the packaged libraries directly.
            if platform_id.startswith("linux-"):
                set_linux_bundled_lib_runpath(real_destination)
            # The guard supervisor requires a regular sibling of btxd.real.
            # A hard link preserves that rule without another binary payload.
            sibling = libexec_dir / "btx-guardd"
            os.link(real_destination, sibling)
            included.append(str(sibling.relative_to(release_root)))

        destination = bin_dir / dest_name
        destination.write_text(wrapper, encoding="utf-8")
        destination.chmod(0o755)
        included.append(str(destination.relative_to(release_root)))
        if dest_name.startswith("btx-qt") and platform_id.startswith("linux-"):
            _load_qt_bundle().bundle_linux_qt(
                real_destination, release_root / "lib" / "qt-private",
                shared_roots=[path for path, name in binary_pairs
                              if not name.startswith(("btx-qt", "btx-atlas"))],
            )

    if windows_bundle is not None:
        included += windows_bundle.bundle_windows_python(release_root, windows_python_runtime)
        included += windows_bundle.bundle_windows_openmp(release_root, windows_openmp_runtime)

    if "cuda" in platform_id:
        # libcublasLt has to sit next to btxd.real before the Python bundler
        # runs ldd. The NVIDIA driver library is not copied.
        cuda_lib_re = re.compile(
            r"^lib(cublasLt|cublas|cudart|nvJitLink|nvrtc|culibos)(\.so(\.\d+)*)$"
        )
        libexec_dir.mkdir(parents=True, exist_ok=True)
        bundled_cublaslt = False
        for source in sorted(btxd_path.parent.glob("lib*.so*")):
            if not cuda_lib_re.match(source.name):
                continue
            destination = libexec_dir / source.name
            shutil.copy2(source, destination)
            destination.chmod(destination.stat().st_mode | 0o111)
            included.append(str(destination.relative_to(release_root)))
            if source.name.startswith("libcublasLt.so"):
                bundled_cublaslt = True
        if not bundled_cublaslt:
            raise FileNotFoundError(
                "CUDA archive is missing libcublasLt next to --btxd. "
                "Run scripts/release/bundle_cuda_runtime_libs.py on that binary first. "
                "The NVIDIA driver does not provide libcublasLt. "
                "libcuda stays on the host. libevent, sqlite, ZeroMQ and libgomp are bundled."
            )

    if platform_id.startswith("linux-"):
        # After the Qt bundle: libpython it already placed in lib/ must match.
        included += bundle_linux_python_runtime(release_root, source_root, python)

    if platform_id.startswith("macos-"):
        script = Path(__file__).with_name("bundle_macos_python_runtime.py")
        spec = importlib.util.spec_from_file_location("bundle_macos_python_runtime", script)
        mac_python = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mac_python)
        included += mac_python.bundle_macos_python(
            release_root, source_root=source_root, python=python,
            architecture=config["triple"].split("-", 1)[0])
        # Run the unchanged shipping gates on real bundled images, never the
        # shell wrappers. No archive is emitted unless these checks succeed.
        verify_shipped_btxd(libexec_dir / "btxd.real")
        verify_shipped_cli(libexec_dir / "btx-cli.real")
        for _, helper_name in binary_pairs[2:]:
            if helper_name.startswith("btx-qt"):
                continue  # deploy_macos_qt_app already checks the deployed app.
            verify_shipped_helper(libexec_dir / f"{helper_name}.real")

    if platform_id.startswith("linux-"):
        lib_dir = release_root / "lib"
        for source in openssl_runtime_libs(btxd_path):
            lib_dir.mkdir(parents=True, exist_ok=True)
            destination = lib_dir / source.name
            shutil.copy2(source, destination)
            destination.chmod(destination.stat().st_mode | 0o111)
            included.append(str(destination.relative_to(release_root)))
        included += bundle_linux_runtime_closure(release_root)

    if platform_id.startswith("macos-"):
        metallib_by_name: dict[str, Path] = {}
        if metal_lib_dir is not None:
            if not metal_lib_dir.is_dir():
                raise FileNotFoundError(f"Missing Metal library directory: {metal_lib_dir}")
            for source in sorted(metal_lib_dir.glob("*.metallib")):
                metallib_by_name[source.name] = source
        if matmul_metallib_path is not None:
            metallib_by_name["matmul_accel_kernels.metallib"] = matmul_metallib_path
        if oracle_metallib_path is not None:
            metallib_by_name["oracle_accel_kernels.metallib"] = oracle_metallib_path
        # Copy metallibs next to the real binary (libexec/btxd.real looks in
        # <executable_dir>/metal/). Do not rewrite path strings inside the
        # Mach-O: those paths are compile-time (BTX_*_METALLIB_PATH) and must
        # already be final before codesign.
        metal_dir = libexec_dir / "metal"
        for dest_name, source_path in sorted(metallib_by_name.items()):
            source = ensure_input_file(source_path, dest_name)
            metal_dir.mkdir(parents=True, exist_ok=True)
            destination = metal_dir / dest_name
            shutil.copy2(source, destination)
            destination.chmod(0o644)
            included.append(str(destination.relative_to(release_root)))
        if metallib_by_name:
            print(
                "package_release_archive: copied Metal libraries to libexec/metal; "
                "btxd was not rewritten",
                file=sys.stderr,
            )

    for relative_path in SUPPORT_FILES:
        source = ensure_input_file(source_root / relative_path, relative_path)
        destination = release_root / relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        included.append(str(destination.relative_to(release_root)))

    verify_staged_abi_floor(release_root)
    return release_root, sorted(included), skipped_binaries


def normalized_tarinfo(tarinfo: tarfile.TarInfo, epoch: int) -> tarfile.TarInfo:
    tarinfo.uid = 0
    tarinfo.gid = 0
    tarinfo.uname = "root"
    tarinfo.gname = "root"
    tarinfo.mtime = epoch
    if tarinfo.isdir():
        tarinfo.mode = 0o755
    elif tarinfo.isfile():
        tarinfo.mode = 0o755 if (tarinfo.mode & 0o111) else 0o644
    return tarinfo


def write_tar_gz(archive_path: Path, release_root: Path) -> None:
    epoch = source_date_epoch()
    with archive_path.open("wb") as raw_handle:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_handle, mtime=epoch, compresslevel=9) as gzip_handle:
            with tarfile.open(fileobj=gzip_handle, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for path in [release_root, *sorted(release_root.rglob("*"))]:
                    arcname = str(path.relative_to(release_root.parent))
                    if path.is_dir():
                        tarinfo = normalized_tarinfo(archive.gettarinfo(str(path), arcname), epoch)
                        archive.addfile(tarinfo)
                        continue
                    tarinfo = normalized_tarinfo(archive.gettarinfo(str(path), arcname), epoch)
                    with path.open("rb") as handle:
                        archive.addfile(tarinfo, handle)


def zip_info_for(path: Path, arcname: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(arcname)
    info.date_time = (1980, 1, 1, 0, 0, 0)
    info.compress_type = zipfile.ZIP_DEFLATED
    mode = 0o755 if (path.stat().st_mode & 0o111) else 0o644
    info.external_attr = mode << 16
    return info


def write_zip(archive_path: Path, release_root: Path) -> None:
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(release_root.rglob("*")):
            if not path.is_file():
                continue
            archive.writestr(zip_info_for(path, str(path.relative_to(release_root.parent))), path.read_bytes())


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    output_dir = Path(args.output_dir).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    source_root = Path(args.source_root).expanduser().resolve()
    archive_path = output_dir / archive_filename(args.version, args.platform_id, args.archive_name)

    with tempfile.TemporaryDirectory(prefix="btx-release-archive-") as temp_dir:
        temp_root = Path(temp_dir)
        release_root, included_paths, skipped_binaries = stage_release_tree(
            version=args.version,
            platform_id=args.platform_id,
            btxd_path=Path(args.btxd).expanduser().resolve(),
            btx_cli_path=Path(args.btx_cli).expanduser().resolve(),
            btx_util_path=Path(args.btx_util).expanduser().resolve() if args.btx_util else None,
            matmul_metallib_path=Path(args.matmul_metallib).expanduser().resolve() if args.matmul_metallib else None,
            oracle_metallib_path=Path(args.oracle_metallib).expanduser().resolve() if args.oracle_metallib else None,
            metal_lib_dir=Path(args.metal_lib_dir).expanduser().resolve() if args.metal_lib_dir else None,
            source_root=source_root,
            temp_root=temp_root,
            require_gui=args.require_gui,
            require_model_helpers=args.require_model_helpers,
            python=args.python,
            windows_python_runtime=args.windows_python_runtime,
            windows_openmp_runtime=args.windows_openmp_runtime,
        )
        # Keep the existing archive visible until the complete replacement has
        # closed. Stage beside the destination so replacement stays on one filesystem.
        destination = archive_path.resolve()
        with tempfile.TemporaryDirectory(prefix=".btx-release-output-", dir=destination.parent) as output_tmp:
            staged_archive = Path(output_tmp) / destination.name
            if PLATFORM_CONFIGS[args.platform_id]["archive_format"] == "zip":
                write_zip(staged_archive, release_root)
            else:
                write_tar_gz(staged_archive, release_root)
            try:
                previous_mode = stat.S_IMODE(destination.stat().st_mode)
            except FileNotFoundError:
                pass
            else:
                staged_archive.chmod(previous_mode)
            staged_archive.replace(destination)

    json.dump(
        {
            "archive_path": str(archive_path),
            "archive_name": archive_path.name,
            "platform_id": args.platform_id,
            "archive_format": PLATFORM_CONFIGS[args.platform_id]["archive_format"],
            "included_paths": included_paths,
            "skipped_binaries": skipped_binaries,
        },
        sys.stdout,
        indent=2,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
