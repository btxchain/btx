#!/usr/bin/env bash
# Run btx-modeld with bundled OpenSSL 3.5 when present, or with an
# explicit source-build executable and OpenSSL installation prefix.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
MODELD="${BTX_MODELD_BIN:-$HERE/btx-modeld}"
if [[ -n "${BTX_MODELD_BIN:-}" && ( "$MODELD" != */* || ! -f "$MODELD" || ! -x "$MODELD" ) ]]; then
  printf 'BTX_MODELD_BIN must be a path to an executable file: %s\n' "$MODELD" >&2
  exit 126
fi

if [[ -n "${BTX_OPENSSL_PREFIX:-}" ]]; then
  PREFIX="$(CDPATH= cd -- "$BTX_OPENSSL_PREFIX" && pwd -P)"
  LIB_DIRS=
  if [[ -d "$PREFIX/lib" ]]; then
    LIB_DIRS="$PREFIX/lib"
  fi
  if [[ -d "$PREFIX/lib64" ]]; then
    LIB_DIRS="${LIB_DIRS:+$LIB_DIRS:}$PREFIX/lib64"
  fi
  if [[ -z "$LIB_DIRS" ]]; then
    printf 'BTX_OPENSSL_PREFIX has no lib or lib64 directory: %s\n' "$PREFIX" >&2
    exit 1
  fi
  if [[ -z "${BTX_OPENSSL:-}" && ( ! -f "$PREFIX/bin/openssl" || ! -x "$PREFIX/bin/openssl" ) ]]; then
    printf 'BTX_OPENSSL_PREFIX has no executable bin/openssl: %s\n' "$PREFIX" >&2
    exit 1
  fi
  export LD_LIBRARY_PATH="$LIB_DIRS${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  export BTX_OPENSSL="${BTX_OPENSSL:-$PREFIX/bin/openssl}"
elif [[ -d "$ROOT/lib" ]]; then
  export LD_LIBRARY_PATH="$ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  export PATH="$ROOT/bin:$PATH"
  if [[ -x "$ROOT/bin/openssl35" ]]; then
    export BTX_OPENSSL="${BTX_OPENSSL:-$ROOT/bin/openssl35}"
  fi
fi
exec -- "$MODELD" "$@"
