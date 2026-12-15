#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
export TOPDIR="$scratch" BUILDDIR="$scratch/build directory"
mkdir -p "$BUILDDIR/bin"
cat > "$BUILDDIR/bin/btxd" <<'DAEMON'
#!/usr/bin/env bash
case "$1" in
  --version) echo "BTX v1.0" ;;
  --help)
    printf 'BTX\nOptions:\n  -sample=<n>\n       Sample setting.\n\n'
    exit "${HELP_STATUS:-0}" ;;
  *) exit 2 ;;
esac
DAEMON
chmod +x "$BUILDDIR/bin/btxd"
script="$root/contrib/devtools/gen-bitcoin-conf.sh"
bash "$script"
sample="$scratch/share/examples/btx.conf"
grep -Fxq '#sample=<n>' "$sample"
grep -Fxq '[regtest]' "$sample"
printf 'previous sample\n' > "$sample"
if HELP_STATUS=9 bash "$script"; then
  echo "sample generation accepted failed help" >&2
  exit 1
fi
printf 'previous sample\n' | cmp - "$sample"
bash "$root/contrib/devtools/gen-btx-node-conf.sh" fast > "$scratch/profile"
grep -Fxq 'prune=4096' "$scratch/profile"
printf 'sample generation, failed-help preservation and profile control passed\n'
