#!/usr/bin/env bash
# With ordinary peer-follow off, acquire the seeded fixture only when
# preserve-rare is enabled. Both fetchers use loopback; neither calls getmodel.
export LC_ALL=C
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="${MODELD:-$ROOT/build-gcc13/bin/btx-modeld}"
SCRATCH="$ROOT/e2e-scratch/preserve-rare"
DIR_A="$SCRATCH/a"
SEEDER_PID="" FETCHER_PID=""
die() { printf 'e2e-preserve-rare: %s\n' "$*" >&2; exit 1; }
cleanup() {
  local rc=$?
  [[ -n "${FETCHER_PID}" ]] && kill -TERM "$FETCHER_PID" 2>/dev/null || true
  [[ -n "${SEEDER_PID}" ]] && kill -TERM "$SEEDER_PID" 2>/dev/null || true
  sleep 0.2
  exit "$rc"
}
trap cleanup EXIT
[[ -x "$BIN" ]] || die "missing $BIN"
rm -rf "$SCRATCH"
mkdir -p "$DIR_A/src"
python3 -c 'import struct; from pathlib import Path; p=Path("'"$DIR_A"'/src/model.safetensors"); Path(p).parent.mkdir(parents=True, exist_ok=True); p.write_bytes(struct.pack("<Q",2)+b"{}")'
PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
)"
local_peer=(-pwcchain=regtest -modellandiscovery=0 -modelnatpmp=0)
"$BIN" "${local_peer[@]}" -modeldir="$DIR_A" -modelstorage=80MiB -modelbind="127.0.0.1:${PORT}" -modelhost \
  -modelrpcsocket="$DIR_A/modeld.sock" >"$DIR_A/modeld.log" 2>&1 &
SEEDER_PID=$!
MODEL_ID="$(python3 - "$DIR_A/modeld.sock" "$DIR_A/src" "$SEEDER_PID" "$ROOT/contrib/modelnet" <<'PY'
import json, socket, sys
from pathlib import Path
sock, src, pid = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
sys.path.insert(0, sys.argv[4])
from failfast import wait_unix
def rpc(method, params):
    s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.settimeout(15)
    s.connect(str(sock))
    s.sendall(json.dumps({"jsonrpc":"1.0","id":1,"method":method,"params":params}).encode()+b"\n")
    s.shutdown(socket.SHUT_WR)
    data=b""
    while True:
        c=s.recv(65536)
        if not c: break
        data+=c
        if b"\n" in data: break
    s.close()
    m=json.loads(data.decode())
    if m.get("error"): raise SystemExit(str(m["error"]))
    return m["result"]
def connect():
    i=rpc("getmodelnetworkinfo",[])
    return i if i.get("helper_ready") else None
wait_unix(connect, timeout=20, pid=pid, log=sock.parent/"modeld.log")
imp=rpc("importmodel",[str(src),{"pin":True}])
if imp.get("seeded") is not True: raise SystemExit("seeder not demand-seeded")
print(imp["model_id"])
PY
)"
printf 'seeder imported %s\n' "$MODEL_ID"

for preserve_rare in 1 0; do
  DIR_B="$SCRATCH/b-$preserve_rare"
  mkdir -p "$DIR_B"
  "$BIN" "${local_peer[@]}" -modeldir="$DIR_B" -modelstorage=80MiB \
    -modelfollowpeers=0 -modelpreserverare="$preserve_rare" -modelpeer="127.0.0.1:${PORT}" \
    -modelrpcsocket="$DIR_B/modeld.sock" >"$DIR_B/modeld.log" 2>&1 &
  FETCHER_PID=$!
  python3 - "$DIR_B/modeld.sock" "$FETCHER_PID" "$ROOT/contrib/modelnet" "$MODEL_ID" "$preserve_rare" <<'PY'
import json, socket, sys, time
from pathlib import Path
sock_b, fb = Path(sys.argv[1]), int(sys.argv[2])
sys.path.insert(0, sys.argv[3])
from failfast import wait_unix, helper_fatal

def rpc(method, params, timeout=15):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(str(sock_b))
    s.sendall(json.dumps({"jsonrpc":"1.0","id":1,"method":method,"params":params}).encode()+b"\n")
    s.shutdown(socket.SHUT_WR)
    data=b""
    while True:
        c=s.recv(65536)
        if not c: break
        data+=c
        if b"\n" in data: break
    s.close()
    msg=json.loads(data.decode())
    if msg.get("error"): raise SystemExit("%s: %s"%(method,msg["error"]))
    return msg["result"]

model_id = sys.argv[4]
enabled = sys.argv[5] == "1"

def observe_publisher():
    info = rpc("getmodelnetworkinfo", [])
    if not info.get("helper_ready"):
        return None
    propagation = info["propagation"]
    if (propagation.get("peer_follow_propagation") is not False or
            propagation.get("preservation_propagation") is not enabled):
        raise SystemExit(f"unexpected propagation settings: {propagation}")
    network = info["native_participation"]
    if network["network"] != "regtest":
        raise SystemExit(f"unexpected chain: {network['network']}")
    peers = network["peer_observations"]
    if network["authenticated_peers"] == 1 and len(peers) == 1:
        if model_id in peers[0]["advertised_models"]:
            return peers[0]["observed_at_ms"]
    return None

# Start the same observation window after the real helper sees the expected model.
first = wait_unix(observe_publisher, timeout=20, pid=fb, log=sock_b.parent / "modeld.log")
deadline = time.monotonic() + 20
ticks = {first}
while True:
    fatal = helper_fatal(pid=fb, log=sock_b.parent / "modeld.log")
    if fatal:
        raise SystemExit(fatal)
    refreshed = observe_publisher()
    if refreshed is None:
        raise SystemExit("lost the authenticated publisher")
    ticks.add(refreshed)
    listed = rpc("listmodels", [])
    target = next((m for m in listed["models"] if m.get("model_id") == model_id), {})
    if enabled and target.get("seeded") is True and target.get("bytes_verified") is True:
        if target.get("incomplete") is not False or target.get("bytes") != 10:
            raise SystemExit(f"expected complete 10-byte fixture: {target}")
        print("PRESERVE_RARE PASS", model_id, flush=True)
        break
    if not enabled and listed["local_count"] != 0:
        raise SystemExit(f"opt-out acquired a local model: {listed}")
    if time.monotonic() >= deadline:
        if enabled:
            raise SystemExit(f"preservation-only fetch did not finish: {listed}")
        if len(ticks) < 2:
            raise SystemExit("opt-out did not see a new publisher observation")
        print("PRESERVE_RARE_OPT_OUT PASS", model_id, len(ticks), flush=True)
        break
    time.sleep(0.2)
PY
  kill -TERM "$FETCHER_PID" 2>/dev/null || true
  wait "$FETCHER_PID" || true
  FETCHER_PID=""
done
echo "E2E_PRESERVE_RARE PASS"
