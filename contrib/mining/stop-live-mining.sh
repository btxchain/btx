#!/usr/bin/env bash
set -euo pipefail

RESULTS_DIR="${BTX_MINING_RESULTS_DIR:-}"

print_usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Stop the BTX live-mining supervisor recorded in the results directory.

Options:
  --results-dir=PATH        Directory containing live-mining-loop.pid
  --help, -h                Show this help text
EOF
}

for arg in "$@"; do
  case "${arg}" in
    --help|-h)
      print_usage
      exit 0
      ;;
    --results-dir=*)
      RESULTS_DIR="${arg#*=}"
      ;;
    *)
      echo "Unknown argument: ${arg}" >&2
      exit 1
      ;;
  esac
done

if [[ -z "${RESULTS_DIR}" ]]; then
  RESULTS_DIR="${PWD}/mining-ops"
fi

PIDFILE="${RESULTS_DIR}/live-mining-loop.pid"

# Print the command line of a process, or nothing if it cannot be read.
# Slim Linux images have no ps. A kernel thread has a name but no command line.
pid_command() {
  if [[ -r "/proc/$1/cmdline" ]]; then
    { tr '\0' ' ' < "/proc/$1/cmdline" && cat "/proc/$1/comm"; } 2>/dev/null || true
  else
    ps -ww -p "$1" -o args= 2>/dev/null || true
  fi
}

wait_for_pid_exit() {
  local pid="$1"
  local limit="$2"
  local i
  for ((i = 0; i < limit; ++i)); do
    if ! kill -0 "${pid}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

if [[ -f "${PIDFILE}" ]]; then
  pid="$(cat "${PIDFILE}")"
  # A reboot or crash leaves the PID file behind, and the system can give its
  # PID to another process. Signal only a live mining loop.
  signal_pid=0
  if [[ "${pid}" =~ ^[0-9]+$ ]] && kill -0 "${pid}" >/dev/null 2>&1; then
    command_line="$(pid_command "${pid}")"
    case "${command_line}" in
      *"sh "*live-mining-loop.sh*)
        signal_pid=1
        ;;
      "")
        if kill -0 "${pid}" >/dev/null 2>&1; then
          printf 'Could not check that PID %s is a live mining loop; kept PID file %s\n' "${pid}" "${PIDFILE}" >&2
          exit 1
        fi
        ;;
      *)
        printf 'PID %s is not a live mining loop; removing stale PID file %s\n' "${pid}" "${PIDFILE}" >&2
        ;;
    esac
  fi
  if (( signal_pid )); then
    kill "${pid}" >/dev/null 2>&1 || true
    if ! wait_for_pid_exit "${pid}" 5; then
      kill -KILL "${pid}" >/dev/null 2>&1 || true
      if ! wait_for_pid_exit "${pid}" 2 && kill -0 "${pid}" >/dev/null 2>&1; then
        printf 'Could not confirm that live mining loop PID %s stopped; kept PID file %s\n' "${pid}" "${PIDFILE}" >&2
        exit 1
      fi
    fi
  fi
  rm -f "${PIDFILE}"
fi

printf 'Stopped live mining loop\n'
