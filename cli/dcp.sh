#!/bin/sh
# Portable DCP CLI wrapper (works on Linux, VPS, and macOS)
set -eu

BIN="$(command -v dcp || true)"
if [ -z "$BIN" ]; then
  echo "Error: dcp binary not found on PATH."
  exit 1
fi

case "${1:-status}" in
  start|init|status|key|route|auth|update)
    exec "$BIN" "$@"
    ;;
  restart)
    if command -v systemctl >/dev/null 2>&1; then
      sudo systemctl restart dcp
    elif command -v rc-service >/dev/null 2>&1; then
      sudo rc-service dcp restart
    else
      echo "Restart DCP manually with: dcp start"
    fi
    ;;
  stop)
    if command -v systemctl >/dev/null 2>&1; then
      sudo systemctl stop dcp
    elif command -v rc-service >/dev/null 2>&1; then
      sudo rc-service dcp stop
    else
      pkill -f "dcp start" || true
    fi
    ;;
  logs)
    if command -v journalctl >/dev/null 2>&1; then
      journalctl -u dcp -n 50 --no-pager
    else
      tail -n 50 "${HOME}/.local/share/dcp/audit.jsonl" 2>/dev/null || echo "No logs found."
    fi
    ;;
  *)
    echo "Usage: dcp.sh {start|stop|restart|status|init|key|route|auth|update|logs}"
    exit 1
    ;;
esac
