#!/bin/sh
# Portable DCP CLI wrapper (works on Linux, VPS, and macOS)
set -eu

BIN="$(command -v dcp || true)"
if [ -z "$BIN" ]; then
  echo "Error: dcp binary not found on PATH."
  exit 1
fi

case "${1:-status}" in
  start)
    if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/dcp.service ]; then
      sudo systemctl enable --now dcp
    elif command -v rc-service >/dev/null 2>&1 && [ -f /etc/init.d/dcp ]; then
      sudo rc-update add dcp default
      sudo rc-service dcp start
    else
      exec "$BIN" "$@"
    fi
    ;;
  init|status|s|api|a|tunnel|t|url|log|history|h|settings|se|key|route|auth|update|u)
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
      sudo systemctl disable --now dcp
    elif command -v rc-service >/dev/null 2>&1; then
      sudo rc-service dcp stop
      sudo rc-update del dcp default 2>/dev/null || true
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
  uninstall)
    echo "Stopping and removing DCP..."
    if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/dcp.service ]; then
      sudo systemctl disable --now dcp 2>/dev/null || true
      sudo rm -f /etc/systemd/system/dcp.service
      sudo systemctl daemon-reload
    elif command -v rc-service >/dev/null 2>&1 && [ -f /etc/init.d/dcp ]; then
      sudo rc-service dcp stop 2>/dev/null || true
      sudo rc-update del dcp default 2>/dev/null || true
      sudo rm -f /etc/init.d/dcp
    fi
    sudo rm -f /usr/local/bin/dcp /usr/local/bin/dcp.sh
    rm -rf "${HOME}/.local/share/dcp" "${HOME}/.local/share/applications/dcp.desktop" "${HOME}/.config/autostart/dcp-web.desktop"
    echo "✓ DCP removed. (Config/vault kept in ~/.config/dcp and ~/.local/share/dcp unless removed.)"
    ;;
  *)
    echo "Usage: dcp.sh {start|stop|restart|status|init|key|route|auth|update|logs|uninstall}"
    exit 1
    ;;
esac
