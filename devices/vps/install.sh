#!/bin/sh
set -eu

# DCP — Device Control Protocol (Headless Linux VPS Installer)
# Supports: Debian, Ubuntu, Fedora, Arch, Alpine (amd64 & arm64)
# Usage: curl -fsSL https://raw.githubusercontent.com/N1N4U/dcp/main/devices/vps/install.sh | sh

REPO="N1N4U/dcp"
INSTALL_DIR="/usr/local/bin"

CYAN='\033[0;36m'
GREEN='\033[0;32m'
DIM='\033[2m'
RESET='\033[0m'

printf "${CYAN}\n"
printf "  ◆ DCP — Device Control Protocol (VPS)\n"
printf "  ─────────────────────────────────────\n"
printf "${RESET}"

# 1. Detect arch
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ASSET="dcp-linux-amd64.tar.gz"; ARCH_LABEL="amd64" ;;
  aarch64|arm64) ASSET="dcp-linux-arm64.tar.gz"; ARCH_LABEL="arm64" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

# 2. Detect init system
if [ -f /etc/alpine-release ]; then
  INIT_SYS="openrc"
  OS_NAME="Alpine Linux"
elif command -v systemctl >/dev/null 2>&1; then
  INIT_SYS="systemd"
  OS_NAME="Linux (systemd)"
else
  INIT_SYS="manual"
  OS_NAME="Linux"
fi

printf "  ${DIM}Detected:${RESET} %s · %s · %s\n\n" "$OS_NAME" "$ARCH_LABEL" "$INIT_SYS"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo"
fi

# 3. Download static musl binary
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

printf "  Downloading %s...\n" "$ASSET"
curl -fL --progress-bar "$URL" -o "$TMP/${ASSET}"
tar -xzf "$TMP/${ASSET}" -C "$TMP"

BIN="$(find "$TMP" -type f -name "dcp" | head -n 1)"
if [ -z "$BIN" ]; then
  echo "Error: dcp binary not found in archive."
  exit 1
fi

$SUDO install -m 755 "$BIN" "${INSTALL_DIR}/dcp"
printf "  ${GREEN}✓${RESET} Installed ${INSTALL_DIR}/dcp\n\n"

# 4. Interactive setup (defaults if non-interactive)
MCP_PORT="55555"
TUNNEL_MODE="local"
if [ -t 0 ]; then
  printf "  MCP Port [55555]: "
  read -r INPUT_PORT || true
  [ -n "${INPUT_PORT:-}" ] && MCP_PORT="$INPUT_PORT"

  printf "\n  Connection Mode:\n"
  printf "    1) Local / LAN only\n"
  printf "    2) ngrok\n"
  printf "    3) trycloudflare (temp HTTPS)\n"
  printf "    4) Cloudflared (permanent domain)\n"
  printf "  Choice [1]: "
  read -r MODE_CHOICE || true
  case "${MODE_CHOICE:-1}" in
    2) TUNNEL_MODE="ngrok" ;;
    3) TUNNEL_MODE="cloudflare-quick" ;;
    4) TUNNEL_MODE="cloudflare-named" ;;
    *) TUNNEL_MODE="local" ;;
  esac
fi

dcp init --admin-port 5555 --mcp-port "$MCP_PORT" --tunnel "$TUNNEL_MODE"

# 5. Optional first API key
if [ -t 0 ]; then
  printf "\n  Create your first dcp- API key now? [Y/n]: "
  read -r MAKE_KEY || true
  case "${MAKE_KEY:-Y}" in
    n|N) ;;
    *)
      printf "  Key name [vps]: "
      read -r KEY_LABEL || true
      KEY_LABEL="${KEY_LABEL:-vps}"
      dcp key create --label "$KEY_LABEL" --scope "*" --ttl never
      ;;
  esac
fi

# 6. Install service
if [ "$INIT_SYS" = "systemd" ]; then
  $SUDO tee /etc/systemd/system/dcp.service >/dev/null <<EOF
[Unit]
Description=DCP — Device Control Protocol
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=HOME=${HOME:-/root}
ExecStart=${INSTALL_DIR}/dcp start
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now dcp
  printf "\n  ${GREEN}✓${RESET} Service enabled via systemd (dcp.service)\n"
elif [ "$INIT_SYS" = "openrc" ]; then
  $SUDO tee /etc/init.d/dcp >/dev/null <<EOF
#!/sbin/openrc-run
name="DCP"
command="${INSTALL_DIR}/dcp"
command_args="start"
command_background=true
pidfile="/run/dcp.pid"
depend() {
    need net
}
EOF
  $SUDO chmod +x /etc/init.d/dcp
  $SUDO rc-update add dcp default
  $SUDO rc-service dcp start
  printf "\n  ${GREEN}✓${RESET} Service enabled via OpenRC\n"
fi

printf "\n  ─────────────────────────────────────\n"
printf "  ${GREEN}DCP is ready!${RESET}\n"
printf "  MCP Endpoint : http://127.0.0.1:%s/dcp\n" "$MCP_PORT"
printf "  Commands     : dcp status | dcp key list | dcp update\n\n"
