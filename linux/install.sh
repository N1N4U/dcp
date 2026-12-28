#!/bin/sh
set -eu

# DCP — Device Control Protocol (Linux Desktop Installer)
# Downloads static musl daemon + dcp-web AppImage (amd64 & arm64) and sets up menu icon.
# Usage: curl -fsSL https://raw.githubusercontent.com/N1N4U/dcp/main/linux/install.sh | sh

REPO="N1N4U/dcp"
BIN_DIR="/usr/local/bin"
APP_DIR="${HOME}/.local/share/dcp"
DESKTOP_FILE="${HOME}/.local/share/applications/dcp.desktop"
AUTOSTART_FILE="${HOME}/.config/autostart/dcp-web.desktop"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    DAEMON_ASSET="dcp-linux-musl-amd64.tar.gz"
    APPIMAGE_ASSET="dcp-linux-amd64.AppImage"
    ;;
  aarch64|arm64)
    DAEMON_ASSET="dcp-linux-musl-arm64.tar.gz"
    APPIMAGE_ASSET="dcp-linux-arm64.AppImage"
    ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "◆ DCP — Linux Desktop Installer ($ARCH)"
echo "──────────────────────────────────────"

# 1. Install daemon
echo "Downloading ${DAEMON_ASSET}..."
curl -fL --progress-bar "https://github.com/${REPO}/releases/latest/download/${DAEMON_ASSET}" -o "$TMP/${DAEMON_ASSET}"
tar -xzf "$TMP/${DAEMON_ASSET}" -C "$TMP"
BIN="$(find "$TMP" -type f -name "dcp" | head -n 1)"
$SUDO install -m 755 "$BIN" "${BIN_DIR}/dcp"
echo "✓ Installed ${BIN_DIR}/dcp"

# 2. Download AppImage if published
mkdir -p "$APP_DIR" "${HOME}/.local/share/applications" "${HOME}/.config/autostart"
if curl -fL --progress-bar "https://github.com/${REPO}/releases/latest/download/${APPIMAGE_ASSET}" -o "${APP_DIR}/dcp-web.AppImage" 2>/dev/null; then
  chmod +x "${APP_DIR}/dcp-web.AppImage"
  cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Name=DCP
Comment=Device Control Protocol
Exec=${APP_DIR}/dcp-web.AppImage
Terminal=false
Type=Application
Categories=Utility;Network;
EOF
  cp "$DESKTOP_FILE" "$AUTOSTART_FILE"
  echo "✓ Installed desktop app & autostart entry"
else
  echo "Note: AppImage not found in latest release yet — daemon installed cleanly."
fi

# 3. Initialize default config if missing
if [ ! -f "${HOME}/.config/dcp/config.toml" ]; then
  dcp init --admin-port 5555 --mcp-port 55555 --tunnel local
fi

echo ""
echo "DCP is installed! Run 'dcp start' or launch DCP from your app menu."
