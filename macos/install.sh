#!/bin/sh
set -eu

# DCP — Device Control Protocol (macOS Installer)
# Supports Apple Silicon (arm64) & Intel (x86_64)
# Usage: curl -fsSL https://raw.githubusercontent.com/N1N4U/dcp/main/macos/install.sh | sh

REPO="N1N4U/dcp"
BIN_DIR="/usr/local/bin"
PLIST="${HOME}/Library/LaunchAgents/in.n1n4u.dcp.plist"

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ASSET="dcp-macos-arm64.tar.gz" ;;
  x86_64) ASSET="dcp-macos-amd64.tar.gz" ;;
  *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "◆ DCP — macOS Installer ($ARCH)"
echo "───────────────────────────────"
curl -fL --progress-bar "https://github.com/${REPO}/releases/latest/download/${ASSET}" -o "$TMP/${ASSET}"
tar -xzf "$TMP/${ASSET}" -C "$TMP"
BIN="$(find "$TMP" -type f -name "dcp" | head -n 1)"
sudo install -m 755 "$BIN" "${BIN_DIR}/dcp"

if [ ! -f "${HOME}/Library/Application Support/dcp/config.toml" ]; then
  dcp init --admin-port 5555 --mcp-port 55555 --tunnel local
fi

mkdir -p "${HOME}/Library/LaunchAgents"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>in.n1n4u.dcp</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BIN_DIR}/dcp</string>
    <string>start</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF

launchctl unload "$PLIST" 2>/dev/null || true
launchctl load "$PLIST"
echo "✓ DCP installed and started via launchd."
echo "Commands: dcp status | dcp key list | dcp update"
