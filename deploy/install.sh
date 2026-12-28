#!/bin/sh
set -eu

# DCP — Device Control Protocol installer for Linux & VPS (Debian / Ubuntu / Alpine)
# Usage: curl -fsSL https://raw.githubusercontent.com/N1N4U/dcp/main/deploy/install.sh | sh

REPO="N1N4U/dcp"
INSTALL_DIR="/usr/local/bin"

if [ "$(uname -m)" != "x86_64" ]; then
  echo "Error: only x86_64 (amd64) prebuilt binaries are supported right now."
  exit 1
fi

if [ -f /etc/alpine-release ]; then
  ASSET="dcp-linux-musl-amd64.tar.gz"
  INIT_SYS="openrc"
else
  ASSET="dcp-linux-amd64.tar.gz"
  INIT_SYS="systemd"
fi

URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Downloading ${ASSET}..."
curl -fsSL "$URL" -o "$TMP/${ASSET}" || {
  echo "Download failed: $URL"
  echo "Make sure a Linux release asset is published in GitHub Releases."
  exit 1
}

tar -xzf "$TMP/${ASSET}" -C "$TMP"
BIN="$(find "$TMP" -type f \( -name "dcp-core" -o -name "dcp" \) | head -n 1)"
if [ -z "$BIN" ]; then
  echo "Error: binary not found inside ${ASSET}"
  exit 1
fi

if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
else
  SUDO="sudo"
fi

$SUDO install -m 755 "$BIN" "${INSTALL_DIR}/dcp-core"

# Install clean `dcp` CLI wrapper so users just run `dcp ...`
$SUDO sh -c "cat > '${INSTALL_DIR}/dcp'" <<'EOF'
#!/bin/sh
exec /usr/local/bin/dcp-core "$@"
EOF
$SUDO chmod 755 "${INSTALL_DIR}/dcp"

echo "Installed DCP to ${INSTALL_DIR}/dcp (${INIT_SYS})."
echo ""
echo "Next steps:"
echo "  dcp init --admin-port 5555 --mcp-port 55555 --tunnel local"
echo "  dcp key create --label gemini --scope \"*\" --ttl never"
echo "  dcp start"
