#!/bin/bash
# Verify the actual release image, including permissions after mounting.
set -euo pipefail
image=${1:-"$(dirname "$0")/../dist/dcp-macos-universal.dmg"}
mount=$(mktemp -d)
trap 'rmdir "$mount"' EXIT
hdiutil attach -readonly -nobrowse -mountpoint "$mount" "$image"
cleanup() {
  hdiutil detach "$mount"
  if [[ -d "$mount" ]]; then rmdir "$mount"; fi
}
trap cleanup EXIT

app="$mount/DCP.app"
contents="$app/Contents"
plist="$contents/Info.plist"
plutil -lint "$plist"
[[ $(plutil -extract CFBundlePackageType raw "$plist") == APPL ]]
[[ $(plutil -extract CFBundleExecutable raw "$plist") == dcp-web ]]
[[ -s "$contents/Resources/DCP.icns" ]]
[[ $(readlink "$mount/Applications") == /Applications ]]
for name in dcp-web dcp; do
  exe="$contents/MacOS/$name"
  [[ -f "$exe" && -x "$exe" && ! -L "$exe" ]]
  lipo "$exe" -verify_arch arm64 x86_64
done
codesign --verify --deep --strict --verbose=2 "$app"
"$contents/MacOS/dcp" --version
