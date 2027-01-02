#!/bin/bash
# Package the two prebuilt Rust targets from both Cargo workspaces.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/stage"
app="$stage/DCP.app"
contents="$app/Contents"
bin="$contents/MacOS"
mkdir -p "$bin" "$contents/Resources" dist
ln -s /Applications "$stage/Applications"

lipo -create target/{aarch64,x86_64}-apple-darwin/release/dcp -output "$bin/dcp"
lipo -create desktop/target/{aarch64,x86_64}-apple-darwin/release/dcp-web -output "$bin/dcp-web"

config=desktop/tauri.conf.json
version=$(plutil -extract version raw "$config")
plist="$contents/Info.plist"
plutil -create xml1 "$plist"
plutil -insert CFBundlePackageType -string APPL "$plist"
plutil -insert CFBundleName -string DCP "$plist"
plutil -insert CFBundleIdentifier -string "$(plutil -extract identifier raw "$config")" "$plist"
plutil -insert CFBundleExecutable -string dcp-web "$plist"
plutil -insert CFBundleShortVersionString -string "$version" "$plist"
plutil -insert CFBundleVersion -string "$version" "$plist"
plutil -insert CFBundleIconFile -string DCP.icns "$plist"
plutil -insert NSHighResolutionCapable -bool true "$plist"

icons="$work/DCP.iconset"
mkdir "$icons"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" desktop/icons/icon.png --out "$icons/icon_${size}x${size}.png" >/dev/null
  sips -z "$((size * 2))" "$((size * 2))" desktop/icons/icon.png --out "$icons/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$icons" -o "$contents/Resources/DCP.icns"

# Seal the nested daemon first. Ad-hoc signatures do not provide notarization.
codesign --force --sign - "$bin/dcp"
codesign --force --sign - "$app"
hdiutil create -volname DCP -srcfolder "$stage" -ov -format UDZO dist/dcp-macos-universal.dmg
