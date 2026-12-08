#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/opt/rustup/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="0.1.0"
ARCH="$(uname -m)"
if [[ "$ARCH" == "arm64" ]]; then
  ARCH_LABEL="arm64"
else
  ARCH_LABEL="x64"
fi

echo "==> [1/4] Building release binaries (embedded Tauri custom-protocol)..."
cargo build --release -p zerotwo-controller-gui -p zerotwo-daemon -p zerotwo-cli

RELEASE_ROOT="$ROOT_DIR/release"
STAGE_DIR="$RELEASE_ROOT/macos-$ARCH_LABEL"
DMG_STAGE="$RELEASE_ROOT/.dmg-stage"
ICONSET_DIR="$RELEASE_ROOT/.AppIcon.iconset"

rm -rf "$STAGE_DIR" "$DMG_STAGE" "$ICONSET_DIR"
mkdir -p "$STAGE_DIR" "$DMG_STAGE" "$ICONSET_DIR"

echo "==> [2/4] Generating Retina AppIcon.icns..."
SRC_ICON="$ROOT_DIR/apps/controller-gui/icons/icon.png"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$SRC_ICON" --out "$ICONSET_DIR/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double" "$SRC_ICON" --out "$ICONSET_DIR/icon_${size}x${size}@2x.png" >/dev/null
done
ICNS_PATH="$RELEASE_ROOT/.AppIcon.icns"
iconutil -c icns "$ICONSET_DIR" -o "$ICNS_PATH"
rm -rf "$ICONSET_DIR"

echo "==> [3/4] Assembling & signing ZeroTwo.app bundle..."
APP_DIR="$STAGE_DIR/ZeroTwo.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$ROOT_DIR/target/release/zerotwo-gui" "$APP_DIR/Contents/MacOS/zerotwo-gui"
cp "$ROOT_DIR/target/release/zerotwo-cli" "$APP_DIR/Contents/MacOS/zerotwo-cli"
cp "$ROOT_DIR/target/release/zerotwo-daemon" "$APP_DIR/Contents/MacOS/zerotwo-daemon"
chmod +x "$APP_DIR/Contents/MacOS/zerotwo-gui" \
         "$APP_DIR/Contents/MacOS/zerotwo-cli" \
         "$APP_DIR/Contents/MacOS/zerotwo-daemon"
mv "$ICNS_PATH" "$APP_DIR/Contents/Resources/AppIcon.icns"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>ZeroTwo</string>
  <key>CFBundleDisplayName</key>
  <string>ZeroTwo</string>
  <key>CFBundleIdentifier</key>
  <string>dev.darling.zerotwo</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleExecutable</key>
  <string>zerotwo-gui</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.3</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSScreenCaptureUsageDescription</key>
  <string>ZeroTwo requires Screen Recording permission to stream the desktop and capture AI MCP screenshots.</string>
  <key>NSLocalNetworkUsageDescription</key>
  <string>ZeroTwo uses the local network for zero-config LAN discovery and low-latency P2P QUIC remote control.</string>
</dict>
</plist>
EOF

# Copy standalone CLI & Daemon + double-clickable launcher script
cp "$ROOT_DIR/target/release/zerotwo-daemon" "$STAGE_DIR/zerotwo-daemon"
cp "$ROOT_DIR/target/release/zerotwo-cli" "$STAGE_DIR/zerotwo-cli"
chmod +x "$STAGE_DIR/zerotwo-daemon" "$STAGE_DIR/zerotwo-cli"

cat > "$STAGE_DIR/启动被控端Agent.command" <<'EOF'
#!/usr/bin/env bash
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
echo "===================================================="
echo "  ZeroTwo Controlled-Side Agent (QUIC P2P + MCP)"
echo "  Emergency Stop Shortcut: Ctrl + Alt + Esc"
echo "===================================================="
exec "$DIR/zerotwo-daemon" --port 19020 --rendezvous
EOF
chmod +x "$STAGE_DIR/启动被控端Agent.command"

# Ad-hoc codesign standalone binaries and .app bundle
codesign --force --sign - "$STAGE_DIR/zerotwo-daemon"
codesign --force --sign - "$STAGE_DIR/zerotwo-cli"
codesign --force --deep --sign - "$APP_DIR"

echo "==> [4/4] Packaging DMG and tar.gz archives..."
cp -R "$APP_DIR" "$DMG_STAGE/ZeroTwo.app"
ln -s /Applications "$DMG_STAGE/Applications"
mkdir -p "$DMG_STAGE/CLI-and-Daemon"
cp -p "$STAGE_DIR/zerotwo-daemon" "$DMG_STAGE/CLI-and-Daemon/"
cp -p "$STAGE_DIR/zerotwo-cli" "$DMG_STAGE/CLI-and-Daemon/"
cp -p "$STAGE_DIR/启动被控端Agent.command" "$DMG_STAGE/CLI-and-Daemon/"

DMG_OUT="$RELEASE_ROOT/ZeroTwo-${VERSION}-macos-${ARCH_LABEL}.dmg"
TAR_OUT="$RELEASE_ROOT/ZeroTwo-${VERSION}-macos-${ARCH_LABEL}.tar.gz"
rm -f "$DMG_OUT" "$TAR_OUT"

hdiutil create -volname "ZeroTwo ${VERSION}" \
  -srcfolder "$DMG_STAGE" \
  -ov -format UDZO "$DMG_OUT" >/dev/null
rm -rf "$DMG_STAGE"

tar -C "$STAGE_DIR" -czf "$TAR_OUT" ZeroTwo.app zerotwo-daemon zerotwo-cli "启动被控端Agent.command"

echo "==> macOS packaging complete:"
ls -lh "$DMG_OUT" "$TAR_OUT"
