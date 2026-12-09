#!/usr/bin/env zsh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="1.0.0"
BUNDLE_ID="com.steamless.macos"
DIST_DIR="$ROOT_DIR/dist"
APP_DIR="$DIST_DIR/Steamless.app"

cd "$ROOT_DIR"

echo "Building release arm64 binaries..."
swift build -c release -Xswiftc -Osize -Xlinker -dead_strip --product steamless
swift build -c release -Xswiftc -Osize -Xlinker -dead_strip --product SteamlessApp

rm -rf "$DIST_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp .build/release/SteamlessApp "$APP_DIR/Contents/MacOS/SteamlessApp"
cp .build/release/steamless "$DIST_DIR/steamless"

strip -rSTx "$APP_DIR/Contents/MacOS/SteamlessApp" || true
strip -rSTx "$DIST_DIR/steamless" || true

cat > "$APP_DIR/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>SteamlessApp</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Steamless</string>
    <key>CFBundleDisplayName</key>
    <string>Steamless</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$APP_DIR" >/dev/null 2>&1 || true

echo "Built:"
echo "  $APP_DIR"
echo "  $DIST_DIR/steamless"
