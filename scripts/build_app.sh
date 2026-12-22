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
    <key>CFBundleIconFile</key>
    <string>Steamless</string>
    <key>CFBundleIconName</key>
    <string>Steamless</string>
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

if [ -d "$ROOT_DIR/assets/Steamless.icon" ]; then
    if xcrun --find actool >/dev/null 2>&1; then
        echo "Compiling the Light, Dark, Clear, and Tinted app icon variants..."
        PARTIAL_PLIST="$(mktemp "$DIST_DIR/icon-partial.XXXXXX")"
        xcrun actool "$ROOT_DIR/assets/Steamless.icon" \
            --compile "$APP_DIR/Contents/Resources" \
            --platform macosx \
            --minimum-deployment-target 14.0 \
            --app-icon Steamless \
            --compress-pngs \
            --enable-on-demand-resources NO \
            --development-region en \
            --target-device mac \
            --output-partial-info-plist "$PARTIAL_PLIST" \
            --output-format human-readable-text
        /usr/libexec/PlistBuddy -c "Delete :CFBundleIconFile" "$APP_DIR/Contents/Info.plist" 2>/dev/null || true
        /usr/libexec/PlistBuddy -c "Delete :CFBundleIconName" "$APP_DIR/Contents/Info.plist" 2>/dev/null || true
        /usr/libexec/PlistBuddy -c "Merge \"$PARTIAL_PLIST\"" "$APP_DIR/Contents/Info.plist"
        rm -f "$PARTIAL_PLIST"
    elif [ "${CI:-}" = "true" ]; then
        echo "Error: Xcode with actool is required to build the dynamic app icon." >&2
        exit 1
    elif [ -f "/Applications/Steamless.app/Contents/Resources/Assets.car" ]; then
        echo "Preserving CI-compiled dynamic icon (Assets.car) from /Applications/Steamless.app..."
        cp "/Applications/Steamless.app/Contents/Resources/Assets.car" "$APP_DIR/Contents/Resources/Assets.car"
        if [ -f "/Applications/Steamless.app/Contents/Resources/Steamless.icns" ]; then
            cp "/Applications/Steamless.app/Contents/Resources/Steamless.icns" "$APP_DIR/Contents/Resources/Steamless.icns"
        fi
    else
        echo "Warning: actool is unavailable; skipping dynamic icon compilation for this local build." >&2
    fi
fi

codesign --force --deep --sign - "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"

echo "Built:"
echo "  $APP_DIR"
echo "  $DIST_DIR/steamless"
