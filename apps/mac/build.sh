#!/bin/bash
# Builds "Secret Agent.app" and a .dmg into apps/mac/dist.
#   SIGN_IDENTITY="Developer ID Application: … (TEAMID)" ./build.sh   # signed for distribution
#   ./build.sh                                                        # ad-hoc signed, for this Mac only
#   NOTARY_PROFILE=name ./build.sh                                    # also notarize (xcrun notarytool store-credentials name)
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
VERSION=${VERSION:-$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)}
APP="dist/Secret Agent.app"
IDENTITY=${SIGN_IDENTITY:--}

(cd "$ROOT" && cargo build --release -p secret-agent)
swift build -c release

rm -rf dist && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp .build/release/SecretAgentMac "$APP/Contents/MacOS/Secret Agent"
cp "$ROOT/target/release/secret-agent" "$APP/Contents/MacOS/secret-agent"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Secret Agent</string>
  <key>CFBundleDisplayName</key><string>Secret Agent</string>
  <key>CFBundleIdentifier</key><string>dev.lightsoft.secret-agent</string>
  <key>CFBundleExecutable</key><string>Secret Agent</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>Apache License 2.0</string>
</dict>
</plist>
PLIST

# The helper first, then the app. The hardened runtime is required for notarization.
RUNTIME=(); [ "$IDENTITY" != "-" ] && RUNTIME=(--options runtime --timestamp)
codesign --force ${RUNTIME[@]+"${RUNTIME[@]}"} --sign "$IDENTITY" "$APP/Contents/MacOS/secret-agent"
codesign --force ${RUNTIME[@]+"${RUNTIME[@]}"} --sign "$IDENTITY" "$APP"
codesign --verify --deep --strict "$APP"

DMG="dist/Secret-Agent-$VERSION-$(uname -m).dmg"
STAGE=$(mktemp -d); cp -R "$APP" "$STAGE/"; ln -s /Applications "$STAGE/Applications"
hdiutil create -quiet -volname "Secret Agent" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
rm -rf "$STAGE"
[ "$IDENTITY" != "-" ] && codesign --force --timestamp --sign "$IDENTITY" "$DMG"

if [ -n "${NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$DMG" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG"
fi
echo "built $DMG"
