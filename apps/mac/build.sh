#!/bin/bash
# Builds "Secret Agent.app" and a .dmg into apps/mac/dist.
#   ./build.sh                      # local testing only
#   SIGN_IDENTITY="Developer ID Application: … (TEAMID)" NOTARY_PROFILE=name ./build.sh --distribution
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
VERSION=${VERSION:-$(grep -m1 '^version' "$ROOT/Cargo.toml" | cut -d'"' -f2)}
APP="dist/Secret Agent.app"
IDENTITY=${SIGN_IDENTITY:--}
PROFILE=${NOTARY_PROFILE:-}

if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --distribution ) ]]; then
  echo "Usage: $0 [--distribution]" >&2
  exit 2
fi
if [[ ( ${1:-} == --distribution || -n "$PROFILE" ) && ( "$IDENTITY" == - || -z "$PROFILE" ) ]]; then
  echo "Distribution requires both SIGN_IDENTITY (Developer ID Application) and NOTARY_PROFILE." >&2
  exit 2
fi

# Rust embeds source paths in diagnostics. Encode flags separately so paths can contain spaces.
(
  cd "$ROOT"
  sep=$'\x1f' # Cargo uses the unit separator between encoded flags.
  flags=${RUSTFLAGS:-}
  flags=${CARGO_ENCODED_RUSTFLAGS-${flags// /$sep}}
  flags="${flags:+$flags$sep}--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
  export CARGO_ENCODED_RUSTFLAGS="${flags}${sep}--remap-path-prefix=$ROOT=."
  cargo build --release -p secret-agent
)
swift build -c release

rm -rf dist && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
# Drop local Swift object paths from the packaged copy before signing.
strip -S -o "$APP/Contents/MacOS/Secret Agent" .build/release/SecretAgentMac
cp "$ROOT/target/release/secret-agent" "$APP/Contents/MacOS/secret-agent"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ICONSET="$STAGE/AppIcon.iconset"
mkdir "$ICONSET" "$STAGE/dmg"
for size in 16 32 128 256 512; do
  base="$ICONSET/icon_${size}x${size}"
  sips -s format png -z "$size" "$size" AppIcon.svg --out "$base.png" >/dev/null
  sips -s format png -z "$((size * 2))" "$((size * 2))" AppIcon.svg --out "$base@2x.png" >/dev/null
done
iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$ICONSET"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Secret Agent</string>
  <key>CFBundleDisplayName</key><string>Secret Agent</string>
  <key>CFBundleIdentifier</key><string>dev.lightsoft.secret-agent</string>
  <key>CFBundleExecutable</key><string>Secret Agent</string>
  <key>CFBundleIconFile</key><string>AppIcon.icns</string>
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

DMG="$STAGE/Secret-Agent.dmg"
OUTPUT="dist/Secret-Agent-$VERSION-$(uname -m)"
cp -R "$APP" "$STAGE/dmg/"
ln -s /Applications "$STAGE/dmg/Applications"
hdiutil create -quiet -volname "Secret Agent" -srcfolder "$STAGE/dmg" -ov -format UDZO "$DMG"
[ "$IDENTITY" != "-" ] && codesign --force --timestamp --sign "$IDENTITY" "$DMG"

if [[ -n "$PROFILE" ]]; then
  xcrun notarytool submit "$DMG" --keychain-profile "$PROFILE" --wait
  xcrun stapler staple "$DMG"
  xcrun stapler validate "$DMG"
  codesign --verify --strict "$DMG"
  spctl --assess --type open --context context:primary-signature --verbose=2 "$DMG"
  spctl --assess --type execute --verbose=2 "$APP"
else
  OUTPUT="$OUTPUT-local"
  echo "Local testing only. This DMG is not notarized and Gatekeeper may block downloads." >&2
fi
mv "$DMG" "$OUTPUT.dmg"
echo "built $OUTPUT.dmg"
