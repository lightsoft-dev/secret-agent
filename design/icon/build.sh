#!/bin/sh
# Draws every app icon from app-icon.svg (macOS: uses sips and swift). Run it after you edit that file.
set -eu
cd "$(dirname "$0")"
root=../..
png() { sips -s format png -z "$1" "$1" app-icon.svg --out "$2" >/dev/null; }

png 1024 "$root/apps/ios/SecretAgent/Sources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"
for size in 180 192 512; do png "$size" "$root/pwa/icon-$size.png"; done
swift opaque.swift "$root"/apps/ios/SecretAgent/Sources/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png "$root"/pwa/icon-*.png

# macOS does not mask an icon: the Mac one gets its own rounded tile, with the margin Apple uses.
tile='<rect x="100" y="100" width="824" height="824" rx="185" fill="url(#panel)" stroke="#395653" stroke-width="4"/><g transform="translate(100 100) scale(.8047)">'
sed -e "s|<rect width=\"1024\" height=\"1024\" fill=\"url(#panel)\"/>|$tile|" -e 's|</svg>|</g></svg>|' app-icon.svg > "$root/apps/mac/AppIcon.svg"
grep -q 'scale(.8047)' "$root/apps/mac/AppIcon.svg" || { echo "app-icon.svg has no full-size background rect" >&2; exit 1; }
