#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
swift build -c release
APP=build/MacCleaner.app
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
BIN="$(swift build -c release --show-bin-path)"
cp "$BIN/MacCleaner" "$APP/Contents/MacOS/MacCleaner"
cp "$BIN/MacCleanerHelper" "$APP/Contents/MacOS/MacCleanerHelper"
mkdir -p "$APP/Contents/Library/LaunchDaemons"
cp LaunchDaemons/com.tedji.MacCleaner.Helper.plist "$APP/Contents/Library/LaunchDaemons/"
[ -f Icon/AppIcon.icns ] || Icon/make_icns.sh
cp Icon/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cp Resources/rules.json "$APP/Contents/Resources/rules.json"
cat > "$APP/Contents/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>MacCleaner</string>
<key>CFBundleIdentifier</key><string>com.tedji.MacCleaner</string>
<key>CFBundleName</key><string>MacCleaner</string>
<key>CFBundleDisplayName</key><string>MacCleaner</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.2.0</string>
<key>CFBundleVersion</key><string>5</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSPrincipalClass</key><string>NSApplication</string>
<key>NSDesktopFolderUsageDescription</key><string>MacCleaner never scans Desktop in v1.</string>
</dict></plist>
PL
# Prefer a STABLE identity so TCC grants (Full Disk Access) survive rebuilds; fall back to ad-hoc.
IDENT="${SIGN_IDENTITY:-}"
if [ -z "$IDENT" ]; then
  for pat in "MacCleaner Local Dev" "Developer ID Application" "Apple Development"; do
    IDENT="$(security find-identity -v -p codesigning | grep "$pat" | head -1 | sed -E 's/.*"(.*)".*/\1/' || true)"
    [ -n "$IDENT" ] && break
  done
fi
IDENT="${IDENT:--}"; echo "Signing identity: $IDENT"
codesign --force --sign "$IDENT" --timestamp=none --identifier com.tedji.MacCleaner.Helper -o runtime "$APP/Contents/MacOS/MacCleanerHelper"
codesign --force --sign "$IDENT" --timestamp=none --identifier com.tedji.MacCleaner -o runtime "$APP"
codesign --verify --strict --deep "$APP" && echo "Built $APP"
