#!/usr/bin/env bash
set -euo pipefail
app="${1:?usage: sign-local-macos-app.sh /path/to/OTPBar.app}"
[[ -d "$app" && "$app" == */OTPBar.app ]]
plutil -lint "$app/Contents/Info.plist"
# This is an integrity signature without an Apple Developer ID or Team ID.
# Preserve the app's existing entitlements and hardened runtime configuration.
entitlements="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/src-tauri/build/entitlements.plist"
codesign --force --sign - --timestamp=none --options runtime --entitlements "$entitlements" "$app"
codesign --verify --deep --strict --verbose=2 "$app"
codesign -dv --verbose=4 "$app" 2>&1 | grep -F 'Signature=adhoc'
