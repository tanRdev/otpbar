#!/usr/bin/env bash
set -euo pipefail
app="${1:?app path required}"
out="${2:?output directory required}"
name="${3:?disk image filename required}"
[[ "$name" == OTPBar-*.dmg && "$name" != */* ]]
codesign --verify --deep --strict --verbose=2 "$app"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
scratch="$(mktemp -d)"
mounted=""
cleanup() {
  if [[ -n "$mounted" ]]; then hdiutil detach "$mounted" >/dev/null || true; fi
  rm -rf "$scratch"
}
trap cleanup EXIT
mkdir "$scratch/stage" "$scratch/mount"
ditto "$app" "$scratch/stage/OTPBar.app"
ln -s /Applications "$scratch/stage/Applications"
hdiutil create -volname OTPBar -srcfolder "$scratch/stage" -format UDZO -ov "$out/$name"
codesign --force --sign - --timestamp=none "$out/$name"
codesign --verify --verbose=2 "$out/$name"
hdiutil verify "$out/$name"
# Verify the app actually delivered inside the disk image, not just its input.
hdiutil attach -readonly -nobrowse -mountpoint "$scratch/mount" "$out/$name"
mounted="$scratch/mount"
codesign --verify --deep --strict --verbose=2 "$mounted/OTPBar.app"
cmp "$app/Contents/MacOS/otpbar" "$mounted/OTPBar.app/Contents/MacOS/otpbar"
hdiutil detach "$mounted"
mounted=""
(cd "$out"; shasum -a 256 "$name" > SHA256SUMS; shasum -a 256 -c SHA256SUMS)
