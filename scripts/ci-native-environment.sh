#!/usr/bin/env bash
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -d "${RUNNER_TEMP:-/nonexistent}" ]] || {
  echo "Native environment probe only runs on ephemeral GitHub-hosted workers." >&2
  exit 1
}
[[ "$(uname -s)" == Darwin ]]
scratch="$(mktemp -d "$RUNNER_TEMP/otpbar-probe.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/Probe.app/Contents/MacOS" "$scratch/home"
cat > "$scratch/Probe.app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>probe</string>
<key>CFBundleIdentifier</key><string>com.otpbar.ci.environmentprobe</string>
<key>CFBundleName</key><string>OTPBar CI Probe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
xcrun swiftc -framework AppKit -framework WebKit scripts/ci-native-environment.swift -o "$scratch/Probe.app/Contents/MacOS/probe"
codesign --force --sign - --timestamp=none --options runtime --entitlements src-tauri/build/entitlements.plist "$scratch/Probe.app"
codesign --verify --strict "$scratch/Probe.app"
python3 - "$scratch" <<'PY'
import os, pathlib, subprocess, sys
scratch = pathlib.Path(sys.argv[1])
env = dict(os.environ, HOME=str(scratch / "home"), CFFIXED_USER_HOME=str(scratch / "home"))
print("Native fixture platform:", subprocess.check_output(["sw_vers", "-productVersion"], text=True).strip(), os.uname().machine, flush=True)
try:
    result = subprocess.run([str(scratch / "Probe.app/Contents/MacOS/probe")], cwd=scratch, env=env, timeout=40)
except subprocess.TimeoutExpired:
    print("Independent AppKit/WebKit fixture timed out.", file=sys.stderr)
    sys.exit(1)
if result.returncode:
    print(f"Independent AppKit/WebKit fixture exited {result.returncode}.", file=sys.stderr)
    sys.exit(1)
PY
