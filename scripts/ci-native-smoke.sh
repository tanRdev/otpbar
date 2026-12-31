#!/usr/bin/env bash
set -euo pipefail
# Full app startup touches the default Keychain. Never run this test in the
# owner's login session. Only GitHub's ephemeral macOS worker is supported.
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && -d "${RUNNER_TEMP:-/nonexistent}" ]] || {
  echo "Native smoke requires an ephemeral GitHub-hosted macOS runner." >&2
  exit 1
}
[[ "$(uname -s)" == Darwin ]]
app="${1:?app path required}"
expected="${2:-configuration_missing}"
scratch="$(mktemp -d "$RUNNER_TEMP/otpbar-smoke.XXXXXX")"
runner_home="$HOME"
# All logs are from this isolated test process. Record only its output and
# relevant OS crash summaries, not other processes or Keychain contents.
touch "$scratch/started"
report_fixture_failure() {
  echo "Native fixture failed on $(sw_vers -productVersion) ($(uname -m))." >&2
  if [[ -f "$logfile" ]]; then
    tail -100 "$logfile" | sed -e "s|$scratch|[fixture]|g" -e "s|$runner_home|[runner]|g" >&2
  fi
  python3 - "$runner_home" "$scratch" <<'PYREPORT'
import json, pathlib, sys, time
# Reports are generated asynchronously. Select only this process and this run.
runner, fixture = map(pathlib.Path, sys.argv[1:])
start = (fixture / "started").stat().st_mtime
time.sleep(3)
for home in (runner, fixture / "home"):
    directory = home / "Library/Logs/DiagnosticReports"
    if not directory.exists():
        continue
    for path in directory.glob("otpbar*.ips"):
        if path.stat().st_mtime < start:
            continue
        try:
            lines = path.read_text().splitlines()
            crash = json.loads("\n".join(lines[1:]))
            summary = {key: crash.get(key) for key in ("exception", "termination", "faultingThread")}
            thread = crash.get("faultingThread")
            if isinstance(thread, int):
                frames = crash.get("threads", [])[thread].get("frames", [])[:12]
                summary["frames"] = [frame.get("symbol", "[unknown]") for frame in frames]
            text=json.dumps(summary, ensure_ascii=False).replace(str(runner), "[runner]").replace(str(fixture), "[fixture]")
            print("Fixture crash summary:", text, file=sys.stderr)
        except (OSError, json.JSONDecodeError, IndexError, ValueError):
            print("Fixture crash report present but unavailable in expected format.", file=sys.stderr)
PYREPORT
}
keychain="$scratch/smoke.keychain-db"
previous_default="$(security default-keychain -d user | tr -d '"' | sed 's/^ *//')"
previous_list=()
while IFS= read -r item; do
  item="$(printf '%s' "$item" | tr -d '"' | sed 's/^ *//')"
  [[ -n "$item" ]] && previous_list+=("$item")
done < <(security list-keychains -d user)
pid=""
stop_fixture() {
  if [[ -z "$pid" ]]; then return; fi
  kill -TERM "$pid" 2>/dev/null || true
  for _wait in $(seq 1 10); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid" 2>/dev/null || true
  fi
  wait "$pid" 2>/dev/null || true
  pid=""
}
cleanup() {
  stop_fixture
  if [[ -n "$previous_default" ]]; then security default-keychain -d user -s "$previous_default" || true; fi
  if (( ${#previous_list[@]} )); then security list-keychains -d user -s "${previous_list[@]}" || true; fi
  security delete-keychain "$keychain" >/dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT
# Generate a throwaway password for a scratch Keychain, not a real credential.
password="$(openssl rand -hex 24)"
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security default-keychain -d user -s "$keychain"
security list-keychains -d user -s "$keychain"
unset password
mkdir -p "$scratch/home" "$scratch/cwd"
app="$(cd "$(dirname "$app")" && pwd)/$(basename "$app")"
case "$expected" in
  configuration_missing) auth_signal=ConfigurationMissing ;;
  disconnected) auth_signal=Disconnected ;;
  *) exit 2 ;;
esac
for launch in 1 2; do
  logfile="$scratch/run-$launch.log"
  (cd "$scratch/cwd"; exec env HOME="$scratch/home" CFFIXED_USER_HOME="$scratch/home" RUST_LOG=info RUST_BACKTRACE=1 \
    "$app/Contents/MacOS/otpbar") >"$logfile" 2>&1 &
  pid=$!
  ready=false
  for _i in $(seq 1 45); do
    kill -0 "$pid" 2>/dev/null || break
    if grep -Fq "Desktop menu bar initialized; local history ready: true" "$logfile" &&
      grep -Fq "Authorization state: $auth_signal" "$logfile"; then ready=true; break; fi
    sleep 1
  done
  if [[ "$ready" != true ]]; then
    report_fixture_failure
    echo "Native startup did not reach an initialized menu bar, ready fixture history and expected authorization state." >&2
    exit 1
  fi
  sleep 2
  kill -0 "$pid"
  echo "Native launch $launch: menu bar initialized, isolated history ready, expected no-account authorization state."
  stop_fixture
done
