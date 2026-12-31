# Releasing OTPBar

OTPBar does not use paid Apple Developer ID signing or Apple notarization.
The release builds a universal macOS app, applies ad-hoc integrity signatures,
verifies the app and the disk image, tests native startup in a disposable
GitHub-hosted profile, and publishes SHA-256 checksums.

Ad-hoc signing is not independently verified publisher identity. The release
notes and [README](../README.md) explain Gatekeeper and Apple's per-app
guidance. Do not instruct users to disable Gatekeeper, modify security policy
globally or strip quarantine flags.

## Required public OAuth configuration

A working download requires the maintainer's actual Google OAuth **Desktop
app client ID** with Gmail API enabled, an appropriate OAuth consent screen,
and intended user eligibility. A missing or example client ID blocks releases
before any build; an app with no OAuth configuration cannot sign in.

In this repository's **Settings → Secrets and variables → Actions → Variables**,
set the repository variable named GOOGLE_CLIENT_ID to the public desktop
client ID (not a client secret). The ID is compiled into the binary, so don't
put a user token, password, client secret, or other credential in that field.
Verify the desktop client and Gmail read-only consent configuration yourself.
No Apple signing credentials are needed.

## Release checklist

1. Make sure the source branch is green in build-and-test and that the fresh
   native startup fixture passed.
2. Confirm the actual Google Desktop app client ID and consent configuration.
3. On a disposable macOS test profile with a dedicated test mailbox, build and
   test sign-in, disconnect/restart, and OTP receiving. Do not perform these
   checks against personal mailbox/keychain data. User-level app interactions
   and OAuth are separate from the automated fixture coverage. Test on both
   Intel and Apple Silicon before advertising both.
4. Keep the same version in package.json, its lockfile root entry,
   src-tauri/Cargo.toml, its Cargo.lock package entry, and
   src-tauri/tauri.conf.json.
5. Run all existing source and dependency gates before tagging:

   ```bash
   npm ci
   npm run verify:code
   ```

6. Commit and push the reviewed version to main. Only tag after all checks:

   ```bash
   git tag -a vX.Y.Z -m "OTPBar vX.Y.Z"
   git push origin vX.Y.Z
   ```

The tag workflow re-runs source gates, builds the universal bundle, verifies
both architectures, signs and verifies its contents, validates native
startup/restart on a fresh Intel hosted macOS worker with a throwaway
Keychain, mounts the assembled DMG read-only and checks its delivered app.
The SHA256SUMS file covers the final disk image. Publication fails closed if
any gate fails. No automatic tag creation, notarization, or Developer ID
certification is claimed.

## Native and synthetic verification

The existing native startup fixture tests exercise the production state
initialization with fake secrets, migrated legacy records across restarts,
busy state, corrupt records and a missing key.

Before the build, an independent AppKit/WebKit probe creates a native status
item, a transparent native window and a local HTML/JavaScript view, verifying
the worker's GUI capabilities without accessing OTPBar storage. The separate
hosted startup script launches the actual built app with a fresh state
directory and temporary Keychain. It checks menu initialization,
local readiness and the expected no-account authorization status twice.
It must never run on the maintainer's everyday macOS login. It does not
authenticate to Google, read email, certify Gatekeeper trust, click through
the visible tray UI, or verify the Apple Silicon runtime on an Intel worker.

## Update policy

OTPBar has no in-app updater. Download newer versions from the official
repository and verify checksums each time. The ad-hoc signature provides
integrity checks, not stable Apple-certified developer identity. Updating may
require another per-app Gatekeeper approval or Keychain access decision.
Preserve existing records and credentials and don't delete them to force an
update.
