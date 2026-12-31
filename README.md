<div align="center">

# OTPBar

**A privacy-first macOS menu bar app that finds one-time passcodes in Gmail and puts them one click away.**

[![Build](https://github.com/tanRdev/otpbar/actions/workflows/build.yml/badge.svg)](https://github.com/tanRdev/otpbar/actions/workflows/build.yml)
![macOS](https://img.shields.io/badge/platform-macOS-lightgrey)
[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

![OTPBar showing an empty Recent Codes view](screenshots/otpbar.png)

</div>

OTPBar watches unread Gmail messages, normalizes MIME safely, classifies likely 4–8 digit OTPs, and surfaces recent codes from the menu bar. Gmail access is read-only, processing stays on-device, automatic copying requires consent, and credentials live in macOS Keychain.

> [!IMPORTANT]
> OTPBar v2 is under active development on `main`; no v2 binary has been released. The desktop bootstrap connects encrypted-store migration to the scheduler. Monitoring stays stopped if local startup fails or authorization is not connected. Build from source for development and review, not daily use.

## Highlights

- **Fast menu bar workflow** — Recent codes are available without opening Gmail.
- **Conservative detection** — Bounded MIME parsing and contextual ranking reject dates, phone numbers, prices, order IDs, tracking numbers, attachments, and quoted replies.
- **Native OAuth security** — PKCE, a fresh loopback port per attempt, constant-time state validation, bounded callbacks, and no client secret.
- **Privacy by construction** — Encrypted atomic local snapshots, keyed message identities, redacted diagnostics, payload-free effect metadata, and no OTP replay after restart.
- **Safe clipboard ownership** — Every manual or automatic copy uses one replaceable lease. If the platform cannot prove ownership atomically, expiry fails closed instead of clearing unrelated clipboard content.
- **Least-privilege desktop shell** — A restrictive CSP and command-by-command Tauri capabilities keep direct clipboard and unrelated plugin authority out of the webview.

## Architecture

```text
Gmail (read-only)
    │
    ▼
bounded transport → MIME normalization → OTP classification
                                           │
                                           ▼
                          atomic Seen / History / effect metadata
                                           │
                         ┌─────────────────┴─────────────────┐
                         ▼                                   ▼
                  Recent Codes                         best-effort effects
                                                     (clipboard / notice)
```

The Rust core separates transport, interpretation, persistence, scheduling, authorization, and desktop effects behind typed ports. Crash-sensitive state changes cross an authenticated atomic-store durability barrier before publication or external effects.

For the detailed engineering rationale, see [the modernization specification](docs/modernization-spec.md), [implementation plan](docs/implementation-plan.md), and [architecture decisions](docs/adr/).

## Install

When a working release has been published, download its DMG and SHA256SUMS
from [GitHub Releases](https://github.com/tanRdev/otpbar/releases) and verify
the checksum before installing. Downloads are ad-hoc signed, **not Developer
ID signed or notarized**. If you independently trust the app and macOS blocks
the first launch, use [Apple's per-app Open Anyway guidance](https://support.apple.com/en-us/102445).
See [install and update instructions](docs/release-notes-install.md).
If a working configured release isn't available, build from source below.

## Build from source

### Requirements

- macOS 10.13+
- Xcode Command Line Tools
- Node.js 24.18.0 and npm 11.16.0
- Rust 1.94.0
- Go 1.26.5 for workflow validation
- A Google OAuth **Desktop app** client ID with the Gmail API enabled

```bash
git clone https://github.com/tanRdev/otpbar.git
cd otpbar
npm ci
cp .env.example .env
```

Set the public Desktop client ID in `.env`:

```dotenv
GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
```

Then run:

```bash
npm run tauri dev
```

No Google client secret is used or expected.

## Quality gates

```bash
npm run verify:code
CI=true npm run tauri build -- --bundles app
```

The blocking gate covers formatting, linting, TypeScript, frontend tests, Rust tests, strict Clippy, builds, dependency audits, and GitHub Actions validation.

## Security and privacy

- OAuth tokens are stored as one versioned bundle in macOS Keychain.
- The app requests only `gmail.readonly`.
- Local history uses authenticated encryption and crash-safe replacement.
- Raw Gmail message IDs and OTPs are excluded from durable effect metadata and diagnostic output.
- History retention is independent from the Seen Message ledger used for idempotency.
- Clipboard expiry never uses a read-then-clear race.

Security-sensitive design details and limitations—including APFS/SSD deletion semantics and fail-closed clipboard expiry—are documented in [the specification](docs/modernization-spec.md).

The release workflow requires a real public Google Desktop OAuth client ID, ad-hoc app and DMG signatures, local startup verification, and SHA-256 checksums before publication. Artifacts are not notarized. OTPBar currently uses manual updates; see [the release runbook](docs/releasing.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please run `npm run verify:code` before submitting changes.

## License

[MIT](LICENSE)

_Before publishing, verify the ad-hoc signed application on a clean macOS profile and dedicated test mailbox; source tests or frontend mocks alone do not establish real Google authorization._
