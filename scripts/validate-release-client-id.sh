#!/usr/bin/env bash
set -euo pipefail

# A Desktop OAuth client ID is public configuration, not a secret. Never
# build a downloadable app with an empty or example client ID.
if [[ ! "${GOOGLE_CLIENT_ID:-}" =~ ^[0-9]+-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$ ]]; then
  echo "Configure the actual public Desktop OAuth GOOGLE_CLIENT_ID repository variable before release." >&2
  exit 1
fi
echo "A public Google OAuth client ID is configured (account eligibility not verified here)."
