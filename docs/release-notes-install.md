## Important: this download is not notarized

The app is ad-hoc signed for integrity. It is **not** signed with an Apple Developer ID or notarized by Apple. macOS may refuse the first launch; the signature and checksum alone do not establish publisher identity or independently confirm safety.

### Install

1. Download the DMG and SHA256SUMS from this repository's official GitHub release.
2. In Terminal, from the download directory:

   ```sh
   shasum -a 256 -c SHA256SUMS
   ```

   Continue only if the DMG reports OK. A mismatch means discard the download.
3. Mount the DMG, then drag OTPBar to Applications.
4. Open OTPBar and use its Google sign-in only if you trust this project's source and the published artifact. If the Mac blocks the developer-identification check and you have independently decided to trust the app, follow [Apple's per-app Open Anyway instructions](https://support.apple.com/en-us/102445). Do not disable Gatekeeper or erase download quarantine. Stop if macOS reports that the app is damaged or contains malware.

Google OAuth uses a public Desktop client ID configured by the maintainer. The app does not require your Google password to be supplied to this repository.

Updates are manual. Preserve your local data and Keychain before upgrading; ad-hoc signatures may result in a new Keychain access prompt. Review it rather than blindly granting access. See the [release runbook](https://github.com/tanRdev/otpbar/blob/main/docs/releasing.md).
