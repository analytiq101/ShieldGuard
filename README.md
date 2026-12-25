# ShieldGuard

ShieldGuard is a free, privacy-first Android security toolkit with an offline-first design and a separate hybrid build reserved for optional signed threat-intelligence updates.

## Current capabilities

- **Installed-app permission advisor:** inventories visible installed packages, checks Android runtime permission-grant flags and uses AppOps to confirm selected special access (overlay and app installation), displays risk indicators, and links to each app's Android settings page. It is an advisory score, not a malware verdict.
- **APK metadata inspector:** reads package/version/SDK metadata, declared permissions, and a signer certificate SHA-256 fingerprint from a user-selected APK. Inspection is local and size-limited. Metadata does not prove that an APK is safe.
- **Offline URL risk heuristics:** flags selected suspicious URL patterns locally. It does not contact reputation services, resolve DNS, follow redirects, or prove a site is safe.
- **Network posture checks:** reads Android's active-network capabilities (such as Wi-Fi, validation, captive portal, metering, and VPN transport). It does not inspect router encryption, passwords, firmware, or nearby devices.
- **Local privacy cleanup:** removes only ShieldGuard's dedicated inspection temporary files and clears transient findings from the current screen.

## Privacy and build variants

- No VPN, `VpnService`, Accessibility Service, ads, analytics, tracking, or user accounts.
- Android cloud backup and device-transfer backup are disabled for ShieldGuard app data.
- Offline scanning works without network access. The `offline` APK must not request `android.permission.INTERNET`.
- The `hybrid` variant declares network permission for future user-opt-in signed threat-feed updates. The updater, production signing key, and feed service are **not yet implemented**; no network feed is currently downloaded.
- Scan results and personal data are not uploaded.
- Findings are risk indicators, not proof of malicious or safe behavior.

## Signed threat-feed foundation

The shared verification core validates a bounded payload's SHA-256 digest and ECDSA signature, enforces a monotonically increasing version supplied by the caller, and rejects unsupported schemas. The verifier accepts a trusted public key from its caller; production integration must pin a reviewed public key in the app. Feed parsing, HTTPS transport, opt-in UI, durable anti-rollback storage, atomic database replacement, and the production signing pipeline remain pending. No private signing key belongs in the repository or APK.

## Build and tests

GitHub Actions runs offline analyzer unit tests and release lint, builds offline and hybrid debug/release variants, and checks both offline APK manifests for absence of `android.permission.INTERNET`. Release APKs are minified and resource-shrunk but remain unsigned until a separate protected signing process is configured.

## Platform and distribution

The installed-app inventory uses `QUERY_ALL_PACKAGES`, a restricted Android package-visibility permission. Google Play distribution requires an eligible core use case and policy approval. See [Android package visibility](https://developer.android.com/training/package-visibility).

## Security

See [SECURITY.md](SECURITY.md) for reporting guidance.
