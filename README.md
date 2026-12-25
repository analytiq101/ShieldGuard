# ShieldGuard

Privacy-first Android security toolkit. The initial release establishes an offline-capable installed-app security advisor, with a separate hybrid build variant reserved for optional signed threat-intelligence updates.

## Principles

- No VPN, `VpnService`, Accessibility Service, ads, analytics, or tracking.
- Local scanning works without network access.
- The `offline` APK must contain no `INTERNET` permission. The `hybrid` variant declares network access only to support a future opt-in threat-feed updater; no scan results or personal data are uploaded.
- Findings are risk indicators, not malware verdicts. Permission use alone cannot prove an app is malicious or safe.
- Prefer latest stable, compatible dependencies; avoid preview releases in production builds.

## Initial scope

The first build provides a local installed-app inventory and permission-risk advisor. APK file inspection, URL/phishing analysis, Wi-Fi posture checks, and signed threat-feed updates are planned for later, independently tested milestones. No such capability is claimed until implemented and verified.

## Build

Use the GitHub Actions workflow to build `offlineDebug` and `hybridDebug`. The workflow also tests the risk analyzer and checks the merged offline APK manifest for absence of `android.permission.INTERNET`.

## Platform and distribution notes

The installed-app inventory uses `QUERY_ALL_PACKAGES`, a restricted Android package-visibility permission. Google Play distribution requires an eligible core use case and Play policy approval; sideloaded builds are not subject to Play review but remain subject to Android platform behavior.

## Security

See [SECURITY.md](SECURITY.md) for reporting guidance and [the Android package visibility documentation](https://developer.android.com/training/package-visibility) for platform constraints.
