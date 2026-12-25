# ShieldGuard

Privacy-first Android security toolkit. The initial release establishes an offline-capable installed-app security advisor, with a separate hybrid build variant reserved for optional signed threat-intelligence updates.

## Principles
- No VPN, `VpnService`, Accessibility Service, ads, analytics, or tracking.
- Local scanning works without network access.
- The `offline` APK must contain no `INTERNET` permission. The `hybrid` variant declares network access only for future opt-in threat updates.
- No scan results or personal data are uploaded.
- Findings are risk indicators, not malware verdicts. Permission use alone cannot prove an app is malicious or safe.
- Production dependencies use latest stable versions that are verified compatible; preview releases are excluded.

## Initial scope
The first build provides a local installed-app inventory and permission-risk advisor. APK file inspection, URL/phishing analysis, Wi-Fi posture checks, and signed threat-feed updates are later milestones and are not claimed until implemented and tested.

## Build
GitHub Actions builds `offlineDebug` and `hybridDebug`, runs analyzer unit tests, and checks the merged offline APK manifest for absence of `android.permission.INTERNET`.

## Platform and distribution
The inventory uses `QUERY_ALL_PACKAGES`, a restricted Android package-visibility permission. Google Play distribution requires an eligible core use case and policy approval. See [Android package visibility](https://developer.android.com/training/package-visibility).

## Security
See [SECURITY.md](SECURITY.md) for reporting guidance.
