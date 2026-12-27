# ShieldGuard

Privacy-first Android security toolkit with offline-first, on-device analysis.

## Principles
- No VPN, `VpnService`, Accessibility Service, ads, analytics, or tracking.
- Installed-app and APK analysis runs locally. The offline APK has no `INTERNET` permission.
- The hybrid flavor reserves network access for a future opt-in signed threat-intelligence updater; downloading and scheduled updates are not implemented yet.
- No scan results or personal data are uploaded.
- Findings are review indicators, not malware verdicts. Permission declarations and certificate fingerprints do not establish whether an app is malicious or trustworthy.
- Production dependencies use stable versions verified as a compatible toolchain; preview releases are excluded.

## Implemented checks
- Installed-app inventory with declared sensitive permissions, runtime grant-state labels, and current signer SHA-256 fingerprints.
- Permission-based review scoring that excludes denied runtime permissions, includes granted runtime permissions, and conservatively includes unknown and special-access capabilities. Scores are review indicators, not proof of malicious behavior.
- Bounded APK ZIP/container inspection without extracting or executing entries.
- Android package metadata inspection for package/version/SDK data, debuggable and backup flags, cleartext manifest flag, requested permissions, and signer fingerprints.
- Independent cryptographic APK signing verification with verified signing schemes, signer SHA-256 fingerprints, and a cross-check against Android's package-parser signer metadata.
- Local URL heuristics for malformed addresses, deceptive URL structures, IP literals, IDNs, private/local hosts, unusual ports, and other review signals.
- ECDSA-signed threat-feed verification and domain matching are implemented as a library module, but no production trust key, feed endpoint, updater, or persisted feed is configured.

## Important limitations
- APK inspection does not execute code, fully reverse engineer DEX/native code, or produce a malware verdict. Cryptographic signature verification establishes integrity under the signing key, not publisher identity or app safety; signer metadata disagreement is flagged for review.
- A signer fingerprint identifies certificate bytes only; it does not prove publisher identity or reputation.
- The cleartext manifest flag may be overridden by Android Network Security Config on Android 7.0 and newer. ShieldGuard reports the flag but does not parse domain-specific Network Security Config rules.
- URL checks are local heuristics. No live reputation service, browser interception, automatic navigation blocking, or threat-feed download is active. A URL with no local warning is not guaranteed safe.
- The app inventory uses `QUERY_ALL_PACKAGES`, a restricted Android package-visibility permission. Google Play distribution requires an eligible core use case and policy approval. See [Android package visibility](https://developer.android.com/training/package-visibility).

## Build and validation
GitHub Actions builds offline and hybrid variants, runs unit tests and Android emulator instrumentation tests, performs lint, checks that the offline APK does not request `INTERNET`, generates a runtime dependency SBOM, and scans Android runtime dependencies with OSV.

## Security
See [SECURITY.md](SECURITY.md) for reporting guidance.
