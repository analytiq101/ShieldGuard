# MalwareMoat

Privacy-first Android security toolkit with offline-first, on-device analysis.

## Principles
- No remote VPN server, Accessibility Service, ads, analytics, or tracking. The hybrid flavor includes an optional user-started local DNS-filtering `VpnService`; it routes only DNS requests for filtering and does not tunnel general traffic.
- Installed-app and APK analysis runs locally. The offline APK has no `INTERNET` permission.
- The hybrid flavor has network access for signed threat-feed updates and the optional local DNS filter. Allowed DNS lookups are forwarded to Cloudflare public DNS (1.1.1.1, with 1.0.0.1 fallback); no subscription or remote VPN server is used. No threat-feed endpoint or signing key is configured yet.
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
- ECDSA-signed threat-feed verification and domain matching are implemented as a library module, but no production trust key or feed endpoint is configured. The local DNS blocker currently uses a small built-in first-party domain rule set; automatic ad-list updates are not configured.
- Per-app and per-game exceptions for the local DNS-filter VPN. Users can search installed packages and exempt selected apps; Android routes excluded apps outside this VPN. Exception choices are stored locally and apply after the VPN is restarted. These exceptions do not disable MalwareMoat's URL analysis or installed-app scanner.

## Important limitations
- APK inspection does not execute code, fully reverse engineer DEX/native code, or produce a malware verdict. Cryptographic signature verification establishes integrity under the signing key, not publisher identity or app safety; signer metadata disagreement is flagged for review.
- A signer fingerprint identifies certificate bytes only; it does not prove publisher identity or reputation.
- The cleartext manifest flag may be overridden by Android Network Security Config on Android 7.0 and newer. MalwareMoat reports the flag but does not parse domain-specific Network Security Config rules.
- URL checks are local heuristics. A URL with no local warning is not guaranteed safe. DNS ad blocking is domain-based and cannot reliably remove ads served from the same host as game content, hard-coded/in-app ads, or DNS-over-HTTPS/private-DNS traffic. It may affect game features that depend on blocked ad networks. The offline flavor does not include system-wide DNS filtering.
- The app inventory uses `QUERY_ALL_PACKAGES`, a restricted Android package-visibility permission. Google Play distribution requires an eligible core use case and policy approval. See [Android package visibility](https://developer.android.com/training/package-visibility).

## Build and validation
GitHub Actions builds offline and hybrid variants, runs unit tests and Android emulator instrumentation tests, performs lint, checks that the offline APK does not request `INTERNET`, generates a runtime dependency SBOM, and scans Android runtime dependencies with OSV.

## Security
See [SECURITY.md](SECURITY.md) for reporting guidance.
