# ShieldGuard

ShieldGuard is a free, privacy-first Android security toolkit with an offline-first design and a separate hybrid build reserved for optional signed threat-intelligence updates.

## Current capabilities

- **Installed-app permission advisor:** inventories visible installed packages, checks Android runtime permission-grant flags and uses AppOps to confirm selected special access (overlay and app installation), displays risk indicators, and links to each app's Android settings page. It is an advisory score, not a malware verdict.
- **APK inspection:** runs a bounded ZIP preflight in an isolated, permissionless Android process using a read-only file descriptor. It checks central/local directory agreement, safe entry paths, duplicate names, compression methods and ratios, total expanded size, CRCs, and basic manifest/DEX/ELF headers before Android package metadata and signer SHA-256 are read. This is structural validation, not a malware verdict.
- **Offline URL risk checks:** flags selected suspicious URL patterns and, when a signed feed is downloaded, exact URL matches against verified-online PhishTank phishing entries. It does not contact reputation services while checking a URL, resolve DNS, follow redirects, or prove a site is safe.
- **Network posture checks:** reads Android's active-network capabilities (such as Wi-Fi, validation, captive portal, metering, and VPN transport). It does not inspect router encryption, passwords, firmware, or nearby devices.
- **Local privacy cleanup:** removes only ShieldGuard's dedicated inspection temporary files and clears transient findings from the current screen.

## Privacy and build variants

- No VPN, `VpnService`, Accessibility Service, ads, analytics, tracking, or user accounts.
- Android cloud backup and device-transfer backup are disabled for ShieldGuard app data.
- Offline scanning works without network access. The `offline` APK must not request `android.permission.INTERNET`.
- The `hybrid` variant provides a manual, opt-in HTTPS updater for a signed PhishTank verified-online phishing URL feed. Updates are off by default, never upload checked URLs, reject redirects, verify ECDSA P-256 signatures and SHA-256 before parsing, enforce monotonic versions, and atomically retain the last-known-good feed. No background polling is used.
- Scan results and personal data are not uploaded.
- Findings are risk indicators, not proof of malicious or safe behavior.

## Signed threat-feed updates

The hybrid build can manually download a signed PhishTank feed after the user explicitly enables updates. The payload contains SHA-256 hashes of exact verified-online phishing URLs, not raw URLs. URL checks remain local; no user-entered URL is sent to PhishTank. The offline build has no `INTERNET` permission and no update UI.

The publisher runs once daily and can also be started manually. It uses PhishTank's free verified-online data endpoint, filters entries marked both verified and online, and publishes compact gzip-compressed URL hashes. PhishTank documents commercial use of its data as available without charge; see its [terms](https://www.phishtank.org/terms.php) and [developer feed documentation](https://www.phishtank.org/developer_info.php). The app attributes the feed to PhishTank.

**One-time repository setup:** add the private P-256 PEM key as the Actions repository secret `SHIELDGUARD_FEED_SIGNING_KEY` (Settings → Secrets and variables → Actions). Keep the private key offline as a backup. The matching public key is pinned in the app; the private key is never committed or packaged. The publisher skips publication until this secret is configured. The initial signed bootstrap feed is empty; verified phishing matches become active after the first successful publisher run. PhishTank limits downloads without an application key to a few per day, so this publisher is scheduled once daily.

This is a phishing-URL reputation check, not a full antivirus engine or proof that a URL is safe.

## Build and tests

GitHub Actions runs offline analyzer unit tests and release lint, builds offline and hybrid debug/release variants, and checks both offline APK manifests for absence of `android.permission.INTERNET`. Release APKs are minified and resource-shrunk but remain unsigned until a separate protected signing process is configured.

## Platform and distribution

The installed-app inventory uses `QUERY_ALL_PACKAGES`, a restricted Android package-visibility permission. Google Play distribution requires an eligible core use case and policy approval. See [Android package visibility](https://developer.android.com/training/package-visibility).

## Security

See [SECURITY.md](SECURITY.md) for reporting guidance.
