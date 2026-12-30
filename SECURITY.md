# Security Policy

## Project status

MalwareMoat is an early-stage Android security toolkit. It provides local
installed-app and APK inspection, URL-risk heuristics, file-safety checks,
background installed-app inventory review, and (in the hybrid build) an
optional user-started DNS-filtering VPN.

It is not a full antivirus engine, does not inspect other apps' live memory or
processes, and does not provide a definitive malware verdict. Findings are
signals for user review.

## Reporting

Do not publish exploitable vulnerabilities, private data, or weaponized
proof-of-concept material in public issues. Use GitHub private vulnerability
reporting when available, or contact the repository maintainer privately.

Please include the affected version/build variant, Android version, device
model where relevant, reproducible steps, expected behavior, and observed
behavior. Remove personal information, tokens, private URLs, and app data from
logs before sharing.

## Security and privacy design

- Installed-app, APK, URL, and file inspection is performed locally.
- The offline APK must not request the Android `INTERNET` permission.
- The hybrid build may use network access for user-enabled DNS filtering and
  signed threat-feed downloads. It does not use a remote VPN server and does
  not route general application traffic through the local DNS VPN.
- Upstream DNS sockets must be protected before connecting so requests cannot
  loop back into the local VPN. There must be no unprotected-socket fallback.
- Threat-feed data must be authenticated with a release-pinned public key,
  size-limited, version-checked, expiry-checked, and installed atomically.
  Never trust a public key supplied by the feed server.
- Never commit a threat-feed private signing key, release keystore, passwords,
  access tokens, or other credentials to the repository.
- No Accessibility Service, advertising SDK, analytics SDK, or tracking SDK is
  part of the intended design.
- Scan results, installed-app inventories, URLs, and personal data are not
  uploaded by the app.
- The installed-app inventory uses `QUERY_ALL_PACKAGES`; distribution through
  Google Play is subject to the store's restricted-permission eligibility and
  declaration requirements.
- DNS filtering is hostname-based and cannot reliably block ads delivered from
  the same hostname as essential app content, nor all DoH/DoT, hard-coded-IP,
  cached, or server-side ad delivery.

## Release and verification limitations

The repository's CI builds offline and hybrid debug/release variants, runs
unit and emulator instrumentation tests, performs lint, validates APK
permissions and manifests, generates a CycloneDX runtime dependency SBOM, and
runs an OSV dependency scan. CI success does not replace physical-device tests
for VPN lifecycle, network handover, app exceptions, and game compatibility.

The hybrid threat-feed client has verification and secure retrieval
implementation, but a production endpoint and matching pinned public key must
be configured before signed online feed updates can be used. Without that
configuration, local URL heuristics and built-in DNS rules remain available;
do not represent the remote feed as active.

Release APK signing is a separate release operation. The signing identity must
be controlled and backed up by the project owner; signing credentials must be
stored only in protected release infrastructure.
