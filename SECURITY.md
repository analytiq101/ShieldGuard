# Security Policy

## Scope
ShieldGuard is an early-stage Android security toolkit. The initial release is a local installed-app permission advisor, not an antivirus engine or malware verdict service.

## Reporting
Do not publish exploitable vulnerabilities or private data in public issues. Use GitHub private vulnerability reporting when available, or contact the repository maintainer privately.

## Design commitments
- No VPN or Android Accessibility Service.
- No advertising, analytics, or tracking SDKs.
- No upload of app inventory, scan results, URLs, or personal data.
- Offline variant must not request INTERNET.
- Hybrid networking is limited to manual, explicit opt-in downloads of a signed PhishTank phishing-URL hash feed. Checked URLs are never uploaded. Downloaded data is authenticated, size-limited, versioned, and atomically installed.
- Findings distinguish requested permissions from runtime grants and confirmed AppOps special access; they never label an app malware based only on permissions.
- APK archive preflight runs in a permissionless isolated process, accepts a read-only descriptor, bounds ZIP parsing/decompression and does not extract arbitrary files.
- All GitHub Actions workflows pin actions to immutable commit SHAs; Android CI checks every workflow for compliance. Dependabot checks Gradle and GitHub Actions weekly.
- CI generates and validates an SPDX JSON software bill of materials and retains it as a separate 14-day workflow artifact. This inventory does not establish that dependencies are vulnerability-free.

## Local event log limitations
- ShieldGuard may retain a bounded local HMAC-chained log containing only fixed event categories and timestamps.
- The HMAC key is held by Android Keystore; event records do not contain URLs, app/package names, file names, permissions, or scan findings.
- The log detects record edits/reordering and whole-file deletion while the key remains. It cannot prove valid-tail truncation, survive all forms of OS compromise, or replace a remote audit service.
- The log stops accepting new records at its configured limits rather than silently discarding older history.

## Quarantine status
Quarantine is not currently implemented. APK inspection cache cleanup is not quarantine, and ShieldGuard does not automatically delete or modify other apps or user-selected files.

- SPDX SBOM generation uses a pinned Syft release (1.58.0) to make the scanner version explicit and reviewable.
