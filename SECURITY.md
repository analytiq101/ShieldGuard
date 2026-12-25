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
