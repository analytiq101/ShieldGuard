# ShieldGuard security architecture and implementation register

**Scope:** Free-first Android security toolkit. Offline scanning is the default; optional threat-intelligence updates are explicit opt-in. VPN, Accessibility Service, advertising, analytics, user accounts, and paid dependencies are out of scope.

## Current verified implementation inventory

| Area | Current implementation | Boundary / remaining work |
|---|---|---|
| Installed-app review | Package inventory, runtime permission grant flags, selected AppOps special-access checks, complete current signer-set SHA-256 fingerprint, heuristic risk indicators, app-private snapshots and cross-scan change detection | Advisory only; not a malware verdict. Package visibility uses restricted `QUERY_ALL_PACKAGES` and needs Play policy approval if distributed through Google Play. |
| APK inspection | User-selected APK, bounded copy to app cache, isolated permissionless ZIP preflight over a read-only descriptor, path/size/ratio/CRC checks, basic manifest/DEX/ELF headers, package metadata and complete current signer-set fingerprint | Structural preflight only; no YARA rules, DEX semantic analysis, native code analysis, or malware verdict. |
| URL protection | Local HTTP(S) validation, suspicious-pattern scoring, exact URL hashes from the local signed feed | No DNS, redirects, live reputation, page-content inspection, or guarantee that a low-risk URL is safe. |
| Network posture | Android active-network capabilities, validation, captive portal, metering and VPN transport indicators | Does not inspect router encryption, router firmware, nearby devices, packet contents, or ISP traffic. ShieldGuard does not provide a VPN. |
| Local data cleanup | Clears transient screen state and ShieldGuard-owned APK inspection files; backup and device-transfer backup disabled | Cannot delete other apps' data or revoke their permissions. Security event log is separately retained and bounded. |
| Security event log | App-private append-only event categories and timestamps, HMAC-SHA256 chain using a non-exportable Android Keystore key, strict record/file limits, integrity checks before append/read | No identifiers, URLs, file names, permission lists, or scan details. Detects edits/reordering and whole-file deletion while key remains; cannot prove valid-tail truncation or resist a fully compromised OS. Fails closed at 512 events / 256 KiB; no silent rotation. |
| Threat feed | P-256 ECDSA signature verification, SHA-256 payload digest, bounded envelope and decompression, schema validation, pinned public key, manual opt-in HTTPS update, atomic file replacement | Production signing secret must remain only in protected GitHub Actions secrets. Feed source and update endpoint remain external dependencies. |
| Build supply chain | CI actions pinned to verified immutable commit SHAs; weekly free Dependabot checks for Gradle and GitHub Actions; SPDX JSON SBOM generated with pinned Syft 1.58.0 and uploaded as a 14-day CI artifact | SBOM is an inventory aid, not proof of vulnerability-free dependencies or reproducible builds. Review Dependabot PRs and validate upgrades through the full CI gates. |

## Security work included in the current hardening batch

1. The publisher must not trust an existing feed's version or indicators until its payload digest, ECDSA signature, gzip payload, schema, timestamp, hash format, and size limits have been checked.
2. The publishing key must match the public key pinned in the Android app. A mismatched secret must fail closed rather than publish a feed the app cannot verify.
3. URL feed matching must remain aligned with the publisher's canonicalization rules. Tests cover default ports, case normalization, fragments, queries, and user-info rejection.
4. CI must run the publisher's unit tests as part of the normal Android validation workflow.

## Approved Sentinel concepts and staged implementation plan

### Batch A — signed intelligence and feed lifecycle (critical)
- Keep P-256 ECDSA and SHA-256 verification with a public key pinned in the APK.
- Verify the currently published envelope before trusting its version or using it as the last-known-good state.
- Keep bounded network reads, bounded gzip expansion, strict schema checks, HTTPS-only fixed endpoint, redirect rejection, opt-in/manual update, atomic replacement, and rollback rejection.
- Define key rotation as an explicit migration. Do not silently replace the pinned key or store private signing material in the repository or APK.

### Batch B — safer APK/file analysis boundary (critical)
- Keep Android's package metadata inspection separate from hostile file parsing.
- Introduce a dedicated parser boundary with no Android permissions, read-only input, strict file descriptors, process/memory/time limits, and bounded ZIP entry count, nesting, decompression ratio, and total expanded bytes.
- Do not add broad storage access merely to scan files. Use the Storage Access Framework and user-selected files first.
- Ensure parser crashes/timeouts become safe scan errors and never crash the main UI process.

### Batch C — structural detection (critical, compatibility-gated)
- Evaluate YARA-X for APK/DEX/ELF structural indicators after the parser boundary exists.
- Validate Android ABI support, native build toolchain, APK size, memory use, scan latency, licensing, and rule-update provenance before integrating it.
- Treat compiled rules as trusted code-like input: accept only authenticated rules from the controlled publisher, or compile reviewed source locally. Never deserialize arbitrary downloaded compiled rules.
- Add deterministic positive/negative fixture tests and measure false positives before enabling blocking actions.

### Batch D — app behaviour and permission changes (high)
- Persist privacy-minimal app snapshots: package identity, signer digest, version, requested permissions, runtime grants, and selected special access.
- Compare snapshots and explain newly added permissions or changed signers. Do not label an app malicious solely because it requests a sensitive permission.
- Keep scores explainable and testable; avoid opaque ML scores.
- **Implemented in the current batch:** app-private, backup-excluded snapshots; deterministic diffs for installs/removals, version changes, signer changes, newly requested permissions, newly granted runtime permissions, and newly active special access. The UI labels these as review signals, not malware verdicts.

### Batch E — indicator database and provenance (high)
- Consider a compact local indicator schema with source, confidence, first-seen/last-seen, expiry, and provenance.
- Add STIX 2 interoperability only if it provides measurable value without bloating the mobile parser.
- Enforce indicator count, size, expiry, duplicate, and schema limits before committing a feed update.

### Batch F — quarantine and remediation (high, user-confirmed)
- **Not implemented.** The current app has no quarantine UI, quarantine directory, or file-move/delete operation. Do not describe selected APK inspection cache as quarantine.
- Any future implementation must operate only on a file explicitly selected by the user, first copy it into a private quarantine area without executing it, verify source and copy hashes, record bounded metadata, and require a separate explicit confirmation before removing the original. Restore must verify the stored hash, use a user-selected destination, refuse overwrite by default, and re-check the destination path against symlinks/path traversal.
- Never delete or modify another installed app automatically. Explain Android platform limitations and require user action for uninstall/permission changes. Quarantine must never be presented as proof a file is malicious or as an automatic antivirus response.

### Batch G — security logging and release assurance (critical)
- **Implemented:** app-private, bounded HMAC-SHA256 chained event log backed by an Android Keystore key. Only fixed event categories and timestamps are recorded; no URL, app, file, permission, or scan metadata is retained. Integrity is verified before reads/appends. The log fails closed at 512 events / 256 KiB rather than silently rotating. It detects record modification/reordering and whole-file deletion while the key remains, but app-private storage cannot prove that a valid tail was truncated.
- Generate an SBOM, audit dependencies, pin action references where practical, and protect signing secrets with least privilege.
- Verify offline APKs contain no INTERNET permission and hybrid APKs contain only the intended network permission.
- Treat reproducible builds as one control, not proof of a secure build.

### Batch H — supply-chain visibility (in CI validation)
- CI actions use immutable commit SHA references, with human-readable upstream version comments.
- Dependabot checks Gradle and GitHub Actions weekly; generated update PRs remain subject to the same Android tests, lint, offline/hybrid manifest checks, and release builds.
- CI generates an SPDX JSON SBOM with Syft 1.58.0 pinned, validates the SPDX document structure, and uploads it as a separate 14-day artifact. Dependency snapshot publication is disabled.

## Explicitly deferred or excluded

- VPN/firewall packet interception: excluded by product scope.
- Accessibility Service, root-only controls, silent permission changes, and broad all-files access: excluded unless a separately justified core requirement emerges.
- On-device ML/zero-day classifier: deferred until a representative labelled dataset, evaluation protocol, false-positive/recall measurements, and device-cost measurements exist.
- Deepfake/audio analysis, AI copilot, rule editor, post-quantum signatures, and unrelated feature expansion: deferred.
- Third-party browser extensions and bundled third-party filter lists: not part of ShieldGuard.

## Release gates

A feature is not complete because code compiles. Each batch needs:
- focused unit tests for malformed, boundary, and adversarial inputs;
- Android build and lint for offline and hybrid variants;
- offline manifest check proving no INTERNET permission;
- release-variant validation separately from debug;
- resource and performance measurements for parsers and native engines;
- a human-readable record of what was tested and what remains unverified.

**Current status (2026-12-26):** CI #47 passed the Syft v1.58.0 SBOM generation and full Android workflow after correcting the release tag. CI #40 passed parser type correction, #41 passed strict ZIP general-purpose flag validation, #42 passed complete signer-set fingerprinting plus detection of a previously known signer becoming unavailable, #44 passed the security event-log batch, and #45 passed immutable action pins, Dependabot configuration, SPDX SBOM generation/validation, Android tests, lint, all build variants, offline INTERNET-permission checks, and artifact uploads. YARA-X is not implemented.

## Implementation checkpoint — Batch B

The bounded APK archive preflight is now implemented in `ApkArchiveParser`, `ApkArchiveAnalysisService` and `IsolatedApkArchiveInspector`. The service runs under an isolated UID with no declared permissions, accepts only a read-only file descriptor, enforces archive/entry/count/ratio/total-size/time limits, validates local and central directory consistency, verifies selected manifest/DEX/ELF entry CRCs and basic headers, and does not extract arbitrary files. The normal package metadata and signer fingerprint are read only after this preflight succeeds.

CI #40 and #41 subsequently passed the Android test, lint, build-variant, offline-manifest, and artifact-upload gates. The ZIP flag hardening in #41 is therefore validated. YARA-X remains deferred pending a native Android compatibility and resource-cost proof; no malware-detection claim is made.

## Implementation checkpoint — Batch D

Installed-app scans now compare a privacy-minimal snapshot with the previous explicit scan. The baseline stores package identity, version name, signer SHA-256, requested permissions, runtime grants, and active special access in app-private SharedPreferences. Android backup is disabled for the application. The UI reports added/removed apps and security-relevant changes without assigning malware labels. A first scan creates the baseline and does not incorrectly label every installed app as newly installed.

Pure unit tests cover first baseline, unchanged inventory, app install/removal, signer changes, a previously known signer becoming unavailable, newly requested permissions, newly granted runtime permissions, active special access, and version changes. CI #42 passed the complete signer-set enhancement, including order-independent multi-signer aggregation and the unavailable-signer warning.

## Implementation checkpoint — Batch G event logging

The app records only fixed event categories and timestamps for successful app scans, APK inspections, local URL checks, successful signed-feed updates, and inspection-cache cleanup. Records are serialized with a version, monotonic sequence, timestamp, event enum, previous-record HMAC, and current HMAC. The HMAC-SHA256 key is non-exportable in Android Keystore. Reads and appends verify the existing chain first; symlinked/non-regular files, malformed records, key loss, and integrity failures are rejected. Limits are 512 events and 256 KiB, with no automatic rotation. The UI exposes verification status and states the tail-truncation limitation. This is local tamper evidence, not remote logging or a forensic guarantee.

## Implementation checkpoint — CI #47 supply-chain verification\n\nCI #47 passed after changing the Syft release reference to its actual `v1.58.0` tag. Both the SPDX SBOM and debug/release APK artifact bundles were uploaded. A source audit then found the scheduled publisher workflow still used a mutable checkout tag; the next grouped batch pins that action and adds a cross-workflow immutable-SHA enforcement step.\n\n## Quarantine boundary review

Quarantine is not implemented. APK inspection cache files are temporary parser inputs, not quarantined threats. No current code moves, disables, or deletes selected APKs or installed apps as a remediation action. Any future quarantine must be user-selected, app-private, hash-verified, reversible, and confirmation-gated as specified in Batch F.


## Implementation checkpoint — CI #45 supply-chain controls

CI #45 passed with immutable action references, weekly Dependabot configuration, SPDX JSON generation using pinned Syft 1.58.0, structural SBOM validation, offline/hybrid manifest permission checks, Android unit tests, lint, all debug/release build variants, and artifact uploads. The SBOM is an inventory artifact and does not establish that dependencies are vulnerability-free.
