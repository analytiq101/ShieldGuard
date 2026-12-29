# Background installed-app monitoring

MalwareMoat's background monitor performs a bounded inventory review of installed
application metadata. It is not a continuously running antivirus engine.

## Scheduling

- A periodic WorkManager job requests an inventory scan every 12 hours.
- A system package-added, package-replaced, or package-removed event queues a
  coalesced follow-up scan after a short delay.
- Jobs require the device not to be in a low-battery state and do not require a
  network connection.
- WorkManager and Android power-management policies may defer or stop work.
  Force-stop, restricted background execution, OEM battery policies, or disabled
  monitoring can prevent prompt execution.
- Monitoring is enabled by default on first launch and can be paused from the
  installed-app security card. Disabling it cancels both unique work chains.

## What is checked

Each run enumerates installed packages and reviews the same on-device metadata
as the manual installed-app scanner: requested permissions, grant state,
signing-certificate fingerprints, installer metadata, accessibility-service
status where Android exposes it, and MalwareMoat's permission-risk indicators.
An inventory that does not include MalwareMoat itself is treated as incomplete.

The worker stores only a timestamp, package count, high/review counts, and a
bounded failure code in private app preferences. A compact result may be added
to the local scan history. Package names, signer fingerprints, and the complete
inventory are not uploaded by this worker.

## Limitations

This feature does not inspect other apps' live processes, memory, network
payloads, private files, or every downloaded file. It does not prevent an app
from executing malicious behavior between inventory scans. It is best-effort
periodic/event-triggered installed-app review, not real-time malware protection.
