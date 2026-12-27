# MalwareMoat signed threat-feed release configuration

The hybrid variant can update its signed threat feed only when the release build
supplies both configuration values:

- Gradle property `malwaremoatThreatFeedUrl` or environment variable
  `MALWAREMOAT_THREAT_FEED_URL`: a public-domain HTTPS endpoint serving the
  MalwareMoat v1 feed body and its detached signature in the
  `X-MalwareMoat-Signature` response header.
- Gradle property `malwaremoatThreatFeedPublicKey` or environment variable
  `MALWAREMOAT_THREAT_FEED_PUBLIC_KEY`: Base64-encoded X.509 EC public key
  corresponding to the private signing key used by the feed publisher.

The public key is not secret, but it is trust-critical and must be pinned in a
reviewed release configuration. Never accept a public key supplied by the feed
server. Never commit the private signing key to this repository or APK.

The repository intentionally has no default endpoint or signing key. With
configuration absent or invalid, the hybrid UI must disable updates and continue
without reputation-feed protection; local URL heuristics remain available.
The offline flavor compiles empty feed configuration and has no `INTERNET`
permission.

The updater uses OkHttp with the system TLS trust store and hostname verification.
It disables redirects, proxy use, and automatic connection retries. Its DNS
policy validates every resolved address before returning that exact address set
to the connection planner; mixed public/private answers, local destinations,
special-purpose ranges, and IPv6 transition-tunnel routes are rejected. The
request is still authenticated by the pinned detached ECDSA signature after
download. Do not replace these controls with a DNS preflight followed by a
separate hostname-based connection: that would re-resolve the name and re-open
a DNS-rebinding gap.

The feed publisher and a real feed source are separate release prerequisites:
the endpoint must return the exact signed format documented in
`ThreatFeedVerifier.kt`. Do not point this client at an unsigned third-party
feed or invent a signature header. Before enabling production updates, operate
a controlled publisher, protect its private key offline, establish feed
provenance/licensing, and verify the endpoint's deployment and key custody.
