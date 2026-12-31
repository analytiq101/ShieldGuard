# VPN network-switch and lifecycle behavior

MalwareMoat's hybrid DNS filter uses Android's local VPN interface for DNS packets only. It does not route ordinary application traffic through the TUN interface.

## Upstream resolver sockets

The DNS worker creates a new protected UDP socket for each allowed DNS query. Android associates a socket with the active default network when the socket is created. Reusing one socket for the full VPN-service lifetime can leave it bound to a network that has since disconnected or changed. Creating a fresh socket per query lets subsequent queries use the current default network after a Wi-Fi, cellular, or other default-network transition.

Each UDP socket is protected before it is connected to the configured resolver, so the upstream request is not routed back into MalwareMoat's own DNS VPN. If one resolver fails, the request tries the next configured resolver. If all attempts fail, MalwareMoat returns DNS SERVFAIL rather than silently dropping the request. Truncated UDP answers use a separately protected TCP socket with a bounded response size.

A network transition during an individual DNS request can still cause that request to fail; clients should retry and the next query receives a fresh socket. This is recovery on subsequent requests, not a promise of zero packet loss or instantaneous network handover.

## Service lifecycle state

An explicit user stop or Android VPN revocation clears the enabled state and closes the TUN descriptor. If Android destroys a still-running service through another lifecycle path, onDestroy clears the persisted enabled state too. This prevents the UI from presenting a stale active state after the service is gone. The service remains user-consented and does not silently restart itself after an explicit stop or revocation.

## Per-app exception persistence

Exceptions are stored as package names, not application labels. Invalid names, MalwareMoat's own package, duplicate values and entries beyond the 256-entry safety cap are excluded before VPN configuration. Removing an exception does not evict unrelated entries. A package that is temporarily uninstalled may remain in preferences; Android's VPN builder ignores packages that are not installed, and a later reinstall may make that stored exception active again. Users should remove exceptions they no longer want.

Instrumentation tests cover corrupted preference types, durable add/remove behavior, sanitization and the stored-entry cap. These tests validate persistence logic, not the behavior of every OEM's VPN implementation.

## Validation still required

CI can verify compilation, unit tests, and emulator instrumentation, but it cannot establish real-device handover behavior across OEM network stacks. A device test should switch between Wi-Fi and cellular while DNS filtering is enabled, then confirm new lookups recover. Android may briefly fail a lookup during the handover. VPN coexistence remains unavailable because Android allows only one active VPN service per user/profile.


## Device recovery validation checklist

Run these checks on a physical device after installing a CI-built hybrid APK. They are deliberately separate from emulator/unit-test claims:

1. Enable MalwareMoat DNS filtering and confirm Android shows its ongoing VPN notification.
2. Open a few ordinary sites and apps; confirm normal non-DNS traffic still works.
3. While filtering is active, switch from Wi-Fi to cellular, then perform fresh DNS lookups. A lookup in the transition window may fail; subsequent lookups should recover.
4. Repeat cellular-to-Wi-Fi and, if available, switch between Wi-Fi networks.
5. Toggle airplane mode on and off, wait for connectivity to return, then verify fresh lookups.
6. Stop filtering from MalwareMoat and confirm the notification disappears and the UI reports protection off.
7. Revoke MalwareMoat's VPN permission from Android settings (or start another VPN) and confirm MalwareMoat does not continue showing an active state.
8. Restart the app after an unexpected service stop and verify the user can explicitly enable filtering again.
9. Test a game with filtering enabled, then add an exception if gameplay, sign-in, rewards, or video playback breaks. Toggle filtering off/on to apply the exception and verify that app's normal connectivity returns.

Record Android version, device model, active network transition, whether the first lookup failed, whether later lookups recovered, and the exact UI status. Do not interpret one successful lookup as proof that every OEM handover path is reliable.


## Oversized upstream UDP response handling

The upstream UDP receive buffer is capped at 4,096 bytes. A datagram that fills
that buffer is treated as potentially clipped even if the upstream response
does not set DNS's truncation (TC) flag. MalwareMoat validates the transaction
ID, response flags, and exact question before retrying over protected DNS-over-
TCP. The TCP response length is bounded before allocation and the complete
response is validated again. This avoids forwarding a buffer-clipped UDP answer
as though it were complete.


## Resolver timeout and retry budget

A single DNS lookup has a shared 6,000 ms monotonic end-to-end budget across both configured resolvers and any TCP fallback. Each UDP receive, TCP connect, and TCP read timeout is capped at 2,500 ms and further reduced to the time remaining in that shared budget. The two-byte TCP length prefix and response body refresh their timeout before every underlying read (including partial prefix reads), preventing a slow-drip peer from restarting the full timeout for every chunk. If the budget expires, remaining resolver attempts are skipped and the VPN returns SERVFAIL.

A truncated UDP response, or one that fills the 4,096-byte receive buffer and may have been clipped, can trigger a protected TCP retry only while budget remains. The TCP response length is checked before allocation and the complete response is validated before forwarding. The deadline bounds socket waits, but cannot guarantee that all local scheduling, socket setup, or output work completes at an exact wall-clock instant. Physical-device testing is still needed to measure user-visible latency across real network transitions.


## Protected-socket failure handling

Every upstream UDP and TCP socket must be protected before connecting, so DNS traffic cannot loop back into the local VPN. If protecting one socket fails, that resolver attempt is abandoned and the bounded resolver loop can try the next configured resolver. If no protected path succeeds, the client receives SERVFAIL. MalwareMoat never falls back to an unprotected socket. This behavior is fail-closed for routing safety while still allowing the configured secondary resolver to recover an individual socket failure.
