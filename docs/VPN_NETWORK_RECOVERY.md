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
