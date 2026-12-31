# MalwareMoat DNS ad-blocking scope

## Current model
MalwareMoat's hybrid build uses an Android local VPN interface to inspect DNS queries only. It does not proxy HTTPS, decrypt TLS, inspect app request paths, or intercept general application traffic.

## Aggressive built-in rules
The first-party rule set targets known advertising and mediation hostnames used by mobile apps and games. Host matching is exact-or-subdomain suffix matching; it does not use substring matching. Rules are deliberately not added for broad content/CDN domains or general analytics domains.

The rule set stores parent zones when they already cover documented child endpoints. For example, the existing `vungle.com`, `unityads.unity3d.com`, `supersonicads.com`, `chartboost.com`, `adcolony.com`, `inner-active.mobi`, and `liftoff.io` rules already cover the observed child hosts beneath them. Listing those child hosts separately would not increase DNS coverage. This deduplication reduces misleading rule counts; it does not imply that every hostname beneath a parent zone is exclusively used for ads.

Appnext's developer documentation identifies `global.appnext.com` and `globalcdnapi.appnext.com` as ad-request API endpoints. These dedicated endpoints and `ox.appnext.com` are included. The broad `appnext.com` zone and SDK-download host `dl.appnext.com` are intentionally not blocked to reduce collateral damage.

References:
- https://developers.appnext.com/docs/appnext-vast-api
- https://developers.appnext.com/docs/requesting-raw-ad-data-for-android

## Same-hostname limitation
DNS filtering sees a hostname lookup, not the HTTP URL path, SDK method, ad creative, or purpose of the request. If a game loads both gameplay assets and ads from the same hostname, blocking that hostname can break both. MalwareMoat cannot reliably distinguish those requests at DNS level.

## App exceptions
An exception uses Android's VPN per-application disallow list. The excepted app bypasses this DNS VPN entirely; it is not a selective allowlist for individual domains. This can restore an app that breaks under filtering, but that app's ads will also be allowed. After changing exceptions, turn the filter off and on again so Android rebuilds the VPN application routing.

Exceptions do not disable MalwareMoat's URL analyzer or installed-app security scanner.

## Known bypasses
- Ads served from the same hostname as game content.
- App-managed DNS-over-HTTPS / DNS-over-TLS and hard-coded IP addresses.
- Ad content already cached by the app.
- Ads served from domains not yet represented by the built-in rules.
- Non-DNS ad delivery and some first-party / server-side ad insertion.

No claim of universal game-ad or YouTube-ad blocking is made. New domains should be added only after verifying their ad-serving role and assessing whether the hostname is shared with essential app services.
