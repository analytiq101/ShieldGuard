package com.shieldguard.app.security

import java.security.PublicKey

/**
 * Coordinates signed-feed downloads, the replaceable cache, and the independent
 * authenticated version high-water mark. Call from a worker/background dispatcher.
 */
class ThreatFeedRepository(
    private val cache: ThreatFeedCache,
    private val versionStore: ThreatFeedVersionStore,
    private val updateClient: ThreatFeedUpdateClient = ThreatFeedUpdateClient(cache)
) {
    @Synchronized
    fun update(
        feedUrl: String,
        pinnedPublicKey: PublicKey,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed {
        val minimumVersion = versionStore.minimumAcceptedVersion()
        val verified = updateClient.update(
            feedUrl,
            pinnedPublicKey,
            minimumVersion,
            nowEpochSeconds
        )
        versionStore.advanceTo(verified.version)
        return verified
    }

    @Synchronized
    fun load(
        pinnedPublicKey: PublicKey,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed? {
        val acceptedVersion = versionStore.minimumAcceptedVersion()
        if (acceptedVersion == 0L) return null
        val cached = cache.load(pinnedPublicKey, acceptedVersion, nowEpochSeconds)
            ?: return null
        check(cached.version == acceptedVersion) {
            "Cached threat-feed version differs from the authenticated high-water mark."
        }
        return cached
    }
}
