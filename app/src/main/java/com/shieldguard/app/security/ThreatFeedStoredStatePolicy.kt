package com.shieldguard.app.security

/**
 * A present but unverifiable local feed is not equivalent to an empty installation.
 * Refuse updates rather than discarding the version floor used to prevent rollback.
 */
internal object ThreatFeedStoredStatePolicy {
    fun <T : Any> load(storedBytes: ByteArray?, verify: (ByteArray) -> T): T? {
        if (storedBytes == null) return null
        return try {
            verify(storedBytes)
        } catch (error: Exception) {
            throw IllegalStateException(
                "Stored threat feed could not be verified. It was preserved and the update was aborted.",
                error
            )
        }
    }
}
