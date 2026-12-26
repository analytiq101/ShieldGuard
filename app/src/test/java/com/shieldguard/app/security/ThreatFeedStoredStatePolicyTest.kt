package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ThreatFeedStoredStatePolicyTest {
    @Test fun absentStoredFeedAllowsFirstInstall() {
        val result = ThreatFeedStoredStatePolicy.load<String>(null) {
            error("Verifier must not be called without stored bytes")
        }
        assertNull(result)
    }

    @Test fun verifiedStoredFeedIsReturned() {
        val bytes = byteArrayOf(1, 2, 3)
        val result = ThreatFeedStoredStatePolicy.load(bytes) { stored ->
            assertEquals(bytes.toList(), stored.toList())
            "trusted-feed-version-8"
        }
        assertEquals("trusted-feed-version-8", result)
    }

    @Test fun corruptStoredFeedAbortsUpdateInsteadOfResettingVersionFloor() {
        val error = assertThrows(IllegalStateException::class.java) {
            ThreatFeedStoredStatePolicy.load(byteArrayOf(9)) {
                throw IllegalArgumentException("bad signature")
            }
        }
        assertEquals(
            "Stored threat feed could not be verified. It was preserved and the update was aborted.",
            error.message
        )
    }
}
