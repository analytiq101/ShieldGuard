package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkPostureAnalyzerTest {
    @Test fun captivePortalIsWarning() {
        val result = NetworkPostureAnalyzer.assess(NetworkSnapshot(true, false, true, false, true, true))
        assertEquals(NetworkPostureLevel.WARNING, result.level)
        assertTrue(result.findings.any { it.contains("captive portal") })
    }

    @Test fun unvalidatedWifiNeedsReview() {
        val result = NetworkPostureAnalyzer.assess(NetworkSnapshot(true, false, true, false, false, false))
        assertEquals(NetworkPostureLevel.REVIEW, result.level)
    }

    @Test fun validatedWifiDoesNotClaimEncryptionVerified() {
        val result = NetworkPostureAnalyzer.assess(NetworkSnapshot(true, false, true, true, false, false))
        assertEquals(NetworkPostureLevel.INFO, result.level)
        assertTrue(result.findings.any { it.contains("encryption") })
    }

    @Test fun vpnTransportIsReported() {
        val result = NetworkPostureAnalyzer.assess(NetworkSnapshot(false, true, true, true, false, false))
        assertTrue(result.findings.any { it.contains("VPN transport") })
    }
}
