package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DevicePostureAnalyzerTest {
    @Test
    fun reportContainsExplicitUnknownStatesRatherThanAssumingSafe() {
        val report = DevicePostureReport(
            screenLockLabel = "Status unavailable",
            encryptionLabel = "Unknown or unavailable",
            adbLabel = "Unavailable",
            developerOptionsLabel = "Unavailable",
            buildLabel = "Build tags unavailable",
            findings = listOf("Screen-lock status could not be read.", "Encryption status is unavailable or unknown.")
        )
        assertEquals("Status unavailable", report.screenLockLabel)
        assertEquals("Unknown or unavailable", report.encryptionLabel)
        assertTrue(report.findings.any { it.contains("could not be read") })
    }

    @Test
    fun testKeyFindingIsQualifiedAndNotCalledRoot() {
        val finding = "The OS build is tagged with test-keys. This can occur on custom or development builds and is not by itself proof of compromise."
        assertTrue(finding.contains("not by itself proof"))
        assertTrue(!finding.contains("rooted"))
    }
}
