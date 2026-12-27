package com.shieldguard.app.security

import android.app.admin.DevicePolicyManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DevicePostureAnalyzerTest {
    @Test
    fun reportsMissingLockAndInactiveEncryption() {
        val report = DevicePostureAnalyzer.evaluate(
            secureLock = false,
            encryption = DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE,
            adb = 0,
            developerOptions = 0,
            tags = "release-keys"
        )
        assertEquals("No secure screen lock detected", report.screenLockLabel)
        assertEquals("Inactive", report.encryptionLabel)
        assertTrue(report.findings.any { it.contains("No secure screen lock") })
        assertTrue(report.findings.any { it.contains("encryption inactive") })
    }

    @Test
    fun reportsDebuggingWithoutCallingItMalware() {
        val report = DevicePostureAnalyzer.evaluate(
            secureLock = true,
            encryption = DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
            adb = 1,
            developerOptions = 1,
            tags = "release-keys"
        )
        assertTrue(report.findings.any { it.contains("USB debugging is enabled") })
        assertTrue(report.findings.any { it.contains("Developer options are enabled") })
        assertEquals("Active", report.encryptionLabel)
    }

    @Test
    fun unknownValuesRemainUnknownRatherThanPassing() {
        val report = DevicePostureAnalyzer.evaluate(
            secureLock = null,
            encryption = null,
            adb = null,
            developerOptions = null,
            tags = ""
        )
        assertEquals("Status unavailable", report.screenLockLabel)
        assertEquals("Unknown or unavailable", report.encryptionLabel)
        assertEquals("Unavailable", report.adbLabel)
        assertTrue(report.findings.any { it.contains("could not be read") })
        assertTrue(report.findings.any { it.contains("unknown") })
    }

    @Test
    fun testKeysAreQualifiedAndNotTreatedAsRootProof() {
        val report = DevicePostureAnalyzer.evaluate(
            secureLock = true,
            encryption = DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
            adb = 0,
            developerOptions = 0,
            tags = "release-keys,test-keys"
        )
        assertEquals("Test signing keys detected", report.buildLabel)
        assertTrue(report.findings.any { it.contains("not by itself proof of compromise") })
        assertFalse(report.findings.any { it.contains("rooted") })
    }
}
