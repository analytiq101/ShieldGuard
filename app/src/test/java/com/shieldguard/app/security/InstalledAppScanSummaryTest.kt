package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class InstalledAppScanSummaryTest {
    @Test
    fun countsMetadataGapsWithoutConvertingThemIntoThreats() {
        val apps = listOf(
            app("one", signerAvailable = true, accessibility = false, specialUnknown = 0),
            app("two", signerAvailable = false, accessibility = null, specialUnknown = 2),
            app("three", signerAvailable = true, accessibility = true, specialUnknown = 1)
        )

        val summary = InstalledAppScanSummary.from(apps, completedAtEpochMillis = 1234L)

        assertEquals(3, summary.packageCount)
        assertEquals(1, summary.signerMetadataUnavailableCount)
        assertEquals(1, summary.accessibilityStatusUnavailableCount)
        assertEquals(3, summary.specialAccessStatusUnknownCount)
        assertEquals(1234L, summary.completedAtEpochMillis)
    }

    @Test
    fun emptyInventoryProducesZeroCounts() {
        val summary = InstalledAppScanSummary.from(emptyList(), completedAtEpochMillis = 0L)
        assertEquals(0, summary.packageCount)
        assertEquals(0, summary.signerMetadataUnavailableCount)
        assertEquals(0, summary.accessibilityStatusUnavailableCount)
        assertEquals(0, summary.specialAccessStatusUnknownCount)
    }

    @Test
    fun rejectsNegativeCompletionTimestamp() {
        assertThrows(IllegalArgumentException::class.java) {
            InstalledAppScanSummary.from(emptyList(), completedAtEpochMillis = -1L)
        }
    }

    private fun app(
        packageName: String,
        signerAvailable: Boolean,
        accessibility: Boolean?,
        specialUnknown: Int
    ): InstalledApp {
        val unknownAssessments = List(specialUnknown) { index ->
            PermissionAssessment(
                permission = "android.permission.SYSTEM_ALERT_WINDOW",
                label = "Overlay access $index",
                grantState = PermissionGrantState.SPECIAL_ACCESS_UNKNOWN
            )
        }
        return InstalledApp(
            label = packageName,
            packageName = packageName,
            versionName = "1",
            isSystemApp = false,
            signerCertificatesSha256 = if (signerAvailable) listOf("A".repeat(64)) else emptyList(),
            signerMetadataAvailable = signerAvailable,
            signerHistorySha256 = emptyList(),
            installingPackageName = null,
            initiatingPackageName = null,
            firstInstallTime = 0L,
            lastUpdateTime = 0L,
            requestedPermissions = unknownAssessments.map { it.permission },
            permissionAssessments = unknownAssessments,
            accessibilityServiceEnabled = accessibility,
            risk = AppRiskAnalyzer.analyzeAssessments(unknownAssessments, accessibility)
        )
    }
}
