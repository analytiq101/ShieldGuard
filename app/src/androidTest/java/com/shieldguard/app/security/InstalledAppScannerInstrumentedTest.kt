package com.shieldguard.app.security

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class InstalledAppScannerInstrumentedTest {
    @Test
    fun scanIncludesThisAppAndItsSigningCertificateFingerprint() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val apps = InstalledAppScanner(context).scan()
        val ownApp = apps.firstOrNull { it.packageName == context.packageName }

        assertNotNull("The installed-app inventory must include ShieldGuard itself.", ownApp)
        assertEquals(context.packageName, ownApp?.packageName)
        assertTrue("First-install timestamp must be non-negative.", (ownApp?.firstInstallTime ?: -1L) >= 0L)
        assertTrue("Last-update timestamp must be non-negative.", (ownApp?.lastUpdateTime ?: -1L) >= 0L)
        assertTrue(
            "Installer metadata, when present, must not be blank.",
            ownApp?.installingPackageName == null || ownApp.installingPackageName.isNotBlank()
        )
        assertTrue(
            "Initiating-source metadata, when present, must not be blank.",
            ownApp?.initiatingPackageName == null || ownApp.initiatingPackageName.isNotBlank()
        )
        assertTrue("App label must not be blank.", !ownApp?.label.isNullOrBlank())
        assertEquals(
            "Signer metadata availability must agree with the returned fingerprint set.",
            ownApp?.signerCertificatesSha256?.isNotEmpty(),
            ownApp?.signerMetadataAvailable
        )
        assertTrue(
            "The installed APK must expose at least one current signing certificate.",
            ownApp?.signerMetadataAvailable == true
        )
        assertTrue(
            "Every current signer fingerprint must be SHA-256.",
            ownApp?.signerCertificatesSha256.orEmpty().all { it.matches(Regex("[0-9A-F]{64}")) }
        )
        assertNotNull(
            "Accessibility-service inventory status must be available on the test device.",
            ownApp?.accessibilityServiceEnabled
        )
        assertTrue(
            "Every signing-history fingerprint must be SHA-256.",
            ownApp?.signerHistorySha256.orEmpty().all { it.matches(Regex("[0-9A-F]{64}")) }
        )
    }

    @Test
    fun inventoryIsSortedByDescendingPermissionRisk() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val apps = InstalledAppScanner(context).scan()

        assertTrue("Installed package inventory should not be empty.", apps.isNotEmpty())
        apps.zipWithNext().forEach { (current, next) ->
            assertTrue(
                "Higher-risk apps must appear before lower-risk apps.",
                current.risk.score >= next.risk.score
            )
        }
    }

    @Test
    fun permissionAssessmentsReferOnlyToDeclaredSensitivePermissions() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val apps = InstalledAppScanner(context).scan()

        apps.forEach { app ->
            app.permissionAssessments.forEach { assessment ->
                assertTrue(assessment.permission in app.requestedPermissions)
                assertNotNull(AppRiskAnalyzer.permissionLabel(assessment.permission))
            }
        }
    }
}
