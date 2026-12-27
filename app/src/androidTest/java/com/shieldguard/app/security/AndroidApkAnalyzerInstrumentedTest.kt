package com.shieldguard.app.security

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidApkAnalyzerInstrumentedTest {

    @Test
    fun parsesInstalledTestTargetApkWithoutInstallingOrExecutingIt() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val sourceApk = File(context.applicationInfo.sourceDir)
        val report = AndroidApkAnalyzer(context.packageManager).analyze(sourceApk)

        assertTrue("The installed target APK should be parseable.", report.parsed)
        assertNotNull(report.packageName)
        assertFalse(report.packageName.isNullOrBlank())
        assertTrue("Target SDK should be available.", (report.targetSdk ?: 0) > 0)
        assertFalse("ShieldGuard opts out of cleartext traffic in its manifest.", report.cleartextTrafficFlagSet)
        assertFalse("ShieldGuard disables Android backup in its manifest.", report.allowBackup)
        assertTrue(
            "At least one signing certificate fingerprint should be reported.",
            report.signerSha256.isNotEmpty()
        )
        assertNotNull("Declared-permission risk assessment must be present.", report.permissionRisk)
        assertTrue("Permission risk score must remain within range.", report.permissionRisk!!.score in 0..100)
        assertNotNull("Exported component exposure analysis must be present.", report.componentExposure)
        assertTrue("Component exposure counts must be non-negative.", report.componentExposure!!.exportedActivityCount >= 0)
        assertTrue(
            "SHA-256 fingerprints should be 64 hexadecimal characters.",
            report.signerSha256.all { it.matches(Regex("[0-9A-F]{64}")) }
        )
    }

    @Test
    fun rejectsMissingApkFile() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val missing = File(context.cacheDir, "does-not-exist-shieldguard.apk")
        val report = AndroidApkAnalyzer(context.packageManager).analyze(missing)
        assertFalse(report.parsed)
        assertNotNull(report.error)
    }

    @Test
    fun rejectsEmptyApkBeforeCallingPackageParser() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val empty = File.createTempFile("shieldguard-empty-", ".apk", context.cacheDir)
        try {
            val report = AndroidApkAnalyzer(context.packageManager).analyze(empty)
            assertFalse(report.parsed)
            assertTrue(report.error?.contains("empty") == true)
        } finally {
            empty.delete()
        }
    }

    @Test
    fun rejectsOversizedApkBeforeCallingPackageParser() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val oversized = File.createTempFile("shieldguard-oversized-", ".apk", context.cacheDir)
        try {
            oversized.writeBytes(byteArrayOf(0x50, 0x4B))
            val report = AndroidApkAnalyzer(context.packageManager, maxFileBytes = 1L).analyze(oversized)
            assertFalse(report.parsed)
            assertTrue(report.error?.contains("exceeds") == true)
        } finally {
            oversized.delete()
        }
    }

    @Test
    fun rejectsNonPositiveFileSizeLimit() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val failure = runCatching {
            AndroidApkAnalyzer(context.packageManager, maxFileBytes = 0L)
        }.exceptionOrNull()
        assertTrue("A non-positive limit must be rejected.", failure is IllegalArgumentException)
    }
}
