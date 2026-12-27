package com.shieldguard.app.security

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkSignatureAnalyzerTest {
    @Test
    fun rejectsUnreadableOrMissingApkWithoutThrowing() {
        val missing = File.createTempFile("shieldguard-missing-", ".apk").apply { delete() }
        val report = ApkSignatureAnalyzer().analyze(missing)
        assertFalse(report.verified)
        assertNotNull(report.error)
    }

    @Test
    fun rejectsUnsignedOrMalformedArchiveWithoutClaimingVerification() {
        val file = File.createTempFile("shieldguard-unsigned-", ".apk")
        try {
            file.writeText("not a signed APK")
            val report = ApkSignatureAnalyzer().analyze(file)
            assertFalse(report.verified)
            assertTrueFailureHasExplanation(report)
        } finally {
            file.delete()
        }
    }

    @Test
    fun rejectsFilesAboveConfiguredSizeLimitBeforeVerification() {
        val file = File.createTempFile("shieldguard-oversized-", ".apk")
        try {
            file.writeBytes(ByteArray(16))
            val report = ApkSignatureAnalyzer(maxFileBytes = 8L).analyze(file)
            assertFalse(report.verified)
            assertTrue(report.error!!.contains("size limit"))
        } finally {
            file.delete()
        }
    }

    @Test
    fun rejectsNonPositiveConfiguredSizeLimit() {
        org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
            ApkSignatureAnalyzer(maxFileBytes = 0L)
        }
    }

    private fun assertTrueFailureHasExplanation(report: ApkSignatureReport) {
        assertTrue(report.error != null || report.errors.isNotEmpty())
    }
}
