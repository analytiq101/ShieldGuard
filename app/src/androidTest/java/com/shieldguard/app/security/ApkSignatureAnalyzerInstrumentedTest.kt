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
class ApkSignatureAnalyzerInstrumentedTest {
    @Test
    fun verifiesInstalledTargetApkCryptographically() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val apk = File(context.applicationInfo.sourceDir)
        val report = ApkSignatureAnalyzer().analyze(apk)

        assertTrue("The installed target APK must pass cryptographic signature verification: ${report.errors} ${report.error}", report.verified)
        assertFalse(report.signerSha256.isEmpty())
        assertTrue(report.signerSha256.all { it.matches(Regex("[0-9A-F]{64}")) })
        assertNotNull(report.verifiedSchemes)
        assertTrue(report.verifiedSchemes.isNotEmpty())
    }
}
