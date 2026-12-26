package com.shieldguard.app.security

import android.content.ComponentName
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class IsolatedApkArchiveInspectorInstrumentedTest {

    @Test
    fun installedApkMetadataIsParsedInsideIsolatedProcess() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val apk = File(context.applicationInfo.sourceDir)

        val inspection = IsolatedApkArchiveInspector.inspect(context, apk)

        assertEquals(context.packageName, inspection.packageName)
        assertTrue(inspection.versionCode >= 0L)
        assertTrue(inspection.archiveSummary.entryCount > 0)
        assertTrue(inspection.archiveSummary.manifestBytes > 0)
        assertTrue(inspection.permissions.size <= 512)
    }

    @Test
    fun malformedApkFailsClosedWithoutMainProcessFallback() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val malformedApk = File.createTempFile("shieldguard-invalid-", ".apk", context.cacheDir)
        try {
            malformedApk.writeBytes("not-a-valid-apk".toByteArray())
            var rejected = false
            try {
                IsolatedApkArchiveInspector.inspect(context, malformedApk)
            } catch (expected: IOException) {
                rejected = true
            }
            assertTrue("Malformed APK must be rejected by the isolated parser.", rejected)
        } finally {
            assertTrue("Malformed test APK cleanup failed.", malformedApk.delete() || !malformedApk.exists())
        }
    }

    @Test
    fun parserServiceIsNotExportedAndRunsWithIsolatedUid() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val component = ComponentName(context, ApkArchiveAnalysisService::class.java)
        val info = if (android.os.Build.VERSION.SDK_INT >= 33) {
            context.packageManager.getServiceInfo(
                component,
                PackageManager.ComponentInfoFlags.of(0)
            )
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getServiceInfo(component, 0)
        }

        assertFalse("APK parser service must not be externally exported.", info.exported)
        assertTrue(
            "APK parser service must use Android's isolated-process UID.",
            info.flags and ServiceInfo.FLAG_ISOLATED_PROCESS != 0
        )
        assertTrue("APK parser service must use its dedicated process.", info.processName.endsWith(":apk_parser"))
    }
}
