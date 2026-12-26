package com.shieldguard.app.security

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkStaticAnalyzerTest {
    private fun apk(vararg entries: Pair<String, ByteArray>): File {
        val file = File.createTempFile("shieldguard-test-", ".apk")
        ZipOutputStream(file.outputStream()).use { zip ->
            entries.forEach { (name, bytes) ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return file
    }

    @Test fun recognizesBasicApkContainerWithoutClaimingMalwareVerdict() {
        val file = apk(
            "AndroidManifest.xml" to byteArrayOf(1, 2, 3),
            "classes.dex" to byteArrayOf(4, 5, 6)
        )
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertTrue(report.isReadableArchive)
            assertTrue(report.packageManifestPresent)
            assertEquals(1, report.dexFileCount)
            assertFalse(report.reviewRequired)
            assertTrue(report.findings.single().detail.contains("not a malware scan"))
        } finally { file.delete() }
    }

    @Test fun flagsMissingManifest() {
        val file = apk("classes.dex" to byteArrayOf(1))
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertTrue(report.findings.any { it.title == "Android manifest missing" })
            assertTrue(report.reviewRequired)
        } finally { file.delete() }
    }

    @Test fun countsDexVariantsAndNativeLibraries() {
        val file = apk(
            "AndroidManifest.xml" to byteArrayOf(1),
            "classes.dex" to byteArrayOf(1),
            "classes2.dex" to byteArrayOf(2),
            "lib/arm64-v8a/libsample.so" to byteArrayOf(3)
        )
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertEquals(2, report.dexFileCount)
            assertEquals(1, report.nativeLibraryCount)
        } finally { file.delete() }
    }

    @Test fun rejectsNonArchiveInput() {
        val file = File.createTempFile("shieldguard-invalid-", ".apk")
        try {
            file.writeText("not an apk")
            val report = ApkStaticAnalyzer().analyze(file)
            assertFalse(report.isReadableArchive)
            assertTrue(report.reviewRequired)
        } finally { file.delete() }
    }

    @Test fun rejectsFilesAboveConfiguredSizeLimit() {
        val file = File.createTempFile("shieldguard-large-", ".apk")
        try {
            file.writeBytes(ByteArray(16))
            val report = ApkStaticAnalyzer(maxFileBytes = 8).analyze(file)
            assertFalse(report.isReadableArchive)
            assertTrue(report.error!!.contains("limit"))
        } finally { file.delete() }
    }
}
