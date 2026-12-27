package com.shieldguard.app.security

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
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

    @Test fun rejectsArchiveWhenEntryCountExceedsConfiguredLimit() {
        val file = apk("one" to byteArrayOf(1), "two" to byteArrayOf(2))
        try {
            val report = ApkStaticAnalyzer(maxEntries = 1).analyze(file)
            assertFalse(report.isReadableArchive)
            assertTrue(report.error!!.contains("too many entries"))
        } finally { file.delete() }
    }

    @Test fun flagsEntriesAboveConfiguredUncompressedSizeLimit() {
        val file = apk("AndroidManifest.xml" to ByteArray(32) { 1 })
        try {
            val report = ApkStaticAnalyzer(maxEntryBytes = 16).analyze(file)
            assertTrue(report.isReadableArchive)
            assertTrue(report.findings.any { it.title == "Oversized archive entries" })
            assertTrue(report.reviewRequired)
        } finally { file.delete() }
    }

    @Test fun flagsExecutableLikeArchiveEntriesForReview() {
        val file = apk(
            "AndroidManifest.xml" to byteArrayOf(1),
            "classes.dex" to byteArrayOf(2),
            "assets/installer.sh" to byteArrayOf(3)
        )
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertTrue(report.findings.any { it.title == "Executable-like archive entries" })
        } finally { file.delete() }
    }

    @Test fun flagsExtremeCompressionRatios() {
        val file = apk(
            "AndroidManifest.xml" to byteArrayOf(1),
            "classes.dex" to ByteArray(2_000_000) { 0 }
        )
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertTrue(report.isReadableArchive)
            assertTrue(report.findings.any { it.title == "Suspicious compression characteristics" })
        } finally { file.delete() }
    }

    @Test fun flagsParentTraversalComponentAtEndOfEntryPath() {
        val file = apk(
            "AndroidManifest.xml" to byteArrayOf(1),
            "classes.dex" to byteArrayOf(2),
            "assets/cache/.." to byteArrayOf(3)
        )
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertTrue(report.findings.any { it.title == "Unsafe archive entry paths" })
        } finally { file.delete() }
    }

    @Test fun flagsDrivePrefixedArchiveEntryPaths() {
        val file = apk(
            "AndroidManifest.xml" to byteArrayOf(1),
            "classes.dex" to byteArrayOf(2),
            "C:/payload.bin" to byteArrayOf(3)
        )
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertTrue(report.findings.any { it.title == "Unsafe archive entry paths" })
        } finally { file.delete() }
    }

    @Test fun flagsExcessivelyLongArchiveEntryNames() {
        val longName = "assets/" + "a".repeat(ApkStaticAnalyzer.MAX_ENTRY_NAME_CHARS)
        val file = apk(
            "AndroidManifest.xml" to byteArrayOf(1),
            "classes.dex" to byteArrayOf(2),
            longName to byteArrayOf(3)
        )
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertTrue(report.isReadableArchive)
            assertTrue(report.findings.any { it.title == "Excessively long archive entry names" })
        } finally { file.delete() }
    }

    @Test fun rejectsArchiveWhenTotalEntryNameMetadataBudgetIsExceeded() {
        val entries = (0 until 270).map { index ->
            ("assets/" + index + "-" + "x".repeat(4_000)) to byteArrayOf(1)
        }.toTypedArray()
        val file = apk(*entries)
        try {
            val report = ApkStaticAnalyzer().analyze(file)
            assertFalse(report.isReadableArchive)
            assertTrue(report.error!!.contains("metadata"))
        } finally { file.delete() }
    }

    @Test fun rejectsNonPositiveInspectionLimits() {
        assertThrows(IllegalArgumentException::class.java) {
            ApkStaticAnalyzer(maxFileBytes = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ApkStaticAnalyzer(maxEntries = 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ApkStaticAnalyzer(maxEntryBytes = 0)
        }
    }

    @Test fun rejectsNegativeInspectionLimits() {
        assertThrows(IllegalArgumentException::class.java) {
            ApkStaticAnalyzer(maxFileBytes = -1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ApkStaticAnalyzer(maxEntries = -1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ApkStaticAnalyzer(maxEntryBytes = -1)
        }
    }
}
