package com.shieldguard.app.security

import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class FileSafetyAnalyzerTest {
    @Test fun identifiesPdfAndCalculatesSha256() {
        val report = FileSafetyAnalyzer().analyze(ByteArrayInputStream("%PDF-1.7 sample".toByteArray()), "statement.pdf")
        assertTrue(report.readable)
        assertEquals("PDF document", report.detectedType)
        assertEquals(64, report.sha256!!.length)
        assertFalse(report.reviewRequired)
    }
    @Test fun flagsExtensionContentMismatch() {
        val report = FileSafetyAnalyzer().analyze(ByteArrayInputStream(byteArrayOf(0x4d, 0x5a, 1, 2)), "invoice.pdf")
        assertTrue(report.reviewRequired)
        assertTrue(report.findings.any { it.title == "File extension and content disagree" })
    }
    @Test fun flagsDisguisedExecutableDoubleExtension() {
        val report = FileSafetyAnalyzer().analyze(ByteArrayInputStream(byteArrayOf(0x4d, 0x5a, 1)), "invoice.pdf.exe")
        assertTrue(report.findings.any { it.title == "Potentially disguised double extension" })
        assertTrue(report.findings.any { it.title == "Executable or installable file" })
    }
    @Test fun recognizesZipWithoutExtractingIt() {
        val report = FileSafetyAnalyzer().analyze(ByteArrayInputStream(byteArrayOf(0x50, 0x4b, 0x03, 0x04)), "backup.zip")
        assertEquals("ZIP archive", report.detectedType)
        assertTrue(report.findings.any { it.title == "Archive contents not expanded" })
    }
    @Test fun unknownFormatsAreNotDeclaredSafe() {
        val report = FileSafetyAnalyzer().analyze(ByteArrayInputStream("unrecognized data".toByteArray()), "data.bin")
        assertEquals("Unknown", report.detectedType)
        assertTrue(report.findings.any { it.title == "Unknown file format" })
    }
    @Test fun rejectsEmptyAndOversizedFiles() {
        val empty = FileSafetyAnalyzer().analyze(ByteArrayInputStream(byteArrayOf()), "empty.pdf")
        assertFalse(empty.readable)
        assertTrue(empty.error!!.contains("empty"))
        val oversized = FileSafetyAnalyzer(maxFileBytes = 4).analyze(ByteArrayInputStream(ByteArray(5) { 1 }), "large.bin")
        assertFalse(oversized.readable)
        assertTrue(oversized.error!!.contains("limit"))
        assertTrue(oversized.sizeBytes <= 5)
    }
    @Test fun rejectsNonPositiveLimit() {
        assertThrows(IllegalArgumentException::class.java) { FileSafetyAnalyzer(maxFileBytes = 0) }
    }
}
