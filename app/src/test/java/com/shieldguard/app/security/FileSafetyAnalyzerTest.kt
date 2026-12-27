package com.shieldguard.app.security

import java.io.ByteArrayInputStream
import java.io.InputStream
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
        assertTrue(report.findings.any { it.title == "Executable content detected" })
    }

    @Test fun detectsExecutableContentEvenWhenFilenameLooksHarmless() {
        val report = FileSafetyAnalyzer().analyze(ByteArrayInputStream(byteArrayOf(0x7f, 0x45, 0x4c, 0x46)), "holiday-photo.dat")
        assertEquals("ELF executable", report.detectedType)
        assertTrue(report.findings.any { it.title == "Executable content detected" })
    }

    @Test fun verifiesPortableExecutableSignatureInsteadOfTrustingMzAlone() {
        val validPe = ByteArray(68)
        validPe[0] = 0x4d
        validPe[1] = 0x5a
        validPe[0x3c] = 64
        validPe[64] = 0x50
        validPe[65] = 0x45
        val verified = FileSafetyAnalyzer().analyze(ByteArrayInputStream(validPe), "program.exe")
        assertEquals("Windows executable", verified.detectedType)

        val mzOnly = FileSafetyAnalyzer().analyze(
            ByteArrayInputStream(byteArrayOf(0x4d, 0x5a, 1, 2)), "document.pdf"
        )
        assertEquals("MZ executable header (PE signature not verified)", mzOnly.detectedType)
        assertTrue(mzOnly.findings.any { it.title == "Executable content detected" })
    }

    @Test fun recognizesLegacyOfficeDatabaseAndWebAssemblySignatures() {
        val ole = FileSafetyAnalyzer().analyze(
            ByteArrayInputStream(byteArrayOf(0xd0.toByte(), 0xcf.toByte(), 0x11, 0xe0.toByte(), 0xa1.toByte(), 0xb1.toByte(), 0x1a, 0xe1.toByte())),
            "old-document.doc"
        )
        val database = FileSafetyAnalyzer().analyze(
            ByteArrayInputStream("SQLite format 3\u0000".toByteArray()), "records.sqlite"
        )
        val wasm = FileSafetyAnalyzer().analyze(
            ByteArrayInputStream(byteArrayOf(0x00, 0x61, 0x73, 0x6d)), "module.wasm"
        )
        assertEquals("OLE compound document", ole.detectedType)
        assertTrue(ole.findings.any { it.title == "Legacy document container" })
        assertEquals("SQLite database", database.detectedType)
        assertEquals("WebAssembly module", wasm.detectedType)
        assertTrue(wasm.findings.any { it.title == "Active web or script content" })
    }

    @Test fun flagsHtmlAndSvgAsActiveContent() {
        val html = FileSafetyAnalyzer().analyze(ByteArrayInputStream("<!doctype html><script>x</script>".toByteArray()), "page.html")
        val svg = FileSafetyAnalyzer().analyze(ByteArrayInputStream("<?xml version='1.0'?><svg xmlns='http://www.w3.org/2000/svg'/>".toByteArray()), "image.svg")
        assertTrue(html.findings.any { it.title == "Active web or script content" })
        assertTrue(svg.findings.any { it.title == "Active web or script content" })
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

    @Test fun supportsMaximumLongLimitWithoutOverflow() {
        val report = FileSafetyAnalyzer(maxFileBytes = Long.MAX_VALUE)
            .analyze(ByteArrayInputStream(byteArrayOf(1)), "data.bin")
        assertTrue(report.readable)
        assertEquals(1L, report.sizeBytes)
    }

    @Test fun rejectsEmptyAndOversizedFiles() {
        val empty = FileSafetyAnalyzer().analyze(ByteArrayInputStream(byteArrayOf()), "empty.pdf")
        assertFalse(empty.readable)
        assertTrue(empty.error!!.contains("empty"))
        val oversized = FileSafetyAnalyzer(maxFileBytes = 4).analyze(ByteArrayInputStream(ByteArray(5) { 1 }), "large.bin")
        assertFalse(oversized.readable)
        assertTrue(oversized.error!!.contains("limit"))
        assertTrue(oversized.sizeBytes <= 4)
    }

    @Test fun zeroLengthReadsCannotCauseAnInfiniteLoop() {
        val stream = object : InputStream() {
            private var sent = false
            override fun read(): Int = if (sent) -1 else { sent = true; 0x50 }
            override fun read(buffer: ByteArray, offset: Int, length: Int): Int = 0
        }
        val report = FileSafetyAnalyzer().analyze(stream, "data.bin")
        assertTrue(report.readable)
        assertEquals(1L, report.sizeBytes)
    }

    @Test fun rejectsNonPositiveLimit() {
        assertThrows(IllegalArgumentException::class.java) { FileSafetyAnalyzer(maxFileBytes = 0) }
    }
}
