package com.shieldguard.app.security

import java.io.ByteArrayOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkArchiveParserTest {
    @Test fun acceptsBoundedApkAndReportsSelectedEntries() {
        val archive = makeApk(
            listOf(
                "AndroidManifest.xml" to validManifest(),
                "classes.dex" to validDex(),
                "classes2.dex" to validDex(),
                "lib/arm64-v8a/libsample.so" to validElf(),
                "assets/readme.txt" to "hello".toByteArray()
            )
        )
        val result = ApkArchiveParser.inspect(ByteArrayReader(archive))
        assertEquals(5, result.entryCount)
        assertEquals(2, result.dexFileCount)
        assertEquals(1, result.nativeLibraryCount)
        assertEquals(8, result.manifestBytes)
        assertEquals(224L, result.dexBytes)
        assertEquals(64L, result.nativeLibraryBytes)
    }

    @Test fun rejectsPathTraversalEntryNames() {
        val archive = makeApk(
            listOf("AndroidManifest.xml" to validManifest(), "../escape.txt" to byteArrayOf(1))
        )
        assertRejected(archive)
    }

    @Test fun rejectsExcessiveCompressionRatioBeforeExpandingEntry() {
        val archive = makeApk(
            listOf(
                "AndroidManifest.xml" to validManifest(),
                "assets/repeat.bin" to ByteArray(2 * 1024 * 1024) { 0 }
            )
        )
        assertRejected(archive)
    }

    @Test fun rejectsMalformedManifestHeader() {
        assertRejected(makeApk(listOf("AndroidManifest.xml" to ByteArray(8))))
    }

    @Test fun rejectsMalformedDexHeader() {
        assertRejected(makeApk(listOf("AndroidManifest.xml" to validManifest(), "classes.dex" to ByteArray(112))))
    }

    @Test fun rejectsMalformedElfHeader() {
        assertRejected(
            makeApk(
                listOf(
                    "AndroidManifest.xml" to validManifest(),
                    "lib/arm64-v8a/libbad.so" to ByteArray(64)
                )
            )
        )
    }

    @Test fun rejectsTruncatedZipDirectory() {
        val archive = makeApk(listOf("AndroidManifest.xml" to validManifest()))
        assertRejected(archive.copyOf(archive.size - 10))
    }

    @Test fun rejectsUnrecognizedDataBetweenCentralDirectoryAndEndRecord() {
        val archive = makeApk(listOf("AndroidManifest.xml" to validManifest()))
        val endRecord = indexOf(archive, byteArrayOf(0x50, 0x4b, 0x05, 0x06))
        assertTrue(endRecord >= 0)
        val withGap = ByteArray(archive.size + 4)
        archive.copyInto(withGap, 0, 0, endRecord)
        byteArrayOf(1, 2, 3, 4).copyInto(withGap, endRecord)
        archive.copyInto(withGap, endRecord + 4, endRecord, archive.size)
        assertRejected(withGap)
    }

    @Test fun rejectsPatchedDataZipFlag() {
        val archive = makeApk(listOf("AndroidManifest.xml" to validManifest()))
        val mutated = archive.copyOf()
        val centralSignature = byteArrayOf(0x50, 0x4b, 0x01, 0x02)
        val central = indexOf(mutated, centralSignature)
        assertTrue(central >= 0)
        val flagsOffset = central + 8
        val flags = (mutated[flagsOffset].toInt() and 0xff) or
            ((mutated[flagsOffset + 1].toInt() and 0xff) shl 8)
        val patchedFlags = flags or 0x0020
        mutated[flagsOffset] = patchedFlags.toByte()
        mutated[flagsOffset + 1] = (patchedFlags ushr 8).toByte()
        assertRejected(mutated)
    }


    @Test fun rejectsUnixSymbolicLinkEntries() {
        val archive = makeApk(
            listOf(
                "AndroidManifest.xml" to validManifest(),
                "assets/link" to "target".toByteArray()
            )
        )
        val mutated = archive.copyOf()
        val entryName = "assets/link".toByteArray()
        val localName = indexOf(mutated, entryName)
        assertTrue(localName >= 0)
        val centralName = indexOf(mutated.copyOfRange(localName + entryName.size, mutated.size), entryName)
        assertTrue(centralName >= 0)
        val central = localName + entryName.size + centralName - 46
        assertTrue(central >= 0)
        // ZIP creator OS = Unix; external attributes encode S_IFLNK (0120000).
        mutated[central + 5] = 3
        val unixSymlinkAttributes = 0xA1FF0000L
        for (i in 0..3) {
            mutated[central + 38 + i] = (unixSymlinkAttributes ushr (8 * i)).toByte()
        }
        assertRejected(mutated)
    }

    @Test fun detectsCorruptedSelectedEntryByCrc() {
        val archive = makeStoredApk(
            listOf("AndroidManifest.xml" to validManifest(), "classes.dex" to validDex())
        )
        val mutated = archive.copyOf()
        val magic = byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), 10, '0'.code.toByte(), '3'.code.toByte(), '5'.code.toByte(), 0)
        val at = indexOf(mutated, magic)
        assertTrue(at >= 0)
        mutated[at + 48] = (mutated[at + 48].toInt() xor 1).toByte()
        assertRejected(mutated)
    }


    @Test fun rejectsOversizedCentralDirectoryExtraField() {
        val bytes = makeStoredApk(listOf("AndroidManifest.xml" to validManifest()))
        val central = indexOf(bytes, byteArrayOf(0x50, 0x4b, 0x01, 0x02))
        assertTrue(central >= 0)
        bytes.put16(central + 30, 4097)
        assertRejected(bytes)
    }

    @Test fun rejectsOversizedLocalHeaderExtraField() {
        val bytes = makeStoredApk(listOf("AndroidManifest.xml" to validManifest()))
        bytes.put16(28, 4097)
        assertRejected(bytes)
    }

    @Test fun rejectsZip64CentralDirectoryExtraField() {
        val original = makeStoredApk(listOf("AndroidManifest.xml" to validManifest()))
        val eocdSignature = byteArrayOf(0x50, 0x4b, 0x05, 0x06)
        val eocd = indexOf(original, eocdSignature)
        val central = indexOf(original, byteArrayOf(0x50, 0x4b, 0x01, 0x02))
        assertTrue(eocd >= 0 && central >= 0)

        val bytes = ByteArray(original.size + 4)
        original.copyInto(bytes, 0, 0, eocd)
        // ZIP64 extra-field header: ID 0x0001, data size 0.
        bytes[eocd] = 0x01
        bytes[eocd + 1] = 0x00
        bytes[eocd + 2] = 0x00
        bytes[eocd + 3] = 0x00
        original.copyInto(bytes, eocd + 4, eocd, original.size)
        bytes.put16(central + 30, 4)
        val newEocd = eocd + 4
        val oldCentralSize = (original[eocd + 12].toLong() and 0xff) or
            ((original[eocd + 13].toLong() and 0xff) shl 8) or
            ((original[eocd + 14].toLong() and 0xff) shl 16) or
            ((original[eocd + 15].toLong() and 0xff) shl 24)
        bytes.put32(newEocd + 12, oldCentralSize + 4)
        assertRejected(bytes)
    }

    private fun assertRejected(bytes: ByteArray) {
        try {
            ApkArchiveParser.inspect(ByteArrayReader(bytes))
            org.junit.Assert.fail("Expected malformed APK archive to be rejected.")
        } catch (_: IllegalArgumentException) { }
    }

    private fun makeApk(entries: List<Pair<String, ByteArray>>): ByteArray =
        ByteArrayOutputStream().use { output ->
            ZipOutputStream(output).use { zip ->
                entries.forEach { (name, bytes) ->
                    zip.putNextEntry(ZipEntry(name))
                    zip.write(bytes)
                    zip.closeEntry()
                }
            }
            output.toByteArray()
        }

    private fun makeStoredApk(entries: List<Pair<String, ByteArray>>): ByteArray =
        ByteArrayOutputStream().use { output ->
            ZipOutputStream(output).use { zip ->
                entries.forEach { (name, bytes) ->
                    val crc = CRC32().apply { update(bytes) }.value
                    val entry = ZipEntry(name).apply {
                        method = ZipEntry.STORED
                        size = bytes.size.toLong()
                        compressedSize = bytes.size.toLong()
                        this.crc = crc
                    }
                    zip.putNextEntry(entry)
                    zip.write(bytes)
                    zip.closeEntry()
                }
            }
            output.toByteArray()
        }

    private fun validManifest(): ByteArray = ByteArray(8).apply {
        put16(0, 0x0003); put16(2, 8); put32(4, 8)
    }

    private fun validDex(): ByteArray = ByteArray(112).apply {
        "dex\n035\u0000".toByteArray().copyInto(this)
        put32(32, size.toLong()); put32(36, 0x70); put32(40, 0x12345678)
    }

    private fun validElf(): ByteArray = ByteArray(64).apply {
        this[0] = 0x7f.toByte()
        this[1] = 'E'.code.toByte(); this[2] = 'L'.code.toByte(); this[3] = 'F'.code.toByte()
        this[4] = 2.toByte(); this[5] = 1.toByte(); this[6] = 1.toByte()
        put16(52, 64)
    }

    private fun ByteArray.put16(offset: Int, value: Int) {
        this[offset] = value.toByte()
        this[offset + 1] = (value ushr 8).toByte()
    }
    private fun ByteArray.put32(offset: Int, value: Long) {
        for (i in 0..3) this[offset + i] = (value ushr (8 * i)).toByte()
    }
    private fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        for (i in 0..haystack.size - needle.size) {
            if (needle.indices.all { haystack[i + it] == needle[it] }) return i
        }
        return -1
    }

    private class ByteArrayReader(private val bytes: ByteArray) : RandomAccessReader {
        override val size: Long get() = bytes.size.toLong()
        override fun readAt(offset: Long, length: Int): ByteArray {
            require(offset >= 0 && length >= 0 && offset + length <= bytes.size)
            return bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
        }
    }
}
