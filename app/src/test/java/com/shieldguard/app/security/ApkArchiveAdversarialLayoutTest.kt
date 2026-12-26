package com.shieldguard.app.security

import java.io.ByteArrayOutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkArchiveAdversarialLayoutTest {
    @Test fun rejectsOverlappingLocalEntryRanges() {
        val bytes = storedArchive(
            "AndroidManifest.xml" to validManifest(),
            "assets/second.bin" to byteArrayOf(1, 2, 3, 4)
        )
        val firstNameLength = u16(bytes, 26)
        val firstExtraLength = u16(bytes, 28)
        val firstDataOffset = 30 + firstNameLength + firstExtraLength
        val secondLocalOffset = find(bytes, LOCAL_HEADER, firstDataOffset)
        val firstCentralOffset = find(bytes, CENTRAL_HEADER, secondLocalOffset)
        assertTrue(secondLocalOffset > firstDataOffset)
        assertTrue(firstCentralOffset > secondLocalOffset)

        // Extend the first stored entry one byte into the next local header.
        val overlappingSize = (secondLocalOffset - firstDataOffset + 1).toLong()
        put32(bytes, 18, overlappingSize)
        put32(bytes, 22, overlappingSize)
        put32(bytes, firstCentralOffset + 20, overlappingSize)
        put32(bytes, firstCentralOffset + 24, overlappingSize)

        assertRejected(bytes)
    }

    @Test fun rejectsDataDescriptorWithMismatchedCrc() {
        val bytes = deflatedArchive("AndroidManifest.xml" to validManifest())
        val central = find(bytes, CENTRAL_HEADER, 0)
        val flags = u16(bytes, central + 8)
        assertTrue("Fixture must use a ZIP data descriptor.", flags and 0x0008 != 0)
        val compressedSize = u32(bytes, central + 20)
        val localOffset = u32(bytes, central + 42).toInt()
        val dataOffset = localOffset + 30 + u16(bytes, localOffset + 26) +
            u16(bytes, localOffset + 28)
        val descriptorOffset = dataOffset + compressedSize.toInt()
        val descriptorHasSignature = u32(bytes, descriptorOffset) == DATA_DESCRIPTOR
        val crcOffset = descriptorOffset + if (descriptorHasSignature) 4 else 0
        bytes[crcOffset] = (bytes[crcOffset].toInt() xor 0x01).toByte()

        assertRejected(bytes)
    }

    @Test fun rejectsLocalHeaderNameTampering() {
        val bytes = storedArchive("AndroidManifest.xml" to validManifest())
        val nameOffset = 30
        bytes[nameOffset] = (bytes[nameOffset].toInt() xor 0x01).toByte()
        assertRejected(bytes)
    }

    private fun assertRejected(bytes: ByteArray) {
        try {
            ApkArchiveParser.inspect(ByteArrayReader(bytes))
            org.junit.Assert.fail("Expected malformed APK archive to be rejected.")
        } catch (_: IllegalArgumentException) {
            // Expected: malformed layout must fail closed.
        }
    }

    private fun storedArchive(vararg entries: Pair<String, ByteArray>): ByteArray =
        archive(entries.toList(), stored = true)

    private fun deflatedArchive(vararg entries: Pair<String, ByteArray>): ByteArray =
        archive(entries.toList(), stored = false)

    private fun archive(entries: List<Pair<String, ByteArray>>, stored: Boolean): ByteArray =
        ByteArrayOutputStream().use { output ->
            ZipOutputStream(output).use { zip ->
                entries.forEach { (name, data) ->
                    val entry = ZipEntry(name)
                    if (stored) {
                        entry.method = ZipEntry.STORED
                        entry.size = data.size.toLong()
                        entry.compressedSize = data.size.toLong()
                        entry.crc = CRC32().apply { update(data) }.value
                    }
                    zip.putNextEntry(entry)
                    zip.write(data)
                    zip.closeEntry()
                }
            }
            output.toByteArray()
        }

    private fun validManifest(): ByteArray = ByteArray(8).apply {
        put16(this, 0, 0x0003)
        put16(this, 2, 8)
        put32(this, 4, 8)
    }

    private fun find(bytes: ByteArray, signature: ByteArray, start: Int): Int {
        for (index in start..bytes.size - signature.size) {
            if (signature.indices.all { bytes[index + it] == signature[it] }) return index
        }
        return -1
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xff) or
            ((bytes[offset + 1].toInt() and 0xff) shl 8)

    private fun u32(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xff) or
            ((bytes[offset + 1].toLong() and 0xff) shl 8) or
            ((bytes[offset + 2].toLong() and 0xff) shl 16) or
            ((bytes[offset + 3].toLong() and 0xff) shl 24)

    private fun put16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = value.toByte()
        bytes[offset + 1] = (value ushr 8).toByte()
    }

    private fun put32(bytes: ByteArray, offset: Int, value: Long) {
        for (index in 0..3) bytes[offset + index] = (value ushr (8 * index)).toByte()
    }

    private class ByteArrayReader(private val bytes: ByteArray) : RandomAccessReader {
        override val size: Long get() = bytes.size.toLong()

        override fun readAt(offset: Long, length: Int): ByteArray {
            require(offset >= 0 && length >= 0 && offset + length <= bytes.size)
            return bytes.copyOfRange(offset.toInt(), offset.toInt() + length)
        }
    }

    companion object {
        private val LOCAL_HEADER = byteArrayOf(0x50, 0x4b, 0x03, 0x04)
        private val CENTRAL_HEADER = byteArrayOf(0x50, 0x4b, 0x01, 0x02)
        private const val DATA_DESCRIPTOR = 0x08074b50L
    }
}
