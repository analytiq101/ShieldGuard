package com.shieldguard.app.security

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.HashSet
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater

internal interface RandomAccessReader {
    val size: Long
    @Throws(IOException::class)
    fun readAt(offset: Long, length: Int): ByteArray
}

data class ApkArchiveSummary(
    val entryCount: Int,
    val dexFileCount: Int,
    val nativeLibraryCount: Int,
    val totalUncompressedBytes: Long,
    val manifestBytes: Int,
    val dexBytes: Long,
    val nativeLibraryBytes: Long
)

/** Read-only ZIP preflight with strict central-directory, path, size, ratio and decompression bounds. */
internal object ApkArchiveParser {
    private const val EOCD = 0x06054b50L
    private const val CENTRAL_FILE = 0x02014b50L
    private const val LOCAL_FILE = 0x04034b50L
    private const val DATA_DESCRIPTOR = 0x08074b50L
    private const val ZIP64_EXTRA = 0x0001
    private const val MAX_APK_BYTES = 200L * 1024 * 1024
    private const val MAX_ENTRIES = 10_000
    private const val MAX_CENTRAL_DIRECTORY_BYTES = 8 * 1024 * 1024
    private const val MAX_NAME_BYTES = 512
    private const val MAX_EXTRA_BYTES = 4 * 1024
    private const val MAX_COMMENT_BYTES = 4 * 1024
    private const val MAX_TOTAL_UNCOMPRESSED_BYTES = 512L * 1024 * 1024
    private const val MAX_ENTRY_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
    private const val MAX_ENTRY_COMPRESSED_BYTES = 64L * 1024 * 1024
    private const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024
    private const val MAX_DEX_FILES = 16
    private const val MAX_NATIVE_LIBRARIES = 128
    private const val MAX_EXPANSION_RATIO = 100L
    private const val EXPANSION_ALLOWANCE_BYTES = 1024L * 1024
    private const val MAX_INSPECTION_DURATION_NANOS = 20_000_000_000L

    private data class Entry(
        val name: String,
        val nameBytes: ByteArray,
        val flags: Int,
        val method: Int,
        val crc32: Long,
        val compressedSize: Long,
        val uncompressedSize: Long,
        val localHeaderOffset: Long,
        val dataOffset: Long,
        val rangeEnd: Long
    )

    fun inspect(reader: RandomAccessReader): ApkArchiveSummary {
        require(reader.size in 22L..MAX_APK_BYTES) { "APK file size is outside the supported range." }
        val deadline = System.nanoTime() + MAX_INSPECTION_DURATION_NANOS
        val entries = parseEntries(reader, deadline)
        val manifest = entries.singleOrNull { it.name == "AndroidManifest.xml" }
            ?: throw IllegalArgumentException("APK must contain exactly one AndroidManifest.xml.")
        val dexEntries = entries.filter { isDexName(it.name) }
        val nativeEntries = entries.filter { it.name.startsWith("lib/") && it.name.endsWith(".so") }
        require(dexEntries.size <= MAX_DEX_FILES) { "APK contains too many DEX files." }
        require(nativeEntries.size <= MAX_NATIVE_LIBRARIES) { "APK contains too many native libraries." }

        val manifestBytes = readEntry(reader, manifest, MAX_MANIFEST_BYTES, deadline)
        validateBinaryManifest(manifestBytes)

        var totalDexBytes = 0L
        dexEntries.forEach { entry ->
            val bytes = readEntry(reader, entry, MAX_ENTRY_UNCOMPRESSED_BYTES, deadline)
            validateDex(bytes)
            totalDexBytes += bytes.size.toLong()
        }

        var totalNativeBytes = 0L
        nativeEntries.forEach { entry ->
            val bytes = readEntry(reader, entry, MAX_ENTRY_UNCOMPRESSED_BYTES, deadline)
            validateElf(bytes)
            totalNativeBytes += bytes.size.toLong()
        }

        val totalUncompressed = entries.fold(0L) { total, entry ->
            if (entry.uncompressedSize > MAX_TOTAL_UNCOMPRESSED_BYTES - total) {
                throw IllegalArgumentException("APK declares too much expanded data.")
            }
            total + entry.uncompressedSize
        }

        return ApkArchiveSummary(
            entryCount = entries.size,
            dexFileCount = dexEntries.size,
            nativeLibraryCount = nativeEntries.size,
            totalUncompressedBytes = totalUncompressed,
            manifestBytes = manifestBytes.size,
            dexBytes = totalDexBytes,
            nativeLibraryBytes = totalNativeBytes
        )
    }

    private fun parseEntries(reader: RandomAccessReader, deadline: Long): List<Entry> {
        val tailLength = minOf(reader.size, 22L + 65_535L).toInt()
        val tailOffset = reader.size - tailLength
        val tail = reader.readAt(tailOffset, tailLength)
        var eocdIndex = -1
        var index = tail.size - 22
        val minimumIndex = maxOf(0, tail.size - 22 - 65_535)
        while (index >= minimumIndex) {
            checkDeadline(deadline)
            if (u32(tail, index) == EOCD) {
                val commentLength = u16(tail, index + 20)
                if (index + 22 + commentLength == tail.size) {
                    eocdIndex = index
                    break
                }
            }
            index--
        }
        require(eocdIndex >= 0) { "APK ZIP end-of-directory record is missing or malformed." }
        val diskNumber = u16(tail, eocdIndex + 4)
        val centralDisk = u16(tail, eocdIndex + 6)
        val entriesOnDisk = u16(tail, eocdIndex + 8)
        val totalEntries = u16(tail, eocdIndex + 10)
        val centralSize = u32(tail, eocdIndex + 12)
        val centralOffset = u32(tail, eocdIndex + 16)
        val eocdOffset = tailOffset + eocdIndex
        require(diskNumber == 0 && centralDisk == 0 && entriesOnDisk == totalEntries) {
            "Multi-disk ZIP archives are not supported."
        }
        require(totalEntries != 0xffff && centralSize != 0xffffffffL && centralOffset != 0xffffffffL) {
            "ZIP64 APK archives are not supported."
        }
        require(totalEntries in 1..MAX_ENTRIES) { "APK contains an unsupported number of ZIP entries." }
        require(centralSize in 1..MAX_CENTRAL_DIRECTORY_BYTES.toLong()) {
            "APK central directory exceeds the supported size."
        }
        require(centralOffset >= 0L && centralOffset + centralSize == eocdOffset) {
            "APK central directory must end exactly at the ZIP end-of-directory record."
        }

        val result = ArrayList<Entry>(totalEntries)
        val names = HashSet<String>(totalEntries)
        var declaredTotalUncompressed = 0L
        var cursor = centralOffset
        repeat(totalEntries) {
            checkDeadline(deadline)
            val header = reader.readAt(cursor, 46)
            require(u32(header, 0) == CENTRAL_FILE) { "APK central-directory entry is malformed." }
            val flags = u16(header, 8)
            val method = u16(header, 10)
            val crc = u32(header, 16)
            val compressedSize = u32(header, 20)
            val uncompressedSize = u32(header, 24)
            val nameLength = u16(header, 28)
            val extraLength = u16(header, 30)
            val commentLength = u16(header, 32)
            val diskStart = u16(header, 34)
            val localOffset = u32(header, 42)
            require(nameLength in 1..MAX_NAME_BYTES && extraLength <= MAX_EXTRA_BYTES &&
                commentLength <= MAX_COMMENT_BYTES) { "APK ZIP entry metadata exceeds limits." }
            require(diskStart == 0 && compressedSize != 0xffffffffL &&
                uncompressedSize != 0xffffffffL && localOffset != 0xffffffffL) {
                "ZIP64 or split-volume ZIP entries are not supported."
            }
            require(method == 0 || method == 8) { "APK contains an unsupported ZIP compression method." }
            // Accept only UTF-8 names, data descriptors, and DEFLATE option bits.
            // Reject encryption, patched-data, masked-header and all reserved features.
            val allowedFlags = if (method == 8) 0x080e else 0x0808
            require(flags and allowedFlags.inv() == 0) {
                "APK ZIP entry uses unsupported or unsafe general-purpose flags."
            }
            require(compressedSize <= MAX_ENTRY_COMPRESSED_BYTES &&
                uncompressedSize <= MAX_ENTRY_UNCOMPRESSED_BYTES.toLong()) {
                "APK contains an entry larger than the inspection limit."
            }
            require(uncompressedSize <= MAX_TOTAL_UNCOMPRESSED_BYTES - declaredTotalUncompressed) {
                "APK declares too much expanded data."
            }
            declaredTotalUncompressed += uncompressedSize
            require(uncompressedSize == 0L || (compressedSize > 0L &&
                uncompressedSize <= compressedSize * MAX_EXPANSION_RATIO + EXPANSION_ALLOWANCE_BYTES)) {
                "APK contains an entry with an excessive compression ratio."
            }
            val nameBytes = reader.readAt(cursor + 46, nameLength)
            val name = decodeName(nameBytes, flags)
            validateEntryName(name)

            // APK entries must be ordinary files or directory markers. In Unix-origin
            // ZIPs, external attributes carry the POSIX file type in the high 16 bits.
            // Reject symlinks and special files so extraction semantics cannot escape
            // the archive's ordinary path namespace.
            val creatorHost = u16(header, 4) ushr 8
            val externalAttributes = u32(header, 38)
            if (creatorHost == 3 || creatorHost == 19) {
                val unixFileType = ((externalAttributes ushr 16).toInt() and 0xf000)
                require(unixFileType == 0 || unixFileType == 0x8000 || unixFileType == 0x4000) {
                    "APK ZIP entry is a symbolic link or special filesystem object."
                }
                require((unixFileType != 0x4000) || name.endsWith("/")) {
                    "APK directory entry is missing its trailing slash."
                }
                require(!name.endsWith("/") || unixFileType == 0 || unixFileType == 0x4000) {
                    "APK ZIP entry path and Unix file type disagree."
                }
            }
            require(names.add(name)) { "APK contains duplicate ZIP entry names." }
            val extra = reader.readAt(cursor + 46 + nameLength, extraLength)
            require(!hasZip64Extra(extra)) { "ZIP64 extra fields are not supported." }
            val entry = parseLocalEntry(
                reader, name, nameBytes, flags, method, crc,
                compressedSize, uncompressedSize, localOffset, centralOffset
            )
            result += entry
            cursor += 46L + nameLength + extraLength + commentLength
        }
        require(cursor == centralOffset + centralSize) { "APK central-directory size does not match its entries." }
        val ordered = result.sortedBy { it.localHeaderOffset }
        for (i in 1 until ordered.size) {
            require(ordered[i - 1].rangeEnd <= ordered[i].localHeaderOffset) {
                "APK ZIP entries overlap."
            }
        }
        return result
    }

    private fun parseLocalEntry(
        reader: RandomAccessReader,
        name: String,
        nameBytes: ByteArray,
        centralFlags: Int,
        centralMethod: Int,
        crc: Long,
        compressedSize: Long,
        uncompressedSize: Long,
        localOffset: Long,
        centralOffset: Long
    ): Entry {
        require(localOffset < centralOffset && localOffset + 30 <= centralOffset) {
            "APK local ZIP header points outside the file-data region."
        }
        val local = reader.readAt(localOffset, 30)
        require(u32(local, 0) == LOCAL_FILE) { "APK local ZIP header is malformed." }
        val localFlags = u16(local, 6)
        val localMethod = u16(local, 8)
        val localCrc = u32(local, 14)
        val localCompressed = u32(local, 18)
        val localUncompressed = u32(local, 22)
        require(localCompressed != 0xffffffffL && localUncompressed != 0xffffffffL) {
            "ZIP64 local size fields are not supported."
        }
        val localNameLength = u16(local, 26)
        val localExtraLength = u16(local, 28)
        require(localFlags == centralFlags && localMethod == centralMethod) {
            "APK local and central ZIP headers disagree."
        }
        require(localNameLength == nameBytes.size && localExtraLength <= MAX_EXTRA_BYTES) {
            "APK local ZIP header metadata is invalid."
        }
        val localName = reader.readAt(localOffset + 30, localNameLength)
        require(localName.contentEquals(nameBytes)) { "APK local and central ZIP entry names disagree." }
        val localExtra = reader.readAt(localOffset + 30 + localNameLength, localExtraLength)
        require(!hasZip64Extra(localExtra)) { "ZIP64 local extra fields are not supported." }
        val dataOffset = localOffset + 30L + localNameLength + localExtraLength
        val dataEnd = dataOffset + compressedSize
        require(dataEnd <= centralOffset && dataEnd >= dataOffset) {
            "APK ZIP entry data points outside the archive."
        }
        if (centralFlags and 0x0008 == 0) {
            require(localCrc == crc && localCompressed == compressedSize &&
                localUncompressed == uncompressedSize) {
                "APK local and central ZIP size or checksum fields disagree."
            }
        } else {
            require((localCrc == 0L || localCrc == crc) &&
                (localCompressed == 0L || localCompressed == compressedSize) &&
                (localUncompressed == 0L || localUncompressed == uncompressedSize)) {
                "APK ZIP data-descriptor header contains conflicting sizes."
            }
        }
        val rangeEnd = if (centralFlags and 0x0008 != 0) {
            validateDataDescriptor(reader, dataEnd, centralOffset, crc, compressedSize, uncompressedSize)
        } else dataEnd
        return Entry(
            name, nameBytes, centralFlags, centralMethod, crc, compressedSize,
            uncompressedSize, localOffset, dataOffset, rangeEnd
        )
    }

    private fun validateDataDescriptor(
        reader: RandomAccessReader,
        offset: Long,
        centralOffset: Long,
        crc: Long,
        compressedSize: Long,
        uncompressedSize: Long
    ): Long {
        val available = minOf(16L, centralOffset - offset).toInt()
        require(available >= 12) { "APK ZIP data descriptor is truncated." }
        val descriptor = reader.readAt(offset, available)
        val hasSignature = u32(descriptor, 0) == DATA_DESCRIPTOR
        val valueOffset = if (hasSignature) 4 else 0
        val length = if (hasSignature) 16 else 12
        require(available >= length && u32(descriptor, valueOffset) == crc &&
            u32(descriptor, valueOffset + 4) == compressedSize &&
            u32(descriptor, valueOffset + 8) == uncompressedSize) {
            "APK ZIP data descriptor does not match the central directory."
        }
        return offset + length
    }

    private fun readEntry(reader: RandomAccessReader, entry: Entry, maxBytes: Int, deadline: Long): ByteArray {
        checkDeadline(deadline)
        require(entry.uncompressedSize <= maxBytes.toLong() && entry.compressedSize <= MAX_ENTRY_COMPRESSED_BYTES) {
            "Selected APK entry exceeds its inspection limit."
        }
        val compressed = reader.readAt(entry.dataOffset, entry.compressedSize.toInt())
        val result = when (entry.method) {
            0 -> {
                require(entry.compressedSize == entry.uncompressedSize) {
                    "Stored APK entry has inconsistent compressed and uncompressed sizes."
                }
                compressed
            }
            8 -> inflateRaw(compressed, entry.uncompressedSize.toInt(), maxBytes, deadline)
            else -> throw IllegalArgumentException("Unsupported APK compression method.")
        }
        require(result.size.toLong() == entry.uncompressedSize) { "APK entry expanded to an unexpected size." }
        val crc = CRC32().apply { update(result) }.value
        require(crc == entry.crc32) { "APK entry CRC validation failed." }
        return result
    }

    private fun inflateRaw(compressed: ByteArray, expectedSize: Int, maxBytes: Int, deadline: Long): ByteArray {
        val inflater = Inflater(true)
        try {
            inflater.setInput(compressed)
            val output = ByteArrayOutputStream(minOf(expectedSize, 64 * 1024))
            val buffer = ByteArray(32 * 1024)
            while (!inflater.finished()) {
                checkDeadline(deadline)
                val count = try {
                    inflater.inflate(buffer)
                } catch (_: DataFormatException) {
                    throw IllegalArgumentException("APK ZIP entry has invalid DEFLATE data.")
                }
                if (count > 0) {
                    require(count <= maxBytes - output.size()) { "APK entry exceeded the decompression limit." }
                    output.write(buffer, 0, count)
                } else if (inflater.needsDictionary()) {
                    throw IllegalArgumentException("APK ZIP entry requires an unsupported DEFLATE dictionary.")
                } else if (inflater.needsInput()) {
                    break
                } else {
                    throw IllegalArgumentException("APK ZIP entry decompressor made no progress.")
                }
            }
            require(inflater.finished() && inflater.remaining == 0) {
                "APK ZIP entry DEFLATE stream is truncated or has trailing data."
            }
            return output.toByteArray()
        } finally {
            inflater.end()
        }
    }

    private fun validateBinaryManifest(bytes: ByteArray) {
        require(bytes.size in 8..MAX_MANIFEST_BYTES &&
            u16(bytes, 0) == 0x0003 && u16(bytes, 2) == 8 &&
            u32(bytes, 4) == bytes.size.toLong()) {
            "APK AndroidManifest.xml is not a valid bounded binary XML document."
        }
    }

    private fun validateDex(bytes: ByteArray) {
        require(bytes.size >= 0x70 && bytes[0] == 'd'.code.toByte() &&
            bytes[1] == 'e'.code.toByte() && bytes[2] == 'x'.code.toByte() &&
            bytes[3] == 0x0a.toByte() && bytes[4].toInt().toChar().isDigit() &&
            bytes[5].toInt().toChar().isDigit() && bytes[6].toInt().toChar().isDigit() &&
            bytes[7] == 0.toByte() && u32(bytes, 32) == bytes.size.toLong() &&
            u32(bytes, 36) == 0x70L && u32(bytes, 40) == 0x12345678L) {
            "APK contains a DEX file with an invalid header."
        }
    }

    private fun validateElf(bytes: ByteArray) {
        require(bytes.size >= 52 && bytes[0] == 0x7f.toByte() &&
            bytes[1] == 'E'.code.toByte() && bytes[2] == 'L'.code.toByte() &&
            bytes[3] == 'F'.code.toByte() && bytes[4].toInt() in 1..2 &&
            bytes[5].toInt() == 1 && bytes[6].toInt() == 1) {
            "APK contains a native library with an invalid ELF header."
        }
        val headerSizeOffset = if (bytes[4].toInt() == 1) 40 else 52
        val expectedHeaderSize = if (bytes[4].toInt() == 1) 52 else 64
        require(bytes.size >= expectedHeaderSize && u16(bytes, headerSizeOffset) == expectedHeaderSize) {
            "APK native library has an invalid ELF header size."
        }
    }

    private fun isDexName(name: String): Boolean =
        name == "classes.dex" ||
            name.matches(Regex("""classes([2-9]|[1-9][0-9]+)\.dex"""))

    private fun decodeName(bytes: ByteArray, flags: Int): String {
        if (flags and (1 shl 11) == 0) {
            require(bytes.all { (it.toInt() and 0x80) == 0 }) {
                "APK ZIP entry names must use UTF-8 encoding."
            }
            return String(bytes, StandardCharsets.US_ASCII)
        }
        return try {
            StandardCharsets.UTF_8.newDecoder()
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        } catch (_: Exception) {
            throw IllegalArgumentException("APK ZIP entry name is not valid UTF-8.")
        }
    }

    private fun validateEntryName(name: String) {
        require(name.isNotBlank() && name.length <= MAX_NAME_BYTES &&
            !name.startsWith("/") && !name.contains('\\') && !name.contains('\u0000') &&
            !Regex("^[A-Za-z]:").containsMatchIn(name)) {
            "APK ZIP entry contains an unsafe path."
        }
        val path = name.removeSuffix("/")
        require(path.isNotEmpty() && path.split('/').all { it.isNotEmpty() && it != "." && it != ".." }) {
            "APK ZIP entry contains path traversal."
        }
    }

    private fun hasZip64Extra(bytes: ByteArray): Boolean {
        var cursor = 0
        while (cursor < bytes.size) {
            require(cursor + 4 <= bytes.size) { "APK ZIP extra field is truncated." }
            val id = u16(bytes, cursor)
            val length = u16(bytes, cursor + 2)
            require(cursor + 4 + length <= bytes.size) { "APK ZIP extra field length is invalid." }
            if (id == ZIP64_EXTRA) return true
            cursor += 4 + length
        }
        return false
    }

    private fun checkDeadline(deadline: Long) {
        if (System.nanoTime() > deadline) {
            throw IOException("APK archive preflight exceeded its time limit.")
        }
    }

    private fun u16(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xff) or ((bytes[offset + 1].toInt() and 0xff) shl 8)

    private fun u32(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xff) or
            ((bytes[offset + 1].toLong() and 0xff) shl 8) or
            ((bytes[offset + 2].toLong() and 0xff) shl 16) or
            ((bytes[offset + 3].toLong() and 0xff) shl 24)
}
