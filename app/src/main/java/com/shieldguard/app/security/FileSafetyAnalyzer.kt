package com.shieldguard.app.security

import java.io.InputStream
import java.security.MessageDigest
import java.util.Locale

enum class FileFindingSeverity { INFO, REVIEW, HIGH }
data class FileSafetyFinding(val severity: FileFindingSeverity, val title: String, val detail: String)
data class FileSafetyReport(
    val fileName: String, val readable: Boolean, val sizeBytes: Long,
    val sha256: String? = null, val detectedType: String = "Unknown",
    val findings: List<FileSafetyFinding> = emptyList(), val error: String? = null
) {
    val reviewRequired: Boolean get() = findings.any { it.severity != FileFindingSeverity.INFO }
}

/**
 * Bounded local file triage. Never extracts archives, executes content, or uploads data.
 * Signatures and names are indicators, not malware detection or proof of safety.
 * The caller owns and must close the supplied InputStream.
 */
class FileSafetyAnalyzer(private val maxFileBytes: Long = DEFAULT_MAX_FILE_BYTES) {
    init { require(maxFileBytes > 0L) { "maxFileBytes must be positive." } }

    fun analyze(input: InputStream, fileName: String): FileSafetyReport {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(BUFFER_BYTES)
        val prefix = ByteArray(PREFIX_BYTES)
        var prefixSize = 0
        var total = 0L
        try {
            while (true) {
                // Read at most the remaining allowance. Once exactly at the limit,
                // request one byte solely to distinguish an exact-size file from an oversized one.
                val remaining = maxFileBytes - total
                val requested = if (remaining == 0L) 1 else minOf(buffer.size.toLong(), remaining).toInt()
                var count = input.read(buffer, 0, requested)
                if (count < 0) break
                if (count == 0) {
                    // Defensive progress path for unusual streams that return zero for a
                    // non-empty read request; prevents a malicious/custom stream spinning forever.
                    val single = input.read()
                    if (single < 0) break
                    if (remaining == 0L) {
                        return failed(fileName, total, "File exceeds the configured inspection limit.")
                    }
                    buffer[0] = single.toByte()
                    count = 1
                }
                if (remaining == 0L || count.toLong() > remaining) {
                    return failed(fileName, total, "File exceeds the configured inspection limit.")
                }
                total += count.toLong()
                digest.update(buffer, 0, count)
                val copied = minOf(count, prefix.size - prefixSize)
                if (copied > 0) {
                    buffer.copyInto(prefix, prefixSize, 0, copied)
                    prefixSize += copied
                }
            }
        } catch (_: Exception) {
            return failed(fileName, total, "File could not be read completely.")
        }
        if (total == 0L) return failed(fileName, 0L, "The selected file is empty.")

        val detected = detectType(prefix.copyOf(prefixSize))
        val extension = fileName.substringAfterLast('.', "").lowercase(Locale.ROOT)
        val findings = mutableListOf<FileSafetyFinding>()
        if (extension in EXECUTABLE_EXTENSIONS) {
            findings += FileSafetyFinding(FileFindingSeverity.REVIEW, "Executable or installable file",
                "The filename uses the .$extension extension. Only open or install it when expected and trusted.")
        }
        if (detected in EXECUTABLE_TYPES) {
            findings += FileSafetyFinding(FileFindingSeverity.REVIEW, "Executable content detected",
                "The file signature identifies $detected content, regardless of its filename. Do not run or install it unless expected and trusted.")
        }
        if (detected == "HTML document" || detected == "SVG document" || detected == "Script file" ||
            detected == "WebAssembly module"
        ) {
            findings += FileSafetyFinding(FileFindingSeverity.REVIEW, "Active web or script content",
                "$detected content can contain executable instructions or redirects when opened by a capable application. Review its source before opening.")
        }
        val expected = EXTENSION_TYPES[extension]
        if (expected != null && detected != expected) {
            findings += FileSafetyFinding(FileFindingSeverity.HIGH, "File extension and content disagree",
                "The .$extension extension suggests $expected, but the file signature indicates $detected.")
        }
        val segments = fileName.lowercase(Locale.ROOT).split('.')
        if (segments.size >= 3 && segments.dropLast(1).any { it in DISGUISE_EXTENSIONS } &&
            extension in EXECUTABLE_EXTENSIONS
        ) {
            findings += FileSafetyFinding(FileFindingSeverity.HIGH, "Potentially disguised double extension",
                "The filename combines a familiar document or media extension with an executable/package extension.")
        }
        if (detected == "OLE compound document" || detected == "RTF document") {
            findings += FileSafetyFinding(FileFindingSeverity.REVIEW, "Legacy document container",
                "This format can carry embedded objects or active content. The document was not opened or deeply parsed.")
        }
        if (detected in ARCHIVE_TYPES) {
            findings += FileSafetyFinding(FileFindingSeverity.INFO, "Archive contents not expanded",
                "The archive was identified by its header only. Its entries were not extracted or recursively inspected.")
        }
        if (detected == "Unknown") {
            findings += FileSafetyFinding(FileFindingSeverity.INFO, "Unknown file format",
                "No supported file signature was recognized. Unknown does not mean malicious or safe.")
        }
        if (findings.isEmpty()) findings += FileSafetyFinding(FileFindingSeverity.INFO, "No basic file warning found",
            "These local checks found no warning. This is not a malware scan or a safety guarantee.")

        return FileSafetyReport(fileName.take(240), true, total,
            digest.digest().joinToString("") { "%02X".format(it) }, detected, findings)
    }

    private fun failed(name: String, size: Long, reason: String) = FileSafetyReport(
        name.take(240), false, size,
        findings = listOf(FileSafetyFinding(FileFindingSeverity.HIGH, "File inspection failed", reason)),
        error = reason
    )

    private fun detectType(bytes: ByteArray): String {
        fun starts(vararg values: Int): Boolean =
            bytes.size >= values.size && values.indices.all { (bytes[it].toInt() and 0xff) == values[it] }
        fun ascii(offset: Int, value: String): Boolean =
            bytes.size >= offset + value.length && value.indices.all { bytes[offset + it].toInt().toChar() == value[it] }
        fun hasPortableExecutableSignature(): Boolean {
            if (bytes.size < 64) return false
            val offset = (bytes[0x3c].toInt() and 0xff) or
                ((bytes[0x3d].toInt() and 0xff) shl 8) or
                ((bytes[0x3e].toInt() and 0xff) shl 16) or
                ((bytes[0x3f].toInt() and 0xff) shl 24)
            return offset >= 64 && offset <= bytes.size - 4 &&
                bytes[offset] == 0x50.toByte() && bytes[offset + 1] == 0x45.toByte() &&
                bytes[offset + 2] == 0.toByte() && bytes[offset + 3] == 0.toByte()
        }
        val textPrefix = bytes.toString(Charsets.UTF_8).removePrefix("\uFEFF").trimStart()
        val normalizedPrefix = textPrefix.lowercase(Locale.ROOT)
        return when {
            starts(0x7f, 0x45, 0x4c, 0x46) -> "ELF executable"
            starts(0x4d, 0x5a) && hasPortableExecutableSignature() -> "Windows executable"
            starts(0x4d, 0x5a) -> "MZ executable header (PE signature not verified)"
            ascii(0, "dex\n") -> "Dalvik executable"
            starts(0x50, 0x4b, 0x03, 0x04) || starts(0x50, 0x4b, 0x05, 0x06) ||
                starts(0x50, 0x4b, 0x07, 0x08) -> "ZIP archive"
            ascii(0, "%PDF-") -> "PDF document"
            starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a) -> "PNG image"
            starts(0xff, 0xd8, 0xff) -> "JPEG image"
            ascii(0, "GIF87a") || ascii(0, "GIF89a") -> "GIF image"
            ascii(0, "RIFF") && ascii(8, "WEBP") -> "WebP image"
            ascii(4, "ftyp") -> "MP4 media"
            starts(0x1f, 0x8b) -> "GZIP archive"
            ascii(0, "Rar!") -> "RAR archive"
            starts(0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c) -> "7-Zip archive"
            starts(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1) -> "OLE compound document"
            ascii(0, "SQLite format 3\u0000") -> "SQLite database"
            starts(0x00, 0x61, 0x73, 0x6d) -> "WebAssembly module"
            normalizedPrefix.startsWith("{\\rtf") -> "RTF document"
            normalizedPrefix.startsWith("<!doctype html") || normalizedPrefix.startsWith("<html") -> "HTML document"
            normalizedPrefix.startsWith("<svg") ||
                (normalizedPrefix.startsWith("<?xml") && normalizedPrefix.contains("<svg")) -> "SVG document"
            normalizedPrefix.startsWith("#!") -> "Script file"
            else -> "Unknown"
        }
    }

    companion object {
        const val DEFAULT_MAX_FILE_BYTES = 128L * 1024L * 1024L
        private const val BUFFER_BYTES = 16 * 1024
        private const val PREFIX_BYTES = 4096
        private val EXECUTABLE_TYPES = setOf(
            "ELF executable", "Windows executable", "MZ executable header (PE signature not verified)",
            "Dalvik executable", "Script file", "WebAssembly module"
        )
        private val ARCHIVE_TYPES = setOf("ZIP archive", "GZIP archive", "RAR archive", "7-Zip archive")
        private val EXECUTABLE_EXTENSIONS = setOf("apk", "dex", "jar", "exe", "dll", "so", "elf", "bin", "sh", "bash", "bat", "cmd", "ps1", "msi", "scr", "com", "vbs")
        private val DISGUISE_EXTENSIONS = setOf("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "mp4", "mp3", "txt")
        private val EXTENSION_TYPES = mapOf(
            "pdf" to "PDF document", "rtf" to "RTF document", "png" to "PNG image", "jpg" to "JPEG image", "jpeg" to "JPEG image",
            "gif" to "GIF image", "webp" to "WebP image", "mp4" to "MP4 media",
            "apk" to "ZIP archive", "zip" to "ZIP archive", "jar" to "ZIP archive",
            "docx" to "ZIP archive", "xlsx" to "ZIP archive", "pptx" to "ZIP archive",
            "exe" to "Windows executable", "dll" to "Windows executable", "so" to "ELF executable",
            "doc" to "OLE compound document", "xls" to "OLE compound document", "ppt" to "OLE compound document",
            "msi" to "OLE compound document", "db" to "SQLite database", "sqlite" to "SQLite database",
            "dex" to "Dalvik executable", "html" to "HTML document", "htm" to "HTML document",
            "svg" to "SVG document", "wasm" to "WebAssembly module", "gz" to "GZIP archive", "rar" to "RAR archive", "7z" to "7-Zip archive"
        )
    }
}
