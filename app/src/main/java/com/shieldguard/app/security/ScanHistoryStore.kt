package com.shieldguard.app.security

import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64

data class ScanHistoryEntry(
    val timestampEpochMillis: Long,
    val category: String,
    val verdict: String,
    val summary: String
)

/**
 * Small, app-private, bounded history. Stores no full URLs, file paths, or file contents.
 * Call from a background dispatcher; each write replaces the file atomically.
 */
class ScanHistoryStore(private val file: File, private val maxEntries: Int = DEFAULT_MAX_ENTRIES) {
    init { require(maxEntries in 1..MAX_ALLOWED_ENTRIES) }

    @Synchronized
    fun read(): List<ScanHistoryEntry> {
        if (!file.isFile) return emptyList()
        if (file.length() > MAX_FILE_BYTES) return emptyList()
        return runCatching {
            file.readLines(Charsets.UTF_8).asSequence()
                .filter { it.isNotBlank() }
                .mapNotNull(::decode)
                .take(maxEntries)
                .toList()
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun record(
        category: String,
        verdict: String,
        summary: String,
        timestampEpochMillis: Long = System.currentTimeMillis()
    ): List<ScanHistoryEntry> {
        require(category.matches(Regex("[A-Z_]{2,24}")))
        require(verdict.matches(Regex("[A-Z_]{2,24}")))
        require(timestampEpochMillis > 0L)
        val entry = ScanHistoryEntry(timestampEpochMillis, category, verdict, summary.take(MAX_SUMMARY_CHARS))
        val updated = (listOf(entry) + read()).take(maxEntries)
        writeAtomically(updated)
        return updated
    }

    @Synchronized
    fun clear() {
        if (file.exists() && !file.delete()) throw IllegalStateException("Could not clear scan history.")
    }

    private fun writeAtomically(entries: List<ScanHistoryEntry>) {
        val parent = file.parentFile ?: throw IllegalStateException("History directory unavailable.")
        if (!parent.exists() && !parent.mkdirs()) throw IllegalStateException("Could not create history directory.")
        val temporary = File(parent, file.name + ".tmp")
        try {
            temporary.outputStream().bufferedWriter(Charsets.UTF_8).use { writer ->
                entries.forEach { entry ->
                    writer.append(entry.timestampEpochMillis.toString()).append('|')
                        .append(encode(entry.category)).append('|')
                        .append(encode(entry.verdict)).append('|')
                        .append(encode(entry.summary)).append('\n')
                }
            }
            Files.move(
                temporary.toPath(), file.toPath(),
                StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE
            )
        } finally {
            if (temporary.exists()) temporary.delete()
        }
    }

    private fun decode(line: String): ScanHistoryEntry? = runCatching {
        val fields = line.split('|')
        if (fields.size != 4) return null
        val timestamp = fields[0].toLongOrNull()?.takeIf { it > 0L } ?: return null
        val category = decodeField(fields[1])?.takeIf { it.matches(Regex("[A-Z_]{2,24}")) } ?: return null
        val verdict = decodeField(fields[2])?.takeIf { it.matches(Regex("[A-Z_]{2,24}")) } ?: return null
        val summary = decodeField(fields[3])?.takeIf { it.length <= MAX_SUMMARY_CHARS } ?: return null
        ScanHistoryEntry(timestamp, category, verdict, summary)
    }.getOrNull()

    private fun encode(value: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(value.toByteArray(Charsets.UTF_8))

    private fun decodeField(value: String): String? =
        runCatching { String(Base64.getUrlDecoder().decode(value), Charsets.UTF_8) }.getOrNull()

    companion object {
        const val DEFAULT_MAX_ENTRIES = 50
        private const val MAX_ALLOWED_ENTRIES = 100
        private const val MAX_SUMMARY_CHARS = 300
        private const val MAX_FILE_BYTES = 64L * 1024L
    }
}
