package com.shieldguard.app.security

import java.io.File
import java.util.zip.ZipFile

enum class ApkFindingSeverity { INFO, REVIEW, HIGH }

data class ApkFinding(val severity: ApkFindingSeverity, val title: String, val detail: String)

data class ApkStaticReport(
    val fileName: String,
    val fileSizeBytes: Long,
    val isReadableArchive: Boolean,
    val packageManifestPresent: Boolean,
    val dexFileCount: Int,
    val nativeLibraryCount: Int,
    val entryCount: Int,
    val findings: List<ApkFinding>,
    val error: String? = null
) {
    val reviewRequired: Boolean get() = findings.any {
        it.severity == ApkFindingSeverity.REVIEW || it.severity == ApkFindingSeverity.HIGH
    }
}

/**
 * Bounded APK container inspection. Never extracts archive entries or executes code.
 * This intentionally does not parse Android binary XML and cannot make a malware verdict.
 */
class ApkStaticAnalyzer(
    private val maxFileBytes: Long = DEFAULT_MAX_FILE_BYTES,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val maxEntryBytes: Long = DEFAULT_MAX_ENTRY_BYTES
) {
    init {
        require(maxFileBytes > 0L) { "maxFileBytes must be positive." }
        require(maxEntries > 0) { "maxEntries must be positive." }
        require(maxEntryBytes > 0L) { "maxEntryBytes must be positive." }
    }

    fun analyze(file: File): ApkStaticReport {
        val size = runCatching { file.length() }.getOrDefault(-1L)
        if (!file.isFile || !file.canRead()) return failed(file, size, "The selected file is not readable.")
        if (size <= 0L || size > maxFileBytes) {
            return failed(file, size, "APK size is empty or exceeds the configured inspection limit.")
        }

        return try {
            ZipFile(file).use { zip ->
                val entries = zip.entries()
                var count = 0
                var totalEntryNameChars = 0L
                var manifest = false
                var dexCount = 0
                var nativeCount = 0
                var suspiciousExecutableCount = 0
                var duplicateEntryCount = 0
                var unsafeEntryPathCount = 0
                var oversizedEntryNameCount = 0
                var nestedApkCount = 0
                var oversizedEntries = 0
                var extremeCompression = 0
                val names = HashSet<String>()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    count++
                    if (count > maxEntries) {
                        return failed(file, size, "Archive contains too many entries; inspection stopped safely.")
                    }
                    val name = entry.name
                    totalEntryNameChars += name.length.toLong()
                    if (totalEntryNameChars > MAX_TOTAL_ENTRY_NAME_CHARS) {
                        return failed(file, size, "Archive entry-name metadata exceeds the safe inspection budget.")
                    }
                    if (name.length > MAX_ENTRY_NAME_CHARS) {
                        oversizedEntryNameCount++
                    } else if (!names.add(name)) {
                        duplicateEntryCount++
                    }
                    if (hasUnsafeEntryPath(name)) unsafeEntryPathCount++
                    if (name.endsWith(".apk", ignoreCase = true)) nestedApkCount++
                    if (name == "AndroidManifest.xml") manifest = true
                    if (name.matches(Regex("classes(\\d+)?\\.dex"))) dexCount++
                    if (name.startsWith("lib/") && name.endsWith(".so")) nativeCount++
                    if (name.endsWith(".sh", true) || name.endsWith(".elf", true) ||
                        name.endsWith(".bin", true) || name.endsWith(".jar", true)
                    ) suspiciousExecutableCount++
                    if (entry.size > maxEntryBytes) oversizedEntries++
                    if (entry.size > 0L && entry.compressedSize == 0L) extremeCompression++
                    if (entry.size > 1_048_576L && entry.compressedSize > 0L &&
                        entry.size.toDouble() / entry.compressedSize.toDouble() > 200.0
                    ) extremeCompression++
                }

                val findings = mutableListOf<ApkFinding>()
                if (!manifest) findings += ApkFinding(
                    ApkFindingSeverity.HIGH, "Android manifest missing",
                    "A normal APK must contain AndroidManifest.xml. This file may not be a valid APK."
                )
                if (dexCount == 0) findings += ApkFinding(
                    ApkFindingSeverity.REVIEW, "No DEX bytecode found",
                    "No classes*.dex entry was found. This can be legitimate for some split or resource-only packages."
                )
                if (oversizedEntries > 0) findings += ApkFinding(
                    ApkFindingSeverity.HIGH, "Oversized archive entries",
                    "$oversizedEntries archive entries exceed the per-entry inspection limit."
                )
                if (extremeCompression > 0) findings += ApkFinding(
                    ApkFindingSeverity.HIGH, "Suspicious compression characteristics",
                    "$extremeCompression entries have extreme compression characteristics and should be inspected cautiously."
                )
                if (duplicateEntryCount > 0) findings += ApkFinding(
                    ApkFindingSeverity.HIGH, "Duplicate archive entry names",
                    "$duplicateEntryCount duplicate ZIP entry names were found; different parsers may interpret them inconsistently."
                )
                if (unsafeEntryPathCount > 0) findings += ApkFinding(
                    ApkFindingSeverity.HIGH, "Unsafe archive entry paths",
                    "$unsafeEntryPathCount entries contain absolute, drive-prefixed, parent-traversal, backslash, or NUL path components."
                )
                if (oversizedEntryNameCount > 0) findings += ApkFinding(
                    ApkFindingSeverity.HIGH, "Excessively long archive entry names",
                    "$oversizedEntryNameCount entries exceed the safe per-name metadata limit."
                )
                if (nestedApkCount > 0) findings += ApkFinding(
                    ApkFindingSeverity.REVIEW, "Nested APK payloads",
                    "$nestedApkCount APK file(s) are embedded inside the archive; review whether this is expected."
                )
                if (suspiciousExecutableCount > 0) findings += ApkFinding(
                    ApkFindingSeverity.REVIEW, "Executable-like archive entries",
                    "$suspiciousExecutableCount entries use shell, ELF, binary, or JAR extensions outside the normal DEX inventory."
                )
                if (nativeCount > 0) findings += ApkFinding(
                    ApkFindingSeverity.INFO, "Native libraries present",
                    "$nativeCount native library entries were found. Native code is common but deserves additional scrutiny."
                )
                if (findings.isEmpty()) findings += ApkFinding(
                    ApkFindingSeverity.INFO, "Basic archive structure looks plausible",
                    "Only container structure was checked. This is not a malware scan or a certificate/signature verification."
                )

                ApkStaticReport(
                    fileName = file.name,
                    fileSizeBytes = size,
                    isReadableArchive = true,
                    packageManifestPresent = manifest,
                    dexFileCount = dexCount,
                    nativeLibraryCount = nativeCount,
                    entryCount = count,
                    findings = findings
                )
            }
        } catch (_: Exception) {
            failed(file, size, "The file is not a readable ZIP-based APK or is malformed.")
        }
    }

    private fun hasUnsafeEntryPath(name: String): Boolean {
        if (name.startsWith("/") || name.startsWith("\\\\") ||
            name.any { it == 92.toChar() || it == 0.toChar() } ||
            name.matches(Regex("^[A-Za-z]:.*"))
        ) return true
        return name.split('/').any { it == ".." }
    }

    private fun failed(file: File, size: Long, message: String) = ApkStaticReport(
        fileName = file.name,
        fileSizeBytes = size,
        isReadableArchive = false,
        packageManifestPresent = false,
        dexFileCount = 0,
        nativeLibraryCount = 0,
        entryCount = 0,
        findings = listOf(ApkFinding(ApkFindingSeverity.HIGH, "APK inspection failed", message)),
        error = message
    )

    companion object {
        const val DEFAULT_MAX_FILE_BYTES = 512L * 1024L * 1024L
        const val DEFAULT_MAX_ENTRIES = 20_000
        const val DEFAULT_MAX_ENTRY_BYTES = 128L * 1024L * 1024L
        const val MAX_ENTRY_NAME_CHARS = 4_096
        const val MAX_TOTAL_ENTRY_NAME_CHARS = 1_048_576L
    }
}
