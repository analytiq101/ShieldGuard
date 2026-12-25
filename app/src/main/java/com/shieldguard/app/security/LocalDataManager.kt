package com.shieldguard.app.security

import java.io.File
import java.io.IOException
import java.nio.file.Files

data class CacheClearResult(
    val success: Boolean,
    val deletedFiles: Int,
    val deletedBytes: Long
)

/**
 * Manages only ShieldGuard-owned temporary APK inspection files.
 * It deliberately does not erase unrelated app cache entries or other apps' data.
 */
object LocalDataManager {
    private const val INSPECTION_CACHE_DIRECTORY = "shieldguard-inspection"

    fun createInspectionTempFile(cacheDir: File): File {
        val root = cacheDir.canonicalFile
        val directory = File(root, INSPECTION_CACHE_DIRECTORY)
        require(directory.canonicalFile.parentFile == root) {
            "Inspection cache directory escaped the app cache directory."
        }
        if (!directory.exists() && !directory.mkdirs()) {
            throw IOException("Unable to create the APK inspection cache directory.")
        }
        if (!directory.isDirectory) {
            throw IOException("APK inspection cache path is not a directory.")
        }
        return File.createTempFile("inspect-", ".apk", directory)
    }

    fun clearInspectionCache(cacheDir: File): CacheClearResult {
        val root = cacheDir.canonicalFile
        val directory = File(root, INSPECTION_CACHE_DIRECTORY)
        if (!directory.exists()) return CacheClearResult(true, 0, 0L)

        require(directory.canonicalFile.parentFile == root) {
            "Inspection cache directory escaped the app cache directory."
        }
        if (!directory.isDirectory) return CacheClearResult(false, 0, 0L)

        val entries = directory.listFiles() ?: return CacheClearResult(false, 0, 0L)
        var deletedFiles = 0
        var deletedBytes = 0L
        for (entry in entries) {
            // Only delete regular files created by the APK inspector. Do not follow links
            // or recursively remove unexpected directories.
            if (!Files.isRegularFile(entry.toPath()) || Files.isSymbolicLink(entry.toPath())) {
                return CacheClearResult(false, deletedFiles, deletedBytes)
            }
            val size = entry.length()
            if (!entry.delete()) return CacheClearResult(false, deletedFiles, deletedBytes)
            deletedFiles++
            deletedBytes += size
        }
        val removedDirectory = directory.delete() || !directory.exists()
        return CacheClearResult(removedDirectory, deletedFiles, deletedBytes)
    }
}
