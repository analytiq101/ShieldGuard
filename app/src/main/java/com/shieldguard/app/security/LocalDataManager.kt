package com.shieldguard.app.security

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption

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
        if (Files.isSymbolicLink(directory.toPath())) {
            throw IOException("Inspection cache path must not be a symbolic link.")
        }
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
        val directoryPath = directory.toPath()
        if (!Files.exists(directoryPath, LinkOption.NOFOLLOW_LINKS)) {
            return CacheClearResult(true, 0, 0L)
        }
        if (Files.isSymbolicLink(directoryPath)) {
            return CacheClearResult(false, 0, 0L)
        }
        require(directory.canonicalFile.parentFile == root) {
            "Inspection cache directory escaped the app cache directory."
        }
        if (!directory.isDirectory) return CacheClearResult(false, 0, 0L)

        val entries = directory.listFiles() ?: return CacheClearResult(false, 0, 0L)
        // Validate the entire directory before deleting anything. An unexpected entry
        // must not cause a partially completed cleanup.
        for (entry in entries) {
            if (!Files.isRegularFile(entry.toPath(), LinkOption.NOFOLLOW_LINKS) ||
                Files.isSymbolicLink(entry.toPath()) ||
                !entry.name.startsWith("inspect-") ||
                !entry.name.endsWith(".apk")) {
                return CacheClearResult(false, 0, 0L)
            }
        }

        var deletedFiles = 0
        var deletedBytes = 0L
        for (entry in entries) {
            // Only delete regular files created by the APK inspector. Do not follow links
            // or recursively remove unexpected directories.
            if (!Files.isRegularFile(entry.toPath(), LinkOption.NOFOLLOW_LINKS) ||
                Files.isSymbolicLink(entry.toPath()) ||
                !entry.name.startsWith("inspect-") ||
                !entry.name.endsWith(".apk")) {
                return CacheClearResult(false, deletedFiles, deletedBytes)
            }
            val size = entry.length()
            if (!Files.deleteIfExists(entry.toPath())) {
                return CacheClearResult(false, deletedFiles, deletedBytes)
            }
            deletedFiles++
            deletedBytes += size
        }
        val removedDirectory = Files.deleteIfExists(directoryPath) || !Files.exists(directoryPath)
        return CacheClearResult(removedDirectory, deletedFiles, deletedBytes)
    }
}
