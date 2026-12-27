package com.shieldguard.app.security

import java.io.File

/** Removes only abandoned APK staging files from this app's private cache. */
object ApkStagingCleanup {
    const val DEFAULT_MAX_AGE_MILLIS = 24L * 60L * 60L * 1000L
    private const val PREFIX = "shieldguard-apk-"
    private const val SUFFIX = ".apk"

    fun cleanup(
        cacheDirectory: File,
        nowMillis: Long = System.currentTimeMillis(),
        maxAgeMillis: Long = DEFAULT_MAX_AGE_MILLIS
    ): Int {
        require(maxAgeMillis >= 0L) { "Maximum staging-file age cannot be negative." }
        val cutoff = nowMillis - maxAgeMillis
        val candidates = cacheDirectory.listFiles() ?: return 0
        var deleted = 0
        candidates.forEach { file ->
            if (file.isFile && file.name.startsWith(PREFIX) && file.name.endsWith(SUFFIX) &&
                file.lastModified() <= cutoff && file.delete()
            ) deleted++
        }
        return deleted
    }
}
