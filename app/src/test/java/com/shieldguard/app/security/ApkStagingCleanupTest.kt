package com.shieldguard.app.security

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApkStagingCleanupTest {
    @Test fun removesOnlyOldShieldGuardStagingApks() {
        val directory = Files.createTempDirectory("shieldguard-cleanup-test").toFile()
        try {
            val stale = directory.resolve("shieldguard-apk-stale.apk").apply {
                writeBytes(byteArrayOf(1))
                setLastModified(1_000L)
            }
            val recent = directory.resolve("shieldguard-apk-recent.apk").apply {
                writeBytes(byteArrayOf(2))
                setLastModified(9_500L)
            }
            val unrelated = directory.resolve("other-app.apk").apply {
                writeBytes(byteArrayOf(3))
                setLastModified(1_000L)
            }
            assertEquals(1, ApkStagingCleanup.cleanup(directory, nowMillis = 10_000L, maxAgeMillis = 500L))
            assertFalse(stale.exists())
            assertTrue(recent.exists())
            assertTrue(unrelated.exists())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun missingCacheDirectoryIsHarmless() {
        val root = Files.createTempDirectory("shieldguard-cleanup-parent").toFile()
        try {
            assertEquals(0, ApkStagingCleanup.cleanup(root.resolve("missing")))
        } finally {
            root.deleteRecursively()
        }
    }
}
