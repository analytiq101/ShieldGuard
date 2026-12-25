package com.shieldguard.app.security

import java.io.File
import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalDataManagerTest {
    @Test
    fun clearInspectionCacheDeletesOnlyShieldGuardInspectionFiles() {
        val root = Files.createTempDirectory("shieldguard-cache-test").toFile()
        try {
            val unrelated = File(root, "unrelated.cache").apply { writeText("keep") }
            val first = LocalDataManager.createInspectionTempFile(root).apply { writeText("apk-one") }
            val second = LocalDataManager.createInspectionTempFile(root).apply { writeText("apk-two") }

            val result = LocalDataManager.clearInspectionCache(root)

            assertTrue(result.success)
            assertEquals(2, result.deletedFiles)
            assertEquals(14L, result.deletedBytes)
            assertTrue(unrelated.exists())
            assertFalse(first.exists())
            assertFalse(second.exists())
            assertFalse(File(root, "shieldguard-inspection").exists())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun clearingMissingInspectionCacheIsSuccessfulAndIdempotent() {
        val root = Files.createTempDirectory("shieldguard-empty-cache-test").toFile()
        try {
            val result = LocalDataManager.clearInspectionCache(root)
            assertTrue(result.success)
            assertEquals(0, result.deletedFiles)
            assertEquals(0L, result.deletedBytes)
        } finally {
            root.deleteRecursively()
        }
    }
}
