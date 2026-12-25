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

    @Test
    fun refusesSymlinkedInspectionDirectoryWithoutTouchingTarget() {
        val root = Files.createTempDirectory("shieldguard-link-root").toFile()
        val outside = Files.createTempDirectory("shieldguard-link-target").toFile()
        try {
            val protectedFile = File(outside, "keep.txt").apply { writeText("do-not-delete") }
            Files.createSymbolicLink(
                File(root, "shieldguard-inspection").toPath(),
                outside.toPath()
            )
            val result = LocalDataManager.clearInspectionCache(root)
            assertFalse(result.success)
            assertTrue(protectedFile.exists())
            assertEquals("do-not-delete", protectedFile.readText())
        } finally {
            root.deleteRecursively()
            outside.deleteRecursively()
        }
    }

    @Test
    fun refusesDanglingSymlinkInsteadOfTreatingCacheAsAbsent() {
        val root = Files.createTempDirectory("shieldguard-dangling-link").toFile()
        try {
            val link = File(root, "shieldguard-inspection").toPath()
            val missingTarget = File(root, "missing-target").toPath()
            Files.createSymbolicLink(link, missingTarget)
            val result = LocalDataManager.clearInspectionCache(root)
            assertFalse(result.success)
            assertTrue(Files.isSymbolicLink(link))
        } finally {
            root.deleteRecursively()
        }
    }
}
