package com.shieldguard.app.security

import java.nio.file.Files
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanHistoryStoreTest {
    @Test fun recordsAndReloadsOnlyBoundedMetadata() {
        val dir = Files.createTempDirectory("shieldguard-history").toFile()
        try {
            val store = ScanHistoryStore(dir.resolve("history.log"))
            val first = store.record("URL", "REVIEW", "example.test", 1000L)
            assertEquals(1, first.size)
            val second = ScanHistoryStore(dir.resolve("history.log")).read()
            assertEquals(first, second)
            assertEquals("example.test", second.single().summary)
        } finally { dir.deleteRecursively() }
    }

    @Test fun keepsOnlyConfiguredNewestEntries() {
        val dir = Files.createTempDirectory("shieldguard-history").toFile()
        try {
            val store = ScanHistoryStore(dir.resolve("history.log"), maxEntries = 2)
            store.record("URL", "LOW", "one", 1L)
            store.record("FILE", "REVIEW", "two", 2L)
            val latest = store.record("APK", "HIGH", "three", 3L)
            assertEquals(listOf("three", "two"), latest.map { it.summary })
        } finally { dir.deleteRecursively() }
    }

    @Test fun skipsMalformedRecordsAndClearsHistory() {
        val dir = Files.createTempDirectory("shieldguard-history").toFile()
        try {
            val file = dir.resolve("history.log")
            file.writeText("not-a-record\n")
            val store = ScanHistoryStore(file)
            assertTrue(store.read().isEmpty())
            store.record("APP_SCAN", "LOW", "finished", 5L)
            store.clear()
            assertTrue(store.read().isEmpty())
        } finally { dir.deleteRecursively() }
    }

    @Test fun rejectsInvalidCategoryAndTimestamp() {
        val dir = Files.createTempDirectory("shieldguard-history").toFile()
        try {
            val store = ScanHistoryStore(dir.resolve("history.log"))
            org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
                store.record("bad|category", "LOW", "x", 1L)
            }
            org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
                store.record("URL", "LOW", "x", 0L)
            }
        } finally { dir.deleteRecursively() }
    }
}
