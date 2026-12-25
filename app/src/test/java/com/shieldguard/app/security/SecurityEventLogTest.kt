package com.shieldguard.app.security

import java.io.File
import java.io.IOException
import java.nio.file.Files
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityEventLogTest {
    private class TestMacProvider : EventMacProvider {
        private var keyExists = false
        private val key = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "HmacSHA256")
        override fun hasKey() = keyExists
        override fun authenticate(payload: ByteArray): ByteArray {
            keyExists = true
            return Mac.getInstance("HmacSHA256").run { init(key); doFinal(payload) }
        }
    }

    @Test fun appendsAndVerifiesOrderedPrivacyMinimalEvents() {
        val root = Files.createTempDirectory("sg-event-log").toFile()
        try {
            var time = 1000L
            val log = SecurityEventLog(root, TestMacProvider()) { time++ }
            log.append(SecurityEventType.APP_SCAN_COMPLETED)
            val events = log.append(SecurityEventType.URL_CHECK_COMPLETED)
            assertEquals(2, events.size)
            assertEquals(1L, events[0].sequence)
            assertEquals(2L, events[1].sequence)
            assertEquals(SecurityEventType.URL_CHECK_COMPLETED, log.read().last().type)
        } finally { root.deleteRecursively() }
    }

    @Test fun detectsModifiedRecord() {
        val root = Files.createTempDirectory("sg-event-tamper").toFile()
        try {
            val log = SecurityEventLog(root, TestMacProvider()) { 1000L }
            log.append(SecurityEventType.APP_SCAN_COMPLETED)
            val file = File(root, "shieldguard-security-events-v1.log")
            val original = file.readText().trimEnd()
            val macStart = original.indexOf('.') + 1
            val changedMacFirstChar = if (original[macStart] == 'A') 'B' else 'A'
            file.writeText(original.substring(0, macStart) + changedMacFirstChar + original.substring(macStart + 1) + "\n")
            assertTrue(runCatching { log.read() }.exceptionOrNull() is IOException)
        } finally { root.deleteRecursively() }
    }

    @Test fun detectsAnEmptyTruncatedLogWhileKeyRemains() {
        val root = Files.createTempDirectory("sg-event-empty").toFile()
        try {
            val log = SecurityEventLog(root, TestMacProvider()) { 1000L }
            log.append(SecurityEventType.APP_SCAN_COMPLETED)
            File(root, "shieldguard-security-events-v1.log").writeText("")
            assertTrue(runCatching { log.read() }.exceptionOrNull() is IOException)
        } finally { root.deleteRecursively() }
    }

    @Test fun detectsCompleteLogDeletionWhileKeyRemains() {
        val root = Files.createTempDirectory("sg-event-delete").toFile()
        try {
            val log = SecurityEventLog(root, TestMacProvider()) { 1000L }
            log.append(SecurityEventType.APP_SCAN_COMPLETED)
            File(root, "shieldguard-security-events-v1.log").delete()
            assertTrue(runCatching { log.read() }.exceptionOrNull() is IOException)
        } finally { root.deleteRecursively() }
    }

    @Test fun refusesAppendWhenHistoryIsFullRatherThanRotatingIt() {
        val root = Files.createTempDirectory("sg-event-cap").toFile()
        try {
            val log = SecurityEventLog(root, TestMacProvider()) { 1000L }
            repeat(512) { log.append(SecurityEventType.APP_SCAN_COMPLETED) }
            assertTrue(runCatching { log.append(SecurityEventType.APP_SCAN_COMPLETED) }.exceptionOrNull() is IOException)
            assertEquals(512, log.read().size)
        } finally { root.deleteRecursively() }
    }
}
