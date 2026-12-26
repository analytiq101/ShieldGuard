package com.shieldguard.app.security

import java.nio.charset.StandardCharsets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatFeedPayloadTest {
    @Test fun parsesCanonicalEmptyPayload() {
        val payload = """{"schemaVersion":1,"source":"PhishTank","generatedAt":"2026-12-25T12:30:00Z","urlHashes":[]}"""
        val result = ThreatFeedPayloadParser.parse(payload.toByteArray(StandardCharsets.UTF_8))
        assertEquals("2026-12-25T12:30:00Z", result.generatedAt)
        assertTrue(result.urlHashes.isEmpty())
    }
    @Test fun parsesUniqueLowercaseSha256Hashes() {
        val hash = "a".repeat(64)
        val payload = """{"schemaVersion":1,"source":"PhishTank","generatedAt":"2026-12-25T12:30:00Z","urlHashes":["$hash"]}"""
        assertEquals(setOf(hash), ThreatFeedPayloadParser.parse(payload.toByteArray()).urlHashes)
    }
    @Test fun rejectsUnknownSourceAndUnsupportedSchema() {
        assertRejected("""{"schemaVersion":1,"source":"Unknown","generatedAt":"2026-12-25T12:30:00Z","urlHashes":[]}""")
        assertRejected("""{"schemaVersion":2,"source":"PhishTank","generatedAt":"2026-12-25T12:30:00Z","urlHashes":[]}""")
    }
    @Test fun rejectsMalformedDuplicateAndInvalidTimestamp() {
        assertRejected("""{"schemaVersion":1,"source":"PhishTank","generatedAt":"2026-12-25T12:30:00Z","urlHashes":["bad"]}""")
        val hash = "b".repeat(64)
        assertRejected("""{"schemaVersion":1,"source":"PhishTank","generatedAt":"2026-12-25T12:30:00Z","urlHashes":["$hash","$hash"]}""")
        assertRejected("""{"schemaVersion":1,"source":"PhishTank","generatedAt":"yesterday","urlHashes":[]}""")
    }
    @Test fun urlHasherNormalizesHostAndDefaultPortButKeepsPathAndScheme() {
        val first = ThreatFeedUrlHasher.sha256("HTTPS://Example.COM:443/login#section")
        val second = ThreatFeedUrlHasher.sha256("https://example.com/login")
        val otherPath = ThreatFeedUrlHasher.sha256("https://example.com/other")
        val otherScheme = ThreatFeedUrlHasher.sha256("http://example.com/login")
        assertEquals(first, second)
        assertFalse(first == otherPath)
        assertFalse(first == otherScheme)
    }
    @Test fun urlHasherTreatsTrailingDotAsEquivalentFullyQualifiedDomain() {
        assertEquals(
            ThreatFeedUrlHasher.sha256("https://example.com/login"),
            ThreatFeedUrlHasher.sha256("https://EXAMPLE.com./login")
        )
    }

    @Test fun urlHasherRejectsCredentialsAndNonWebSchemes() {
        assertEquals(null, ThreatFeedUrlHasher.sha256("https://user@example.com/login"))
        assertEquals(null, ThreatFeedUrlHasher.sha256("file:///etc/passwd"))
    }
    private fun assertRejected(payload: String) {
        try {
            ThreatFeedPayloadParser.parse(payload.toByteArray(StandardCharsets.UTF_8))
            org.junit.Assert.fail("Expected malformed feed payload to be rejected.")
        } catch (_: IllegalArgumentException) { }
    }
}
