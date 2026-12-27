package com.shieldguard.app.security

import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ThreatFeedVerifierTest {
    private val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    private val now = 1_800_000_000L

    private fun payload(
        version: Long = 4,
        generated: Long = now - 60,
        expires: Long = now + 86_400,
        domains: List<String> = listOf("phish.example", "bad.example")
    ): ByteArray = buildString {
        append("SHIELDGUARD-THREAT-FEED-V1\n")
        append("version=$version\n")
        append("generated_at=$generated\n")
        append("expires_at=$expires\n")
        domains.forEach { append("domain=$it\n") }
    }.toByteArray(Charsets.UTF_8)

    private fun signed(bytes: ByteArray): String {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(bytes)
        return Base64.getEncoder().encodeToString(signer.sign())
    }

    private fun verify(bytes: ByteArray, signature: String = signed(bytes), minVersion: Long = 3) =
        ThreatFeedVerifier.verify(bytes, signature, keyPair.public.encoded, minVersion, now)

    @Test fun acceptsSignedFreshFeedAndMatchesExactOrSubdomainOnly() {
        val feed = verify(payload())
        assertEquals(4L, feed.version)
        assertTrue(feed.matchesHost("phish.example"))
        assertTrue(feed.matchesHost("login.phish.example"))
        assertFalse(feed.matchesHost("notphish.example"))
        assertFalse(feed.matchesHost("example"))
    }

    @Test fun rejectsTamperedPayload() {
        val bytes = payload()
        val signature = signed(bytes)
        bytes[bytes.lastIndex - 2] = 'X'.code.toByte()
        assertRejected { verify(bytes, signature) }
    }

    @Test fun rejectsRollbackAndExpiredFeed() {
        assertRejected { verify(payload(version = 3)) }
        assertRejected { verify(payload(expires = now - 1)) }
    }

    @Test fun rejectsFutureGeneratedFeedAndExcessiveLifetime() {
        assertRejected { verify(payload(generated = now + 301, expires = now + 86_400)) }
        assertRejected {
            verify(payload(generated = now - 1, expires = now + ThreatFeedVerifier.MAX_FEED_LIFETIME_SECONDS + 1))
        }
    }

    @Test fun rejectsNegativeTimestampsAndOverflowLifetimeBypass() {
        assertRejected { verify(payload(generated = -1)) }
        assertRejected { verify(payload(generated = Long.MIN_VALUE + 1, expires = now + 86_400)) }
    }

    @Test fun rejectsNonCanonicalNumericMetadata() {
        val canonical = payload()
        val cases = listOf(
            "version=4" to "version=04",
            "version=4" to "version=+4",
            "generated_at=${now - 60}" to "generated_at=+${now - 60}",
            "expires_at=${now + 86_400}" to "expires_at=0${now + 86_400}"
        )
        cases.forEach { (original, altered) ->
            val changed = canonical.toString(Charsets.UTF_8)
                .replace(original, altered).toByteArray(Charsets.UTF_8)
            assertRejected { verify(changed) }
        }
    }

    @Test fun rejectsNumericAndLocalDomainIndicators() {
        assertRejected { verify(payload(domains = listOf("192.0.2.1"))) }
        assertRejected { verify(payload(domains = listOf("127.1"))) }
        assertRejected { verify(payload(domains = listOf("printer.local"))) }
        assertRejected { verify(payload(domains = listOf("router.internal"))) }
    }

    @Test fun normalizesSingleTrailingRootDotButRejectsRepeatedDots() {
        assertEquals("phish.example", ThreatFeedVerifier.normalizeDomain("Phish.Example."))
        assertEquals(null, ThreatFeedVerifier.normalizeDomain("phish.example.."))
    }

    @Test fun rejectsInvalidAndDuplicateDomainEntries() {
        assertRejected { verify(payload(domains = listOf("*.example.com"))) }
        assertRejected { verify(payload(domains = listOf("phish.example", "phish.example"))) }
        assertRejected { verify(payload(domains = listOf("https://phish.example/path"))) }
    }

    @Test fun rejectsOversizedPayloadAndBadSignature() {
        assertRejected { verify(ByteArray(ThreatFeedVerifier.MAX_FEED_BYTES + 1)) }
        assertRejected { verify(payload(), "not-base64!") }
    }

    private fun assertRejected(block: () -> Unit) {
        try {
            block()
            fail("Expected threat feed verification to reject input.")
        } catch (_: IllegalArgumentException) {
            // Expected rejection.
        }
    }
}
