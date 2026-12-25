package com.shieldguard.app.security

import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.zip.GZIPInputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class ThreatFeedEnvelopeCodecTest {
    @Test fun roundTripsCanonicalEnvelope() {
        val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val payload = "compressed-feed-payload".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(payload).joinToString("") { "%02x".format(it) }
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(SignedThreatFeedVerifier.canonicalStatement(1, 1L, digest))
        val original = SignedThreatFeedEnvelope(1, 1L, payload, digest, signer.sign())
        val decoded = ThreatFeedEnvelopeCodec.decode(ThreatFeedEnvelopeCodec.encode(original))
        assertEquals(original.version, decoded.version)
        assertEquals(original.payloadSha256, decoded.payloadSha256)
        assertArrayEquals(original.payload, decoded.payload)
        assertArrayEquals(original.signature, decoded.signature)
    }

    @Test fun pinnedKeyVerifiesTheInitialSignedFeed() {
        val initial = """{"schemaVersion":1,"version":1,"payload":"H4sIAAAAAAAC/w3KsQqAIBAA0H+5uUAvaritrbFBGooGsSOlMvBsiv495/deEOf5shMnCXcE0hXI/STHQDD6IN7YeEAFO0dONvPW5yKosKs11tgajdQoUmou6UnnYMWzAC3r9wNQJ6CjXAAAAA==","payloadSha256":"a22b2b2ed6678ee8948dbaed2864823e0b4b1ca421fdf2eb9fd252d4a143cb33","signature":"MEUCIQDRxKohSuHKM2CiSZge7o7rOwrlEuEojXZtj/wMaINwJwIgcDk0gyioVlGpTe2plnTftGlKWCaYHsOY6I2Iy26A45o="}""".toByteArray()
        val envelope = ThreatFeedEnvelopeCodec.decode(initial)
        val verified = SignedThreatFeedVerifier.verify(envelope, PinnedThreatFeedKey.load(), 0L)
        val raw = GZIPInputStream(ByteArrayInputStream(verified.payload)).use { it.readBytes() }
        assertTrue(ThreatFeedPayloadParser.parse(raw).urlHashes.isEmpty())
        assertEquals(1L, verified.version)
    }

    @Test fun rejectsNonCanonicalEnvelopeAndOversizedDownload() {
        assertRejected("not-json".toByteArray())
        assertRejected(ByteArray(ThreatFeedEnvelopeCodec.MAX_ENVELOPE_BYTES + 1))
    }
    private fun assertRejected(bytes: ByteArray) {
        try {
            ThreatFeedEnvelopeCodec.decode(bytes)
            fail("Expected malformed envelope to be rejected.")
        } catch (_: IllegalArgumentException) { }
    }
}
