package com.shieldguard.app.security

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class SignedThreatFeedVerifierTest {
    private lateinit var trustedKeyPair: KeyPair

    @Before fun createSigningKey() { trustedKeyPair = newKeyPair(256) }

    @Test fun acceptsValidSignedPayload() {
        val payload = "example-threat-entry\n".toByteArray()
        val verified = SignedThreatFeedVerifier.verify(
            signedEnvelope(payload, trustedKeyPair), trustedKeyPair.public, 0L
        )
        assertEquals(1L, verified.version)
        assertArrayEquals(payload, verified.payload)
    }

    @Test fun rejectsPayloadChangedAfterSigning() {
        val envelope = signedEnvelope("original".toByteArray(), trustedKeyPair)
            .copy(payload = "tampered".toByteArray())
        assertRejected { SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 0L) }
    }

    @Test fun rejectsSignatureFromUntrustedKey() {
        val attacker = newKeyPair(256)
        val envelope = signedEnvelope("payload".toByteArray(), attacker)
        assertRejected { SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 0L) }
    }

    @Test fun rejectsNonP256SigningCurve() {
        val otherCurve = newKeyPair(384)
        val envelope = signedEnvelope("payload".toByteArray(), otherCurve)
        assertRejected { SignedThreatFeedVerifier.verify(envelope, otherCurve.public, 0L) }
    }

    @Test fun rejectsRollbackAndDuplicateVersion() {
        val envelope = signedEnvelope("payload".toByteArray(), trustedKeyPair, 7L)
        assertRejected { SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 7L) }
        assertRejected { SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 8L) }
    }

    @Test fun rejectsNegativeMinimumAcceptedVersion() {
        val envelope = signedEnvelope("payload".toByteArray(), trustedKeyPair)
        assertRejected { SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, -1L) }
    }

    @Test fun rejectsUnsupportedSchema() {
        val envelope = signedEnvelope("payload".toByteArray(), trustedKeyPair).copy(schemaVersion = 2)
        assertRejected { SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 0L) }
    }

    @Test fun rejectsEmptyAndOversizedPayloads() {
        assertRejected {
            SignedThreatFeedVerifier.verify(
                signedEnvelope(byteArrayOf(), trustedKeyPair), trustedKeyPair.public, 0L
            )
        }
        assertRejected {
            SignedThreatFeedVerifier.verify(
                signedEnvelope(ByteArray(SignedThreatFeedVerifier.MAX_PAYLOAD_BYTES + 1), trustedKeyPair),
                trustedKeyPair.public, 0L
            )
        }
    }

    @Test fun rejectsMalformedDigestAndSignature() {
        val valid = signedEnvelope("payload".toByteArray(), trustedKeyPair)
        assertRejected {
            SignedThreatFeedVerifier.verify(valid.copy(payloadSha256 = "not-a-digest"), trustedKeyPair.public, 0L)
        }
        assertRejected {
            SignedThreatFeedVerifier.verify(valid.copy(signature = byteArrayOf(1, 2, 3)), trustedKeyPair.public, 0L)
        }
    }

    private fun signedEnvelope(payload: ByteArray, keyPair: KeyPair, version: Long = 1L): SignedThreatFeedEnvelope {
        val digest = MessageDigest.getInstance("SHA-256").digest(payload)
            .joinToString("") { byte -> "%02x".format(byte) }
        val statement = SignedThreatFeedVerifier.canonicalStatement(
            SignedThreatFeedVerifier.SUPPORTED_SCHEMA_VERSION, version, digest
        )
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(statement)
        return SignedThreatFeedEnvelope(
            SignedThreatFeedVerifier.SUPPORTED_SCHEMA_VERSION, version, payload, digest, signer.sign()
        )
    }

    private fun newKeyPair(bits: Int): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(bits)
        return generator.generateKeyPair()
    }

    private fun assertRejected(block: () -> Unit) {
        try {
            block()
            fail("Expected invalid threat feed to be rejected.")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
    }
}
