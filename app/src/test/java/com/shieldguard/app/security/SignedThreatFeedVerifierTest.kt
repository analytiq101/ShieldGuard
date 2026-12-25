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

    @Before
    fun createSigningKey() {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(256)
        trustedKeyPair = generator.generateKeyPair()
    }

    @Test
    fun acceptsValidSignedPayload() {
        val payload = "example-threat-entry\n".toByteArray()
        val verified = SignedThreatFeedVerifier.verify(
            signedEnvelope(payload, trustedKeyPair),
            trustedKeyPair.public,
            minimumAcceptedVersion = 0L
        )
        assertEquals(1L, verified.version)
        assertArrayEquals(payload, verified.payload)
    }

    @Test
    fun rejectsPayloadChangedAfterSigning() {
        val envelope = signedEnvelope("original".toByteArray(), trustedKeyPair)
            .copy(payload = "tampered".toByteArray())
        assertRejected {
            SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 0L)
        }
    }

    @Test
    fun rejectsSignatureFromUntrustedKey() {
        val attacker = newKeyPair()
        val envelope = signedEnvelope("payload".toByteArray(), attacker)
        assertRejected {
            SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 0L)
        }
    }

    @Test
    fun rejectsRollbackAndDuplicateVersion() {
        val envelope = signedEnvelope("payload".toByteArray(), trustedKeyPair, version = 7L)
        assertRejected {
            SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 7L)
        }
        assertRejected {
            SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 8L)
        }
    }

    @Test
    fun rejectsUnsupportedSchema() {
        val envelope = signedEnvelope("payload".toByteArray(), trustedKeyPair)
            .copy(schemaVersion = 2)
        assertRejected {
            SignedThreatFeedVerifier.verify(envelope, trustedKeyPair.public, 0L)
        }
    }

    @Test
    fun rejectsEmptyAndOversizedPayloads() {
        val empty = signedEnvelope(byteArrayOf(), trustedKeyPair)
        assertRejected {
            SignedThreatFeedVerifier.verify(empty, trustedKeyPair.public, 0L)
        }
        val oversized = signedEnvelope(
            ByteArray(SignedThreatFeedVerifier.MAX_PAYLOAD_BYTES + 1),
            trustedKeyPair
        )
        assertRejected {
            SignedThreatFeedVerifier.verify(oversized, trustedKeyPair.public, 0L)
        }
    }

    @Test
    fun rejectsMalformedDigestAndSignature() {
        val valid = signedEnvelope("payload".toByteArray(), trustedKeyPair)
        assertRejected {
            SignedThreatFeedVerifier.verify(
                valid.copy(payloadSha256 = "not-a-digest"),
                trustedKeyPair.public,
                0L
            )
        }
        assertRejected {
            SignedThreatFeedVerifier.verify(
                valid.copy(signature = byteArrayOf(1, 2, 3)),
                trustedKeyPair.public,
                0L
            )
        }
    }

    private fun signedEnvelope(
        payload: ByteArray,
        keyPair: KeyPair,
        version: Long = 1L
    ): SignedThreatFeedEnvelope {
        val digest = MessageDigest.getInstance("SHA-256").digest(payload)
            .joinToString("") { byte -> "%02x".format(byte) }
        val statement = SignedThreatFeedVerifier.canonicalStatement(
            SignedThreatFeedVerifier.SUPPORTED_SCHEMA_VERSION,
            version,
            digest
        )
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(statement)
        return SignedThreatFeedEnvelope(
            schemaVersion = SignedThreatFeedVerifier.SUPPORTED_SCHEMA_VERSION,
            version = version,
            payload = payload,
            payloadSha256 = digest,
            signature = signer.sign()
        )
    }

    private fun newKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(256)
        return generator.generateKeyPair()
    }

    private fun assertRejected(block: () -> Unit) {
        try {
            block()
            fail("Expected invalid threat feed to be rejected.")
        } catch (_: IllegalArgumentException) {
            // Expected: invalid envelopes must never be accepted.
        }
    }
}
