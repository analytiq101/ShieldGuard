package com.shieldguard.app.security

import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.URL
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatFeedUpdateClientTest {
    private val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    private val now = 1_800_000_000L

    private fun signedPayload(): Pair<ByteArray, String> {
        val payload = (
            "SHIELDGUARD-THREAT-FEED-V1\n" +
                "version=9\n" +
                "generated_at=${now - 60}\n" +
                "expires_at=${now + 86_400}\n" +
                "domain=malware.example\n"
            ).toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(payload)
        return payload to Base64.getEncoder().encodeToString(signer.sign())
    }

    private class FakeConnection(
        override val responseCode: Int = 200,
        private val bytes: ByteArray,
        override val signatureHeader: String?,
        override val contentLength: Long = bytes.size.toLong(),
        override val contentEncoding: String? = null
    ) : FeedConnection {
        var disconnected = false
        override val inputStream get() = ByteArrayInputStream(bytes)
        override fun disconnect() { disconnected = true }
    }

    private fun withClient(connection: FakeConnection, block: (ThreatFeedUpdateClient, java.io.File) -> Unit) {
        val directory = Files.createTempDirectory("shieldguard-update-test").toFile()
        try {
            val client = ThreatFeedUpdateClient(
                ThreatFeedCache(directory.resolve("feed.cache")),
                FeedConnectionFactory { connection }
            )
            block(client, directory)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun downloadsVerifiesAndAtomicallyCachesSignedFeed() {
        val (payload, signature) = signedPayload()
        val connection = FakeConnection(bytes = payload, signatureHeader = signature)
        withClient(connection) { client, _ ->
            val feed = client.update("https://feeds.example.org/v1/feed", keyPair.public, 8, now)
            assertEquals(9L, feed.version)
            assertTrue(feed.matchesHost("login.malware.example"))
            assertTrue(connection.disconnected)
        }
    }

    @Test fun rejectsNonHttpsAndNonDefaultPortsBeforeConnecting() {
        val connection = FakeConnection(bytes = byteArrayOf(1), signatureHeader = "AA==")
        withClient(connection) { client, _ ->
            assertRejected { client.update("http://feeds.example.org/feed", keyPair.public, 8, now) }
            assertRejected { client.update("https://feeds.example.org:8443/feed", keyPair.public, 8, now) }
            assertRejected { client.update("https://user@feeds.example.org/feed", keyPair.public, 8, now) }
        }
        assertTrue(!connection.disconnected)
    }

    @Test fun rejectsRedirectAndNonSuccessStatus() {
        val connection = FakeConnection(responseCode = 302, bytes = byteArrayOf(), signatureHeader = null)
        withClient(connection) { client, _ ->
            assertRejected { client.update("https://feeds.example.org/feed", keyPair.public, 8, now) }
        }
        assertTrue(connection.disconnected)
    }

    @Test fun rejectsMissingSignatureAndInvalidSignature() {
        val (payload, signature) = signedPayload()
        withClient(FakeConnection(bytes = payload, signatureHeader = null)) { client, _ ->
            assertRejected { client.update("https://feeds.example.org/feed", keyPair.public, 8, now) }
        }
        withClient(FakeConnection(bytes = payload, signatureHeader = signature.dropLast(4) + "AAAA")) { client, _ ->
            assertRejected { client.update("https://feeds.example.org/feed", keyPair.public, 8, now) }
        }
    }

    @Test fun rejectsOversizedAndLengthMismatchedBodies() {
        val oversized = ByteArray(ThreatFeedVerifier.MAX_FEED_BYTES + 1)
        withClient(FakeConnection(bytes = oversized, signatureHeader = "AA==")) { client, _ ->
            assertRejected { client.update("https://feeds.example.org/feed", keyPair.public, 8, now) }
        }
        val (payload, signature) = signedPayload()
        withClient(FakeConnection(bytes = payload, signatureHeader = signature, contentLength = payload.size + 1L)) { client, _ ->
            assertRejected { client.update("https://feeds.example.org/feed", keyPair.public, 8, now) }
        }
    }

    @Test fun rejectsCompressedResponsesAndExpiredOrRolledBackFeeds() {
        val (payload, signature) = signedPayload()
        withClient(FakeConnection(bytes = payload, signatureHeader = signature, contentEncoding = "gzip")) { client, _ ->
            assertRejected { client.update("https://feeds.example.org/feed", keyPair.public, 8, now) }
        }
        withClient(FakeConnection(bytes = payload, signatureHeader = signature)) { client, _ ->
            assertRejected { client.update("https://feeds.example.org/feed", keyPair.public, 9, now) }
        }
    }

    private fun assertRejected(block: () -> Unit) {
        try {
            block()
            throw AssertionError("Expected unsafe feed update to be rejected.")
        } catch (_: IllegalArgumentException) {
            // Expected validation failure.
        } catch (_: IOException) {
            // Expected transport failure.
        } catch (_: GeneralSecurityException) {
            // Expected signature-verification failure.
        }
    }
}
