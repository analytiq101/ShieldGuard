package com.shieldguard.app.security

import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatFeedCacheTest {
    private val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    private val now = 1_800_000_000L

    private fun signedPayload(version: Long = 8): Pair<ByteArray, String> {
        val payload = (
            "SHIELDGUARD-THREAT-FEED-V1\n" +
                "version=$version\n" +
                "generated_at=${now - 60}\n" +
                "expires_at=${now + 86_400}\n" +
                "domain=phish.example\n"
            ).toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(keyPair.private)
        signer.update(payload)
        return payload to Base64.getEncoder().encodeToString(signer.sign())
    }

    @Test fun absentCacheReturnsNull() {
        val directory = Files.createTempDirectory("shieldguard-feed-test").toFile()
        try {
            assertNull(ThreatFeedCache(directory.resolve("feed.cache")).load(keyPair.public, 0, now))
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun onlyVerifiedFeedIsStoredAndItCanBeLoadedAgain() {
        val directory = Files.createTempDirectory("shieldguard-feed-test").toFile()
        try {
            val cache = ThreatFeedCache(directory.resolve("feed.cache"))
            val (payload, signature) = signedPayload()
            val saved = cache.save(payload, signature, keyPair.public, 7, now)
            assertEquals(8L, saved.version)
            val loaded = cache.load(keyPair.public, 8, now)
            assertEquals(8L, loaded?.version)
            assertTrue(loaded?.matchesHost("login.phish.example") == true)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun cacheRejectsSignatureTamperingAndRollback() {
        val directory = Files.createTempDirectory("shieldguard-feed-test").toFile()
        try {
            val cacheFile = directory.resolve("feed.cache")
            val cache = ThreatFeedCache(cacheFile)
            val (payload, signature) = signedPayload()
            cache.save(payload, signature, keyPair.public, 7, now)
            val bytes = cacheFile.readBytes()
            bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
            cacheFile.writeBytes(bytes)
            try {
                cache.load(keyPair.public, 8, now)
                throw AssertionError("Tampered cache must be rejected.")
            } catch (_: IllegalArgumentException) {
                // Expected signature rejection.
            }
            cache.save(payload, signature, keyPair.public, 7, now)
            try {
                cache.load(keyPair.public, 9, now)
                throw AssertionError("Rolled-back cache must be rejected.")
            } catch (_: IllegalArgumentException) {
                // Expected version rejection.
            }
        } finally {
            directory.deleteRecursively()
        }
    }


    @Test fun previousGenerationRemainsAvailableUntilVersionHighWaterMarkAdvances() {
        val directory = Files.createTempDirectory("shieldguard-feed-recovery").toFile()
        try {
            val cache = ThreatFeedCache(directory.resolve("feed.cache"))
            val (versionEight, signatureEight) = signedPayload(8)
            val (versionNine, signatureNine) = signedPayload(9)
            cache.save(versionEight, signatureEight, keyPair.public, 7, now)
            cache.save(versionNine, signatureNine, keyPair.public, 8, now)

            // Simulate a crash after publishing the new cache but before the
            // independent authenticated version record advances from 8.
            assertEquals(8L, cache.load(keyPair.public, 8, now)?.version)
            assertEquals(9L, cache.load(keyPair.public, 9, now)?.version)
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun clearRemovesCachedFeed() {
        val directory = Files.createTempDirectory("shieldguard-feed-test").toFile()
        try {
            val cacheFile = directory.resolve("feed.cache")
            val cache = ThreatFeedCache(cacheFile)
            val (payload, signature) = signedPayload()
            cache.save(payload, signature, keyPair.public, 7, now)
            assertTrue(cacheFile.exists())
            cache.clear()
            assertFalse(cacheFile.exists())
            assertNull(cache.load(keyPair.public, 0, now))
        } finally {
            directory.deleteRecursively()
        }
    }
}
