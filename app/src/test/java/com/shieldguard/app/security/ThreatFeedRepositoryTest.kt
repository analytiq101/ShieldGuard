package com.shieldguard.app.security

import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ThreatFeedRepositoryTest {
    private class Records : ThreatFeedVersionRecords {
        var version: String? = null
        var mac: String? = null
        var keyExists = false
        private val secret = "repository-test-key".toByteArray()
        override fun readVersion() = version
        override fun readMac() = mac
        override fun hasAuthenticationKey() = keyExists
        override fun authenticate(message: ByteArray): ByteArray {
            keyExists = true
            return java.security.MessageDigest.getInstance("SHA-256").digest(secret + message)
        }
        override fun write(version: String, mac: String): Boolean {
            this.version = version
            this.mac = mac
            return true
        }
    }

    private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    private val now = 1_800_000_000L

    private fun signedFeed(version: Long): Pair<ByteArray, String> {
        val payload = buildString {
            append("SHIELDGUARD-THREAT-FEED-V1\n")
            append("version=$version\n")
            append("generated_at=${now - 60}\n")
            append("expires_at=${now + 86_400}\n")
            append("domain=phishing.example\n")
        }.toByteArray(Charsets.UTF_8)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(payload)
        return payload to Base64.getEncoder().encodeToString(signer.sign())
    }

    @Test fun loadsOnlyTheExactAuthenticatedCacheVersion() {
        val directory = Files.createTempDirectory("sg-feed-repository-").toFile()
        try {
            val cache = ThreatFeedCache(File(directory, "feed.cache"))
            val store = ThreatFeedVersionStore(Records())
            val (payload, signature) = signedFeed(7)
            cache.save(payload, signature, pair.public, 0, now)
            store.advanceTo(7)
            val repository = ThreatFeedRepository(cache, store)
            assertEquals(7L, repository.load(pair.public, now)?.version)
            assertThrows(IllegalArgumentException::class.java) {
                repository.load(pair.public, now + 200_000)
            }
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun rejectsCacheThatDoesNotMatchAuthenticatedVersion() {
        val directory = Files.createTempDirectory("sg-feed-repository-").toFile()
        try {
            val cache = ThreatFeedCache(File(directory, "feed.cache"))
            val store = ThreatFeedVersionStore(Records())
            val (payload, signature) = signedFeed(7)
            cache.save(payload, signature, pair.public, 0, now)
            store.advanceTo(8)
            val repository = ThreatFeedRepository(cache, store)
            assertThrows(IllegalArgumentException::class.java) {
                repository.load(pair.public, now)
            }
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun noFeedIsReturnedBeforeFirstAcceptedVersion() {
        val directory = Files.createTempDirectory("sg-feed-repository-").toFile()
        try {
            val repository = ThreatFeedRepository(
                ThreatFeedCache(File(directory, "feed.cache")),
                ThreatFeedVersionStore(Records())
            )
            assertNull(repository.load(pair.public, now))
        } finally {
            directory.deleteRecursively()
        }
    }
}
