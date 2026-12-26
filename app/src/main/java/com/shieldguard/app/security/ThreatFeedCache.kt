package com.shieldguard.app.security

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.PublicKey

/**
 * Small atomic cache for already signed threat-feed bytes.
 *
 * A feed is verified before it can replace the cache and is verified again every
 * time it is loaded. The caller must provide the app-pinned public key and the
 * durable highest-accepted version when loading; this class never trusts key
 * material or a version supplied by the cached file itself.
 *
 * Place the file in app-private internal storage, not shared/external storage.
 */
class ThreatFeedCache(private val cacheFile: File) {
    fun save(
        payload: ByteArray,
        detachedSignatureBase64: String,
        pinnedPublicKey: PublicKey,
        minimumAcceptedVersion: Long,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed {
        val verified = ThreatFeedVerifier.verify(
            payload,
            detachedSignatureBase64,
            pinnedPublicKey.encoded,
            minimumAcceptedVersion,
            nowEpochSeconds
        )
        require(detachedSignatureBase64.isNotBlank() && detachedSignatureBase64.length <= MAX_SIGNATURE_CHARS) {
            "Detached signature length is invalid."
        }

        val parent = cacheFile.absoluteFile.parentFile
            ?: throw IOException("Threat-feed cache has no parent directory.")
        if (!parent.exists() && !parent.mkdirs()) {
            throw IOException("Unable to create threat-feed cache directory.")
        }
        val temporary = File.createTempFile(".shieldguard-feed-", ".tmp", parent)
        try {
            FileOutputStream(temporary).use { fileOutput ->
                DataOutputStream(BufferedOutputStream(fileOutput)).use { output ->
                    output.write(MAGIC)
                    output.writeInt(payload.size)
                    output.writeInt(detachedSignatureBase64.length)
                    output.write(payload)
                    output.write(detachedSignatureBase64.toByteArray(Charsets.US_ASCII))
                    output.flush()
                    fileOutput.fd.sync()
                }
            }
            try {
                Files.move(
                    temporary.toPath(),
                    cacheFile.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    temporary.toPath(),
                    cacheFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }
        } finally {
            if (temporary.exists()) temporary.delete()
        }
        return verified
    }

    /**
     * Returns null when no cache exists. The supplied version is the exact
     * authenticated high-water mark, not a minimum for a newly downloaded feed.
     * Invalid, expired, tampered, or stale cache contents are rejected.
     */
    fun load(
        pinnedPublicKey: PublicKey,
        minimumAcceptedVersion: Long,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed? {
        if (!cacheFile.exists()) return null
        val maximumEnvelopeBytes = ThreatFeedVerifier.MAX_FEED_BYTES + MAX_SIGNATURE_CHARS + HEADER_BYTES
        if (!cacheFile.isFile || cacheFile.length() !in HEADER_BYTES.toLong()..maximumEnvelopeBytes.toLong()) {
            throw IOException("Threat-feed cache size or file type is invalid.")
        }

        DataInputStream(BufferedInputStream(FileInputStream(cacheFile))).use { input ->
            val magic = ByteArray(MAGIC.size)
            input.readFully(magic)
            require(magic.contentEquals(MAGIC)) { "Threat-feed cache header is invalid." }
            val payloadLength = input.readInt()
            val signatureLength = input.readInt()
            require(payloadLength in 1..ThreatFeedVerifier.MAX_FEED_BYTES) {
                "Cached threat-feed payload length is invalid."
            }
            require(signatureLength in 1..MAX_SIGNATURE_CHARS) {
                "Cached threat-feed signature length is invalid."
            }
            val expectedLength = HEADER_BYTES.toLong() + payloadLength + signatureLength
            require(expectedLength == cacheFile.length()) { "Threat-feed cache is truncated or has trailing data." }
            val payload = ByteArray(payloadLength)
            input.readFully(payload)
            val signatureBytes = ByteArray(signatureLength)
            input.readFully(signatureBytes)
            require(input.read() == -1) { "Threat-feed cache has trailing data." }
            val signature = signatureBytes.toString(Charsets.US_ASCII)
            require(minimumAcceptedVersion >= 1L) {
                "No accepted threat-feed version is recorded."
            }
            val verified = ThreatFeedVerifier.verify(
                payload,
                signature,
                pinnedPublicKey.encoded,
                minimumAcceptedVersion - 1L,
                nowEpochSeconds
            )
            require(verified.version == minimumAcceptedVersion) {
                "Cached threat-feed version does not match the authenticated high-water mark."
            }
            return verified
        }
    }

    fun clear() {
        Files.deleteIfExists(cacheFile.toPath())
    }

    private companion object {
        const val MAX_SIGNATURE_CHARS = 256
        val MAGIC = byteArrayOf(0x53, 0x47, 0x46, 0x43, 0x01)
        const val HEADER_BYTES = 13 // five-byte magic plus two four-byte lengths
    }
}
