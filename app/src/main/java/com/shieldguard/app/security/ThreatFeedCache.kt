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
 * The previous generation is retained until the authenticated version store
 * advances. This permits recovery if the process stops after publishing the
 * new cache but before committing its corresponding high-water mark.
 *
 * Place the files in app-private internal storage, not shared/external storage.
 */
class ThreatFeedCache(private val cacheFile: File) {
    private val backupFile: File
        get() = File(cacheFile.absoluteFile.parentFile, cacheFile.name + ".previous")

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

        // Publish the existing generation as backup before replacing the primary.
        // A backup is never trusted on presence alone; load() verifies it against
        // the pinned key, expiry, and exact authenticated version.
        if (cacheFile.isFile) {
            // Never replace a previously recoverable generation with a corrupt or
            // stale primary. Preserve only a cache that matches the authenticated
            // version currently supplied by the repository.
            val currentGenerationIsAccepted = try {
                readAndVerify(cacheFile, pinnedPublicKey, minimumAcceptedVersion, nowEpochSeconds)
                true
            } catch (_: Exception) {
                false
            }
            if (currentGenerationIsAccepted) {
                val backupTemporary = File.createTempFile(".shieldguard-feed-backup-", ".tmp", parent)
                try {
                    Files.copy(cacheFile.toPath(), backupTemporary.toPath(), StandardCopyOption.REPLACE_EXISTING)
                    moveReplacing(backupTemporary, backupFile)
                } finally {
                    if (backupTemporary.exists()) backupTemporary.delete()
                }
            }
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
            moveReplacing(temporary, cacheFile)
        } finally {
            if (temporary.exists()) temporary.delete()
        }
        return verified
    }

    /**
     * Returns null when neither generation exists. The supplied version is the
     * exact authenticated high-water mark, not a minimum for a downloaded feed.
     * Both generations are independently verified before either can be returned.
     */
    fun load(
        pinnedPublicKey: PublicKey,
        minimumAcceptedVersion: Long,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed? {
        if (!cacheFile.exists() && !backupFile.exists()) return null

        var primaryFailure: Exception? = null
        if (cacheFile.exists()) {
            try {
                return readAndVerify(cacheFile, pinnedPublicKey, minimumAcceptedVersion, nowEpochSeconds)
            } catch (failure: Exception) {
                primaryFailure = failure
            }
        }

        if (backupFile.exists()) {
            try {
                return readAndVerify(backupFile, pinnedPublicKey, minimumAcceptedVersion, nowEpochSeconds)
            } catch (backupFailure: Exception) {
                primaryFailure?.addSuppressed(backupFailure)
            }
        }

        throw primaryFailure ?: IOException("No valid threat-feed cache generation is available.")
    }

    fun clear() {
        Files.deleteIfExists(cacheFile.toPath())
        Files.deleteIfExists(backupFile.toPath())
    }

    private fun readAndVerify(
        file: File,
        pinnedPublicKey: PublicKey,
        acceptedVersion: Long,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed {
        val maximumEnvelopeBytes = ThreatFeedVerifier.MAX_FEED_BYTES + MAX_SIGNATURE_CHARS + HEADER_BYTES
        if (!file.isFile || file.length() !in HEADER_BYTES.toLong()..maximumEnvelopeBytes.toLong()) {
            throw IOException("Threat-feed cache size or file type is invalid.")
        }

        DataInputStream(BufferedInputStream(FileInputStream(file))).use { input ->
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
            require(expectedLength == file.length()) { "Threat-feed cache is truncated or has trailing data." }
            val payload = ByteArray(payloadLength)
            input.readFully(payload)
            val signatureBytes = ByteArray(signatureLength)
            input.readFully(signatureBytes)
            require(input.read() == -1) { "Threat-feed cache has trailing data." }
            val signature = signatureBytes.toString(Charsets.US_ASCII)
            require(acceptedVersion >= 1L) {
                "No accepted threat-feed version is recorded."
            }
            val verified = ThreatFeedVerifier.verify(
                payload,
                signature,
                pinnedPublicKey.encoded,
                acceptedVersion - 1L,
                nowEpochSeconds
            )
            require(verified.version == acceptedVersion) {
                "Cached threat-feed version does not match the authenticated high-water mark."
            }
            return verified
        }
    }

    private fun moveReplacing(source: File, destination: File) {
        try {
            Files.move(
                source.toPath(),
                destination.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                source.toPath(),
                destination.toPath(),
                StandardCopyOption.REPLACE_EXISTING
            )
        }
    }

    private companion object {
        const val MAX_SIGNATURE_CHARS = 256
        val MAGIC = byteArrayOf(0x53, 0x47, 0x46, 0x43, 0x01)
        const val HEADER_BYTES = 13
    }
}
