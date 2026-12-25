package com.shieldguard.app.security

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature

/**
 * Verifies a detached ECDSA signature before a threat-feed payload is parsed or stored.
 *
 * [trustedPublicKey] must come from a key pinned in the application, never from the feed.
 * This class deliberately performs no network access and does not parse feed contents.
 */
data class SignedThreatFeedEnvelope(
    val schemaVersion: Int,
    val version: Long,
    val payload: ByteArray,
    val payloadSha256: String,
    val signature: ByteArray
)

data class VerifiedThreatFeed(val version: Long, val payload: ByteArray)

object SignedThreatFeedVerifier {
    const val SUPPORTED_SCHEMA_VERSION = 1
    const val MAX_PAYLOAD_BYTES = 5 * 1024 * 1024
    private const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    private const val DOMAIN_SEPARATOR = "SHIELDGUARD-THREAT-FEED"

    /**
     * Rejects unsupported, oversized, corrupt, incorrectly signed, and rolled-back feeds.
     * minimumAcceptedVersion is the highest version already accepted by the caller.
     */
    fun verify(
        envelope: SignedThreatFeedEnvelope,
        trustedPublicKey: PublicKey,
        minimumAcceptedVersion: Long
    ): VerifiedThreatFeed {
        require(envelope.schemaVersion == SUPPORTED_SCHEMA_VERSION) {
            "Unsupported threat-feed schema."
        }
        require(envelope.version > 0L && envelope.version > minimumAcceptedVersion) {
            "Threat-feed version is invalid or is not newer than the accepted version."
        }
        require(minimumAcceptedVersion >= 0L) { "Minimum accepted version cannot be negative." }
        require(trustedPublicKey.algorithm.equals("EC", ignoreCase = true)) {
            "The trusted signing key must be an EC public key."
        }

        val payload = envelope.payload.copyOf()
        val signatureBytes = envelope.signature.copyOf()
        require(payload.isNotEmpty() && payload.size <= MAX_PAYLOAD_BYTES) {
            "Threat-feed payload is empty or exceeds the size limit."
        }
        require(envelope.payloadSha256.matches(Regex("[0-9a-f]{64}"))) {
            "Threat-feed digest must be a lowercase SHA-256 hex value."
        }
        require(signatureBytes.size in 8..80) {
            "Threat-feed signature has an invalid size."
        }

        val actualDigest = MessageDigest.getInstance("SHA-256").digest(payload)
        val declaredDigest = decodeHex(envelope.payloadSha256)
        require(MessageDigest.isEqual(actualDigest, declaredDigest)) {
            "Threat-feed payload digest does not match."
        }

        val verifier = Signature.getInstance(SIGNATURE_ALGORITHM)
        verifier.initVerify(trustedPublicKey)
        verifier.update(canonicalStatement(envelope.schemaVersion, envelope.version, envelope.payloadSha256))
        require(verifier.verify(signatureBytes)) {
            "Threat-feed signature is invalid."
        }
        return VerifiedThreatFeed(envelope.version, payload)
    }

    internal fun canonicalStatement(schemaVersion: Int, version: Long, payloadSha256: String): ByteArray =
        "$DOMAIN_SEPARATOR\n$schemaVersion\n$version\n$payloadSha256"
            .toByteArray(StandardCharsets.UTF_8)

    private fun decodeHex(value: String): ByteArray =
        ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
}
