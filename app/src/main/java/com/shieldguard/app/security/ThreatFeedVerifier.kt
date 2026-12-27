package com.shieldguard.app.security

import java.net.IDN
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Locale

data class VerifiedThreatFeed(
    val version: Long,
    val generatedAtEpochSeconds: Long,
    val expiresAtEpochSeconds: Long,
    val blockedDomains: Set<String>,
    val payloadSha256: String
) {
    fun matchesHost(host: String): Boolean {
        val normalized = ThreatFeedVerifier.normalizeDomain(host) ?: return false
        return blockedDomains.any { normalized == it || normalized.endsWith(".$it") }
    }
}

/**
 * Verifies the detached ECDSA/SHA-256 signature over the exact feed bytes before parsing.
 * The X.509 public key must be pinned by the application release; never accept a key
 * delivered alongside the feed. No network access or key provisioning is performed here.
 */
object ThreatFeedVerifier {
    const val MAX_FEED_BYTES = 1_048_576
    const val MAX_DOMAINS = 20_000
    const val MAX_FEED_LIFETIME_SECONDS = 30L * 24L * 60L * 60L
    private const val HEADER = "SHIELDGUARD-THREAT-FEED-V1"

    fun verify(
        payload: ByteArray,
        detachedSignatureBase64: String,
        pinnedEcPublicKeyX509: ByteArray,
        minimumAcceptedVersion: Long,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed {
        require(payload.isNotEmpty() && payload.size <= MAX_FEED_BYTES) { "Feed size is invalid." }
        require(detachedSignatureBase64.length <= 256) { "Signature field is too large." }
        require(minimumAcceptedVersion >= 0L && nowEpochSeconds >= 0L) {
            "Feed version floor or verification time is invalid."
        }
        val publicKey = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(pinnedEcPublicKeyX509))
        val signatureBytes = try {
            java.util.Base64.getDecoder().decode(detachedSignatureBase64)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Detached signature is not valid Base64.")
        }
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(publicKey)
        verifier.update(payload)
        require(verifier.verify(signatureBytes)) { "Threat feed signature verification failed." }

        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val text = decoder.decode(ByteBuffer.wrap(payload)).toString()
        require('\r' !in text && '\u0000' !in text) { "Feed contains unsupported control characters." }
        val lines = text.split('\n').let { if (it.lastOrNull().isNullOrEmpty()) it.dropLast(1) else it }
        require(lines.size in 5..(MAX_DOMAINS + 4)) { "Feed line count is outside allowed limits." }
        require(lines.firstOrNull() == HEADER) { "Unsupported threat feed format." }

        var version: Long? = null
        var generatedAt: Long? = null
        var expiresAt: Long? = null
        val domains = LinkedHashSet<String>()
        var seenDomainSection = false
        for (line in lines.drop(1)) {
            require(line.isNotEmpty() && line.length <= 253) { "Feed contains an empty or oversized line." }
            when {
                line.startsWith("version=") && !seenDomainSection && version == null ->
                    version = parseCanonicalLong(line.substringAfter('='), "version")
                line.startsWith("generated_at=") && !seenDomainSection && generatedAt == null ->
                    generatedAt = parseCanonicalLong(line.substringAfter('='), "generation time")
                line.startsWith("expires_at=") && !seenDomainSection && expiresAt == null ->
                    expiresAt = parseCanonicalLong(line.substringAfter('='), "expiry time")
                line.startsWith("domain=") -> {
                    seenDomainSection = true
                    val domain = normalizeDomain(line.substringAfter('='))
                        ?: throw IllegalArgumentException("Feed contains an invalid domain entry.")
                    require(domains.add(domain)) { "Feed contains a duplicate domain." }
                    require(domains.size <= MAX_DOMAINS) { "Feed contains too many domains." }
                }
                else -> throw IllegalArgumentException("Feed contains an unknown, duplicate, or out-of-order field.")
            }
        }

        val acceptedVersion = version ?: throw IllegalArgumentException("Feed version is missing.")
        val issued = generatedAt ?: throw IllegalArgumentException("Feed generation time is missing.")
        val expiry = expiresAt ?: throw IllegalArgumentException("Feed expiry time is missing.")
        require(acceptedVersion >= 1L && acceptedVersion > minimumAcceptedVersion) {
            "Feed version is stale, invalid, or rolled back."
        }
        val latestAllowedGeneration = if (nowEpochSeconds > Long.MAX_VALUE - 300L) {
            Long.MAX_VALUE
        } else {
            nowEpochSeconds + 300L
        }
        require(issued >= 0L && issued <= latestAllowedGeneration) {
            "Feed generation time is negative or in the future."
        }
        require(expiry > nowEpochSeconds && expiry > issued) { "Feed is expired or has an invalid expiry." }
        val latestAllowedExpiry = if (issued > Long.MAX_VALUE - MAX_FEED_LIFETIME_SECONDS) {
            Long.MAX_VALUE
        } else {
            issued + MAX_FEED_LIFETIME_SECONDS
        }
        require(expiry <= latestAllowedExpiry) { "Feed validity period is too long." }
        require(domains.isNotEmpty()) { "Feed contains no domain indicators." }

        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(payload)
            .joinToString("") { "%02x".format(it) }
        return VerifiedThreatFeed(acceptedVersion, issued, expiry, domains, digest)
    }

    private fun parseCanonicalLong(value: String, field: String): Long {
        val parsed = value.toLongOrNull()
            ?: throw IllegalArgumentException("Feed $field is malformed.")
        require(value == parsed.toString()) { "Feed $field is not canonically encoded." }
        return parsed
    }

    internal fun normalizeDomain(input: String): String? {
        if (input.isBlank() || input.length > 253 ||
            input.any { it.isWhitespace() || it.code < 0x20 } ||
            input.endsWith("..")
        ) return null
        if (input.startsWith("*.") || input.contains('/') || input.contains('@') || input.contains(':')) return null
        val trimmed = input.removeSuffix(".")
        if (trimmed.isBlank()) return null
        val ascii = try {
            IDN.toASCII(trimmed, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
        } catch (_: Exception) {
            return null
        }
        if (ascii.length > 253 || !ascii.contains('.') ||
            ascii.all { it in '0'..'9' || it == '.' } ||
            ascii == "localhost" || ascii.endsWith(".localhost") ||
            ascii.endsWith(".local") || ascii.endsWith(".internal") ||
            ascii.split('.').any { label ->
                label.isBlank() || label.length > 63 || label.startsWith('-') || label.endsWith('-')
            }
        ) return null
        return ascii
    }
}
