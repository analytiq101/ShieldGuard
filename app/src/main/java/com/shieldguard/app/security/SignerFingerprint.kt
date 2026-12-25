package com.shieldguard.app.security

import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Stable SHA-256 identity for the complete current signer set.
 *
 * A single signer retains the historical raw certificate digest format. Multiple
 * signers use a domain-separated aggregate over sorted, distinct certificate
 * digests so signer ordering cannot change the result.
 */
internal object SignerFingerprint {
    private const val MULTI_SIGNER_DOMAIN = "ShieldGuard-MULTI-SIGNER-v1\u0000"

    fun fromCertificates(certificates: Collection<ByteArray>): String? {
        if (certificates.isEmpty() || certificates.any { it.isEmpty() }) return null
        val fingerprints = certificates.map(::sha256).distinct().sorted()
        if (fingerprints.isEmpty()) return null
        if (fingerprints.size == 1) return fingerprints.single()

        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(MULTI_SIGNER_DOMAIN.toByteArray(Charsets.US_ASCII))
        digest.update(ByteBuffer.allocate(Int.SIZE_BYTES).putInt(fingerprints.size).array())
        fingerprints.forEach { fingerprint ->
            digest.update(fingerprint.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        }
        return digest.digest().toUpperHex()
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toUpperHex()

    private fun ByteArray.toUpperHex(): String =
        joinToString("") { byte -> "%02X".format(byte) }
}
