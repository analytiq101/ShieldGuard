package com.shieldguard.app.security

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp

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
    const val MAX_PAYLOAD_BYTES = 10 * 1024 * 1024
    private const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
    private const val DOMAIN_SEPARATOR = "SHIELDGUARD-THREAT-FEED"
    private val p = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val a = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC", 16)
    private val b = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    private val n = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val gx = BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16)
    private val gy = BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16)

    fun verify(
        envelope: SignedThreatFeedEnvelope,
        trustedPublicKey: PublicKey,
        minimumAcceptedVersion: Long
    ): VerifiedThreatFeed {
        require(minimumAcceptedVersion >= 0L) { "Minimum accepted version cannot be negative." }
        require(envelope.schemaVersion == SUPPORTED_SCHEMA_VERSION) { "Unsupported threat-feed schema." }
        require(envelope.version > 0L && envelope.version > minimumAcceptedVersion) {
            "Threat-feed version is invalid or is not newer than the accepted version."
        }
        require(isP256PublicKey(trustedPublicKey)) {
            "The trusted signing key must use the NIST P-256 curve."
        }
        val payload = envelope.payload.copyOf()
        val signatureBytes = envelope.signature.copyOf()
        require(payload.isNotEmpty() && payload.size <= MAX_PAYLOAD_BYTES) {
            "Threat-feed payload is empty or exceeds the size limit."
        }
        require(envelope.payloadSha256.matches(Regex("[0-9a-f]{64}"))) {
            "Threat-feed digest must be a lowercase SHA-256 hex value."
        }
        require(signatureBytes.size in 8..80) { "Threat-feed signature has an invalid size." }
        val actualDigest = MessageDigest.getInstance("SHA-256").digest(payload)
        val declaredDigest = decodeHex(envelope.payloadSha256)
        require(MessageDigest.isEqual(actualDigest, declaredDigest)) {
            "Threat-feed payload digest does not match."
        }
        val verifier = Signature.getInstance(SIGNATURE_ALGORITHM)
        verifier.initVerify(trustedPublicKey)
        verifier.update(canonicalStatement(envelope.schemaVersion, envelope.version, envelope.payloadSha256))
        require(verifier.verify(signatureBytes)) { "Threat-feed signature is invalid." }
        return VerifiedThreatFeed(envelope.version, payload)
    }

    private fun isP256PublicKey(publicKey: PublicKey): Boolean {
        val ecKey = publicKey as? ECPublicKey ?: return false
        val params = ecKey.params ?: return false
        val field = params.curve.field as? ECFieldFp ?: return false
        return field.p == p && params.curve.a == a && params.curve.b == b &&
            params.order == n && params.cofactor == 1 &&
            params.generator.affineX == gx && params.generator.affineY == gy
    }

    internal fun canonicalStatement(schemaVersion: Int, version: Long, payloadSha256: String): ByteArray =
        "$DOMAIN_SEPARATOR\n$schemaVersion\n$version\n$payloadSha256".toByteArray(StandardCharsets.UTF_8)

    private fun decodeHex(value: String): ByteArray =
        ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
}
