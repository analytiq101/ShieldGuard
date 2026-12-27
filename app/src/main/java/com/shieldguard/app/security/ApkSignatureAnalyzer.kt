package com.shieldguard.app.security

import com.android.apksig.ApkVerifier
import java.io.File
import java.security.MessageDigest

data class ApkSignatureReport(
    val verified: Boolean,
    val verifiedSchemes: List<String> = emptyList(),
    val signerSha256: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val error: String? = null
)

/**
 * Cryptographically verifies APK signing schemes using Google's apksig verifier.
 * A valid signature authenticates file integrity relative to the signer key; it
 * does not establish that the publisher is reputable or that the app is benign.
 *
 * Input size is bounded before invoking the verifier so a selected oversized file
 * cannot cause unbounded archive-processing work.
 */
class ApkSignatureAnalyzer(
    private val maxFileBytes: Long = DEFAULT_MAX_FILE_BYTES
) {
    init {
        require(maxFileBytes > 0L) { "Maximum APK size must be positive." }
    }

    fun analyze(apk: File): ApkSignatureReport {
        if (!apk.isFile || !apk.canRead() || apk.length() <= 0L) {
            return ApkSignatureReport(
                verified = false,
                error = "APK file is missing, empty, or unreadable."
            )
        }
        if (apk.length() > maxFileBytes) {
            return ApkSignatureReport(
                verified = false,
                error = "APK exceeds the configured signature-verification size limit."
            )
        }
        return try {
            val result = ApkVerifier.Builder(apk).build().verify()
            val errors = result.errors.map { it.toString() }.take(MAX_ISSUES)
            val warnings = result.warnings.map { it.toString() }.take(MAX_ISSUES)
            if (!result.isVerified) {
                ApkSignatureReport(
                    verified = false,
                    errors = errors.ifEmpty { listOf("No valid APK signing scheme was verified.") },
                    warnings = warnings
                )
            } else {
                val schemes = buildList {
                    if (result.isVerifiedUsingV1Scheme) add("v1")
                    if (result.isVerifiedUsingV2Scheme) add("v2")
                    if (result.isVerifiedUsingV3Scheme) add("v3")
                    if (result.isVerifiedUsingV31Scheme) add("v3.1")
                    if (result.isVerifiedUsingV4Scheme) add("v4")
                }
                val signers = result.signerCertificates.map { certificate ->
                    MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
                        .joinToString("") { "%02X".format(it) }
                }.distinct().sorted()
                ApkSignatureReport(
                    verified = signers.isNotEmpty(),
                    verifiedSchemes = schemes,
                    signerSha256 = signers,
                    errors = if (signers.isEmpty()) listOf("Signature verifier returned no signer certificates.") else errors,
                    warnings = warnings
                )
            }
        } catch (error: Exception) {
            ApkSignatureReport(
                verified = false,
                error = "Cryptographic APK verification could not complete: " +
                    (error.message?.take(240) ?: error.javaClass.simpleName)
            )
        }
    }

    private companion object {
        const val MAX_ISSUES = 20
    }

    companion object {
        const val DEFAULT_MAX_FILE_BYTES = 512L * 1024L * 1024L
    }
}
