package com.shieldguard.app.security

enum class ApkSignerConsistency {
    MATCH,
    MISMATCH,
    UNAVAILABLE
}

/**
 * Cross-checks Android's package parser against the independent apksig verifier.
 * This detects parser/verifier disagreement; it does not establish publisher trust.
 */
object ApkSignerConsistencyAnalyzer {
    fun compare(
        manifestParsed: Boolean,
        androidSignerSha256: List<String>,
        signatureVerified: Boolean,
        verifiedSignerSha256: List<String>
    ): ApkSignerConsistency {
        if (!manifestParsed || !signatureVerified ||
            androidSignerSha256.isEmpty() || verifiedSignerSha256.isEmpty()
        ) return ApkSignerConsistency.UNAVAILABLE

        val android = androidSignerSha256.map { it.trim().uppercase() }.toSet()
        val verified = verifiedSignerSha256.map { it.trim().uppercase() }.toSet()
        if (android.any { !it.matches(FINGERPRINT) } ||
            verified.any { !it.matches(FINGERPRINT) }
        ) return ApkSignerConsistency.UNAVAILABLE

        return if (android == verified) ApkSignerConsistency.MATCH
        else ApkSignerConsistency.MISMATCH
    }

    private val FINGERPRINT = Regex("[0-9A-F]{64}")
}
