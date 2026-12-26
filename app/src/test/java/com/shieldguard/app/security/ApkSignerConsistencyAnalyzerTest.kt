package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Test

class ApkSignerConsistencyAnalyzerTest {
    private val signerA = "A".repeat(64)
    private val signerB = "B".repeat(64)

    @Test
    fun matchesSameSignerRegardlessOfHexCaseOrOrder() {
        assertEquals(
            ApkSignerConsistency.MATCH,
            ApkSignerConsistencyAnalyzer.compare(
                manifestParsed = true,
                androidSignerSha256 = listOf(signerA.lowercase(), signerB),
                signatureVerified = true,
                verifiedSignerSha256 = listOf(signerB, signerA)
            )
        )
    }

    @Test
    fun reportsMismatchWhenIndependentSignerSetsDiffer() {
        assertEquals(
            ApkSignerConsistency.MISMATCH,
            ApkSignerConsistencyAnalyzer.compare(
                manifestParsed = true,
                androidSignerSha256 = listOf(signerA),
                signatureVerified = true,
                verifiedSignerSha256 = listOf(signerB)
            )
        )
    }

    @Test
    fun doesNotClaimMatchWhenEitherInspectionIsUnavailable() {
        assertEquals(
            ApkSignerConsistency.UNAVAILABLE,
            ApkSignerConsistencyAnalyzer.compare(
                manifestParsed = true,
                androidSignerSha256 = listOf(signerA),
                signatureVerified = false,
                verifiedSignerSha256 = listOf(signerA)
            )
        )
    }

    @Test
    fun rejectsMalformedFingerprintAsUnavailable() {
        assertEquals(
            ApkSignerConsistency.UNAVAILABLE,
            ApkSignerConsistencyAnalyzer.compare(
                manifestParsed = true,
                androidSignerSha256 = listOf("not-a-fingerprint"),
                signatureVerified = true,
                verifiedSignerSha256 = listOf(signerA)
            )
        )
    }
}
