package com.shieldguard.app.security

import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SignerFingerprintTest {
    @Test fun emptySignerSetHasNoFingerprint() {
        assertNull(SignerFingerprint.fromCertificates(emptyList()))
    }

    @Test fun emptyCertificateIsRejectedAsUnavailable() {
        assertNull(SignerFingerprint.fromCertificates(listOf(byteArrayOf())))
    }

    @Test fun singleSignerPreservesHistoricalCertificateSha256() {
        val certificate = byteArrayOf(1, 2, 3, 4, 5)
        val expected = MessageDigest.getInstance("SHA-256").digest(certificate)
            .joinToString("") { "%02X".format(it) }
        assertEquals(expected, SignerFingerprint.fromCertificates(listOf(certificate)))
    }

    @Test fun multipleSignerFingerprintIsIndependentOfOrder() {
        val first = byteArrayOf(1, 2, 3)
        val second = byteArrayOf(4, 5, 6)
        assertEquals(
            SignerFingerprint.fromCertificates(listOf(first, second)),
            SignerFingerprint.fromCertificates(listOf(second, first))
        )
    }

    @Test fun changingAnySignerChangesAggregateFingerprint() {
        val first = byteArrayOf(1, 2, 3)
        val second = byteArrayOf(4, 5, 6)
        val replacement = byteArrayOf(7, 8, 9)
        assertNotEquals(
            SignerFingerprint.fromCertificates(listOf(first, second)),
            SignerFingerprint.fromCertificates(listOf(first, replacement))
        )
    }

    @Test fun duplicateCertificateDoesNotChangeSignerSetIdentity() {
        val certificate = byteArrayOf(1, 2, 3)
        val other = byteArrayOf(4, 5, 6)
        assertEquals(
            SignerFingerprint.fromCertificates(listOf(certificate, other)),
            SignerFingerprint.fromCertificates(listOf(certificate, other, certificate))
        )
    }
}
