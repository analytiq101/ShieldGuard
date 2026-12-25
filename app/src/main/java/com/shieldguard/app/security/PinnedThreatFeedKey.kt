package com.shieldguard.app.security

import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec

/** Public verification key only. The matching private key is stored as a GitHub Actions secret. */
object PinnedThreatFeedKey {
    private const val PUBLIC_KEY_DER_BASE64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEicByL/D49LrFEEWQ/jSQx1Zjzn049JalFfFKPShP4k8Mfh9oCS++oJyhv7C5qrStbX9ecn2v6gC3zGnVifgZDA=="

    fun load(): PublicKey {
        val encoded = java.util.Base64.getDecoder().decode(PUBLIC_KEY_DER_BASE64)
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded))
    }
}
