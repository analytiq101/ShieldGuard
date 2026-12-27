package com.shieldguard.app.security

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.IOException
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/**
 * Authenticated high-water mark for accepted threat-feed versions.
 *
 * The version record is stored separately from the replaceable feed cache and
 * authenticated with a non-exportable Android Keystore HMAC key. Missing or
 * modified state after initialization fails closed; it is never silently reset
 * to version zero. Keep the preferences in app-private storage.
 *
 * This raises the cost of local rollback/tampering but cannot provide a hardware
 * monotonic counter: an attacker able to clear app data or delete the Keystore
 * alias can reset local state. Signed feed verification remains mandatory.
 */
class ThreatFeedVersionStore internal constructor(
    private val records: ThreatFeedVersionRecords
) {
    constructor(context: Context) : this(AndroidThreatFeedVersionRecords(context))

    fun minimumAcceptedVersion(): Long = synchronized(LOCK) {
        val versionText = records.readVersion()
        val macText = records.readMac()
        if (versionText == null && macText == null) {
            if (records.hasAuthenticationKey()) {
                throw IOException("Threat-feed version record is missing; refusing to reset rollback protection.")
            }
            return@synchronized 0L
        }
        if (versionText == null || macText == null) {
            throw IOException("Threat-feed version record is incomplete.")
        }
        val version = versionText.toLongOrNull()
            ?: throw IOException("Threat-feed version record is malformed.")
        if (version < 1L) throw IOException("Threat-feed version record is invalid.")
        // Authenticate the exact canonical representation. Without this check,
        // textual aliases such as "+12" or "012" authenticate as the same Long
        // and permit undetected modification of the persisted record.
        if (versionText != version.toString()) {
            throw IOException("Threat-feed version record is not canonically encoded.")
        }
        val suppliedMac = try {
            Base64.getDecoder().decode(macText)
        } catch (_: IllegalArgumentException) {
            throw IOException("Threat-feed version authentication is malformed.")
        }
        if (Base64.getEncoder().encodeToString(suppliedMac) != macText) {
            throw IOException("Threat-feed version authentication is not canonically encoded.")
        }
        val expectedMac = try {
            records.authenticate(encodeVersion(version))
        } catch (error: Exception) {
            throw IOException("Unable to authenticate threat-feed version state.", error)
        }
        if (!MessageDigest.isEqual(expectedMac, suppliedMac)) {
            throw IOException("Threat-feed version state failed authentication; refusing rollback.")
        }
        version
    }

    /** Persist a strictly newer version after its signed feed has been cached. */
    fun advanceTo(verifiedVersion: Long) = synchronized(LOCK) {
        require(verifiedVersion >= 1L) { "Threat-feed version must be positive." }
        val current = minimumAcceptedVersion()
        require(verifiedVersion > current) { "Threat-feed version must advance monotonically." }
        val mac = try {
            Base64.getEncoder().encodeToString(records.authenticate(encodeVersion(verifiedVersion)))
        } catch (error: Exception) {
            throw IOException("Unable to authenticate new threat-feed version.", error)
        }
        if (!records.write(verifiedVersion.toString(), mac)) {
            throw IOException("Unable to persist threat-feed rollback protection.")
        }
        check(minimumAcceptedVersion() == verifiedVersion) {
            "Persisted threat-feed version could not be verified."
        }
    }

    private fun encodeVersion(version: Long): ByteArray =
        "ShieldGuard threat-feed version v1:$version".toByteArray(Charsets.UTF_8)

    private companion object {
        val LOCK = Any()
    }
}

internal interface ThreatFeedVersionRecords {
    fun readVersion(): String?
    fun readMac(): String?
    fun hasAuthenticationKey(): Boolean
    fun authenticate(message: ByteArray): ByteArray
    fun write(version: String, mac: String): Boolean
}

private class AndroidThreatFeedVersionRecords(context: Context) : ThreatFeedVersionRecords {
    private val preferences: SharedPreferences =
        context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    override fun readVersion(): String? = preferences.getString(KEY_VERSION, null)
    override fun readMac(): String? = preferences.getString(KEY_MAC, null)

    override fun hasAuthenticationKey(): Boolean {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return keyStore.containsAlias(KEY_ALIAS)
    }

    override fun authenticate(message: ByteArray): ByteArray {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val key = if (keyStore.containsAlias(KEY_ALIAS)) {
            keyStore.getKey(KEY_ALIAS, null) as? SecretKey
                ?: throw IOException("Threat-feed authentication key is unavailable.")
        } else {
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
            generator.init(
                KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                ).setDigests(KeyProperties.DIGEST_SHA256).build()
            )
            generator.generateKey()
        }
        return Mac.getInstance(HMAC_ALGORITHM, ANDROID_KEYSTORE).run {
            init(key)
            doFinal(message)
        }
    }

    override fun write(version: String, mac: String): Boolean =
        preferences.edit()
            .putString(KEY_VERSION, version)
            .putString(KEY_MAC, mac)
            .commit()

    private companion object {
        const val PREFERENCES_NAME = "shieldguard_threat_feed_security"
        const val KEY_VERSION = "highest_accepted_version"
        const val KEY_MAC = "highest_accepted_version_hmac"
        const val KEY_ALIAS = "shieldguard_threat_feed_version_hmac_v1"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val HMAC_ALGORITHM = "HmacSHA256"
    }
}
