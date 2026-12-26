package com.shieldguard.app.security

import android.content.Context
import android.util.AtomicFile
import androidx.core.content.edit
import com.shieldguard.app.BuildConfig
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.net.URL
import java.util.zip.GZIPInputStream
import javax.net.ssl.HttpsURLConnection

/** Manual-only updater: fixed HTTPS endpoint, explicit opt-in, verify-before-parse, atomic replacement. */
class ThreatFeedRepository(context: Context) {
    private val appContext = context.applicationContext
    private val preferences = appContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)
    private val atomicFile = AtomicFile(File(appContext.filesDir, FEED_FILE_NAME))

    fun updatesEnabled(): Boolean = preferences.getBoolean(PREFERENCE_UPDATES_ENABLED, false)
    fun setUpdatesEnabled(enabled: Boolean) {
        preferences.edit { putBoolean(PREFERENCE_UPDATES_ENABLED, enabled) }
    }

    fun currentFeed(): ThreatFeedSnapshot? = try {
        val bytes = readStoredEnvelope() ?: return null
        verifyAndParse(bytes, 0L)
    } catch (_: Exception) { null }

    fun update(): ThreatFeedUpdateResult {
        check(BuildConfig.HYBRID_UPDATES_AVAILABLE) {
            "Threat-feed updates are unavailable in the offline build."
        }
        check(updatesEnabled()) { "Enable optional threat-feed updates before connecting." }
        val previousBytes = readStoredEnvelope()
        val previousSnapshot = ThreatFeedStoredStatePolicy.load(previousBytes) { stored ->
            verifyAndParse(stored, 0L)
        }
        val downloadedBytes = downloadEnvelope()
        if (previousBytes != null && previousSnapshot != null &&
            previousBytes.contentEquals(downloadedBytes)) {
            return ThreatFeedUpdateResult(previousSnapshot, changed = false)
        }
        val verifiedSnapshot = verifyAndParse(downloadedBytes, previousSnapshot?.version ?: 0L)
        writeAtomically(downloadedBytes)
        return ThreatFeedUpdateResult(verifiedSnapshot, changed = true)
    }

    private fun verifyAndParse(bytes: ByteArray, minimumAcceptedVersion: Long): ThreatFeedSnapshot {
        val envelope = ThreatFeedEnvelopeCodec.decode(bytes)
        val verified = SignedThreatFeedVerifier.verify(
            envelope, PinnedThreatFeedKey.load(), minimumAcceptedVersion
        )
        val payloadBytes = GZIPInputStream(ByteArrayInputStream(verified.payload)).use {
            readBounded(it, ThreatFeedPayloadParser.MAX_UNCOMPRESSED_BYTES)
        }
        val payload = ThreatFeedPayloadParser.parse(payloadBytes)
        return ThreatFeedSnapshot(verified.version, payload.generatedAt, payload.urlHashes)
    }

    private fun downloadEnvelope(): ByteArray {
        val connection = URL(FEED_URL).openConnection() as HttpsURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.requestMethod = "GET"
            connection.useCaches = false
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("Accept-Encoding", "identity")
            connection.setRequestProperty("Cache-Control", "no-cache")
            connection.setRequestProperty("User-Agent", "ShieldGuard-Android/0.1 (https://github.com/analytiq101/ShieldGuard)")
            val status = connection.responseCode
            if (status != HttpsURLConnection.HTTP_OK) {
                throw IOException("Threat-feed server returned HTTP $status. Redirects are rejected.")
            }
            if (connection.contentLengthLong > ThreatFeedEnvelopeCodec.MAX_ENVELOPE_BYTES) {
                throw IOException("Threat-feed download exceeds the size limit.")
            }
            return connection.inputStream.use { readBounded(it, ThreatFeedEnvelopeCodec.MAX_ENVELOPE_BYTES) }
        } finally { connection.disconnect() }
    }

    private fun readStoredEnvelope(): ByteArray? = try {
        atomicFile.openRead().use { readBounded(it, ThreatFeedEnvelopeCodec.MAX_ENVELOPE_BYTES) }
    } catch (_: FileNotFoundException) { null }

    private fun writeAtomically(bytes: ByteArray) {
        var output: java.io.FileOutputStream? = null
        try {
            val stream = atomicFile.startWrite()
            output = stream
            stream.write(bytes)
            atomicFile.finishWrite(stream)
        } catch (failure: Throwable) {
            output?.let { atomicFile.failWrite(it) }
            throw failure
        }
    }

    private fun readBounded(input: java.io.InputStream, maximumBytes: Int): ByteArray {
        val output = ByteArrayOutputStream(minOf(maximumBytes, 64 * 1024))
        val buffer = ByteArray(32 * 1024)
        var total = 0
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (count > maximumBytes - total) throw IOException("Threat-feed data exceeds the configured size limit.")
            output.write(buffer, 0, count)
            total += count
        }
        if (total == 0) throw IOException("Threat-feed response is empty.")
        return output.toByteArray()
    }

    private companion object {
        const val PREFERENCES_NAME = "shieldguard_security_settings"
        const val PREFERENCE_UPDATES_ENABLED = "threat_feed_updates_enabled"
        const val FEED_FILE_NAME = "shieldguard-threat-feed.json"
        const val FEED_URL = "https://raw.githubusercontent.com/analytiq101/ShieldGuard/main/threat-feed/latest.json"
        const val CONNECT_TIMEOUT_MS = 15_000
        const val READ_TIMEOUT_MS = 30_000
    }
}
