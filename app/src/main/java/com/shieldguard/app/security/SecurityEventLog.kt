package com.shieldguard.app.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

enum class SecurityEventType {
    APP_SCAN_COMPLETED, APK_INSPECTION_COMPLETED, URL_CHECK_COMPLETED,
    THREAT_FEED_UPDATE_COMPLETED, INSPECTION_CACHE_CLEARED
}

data class SecurityEvent(val sequence: Long, val timestampEpochMillis: Long, val type: SecurityEventType)

internal interface EventMacProvider {
    fun hasKey(): Boolean
    fun authenticate(payload: ByteArray): ByteArray
}

internal class AndroidKeystoreEventMacProvider : EventMacProvider {
    override fun hasKey(): Boolean {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return store.containsAlias(KEY_ALIAS)
    }

    override fun authenticate(payload: ByteArray): ByteArray {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val key = (store.getKey(KEY_ALIAS, null) as? SecretKey) ?: createKey()
        return Mac.getInstance(HMAC_ALGORITHM).run { init(key); doFinal(payload) }
    }

    private fun createKey(): SecretKey {
        val generator = KeyGenerator.getInstance(HMAC_ALGORITHM, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            ).setKeySize(256).setDigests(KeyProperties.DIGEST_SHA256).build()
        )
        return generator.generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "shieldguard_security_event_log_hmac_v1"
        const val HMAC_ALGORITHM = "HmacSHA256"
    }
}

/**
 * App-private append-only HMAC chain. It stops at its fixed capacity instead of
 * rotating away history. It detects edits/reordering and whole-file deletion while
 * the Keystore key remains, but cannot prove valid-tail truncation.
 */
internal class SecurityEventLog(
    private val filesDir: File,
    private val macProvider: EventMacProvider = AndroidKeystoreEventMacProvider(),
    private val clock: () -> Long = System::currentTimeMillis
) {
    @Synchronized
    @Throws(IOException::class)
    fun read(): List<SecurityEvent> {
        val file = safeLogFile()
        if (!Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            if (macProvider.hasKey()) throw IOException("Security event log is missing while its Keystore key still exists.")
            return emptyList()
        }
        if (Files.isSymbolicLink(file.toPath()) ||
            !Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Security event log path is not a regular app-private file.")
        }
        if (!macProvider.hasKey()) throw IOException("Security event log exists but its Keystore key is unavailable.")
        if (file.length() == 0L) throw IOException("Security event log is empty while its Keystore key still exists.")
        if (file.length() > MAX_FILE_BYTES) throw IOException("Security event log exceeds its size limit.")

        val events = ArrayList<SecurityEvent>()
        var previousMac = ZERO_MAC
        var expectedSequence = 1L
        file.bufferedReader(StandardCharsets.UTF_8).useLines { lines ->
            lines.forEach { line ->
                if (line.isEmpty() || line.length > MAX_LINE_CHARS || events.size >= MAX_EVENTS) {
                    throw IOException("Security event log contains an invalid or oversized record.")
                }
                val separator = line.indexOf('.')
                if (separator <= 0 || separator != line.lastIndexOf('.')) {
                    throw IOException("Security event log record encoding is invalid.")
                }
                val payload = decode(line.substring(0, separator))
                val suppliedMac = decode(line.substring(separator + 1))
                if (suppliedMac.size != MAC_BYTES ||
                    !java.security.MessageDigest.isEqual(macProvider.authenticate(payload), suppliedMac)) {
                    throw IOException("Security event log integrity verification failed.")
                }
                val event = decodeEvent(payload, previousMac)
                if (event.sequence != expectedSequence || event.timestampEpochMillis < 0L) {
                    throw IOException("Security event log sequence or timestamp is invalid.")
                }
                events += event
                previousMac = suppliedMac
                expectedSequence++
            }
        }
        return events
    }

    @Synchronized
    @Throws(IOException::class)
    fun append(type: SecurityEventType): List<SecurityEvent> {
        val existing = read()
        if (existing.size >= MAX_EVENTS) throw IOException("Security event log is full; no history was rotated.")
        val file = safeLogFile()
        val previousMac = if (existing.isEmpty()) ZERO_MAC else {
            decode(file.readLines(StandardCharsets.UTF_8).last().substringAfter('.'))
        }
        val timestamp = clock()
        if (timestamp < 0L) throw IOException("Clock returned an invalid timestamp.")
        val event = SecurityEvent(existing.size.toLong() + 1L, timestamp, type)
        val payload = encodeEvent(event, previousMac)
        val signature = macProvider.authenticate(payload)
        if (signature.size != MAC_BYTES) throw IOException("Keystore returned an invalid HMAC length.")
        val bytes = (encode(payload) + "." + encode(signature) + "\n").toByteArray(StandardCharsets.UTF_8)
        if (file.length() + bytes.size > MAX_FILE_BYTES) throw IOException("Security event log reached its storage limit.")
        FileOutputStream(file, true).use { output ->
            output.write(bytes)
            output.flush()
            output.fd.sync()
        }
        return existing + event
    }

    private fun safeLogFile(): File {
        val root = filesDir.canonicalFile
        if (!root.isDirectory) throw IOException("App-private files directory is unavailable.")
        val file = File(root, LOG_FILE)
        if (file.canonicalFile.parentFile != root || Files.isSymbolicLink(file.toPath())) {
            throw IOException("Security event log path is unsafe.")
        }
        return file
    }

    private fun encodeEvent(event: SecurityEvent, previousMac: ByteArray): ByteArray =
        ByteArrayOutputStream().use { bytes ->
            DataOutputStream(bytes).use { output ->
                output.writeInt(FORMAT_VERSION)
                output.writeLong(event.sequence)
                output.writeLong(event.timestampEpochMillis)
                output.writeUTF(event.type.name)
                output.writeInt(previousMac.size)
                output.write(previousMac)
            }
            bytes.toByteArray()
        }

    private fun decodeEvent(payload: ByteArray, expectedPreviousMac: ByteArray): SecurityEvent =
        try {
            DataInputStream(ByteArrayInputStream(payload)).use { input ->
                if (input.readInt() != FORMAT_VERSION) throw IOException("Unsupported security event log version.")
                val sequence = input.readLong()
                val timestamp = input.readLong()
                val type = try { SecurityEventType.valueOf(input.readUTF()) }
                    catch (e: Exception) { throw IOException("Unknown security event type.", e) }
                val previousLength = input.readInt()
                if (previousLength != MAC_BYTES) throw IOException("Invalid event-chain link.")
                val previous = ByteArray(previousLength)
                input.readFully(previous)
                if (!java.security.MessageDigest.isEqual(previous, expectedPreviousMac) || input.available() != 0) {
                    throw IOException("Security event log chain is invalid.")
                }
                SecurityEvent(sequence, timestamp, type)
            }
        } catch (e: IOException) {
            throw e
        } catch (e: Exception) {
            throw IOException("Security event log record is malformed.", e)
        }

    private fun encode(bytes: ByteArray): String =
        java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun decode(value: String): ByteArray = try {
        java.util.Base64.getUrlDecoder().decode(value)
    } catch (e: IllegalArgumentException) {
        throw IOException("Security event log contains invalid Base64.", e)
    }

    private companion object {
        const val LOG_FILE = "shieldguard-security-events-v1.log"
        const val FORMAT_VERSION = 1
        const val MAC_BYTES = 32
        const val MAX_EVENTS = 512
        const val MAX_FILE_BYTES = 256 * 1024L
        const val MAX_LINE_CHARS = 2048
        val ZERO_MAC = ByteArray(MAC_BYTES)
    }
}
