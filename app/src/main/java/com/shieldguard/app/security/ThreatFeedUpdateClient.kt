package com.shieldguard.app.security

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.URL
import java.security.PublicKey
import javax.net.ssl.HttpsURLConnection

/**
 * Downloads and verifies one signed threat feed over HTTPS.
 *
 * This class deliberately has no default endpoint or signing key. The caller must
 * supply release-controlled configuration and the durable highest accepted version.
 * Redirects are never followed, and the downloaded bytes are bounded before parsing.
 */
class ThreatFeedUpdateClient internal constructor(
    private val cache: ThreatFeedCache,
    private val connectionFactory: FeedConnectionFactory = HttpsFeedConnectionFactory()
) {
    fun update(
        feedUrl: String,
        pinnedPublicKey: PublicKey,
        minimumAcceptedVersion: Long,
        nowEpochSeconds: Long
    ): VerifiedThreatFeed {
        val url = validateFeedUrl(feedUrl)
        val connection = connectionFactory.open(url)
        try {
            val status = connection.responseCode
            if (status != 200) {
                throw IOException("Threat feed server returned HTTP $status; only HTTP 200 is accepted.")
            }
            val encoding = connection.contentEncoding?.trim()?.lowercase()
            if (!encoding.isNullOrEmpty() && encoding != "identity") {
                throw IOException("Compressed threat-feed responses are not accepted.")
            }
            val declaredLength = connection.contentLength
            if (declaredLength > ThreatFeedVerifier.MAX_FEED_BYTES) {
                throw IOException("Threat feed exceeds the 1 MiB download limit.")
            }
            val detachedSignature = connection.signatureHeader?.trim()
                ?: throw IOException("Threat feed is missing its detached signature header.")
            if (detachedSignature.isEmpty() || detachedSignature.length > MAX_SIGNATURE_CHARS ||
                !BASE64_SIGNATURE.matches(detachedSignature)
            ) {
                throw IOException("Threat feed signature header is malformed.")
            }

            val payload = readBounded(connection.inputStream, ThreatFeedVerifier.MAX_FEED_BYTES)
            if (declaredLength >= 0 && payload.size.toLong() != declaredLength) {
                throw IOException("Threat feed response length did not match its Content-Length.")
            }
            // Cache.save verifies the exact payload/signature before atomically replacing
            // the previous cache. A failed update therefore leaves the prior cache intact.
            return cache.save(
                payload,
                detachedSignature,
                pinnedPublicKey,
                minimumAcceptedVersion,
                nowEpochSeconds
            )
        } finally {
            connection.disconnect()
        }
    }

    private fun validateFeedUrl(value: String): URL {
        require(value.length in 1..2048) { "Threat feed URL length is invalid." }
        val uri = try {
            URI(value)
        } catch (_: Exception) {
            throw IllegalArgumentException("Threat feed URL is malformed.")
        }
        val host = uri.host?.lowercase()
        require(uri.scheme.equals("https", ignoreCase = true) &&
            host != null &&
            uri.rawUserInfo == null &&
            uri.rawFragment == null &&
            uri.port in listOf(-1, 443) &&
            !host.contains(':') &&
            !IPV4_LITERAL.matches(host) &&
            host.contains('.') &&
            !host.endsWith(".localhost") &&
            !host.endsWith(".local") &&
            !host.endsWith(".internal")
        ) { "Threat feed URL must be a public-domain HTTPS URL on port 443 without user-info or a fragment." }
        return uri.toURL()
    }

    private fun readBounded(input: java.io.InputStream, maximumBytes: Int): ByteArray {
        input.use { source ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val count = source.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                total += count
                if (total > maximumBytes) {
                    throw IOException("Threat feed exceeds the 1 MiB download limit.")
                }
                output.write(buffer, 0, count)
            }
            if (total == 0) throw IOException("Threat feed response is empty.")
            return output.toByteArray()
        }
    }

    private companion object {
        const val MAX_SIGNATURE_CHARS = 256
        val BASE64_SIGNATURE = Regex("^[A-Za-z0-9+/]+={0,2}$")
        val IPV4_LITERAL = Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$")
    }
}

internal interface FeedConnection {
    val responseCode: Int
    val contentLength: Long
    val contentEncoding: String?
    val signatureHeader: String?
    val inputStream: java.io.InputStream
    fun disconnect()
}

internal fun interface FeedConnectionFactory {
    fun open(url: URL): FeedConnection
}

private class HttpsFeedConnectionFactory : FeedConnectionFactory {
    override fun open(url: URL): FeedConnection {
        val connection = url.openConnection() as? HttpsURLConnection
            ?: throw IOException("Threat feed connection did not use HTTPS.")
        connection.instanceFollowRedirects = false
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.requestMethod = "GET"
        connection.setRequestProperty("Accept", "application/vnd.shieldguard.threat-feed.v1")
        connection.setRequestProperty("Accept-Encoding", "identity")
        connection.setRequestProperty("Cache-Control", "no-cache")
        return object : FeedConnection {
            override val responseCode: Int get() = connection.responseCode
            override val contentLength: Long get() = connection.contentLengthLong
            override val contentEncoding: String? get() = connection.getHeaderField("Content-Encoding")
            override val signatureHeader: String? get() = connection.getHeaderField(SIGNATURE_HEADER)
            override val inputStream: java.io.InputStream get() = connection.inputStream
            override fun disconnect() = connection.disconnect()
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 10_000
        const val READ_TIMEOUT_MS = 15_000
        const val SIGNATURE_HEADER = "X-ShieldGuard-Signature"
    }
}
