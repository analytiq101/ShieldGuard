package com.shieldguard.app.security

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.net.URL
import java.net.Proxy
import java.security.PublicKey
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response

/**
 * Downloads and verifies one signed threat feed over HTTPS.
 *
 * The endpoint and key are release-controlled. DNS answers are checked before route
 * selection, proxies and redirects are disabled, TLS hostname verification remains
 * enabled by OkHttp, and downloaded bytes are bounded before parsing.
 */
class ThreatFeedUpdateClient internal constructor(
    private val cache: ThreatFeedCache,
    private val connectionFactory: FeedConnectionFactory = OkHttpFeedConnectionFactory()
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
        val numericOrAmbiguousHost = host != null &&
            (host.all { it in '0'..'9' || it == '.' } || host.startsWith("0x"))
        require(uri.scheme.equals("https", ignoreCase = true) &&
            host != null &&
            !numericOrAmbiguousHost &&
            uri.rawUserInfo == null &&
            uri.rawFragment == null &&
            uri.port in listOf(-1, 443) &&
            !host.contains(':') &&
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

private class OkHttpFeedConnectionFactory : FeedConnectionFactory {
    private val client = OkHttpClient.Builder()
        .dns(PublicOnlyFeedDns())
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .connectTimeout(CONNECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .readTimeout(READ_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .callTimeout(CALL_TIMEOUT_SECONDS, TimeUnit.SECONDS)
        .build()

    override fun open(url: URL): FeedConnection {
        val request = Request.Builder()
            .url(url.toString())
            .get()
            .header("Accept", "application/vnd.shieldguard.threat-feed.v1")
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache")
            .build()
        val call = client.newCall(request)
        return object : FeedConnection {
            private var fetchedResponse: Response? = null

            private fun response(): Response =
                fetchedResponse ?: call.execute().also { fetchedResponse = it }

            override val responseCode: Int get() = response().code
            override val contentLength: Long get() = response().body.contentLength()
            override val contentEncoding: String? get() = response().header("Content-Encoding")
            override val signatureHeader: String? get() = response().header(SIGNATURE_HEADER)
            override val inputStream: java.io.InputStream get() = response().body.byteStream()

            override fun disconnect() {
                val response = fetchedResponse
                if (response != null) response.close() else call.cancel()
            }
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_SECONDS = 10L
        const val READ_TIMEOUT_SECONDS = 15L
        const val CALL_TIMEOUT_SECONDS = 30L
        const val SIGNATURE_HEADER = "X-ShieldGuard-Signature"
    }
}
