package com.shieldguard.app.security

import java.nio.charset.StandardCharsets
import java.time.Instant

data class ThreatFeedPayload(val generatedAt: String, val urlHashes: Set<String>)
data class ThreatFeedSnapshot(val version: Long, val generatedAt: String, val urlHashes: Set<String>)
data class ThreatFeedUpdateResult(val snapshot: ThreatFeedSnapshot, val changed: Boolean)

object ThreatFeedPayloadParser {
    const val MAX_UNCOMPRESSED_BYTES = 12 * 1024 * 1024
    const val MAX_URL_HASHES = 50_000
    private val payloadPattern = Regex(
        """\{"schemaVersion":1,"source":"PhishTank","generatedAt":"([^"]{1,40})","urlHashes":\[(.*)]\}""",
        setOf(RegexOption.DOT_MATCHES_ALL)
    )
    private val hashPattern = Regex(""""([0-9a-f]{64})"""")

    fun parse(bytes: ByteArray): ThreatFeedPayload {
        require(bytes.isNotEmpty() && bytes.size <= MAX_UNCOMPRESSED_BYTES) {
            "Threat-feed payload is empty or exceeds the uncompressed size limit."
        }
        val text = String(bytes, StandardCharsets.UTF_8)
        require(!text.startsWith("\uFEFF")) { "Threat-feed payload must not contain a UTF-8 BOM." }
        val match = payloadPattern.matchEntire(text)
            ?: throw IllegalArgumentException("Threat-feed payload schema is invalid.")
        val generatedAt = match.groupValues[1]
        try { Instant.parse(generatedAt) } catch (_: Exception) {
            throw IllegalArgumentException("Threat-feed timestamp is invalid.")
        }
        val encodedHashes = match.groupValues[2]
        val hashes = LinkedHashSet<String>()
        if (encodedHashes.isNotEmpty()) {
            val matches = hashPattern.findAll(encodedHashes).toList()
            require(matches.size <= MAX_URL_HASHES) { "Threat feed contains too many URL indicators." }
            require(matches.joinToString(",") { it.value } == encodedHashes) {
                "Threat-feed URL hash list is malformed."
            }
            matches.forEach { result ->
                require(hashes.add(result.groupValues[1])) { "Threat-feed URL hash list contains duplicates." }
            }
        }
        return ThreatFeedPayload(generatedAt, hashes)
    }
}

object ThreatFeedEnvelopeCodec {
    const val MAX_ENVELOPE_BYTES = 15 * 1024 * 1024
    private val envelopePattern = Regex(
        """\{"schemaVersion":1,"version":([1-9][0-9]{0,18}),"payload":"([A-Za-z0-9+/=]+)","payloadSha256":"([0-9a-f]{64})","signature":"([A-Za-z0-9+/=]+)"\}\s*"""
    )

    fun decode(bytes: ByteArray): SignedThreatFeedEnvelope {
        require(bytes.isNotEmpty() && bytes.size <= MAX_ENVELOPE_BYTES) {
            "Threat-feed envelope is empty or exceeds the download size limit."
        }
        val match = envelopePattern.matchEntire(String(bytes, StandardCharsets.UTF_8))
            ?: throw IllegalArgumentException("Threat-feed envelope format is invalid.")
        val version = match.groupValues[1].toLongOrNull()
            ?: throw IllegalArgumentException("Threat-feed version is invalid.")
        val payload = try { java.util.Base64.getDecoder().decode(match.groupValues[2]) } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Threat-feed payload encoding is invalid.")
        }
        val signature = try { java.util.Base64.getDecoder().decode(match.groupValues[4]) } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Threat-feed signature encoding is invalid.")
        }
        return SignedThreatFeedEnvelope(1, version, payload, match.groupValues[3], signature)
    }

    fun encode(envelope: SignedThreatFeedEnvelope): ByteArray {
        require(envelope.schemaVersion == 1 && envelope.version > 0L)
        val payload = java.util.Base64.getEncoder().encodeToString(envelope.payload)
        val signature = java.util.Base64.getEncoder().encodeToString(envelope.signature)
        val json = """{"schemaVersion":1,"version":${envelope.version},"payload":"$payload","payloadSha256":"${envelope.payloadSha256}","signature":"$signature"}"""
        return (json + "\n").toByteArray(StandardCharsets.UTF_8)
    }
}

object ThreatFeedUrlHasher {
    fun sha256(input: String): String? {
        val value = input.trim()
        if (value.isEmpty() || value.length > 2048 ||
            value.any { it.isISOControl() || it.isWhitespace() }) return null
        val uri = try { java.net.URI(value) } catch (_: Exception) { return null }
        val scheme = uri.scheme?.lowercase(java.util.Locale.ROOT)
        if (scheme != "http" && scheme != "https") return null
        if (uri.rawUserInfo != null) return null
        val authority = uri.rawAuthority ?: return null
        val hostPort = splitHostPort(authority) ?: return null
        val rawHost = hostPort.first
        if (rawHost.startsWith("[") || rawHost.contains(':')) return null
        val host = try {
            java.net.IDN.toASCII(rawHost, java.net.IDN.USE_STD3_ASCII_RULES)
                .lowercase(java.util.Locale.ROOT)
                .removeSuffix(".")
        } catch (_: IllegalArgumentException) { return null }
        if (host.isBlank() || host.split('.').any { it.isEmpty() }) return null
        val port = hostPort.second
        if (port != null && port !in 1..65535) return null
        val effectivePort = when {
            scheme == "http" && port == 80 -> null
            scheme == "https" && port == 443 -> null
            else -> port
        }
        val normalizedAuthority = host + (effectivePort?.let { ":$it" } ?: "")
        val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
        val query = uri.rawQuery?.let { "?$it" } ?: ""
        val canonical = "$scheme://$normalizedAuthority$path$query"
        return java.security.MessageDigest.getInstance("SHA-256")
            .digest(canonical.toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { byte -> "%02x".format(byte) }
    }

    private fun splitHostPort(authority: String): Pair<String, Int?>? {
        val colon = authority.lastIndexOf(':')
        if (colon < 0) return authority to null
        if (authority.indexOf(':') != colon) return null
        val portText = authority.substring(colon + 1)
        if (portText.isEmpty() || portText.any { it !in '0'..'9' }) return null
        val port = portText.toIntOrNull() ?: return null
        return authority.substring(0, colon) to port
    }
}
