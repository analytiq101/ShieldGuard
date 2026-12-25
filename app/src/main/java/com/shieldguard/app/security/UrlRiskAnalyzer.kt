package com.shieldguard.app.security

import java.net.IDN
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.util.Locale

enum class UrlRiskLevel { LOW, REVIEW, HIGH }

data class UrlRiskAssessment(
    val isValid: Boolean,
    val host: String?,
    val level: UrlRiskLevel?,
    val score: Int,
    val reasons: List<String>
)

/**
 * Offline URL heuristics only. This does not query reputation services,
 * resolve DNS, follow redirects, or prove that a destination is safe.
 */
object UrlRiskAnalyzer {
    private const val MAX_URL_LENGTH = 2048
    private val credentialWords = Regex(
        "(?:^|[/._-])(login|signin|verify|verification|password|wallet|banking|account|security|recover|confirm)(?:$|[/._-])",
        RegexOption.IGNORE_CASE
    )

    fun analyze(input: String, knownPhishingUrlHashes: Set<String> = emptySet()): UrlRiskAssessment {
        val value = input.trim()
        if (value.isEmpty()) return invalid("Enter a URL to check.")
        if (value.length > MAX_URL_LENGTH) return invalid("URL is longer than the 2,048-character limit.")
        if (value.any { it.isISOControl() || it.isWhitespace() }) {
            return invalid("URL contains spaces or control characters.")
        }
        val uri = try { URI(value) } catch (_: Exception) {
            return invalid("URL format is invalid.")
        }
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme != "http" && scheme != "https") return invalid("Only absolute HTTP or HTTPS URLs can be checked.")
        if (uri.rawAuthority.isNullOrBlank()) return invalid("URL must include a host name.")

        val authority = uri.rawAuthority
        val hostPort = splitHostAndPort(authority.substringAfterLast('@'))
            ?: return invalid("Host or port is malformed.")
        val rawHost = hostPort.first
        val port = hostPort.second
        if (rawHost.isBlank()) return invalid("URL host is missing.")

        val host = try {
            if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
                val literal = rawHost.substring(1, rawHost.length - 1)
                if (!literal.contains(':') || literal.contains('%')) return invalid("IPv6 host format is invalid.")
                val address = try { InetAddress.getByName(literal) } catch (_: Exception) {
                    return invalid("IPv6 host format is invalid.")
                }
                if (address !is Inet6Address) return invalid("IPv6 host format is invalid.")
                literal.lowercase(Locale.ROOT)
            } else if (rawHost.contains(':')) {
                return invalid("IPv6 host format is invalid.")
            } else {
                IDN.toASCII(rawHost, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
            }
        } catch (_: IllegalArgumentException) {
            return invalid("URL host contains invalid internationalized-domain characters.")
        }

        if (host.isBlank() || host.startsWith(".") || host.endsWith(".") ||
            host.split('.').any { it.isEmpty() }) return invalid("URL host is malformed.")
        if (port != null && port !in 1..65535) return invalid("URL port is outside the valid range.")

        val reasons = mutableListOf<String>()
        var score = 0
        if (uri.rawUserInfo != null) {
            score += 40
            reasons += "The URL embeds user information before the host, a common deception technique."
        }
        if (host.startsWith("xn--") || host.split('.').any { it.startsWith("xn--") }) {
            score += 25
            reasons += "The host contains an internationalized punycode label; verify the displayed domain carefully."
        }
        if (isIpAddress(host)) {
            score += 25
            reasons += "The destination uses an IP address instead of a conventional domain name."
        }
        if (port != null && port != 80 && port != 443) {
            score += 15
            reasons += "The URL uses a non-standard web port."
        }
        if (host.split('.').size > 4) {
            score += 10
            reasons += "The host has an unusually deep subdomain structure."
        }
        val pathAndQuery = listOfNotNull(uri.rawPath, uri.rawQuery).joinToString("/")
        if (credentialWords.containsMatchIn(pathAndQuery)) {
            score += 10
            reasons += "The path or query uses account-access or credential-related wording."
        }
        if (scheme == "http") reasons += "This URL uses HTTP, so the connection is not protected by HTTPS."

        // Match the publisher's canonical form: lowercase IDNA host/scheme, omit
        // default ports and fragments, and use '/' for an empty path.
        // User-info URLs and IP literals are intentionally excluded by the publisher.
        if (knownPhishingUrlHashes.isNotEmpty() && uri.rawUserInfo == null && !host.contains(':')) {
            val canonical = canonicalFeedUrl(uri, scheme, host, port)
            val threatHash = ThreatFeedUrlHasher.sha256(canonical)
            if (threatHash != null && threatHash in knownPhishingUrlHashes) {
                score = 100
                reasons += "This exact URL matches a verified phishing entry in the downloaded local threat feed."
            }
        }

        val level = when {
            score >= 40 -> UrlRiskLevel.HIGH
            score >= 20 -> UrlRiskLevel.REVIEW
            else -> UrlRiskLevel.LOW
        }
        return UrlRiskAssessment(true, host, level, score.coerceAtMost(100), reasons)
    }

    private fun canonicalFeedUrl(uri: URI, scheme: String, host: String, port: Int?): String {
        val canonicalPort = when {
            scheme == "http" && port == 80 -> null
            scheme == "https" && port == 443 -> null
            else -> port
        }
        val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
        val query = uri.rawQuery?.let { "?$it" } ?: ""
        return "$scheme://$host${canonicalPort?.let { ":$it" } ?: ""}$path$query"
    }

    private fun splitHostAndPort(authority: String): Pair<String, Int?>? {
        if (authority.startsWith("[")) {
            val close = authority.indexOf(']')
            if (close <= 1) return null
            val host = authority.substring(0, close + 1)
            val suffix = authority.substring(close + 1)
            if (suffix.isEmpty()) return host to null
            if (!suffix.startsWith(":")) return null
            val port = suffix.drop(1).toIntOrNull() ?: return null
            return host to port
        }
        val colon = authority.lastIndexOf(':')
        if (colon < 0) return authority to null
        if (authority.indexOf(':') != colon) return null
        val portText = authority.substring(colon + 1)
        if (portText.isEmpty() || portText.any { it !in '0'..'9' }) return null
        val port = portText.toIntOrNull() ?: return null
        return authority.substring(0, colon) to port
    }

    private fun isIpAddress(host: String): Boolean {
        if (host.contains(':')) return true
        val parts = host.split('.')
        val dottedQuad = parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' } &&
                (part.toIntOrNull()?.let { it in 0..255 } == true)
        }
        if (dottedQuad) return true
        return parts.size in 1..4 && parts.all { part ->
            part.matches(Regex("(?i)(?:[0-9]+|0x[0-9a-f]+)"))
        }
    }

    private fun invalid(message: String) =
        UrlRiskAssessment(false, null, null, 0, listOf(message))
}
