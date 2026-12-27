package com.shieldguard.app.security

import java.net.IDN
import java.net.InetAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Locale

enum class UrlRisk { NO_LOCAL_WARNING, REVIEW, HIGH_RISK, INVALID }

data class UrlFinding(val title: String, val detail: String)

data class UrlAssessment(
    val submittedUrl: String,
    val normalizedUrl: String?,
    val host: String?,
    val risk: UrlRisk,
    val findings: List<UrlFinding>,
    val explanation: String
)

/**
 * Conservative, fully on-device URL triage.
 *
 * This is a heuristic layer, not a reputation service or malware verdict. A URL with
 * no findings is NOT guaranteed safe; known-bad domain matching will be supplied by
 * the separately verified threat-feed module.
 */
object UrlSafetyAnalyzer {
    private val schemePattern = Regex("^[A-Za-z][A-Za-z0-9+.-]*:")
    private val ipv4Pattern = Regex("^(\\d{1,3}\\.){3}\\d{1,3}$")

    fun analyze(input: String, verifiedThreatFeed: VerifiedThreatFeed? = null): UrlAssessment {
        val submitted = input.trim()
        if (submitted.isEmpty() || submitted.length > 4096 ||
            submitted.any { it.code < 0x20 || it.code == 0x7f }
        ) return invalid(submitted, "Enter a URL without control characters (maximum 4096 characters).")

        val hasExplicitWebScheme = Regex("^(?i:https?)://").containsMatchIn(submitted)
        val explicitScheme = schemePattern.find(submitted)?.value?.dropLast(1)?.lowercase(Locale.ROOT)
        if (!hasExplicitWebScheme && explicitScheme in setOf("javascript", "file", "content", "intent", "data")) {
            return invalid(submitted, "Only HTTP and HTTPS web addresses can be checked.")
        }
        // A colon in a hostname followed by a port (example.com:8443) is not a URI scheme.
        val candidate = if (hasExplicitWebScheme) submitted else "https://$submitted"
        val uri = try {
            URI(candidate)
        } catch (_: Exception) {
            return invalid(submitted, "The address could not be parsed.")
        }

        val scheme = uri.scheme?.lowercase(Locale.ROOT)
            ?: return invalid(submitted, "The address has no valid scheme.")
        if (scheme !in setOf("http", "https")) {
            return invalid(submitted, "Only HTTP and HTTPS web addresses can be checked.")
        }

        val authority = uri.rawAuthority
            ?: return invalid(submitted, "The address must include a hostname.")
        if (authority.contains('%')) {
            return invalid(submitted, "Encoded characters in the hostname are not accepted.")
        }
        val hostPort = authority.substringAfterLast('@')
        val rawPort: String?
        val rawHost = when {
            hostPort.startsWith("[") -> {
                val close = hostPort.indexOf(']')
                if (close <= 1) return invalid(submitted, "The IPv6 hostname is malformed.")
                val suffix = hostPort.substring(close + 1)
                if (suffix.isNotEmpty() && !suffix.startsWith(":")) {
                    return invalid(submitted, "The hostname or port is malformed.")
                }
                rawPort = suffix.takeIf { it.isNotEmpty() }?.drop(1)
                hostPort.substring(1, close)
            }
            hostPort.count { it == ':' } == 1 -> {
                val split = hostPort.lastIndexOf(':')
                rawPort = hostPort.substring(split + 1)
                hostPort.substring(0, split)
            }
            hostPort.contains(':') -> return invalid(submitted, "IPv6 addresses must use brackets and the hostname or port must be valid.")
            else -> {
                rawPort = null
                hostPort
            }
        }.removeSuffix(".")
        if (rawPort != null && (rawPort.isEmpty() || !rawPort.all { it in '0'..'9' } ||
                rawPort.toIntOrNull()?.let { it in 1..65535 } != true)
        ) {
            return invalid(submitted, "The port must be a number between 1 and 65535.")
        }
        if (rawHost.isBlank() || rawHost.length > 253) {
            return invalid(submitted, "The hostname is missing or too long.")
        }
        if (isAmbiguousNumericHost(rawHost)) {
            return invalid(submitted, "This numeric hostname uses an ambiguous IP-address representation and is not accepted.")
        }

        val isIpv6Literal = rawHost.contains(':')
        val asciiHost = if (isIpv6Literal) {
            rawHost.lowercase(Locale.ROOT)
        } else try {
            IDN.toASCII(rawHost, IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
        } catch (_: Exception) {
            return invalid(submitted, "The hostname contains invalid internationalized characters.")
        }
        if (asciiHost.isBlank() || asciiHost.split('.').any { it.isBlank() || it.length > 63 }) {
            return invalid(submitted, "The hostname format is invalid.")
        }

        val findings = mutableListOf<UrlFinding>()
        val normalized = buildString {
            append(scheme).append("://").append(
                if (rawHost.contains(':')) "[$asciiHost]" else asciiHost
            )
            rawPort?.toIntOrNull()?.let { append(':').append(it) }
            append(uri.rawPath.orEmpty().ifEmpty { "/" })
            uri.rawQuery?.let { append('?').append(it) }
            uri.rawFragment?.let { append('#').append(it) }
        }

        if (authority.contains('@')) {
            findings += UrlFinding(
                "Embedded login information",
                "The address contains user-info before the hostname, a pattern sometimes used to disguise the real destination."
            )
        }
        if (scheme == "http") {
            findings += UrlFinding(
                "Unencrypted HTTP",
                "This address does not use HTTPS; information sent to the site may be exposed or modified in transit."
            )
        }
        if (rawHost.any { it.code > 127 } || asciiHost.split('.').any { it.startsWith("xn--") }) {
            findings += UrlFinding(
                "Internationalized hostname",
                "The hostname contains Unicode or punycode. Verify every character and the actual domain before opening it."
            )
        }
        if (ipv4Pattern.matches(asciiHost) && asciiHost.split('.').any { octet -> octet.toIntOrNull()?.let { it !in 0..255 } ?: true }) {
            return invalid(submitted, "The IPv4 address contains an octet outside the valid range.")
        }
        if (isIpAddress(asciiHost)) {
            findings += UrlFinding(
                "IP-address destination",
                "The address uses a numeric host instead of a conventional domain. Confirm that this is an expected destination."
            )
        }
        if (!isIpv6Literal && !ipv4Pattern.matches(asciiHost) && !asciiHost.contains('.')) {
            findings += UrlFinding(
                "Single-label hostname",
                "This hostname has no public domain suffix and may be resolved through a local network search domain or internal DNS."
            )
        }
        if (isLocalOrPrivateHost(asciiHost)) {
            findings += UrlFinding(
                "Local or private network destination",
                "The hostname appears to target this device, a local network, or a private address rather than a public website."
            )
        }
        if (uri.port !in listOf(-1, 80, 443)) {
            findings += UrlFinding(
                "Unusual web port",
                "The address specifies a non-standard HTTP/HTTPS port."
            )
        }
        if (asciiHost.split('.').size >= 5) {
            findings += UrlFinding(
                "Deeply nested hostname",
                "The hostname has many subdomain levels. Check which registered domain actually owns the site."
            )
        }
        if (hasMixedScriptLabel(asciiHost)) {
            findings += UrlFinding(
                "Mixed-script hostname label",
                "At least one hostname label combines different writing systems. This can be used in look-alike domains; it is a warning for careful review, not proof that the site is malicious."
            )
        }
        if (hasExternalRedirectParameter(uri.rawQuery, asciiHost)) {
            findings += UrlFinding(
                "External redirect parameter",
                "A redirect-style query parameter contains a different HTTP(S) destination. Verify the final destination before continuing; this pattern can also be used legitimately."
            )
        }
        if (rawHost.length != asciiHost.length && findings.none { it.title == "Internationalized hostname" }) {
            findings += UrlFinding(
                "Hostname normalization",
                "The hostname changes during IDN normalization. Review the displayed normalized address carefully."
            )
        }

        if (verifiedThreatFeed?.matchesHost(asciiHost) == true) {
            findings += UrlFinding(
                "Known malicious domain",
                "This hostname matches a domain in the currently verified threat feed. Do not visit or enter credentials."
            )
        }
        val risk = when {
            findings.any { it.title == "Known malicious domain" || it.title == "Embedded login information" || it.title == "Local or private network destination" || it.title == "Single-label hostname" } -> UrlRisk.HIGH_RISK
            findings.isNotEmpty() -> UrlRisk.REVIEW
            else -> UrlRisk.NO_LOCAL_WARNING
        }
        val explanation = when (risk) {
            UrlRisk.HIGH_RISK -> "High-risk URL pattern detected. Do not open unless you fully understand the destination."
            UrlRisk.REVIEW -> "Review the warnings before opening this address."
            UrlRisk.NO_LOCAL_WARNING -> "No local warning pattern was detected. This does not prove the site is safe or check its reputation."
            UrlRisk.INVALID -> "This address could not be checked."
        }
        return UrlAssessment(submitted, normalized, asciiHost, risk, findings, explanation)
    }

    private fun invalid(input: String, reason: String) = UrlAssessment(
        submittedUrl = input,
        normalizedUrl = null,
        host = null,
        risk = UrlRisk.INVALID,
        findings = listOf(UrlFinding("Invalid address", reason)),
        explanation = reason
    )

    /**
     * Heuristic IDN check: detect labels that combine distinct Unicode writing
     * systems. COMMON and INHERITED characters (digits, hyphens, combining marks)
     * do not create a mixed-script result. This is not full Unicode confusable
     * detection and deliberately does not classify single-script IDNs as mixed.
     */
    private fun hasMixedScriptLabel(asciiHost: String): Boolean {
        return asciiHost.split('.').any { asciiLabel ->
            val unicodeLabel = try {
                IDN.toUnicode(asciiLabel)
            } catch (_: Exception) {
                asciiLabel
            }
            val scripts = mutableSetOf<Character.UnicodeScript>()
            var index = 0
            while (index < unicodeLabel.length) {
                val codePoint = unicodeLabel.codePointAt(index)
                val script = Character.UnicodeScript.of(codePoint)
                if (script != Character.UnicodeScript.COMMON &&
                    script != Character.UnicodeScript.INHERITED &&
                    script != Character.UnicodeScript.UNKNOWN
                ) scripts += script
                if (scripts.size > 1) return@any true
                index += Character.charCount(codePoint)
            }
            false
        }
    }

    private fun hasExternalRedirectParameter(rawQuery: String?, currentHost: String): Boolean {
        if (rawQuery.isNullOrBlank()) return false
        val redirectKeys = setOf(
            "url", "u", "target", "dest", "destination", "redirect", "redirect_url",
            "redirect_uri", "return", "return_to", "continue", "next", "out"
        )
        return rawQuery.split('&').any { pair ->
            val separator = pair.indexOf('=')
            if (separator <= 0 || separator == pair.lastIndex) return@any false
            val key = try {
                URLDecoder.decode(pair.substring(0, separator), StandardCharsets.UTF_8.name())
                    .lowercase(Locale.ROOT)
            } catch (_: Exception) {
                return@any false
            }
            if (key !in redirectKeys) return@any false
            val value = try {
                URLDecoder.decode(pair.substring(separator + 1), StandardCharsets.UTF_8.name())
            } catch (_: Exception) {
                return@any false
            }.trim()
            if (value.length > 2048 || value.isEmpty()) return@any false
            val candidate = when {
                value.startsWith("//") -> "https:$value"
                else -> value
            }
            val destination = try {
                URI(candidate)
            } catch (_: Exception) {
                return@any false
            }
            val scheme = destination.scheme?.lowercase(Locale.ROOT)
            if (scheme !in setOf("http", "https")) return@any false
            val destinationHost = destination.host ?: return@any false
            val normalizedDestination = try {
                IDN.toASCII(destinationHost, IDN.USE_STD3_ASCII_RULES)
                    .removeSuffix(".")
                    .lowercase(Locale.ROOT)
            } catch (_: Exception) {
                return@any false
            }
            normalizedDestination.isNotBlank() && normalizedDestination != currentHost
        }
    }

    private fun isIpAddress(host: String): Boolean =
        ipv4Pattern.matches(host) || host.contains(':')

    /**
     * Reject legacy numeric host forms (single-integer, shortened, octal-like,
     * hexadecimal, and zero-padded dotted IPv4). Different URL stacks can
     * interpret these differently, so they must not receive a normal domain verdict.
     */
    private fun isAmbiguousNumericHost(host: String): Boolean {
        val lower = host.lowercase(Locale.ROOT)
        if (Regex("^0x[0-9a-f]+$").matches(lower)) return true
        if (!Regex("^[0-9.]+$").matches(host)) return false
        if (!ipv4Pattern.matches(host)) return true
        val octets = host.split('.')
        return octets.any { part ->
            val value = part.toIntOrNull()
            value == null || value !in 0..255 || (part.length > 1 && part.startsWith('0'))
        }
    }

    private fun isLocalOrPrivateHost(host: String): Boolean {
        if (host == "localhost" || host.endsWith(".localhost") ||
            host.endsWith(".local") || host.endsWith(".internal")
        ) return true

        if (host.contains(':')) {
            // Only parse a syntactically identified IPv6 literal here; never resolve a
            // hostname or perform network access during URL inspection.
            val address = try {
                InetAddress.getByName(host)
            } catch (_: Exception) {
                return false
            }
            val bytes = address.address
            val first = bytes.firstOrNull()?.toInt()?.and(0xff) ?: return false
            // Treat non-public special-purpose ranges as sensitive destinations.
            // IPv4-mapped IPv6 literals are classified by their embedded IPv4 address.
            if (bytes.size == 4) return isNonPublicIpv4(bytes.map { it.toInt() and 0xff })
            // The well-known NAT64 prefix can encode an IPv4 destination. Do not
            // let a private/loopback IPv4 target bypass the literal IPv4 checks.
            val privateNat64Target = isIpv6InPrefix(bytes, "64:ff9b::/96") &&
                isNonPublicIpv4(bytes.copyOfRange(12, 16).map { it.toInt() and 0xff })
            return address.isAnyLocalAddress || address.isLoopbackAddress ||
                address.isLinkLocalAddress || address.isSiteLocalAddress ||
                (first and 0xfe) == 0xfc || // IPv6 unique-local fc00::/7
                first == 0xff || // IPv6 multicast
                privateNat64Target || isNonGlobalSpecialIpv6(bytes)
        }

        if (!ipv4Pattern.matches(host)) return false
        val octets = host.split('.').mapNotNull { it.toIntOrNull() }
        if (octets.size != 4 || octets.any { it !in 0..255 }) return false
        return isNonPublicIpv4(octets)
    }

    /**
     * Classify IPv6 special-purpose allocations whose IANA registry entry is not
     * globally reachable. More-specific globally reachable allocations inside
     * 2001::/23 are explicitly exempted. This is a URL triage signal, not a
     * claim that every address outside these prefixes is routable.
     */
    private fun isNonGlobalSpecialIpv6(address: ByteArray): Boolean {
        if (address.size != 16) return false

        val nonGlobalPrefixes = listOf(
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "2002::/16", // 6to4 transition addresses are not ordinary public destinations
            "64:ff9b:1::/48",
            "100::/64",
            "100:0:0:1::/64",
            "2001:2::/48",
            "2001:10::/28", // deprecated ORCHID allocation
            "2001:db8::/32",
            "3fff::/20",
            "5f00::/16"
        )
        if (nonGlobalPrefixes.any { isIpv6InPrefix(address, it) }) return true

        if (isIpv6InPrefix(address, "2001::/23")) {
            // These more-specific IANA allocations are explicitly globally reachable.
            val globallyReachableExceptions = listOf(
                "2001:1::1/128",
                "2001:1::2/128",
                "2001:1::3/128",
                "2001:3::/32",
                "2001:4:112::/48",
                "2001:20::/28",
                "2001:30::/28"
            )
            return globallyReachableExceptions.none { isIpv6InPrefix(address, it) }
        }
        return false
    }

    /** Numeric-only CIDR matcher; prefixes always contain ':' and never trigger DNS. */
    private fun isIpv6InPrefix(address: ByteArray, cidr: String): Boolean {
        val separator = cidr.lastIndexOf('/')
        val prefixAddress = InetAddress.getByName(cidr.substring(0, separator)).address
        val prefixLength = cidr.substring(separator + 1).toInt()
        if (address.size != 16 || prefixAddress.size != 16) return false
        val wholeBytes = prefixLength / 8
        val remainingBits = prefixLength % 8
        for (index in 0 until wholeBytes) {
            if (address[index] != prefixAddress[index]) return false
        }
        if (remainingBits == 0) return true
        val mask = (0xff shl (8 - remainingBits)) and 0xff
        return (address[wholeBytes].toInt() and 0xff and mask) ==
            (prefixAddress[wholeBytes].toInt() and 0xff and mask)
    }

    private fun isNonPublicIpv4(octets: List<Int>): Boolean {
        if (octets.size != 4 || octets.any { it !in 0..255 }) return true
        val (a, b, c) = octets
        return a == 0 || a == 10 || a == 127 || a >= 224 ||
            (a == 100 && b in 64..127) || // shared address space 100.64.0.0/10
            (a == 169 && b == 254) ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 0 && c == 0 && octets[3] !in 9..10) || // 192.0.0.0/24; .9 and .10 are globally reachable anycasts
            (a == 192 && b == 0 && c == 2) || // documentation TEST-NET-1
            (a == 192 && b == 88 && c == 99) ||
            (a == 192 && b == 168) ||
            (a == 198 && b in 18..19) || // benchmarking 198.18.0.0/15
            (a == 198 && b == 51 && c == 100) ||
            (a == 203 && b == 0 && c == 113)
    }
}
