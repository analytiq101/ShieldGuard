package com.shieldguard.app.security

/**
 * Extracts one explicit HTTP(S) link from Android's text-share payload.
 * Ambiguous multi-link shares and oversized content are rejected; no link is opened.
 */
object SharedUrlExtractor {
    const val MAX_SHARED_TEXT_LENGTH = 8192
    private const val MAX_URL_LENGTH = 4096
    private val linkPattern = Regex("(?i)(?<![A-Za-z0-9+.-])(?:https?://|www\\.)[^\\s<>\\\"']+")

    fun extract(sharedText: String?): String? {
        val text = sharedText ?: return null
        if (text.isBlank() || text.length > MAX_SHARED_TEXT_LENGTH ||
            text.any { it.code < 0x20 && it != '\n' && it != '\r' && it != '\t' || it.code == 0x7f }
        ) return null

        val candidates = linkPattern.findAll(text).map { trimTrailingPunctuation(it.value) }.filter { it.isNotBlank() }.toList()
        if (candidates.size != 1) return null
        return candidates.single().takeIf { it.length <= MAX_URL_LENGTH }
    }

    private fun trimTrailingPunctuation(value: String): String {
        var result = value.trim()
        while (result.isNotEmpty()) {
            val last = result.last()
            val shouldTrim = last in ".,!?;"
            val unmatchedClosing = when (last) {
                ')' -> result.count { it == ')' } > result.count { it == '(' }
                ']' -> result.count { it == ']' } > result.count { it == '[' }
                '}' -> result.count { it == '}' } > result.count { it == '{' }
                else -> false
            }
            if (!shouldTrim && !unmatchedClosing) break
            result = result.dropLast(1)
        }
        return result
    }
}
