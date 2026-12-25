package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlRiskAnalyzerTest {
    @Test fun ordinaryHttpsDomainHasNoHeuristicFlags() {
        val result = UrlRiskAnalyzer.analyze("https://example.com/help")
        assertTrue(result.isValid)
        assertEquals(UrlRiskLevel.LOW, result.level)
        assertEquals(0, result.score)
    }

    @Test fun credentialsEmbeddedInAuthorityAreHighRisk() {
        val result = UrlRiskAnalyzer.analyze("https://trusted.example@attacker.example/login")
        assertEquals(UrlRiskLevel.HIGH, result.level)
        assertTrue(result.reasons.any { it.contains("user information") })
    }

    @Test fun ipLiteralRequiresReview() {
        val result = UrlRiskAnalyzer.analyze("https://192.0.2.10/path")
        assertEquals(UrlRiskLevel.REVIEW, result.level)
        assertTrue(result.reasons.any { it.contains("IP address") })
    }

    @Test fun punycodeDomainRequiresReview() {
        val result = UrlRiskAnalyzer.analyze("https://xn--pple-43d.example/")
        assertEquals(UrlRiskLevel.REVIEW, result.level)
    }

    @Test fun legacyNumericIpRepresentationsRequireReview() {
        val singleInteger = UrlRiskAnalyzer.analyze("https://2130706433/")
        val shortened = UrlRiskAnalyzer.analyze("https://127.1/")
        val hexadecimal = UrlRiskAnalyzer.analyze("https://0x7f000001/")
        assertTrue(singleInteger.reasons.any { it.contains("IP address") })
        assertTrue(shortened.reasons.any { it.contains("IP address") })
        assertTrue(hexadecimal.reasons.any { it.contains("IP address") })
    }

    @Test fun validIpv6LiteralIsRecognizedAsAnIpAddress() {
        val result = UrlRiskAnalyzer.analyze("https://[2001:db8::1]/")
        assertTrue(result.isValid)
        assertEquals(UrlRiskLevel.REVIEW, result.level)
        assertTrue(result.reasons.any { it.contains("IP address") })
    }

    @Test fun malformedIpv6LiteralsAreRejected() {
        assertFalse(UrlRiskAnalyzer.analyze("https://[not-an-ip]/").isValid)
        assertFalse(UrlRiskAnalyzer.analyze("https://[2001:::1]/").isValid)
        assertFalse(UrlRiskAnalyzer.analyze("https://[fe80::1%25eth0]/").isValid)
    }

    @Test fun exactDownloadedPhishingUrlIsHighRisk() {
        val hash = ThreatFeedUrlHasher.sha256("https://example.com/login")!!
        val result = UrlRiskAnalyzer.analyze("https://example.com/login", setOf(hash))
        assertEquals(UrlRiskLevel.HIGH, result.level)
        assertEquals(100, result.score)
        assertTrue(result.reasons.any { it.contains("verified phishing entry") })
    }

    @Test fun unrelatedPathDoesNotMatchDownloadedPhishingUrl() {
        val hash = ThreatFeedUrlHasher.sha256("https://example.com/login")!!
        val result = UrlRiskAnalyzer.analyze("https://example.com/home", setOf(hash))
        assertFalse(result.reasons.any { it.contains("verified phishing entry") })
    }

    @Test fun nonHttpSchemesAreRejected() {
        val result = UrlRiskAnalyzer.analyze("javascript:alert(1)")
        assertFalse(result.isValid)
        assertEquals(null, result.level)
    }

    @Test fun malformedHostIsRejected() {
        assertFalse(UrlRiskAnalyzer.analyze("https://bad host/path").isValid)
        assertFalse(UrlRiskAnalyzer.analyze("https:///missing-host").isValid)
    }

    @Test fun httpIsExplainedWithoutCallingItMalware() {
        val result = UrlRiskAnalyzer.analyze("http://example.com/")
        assertTrue(result.isValid)
        assertEquals(UrlRiskLevel.LOW, result.level)
        assertTrue(result.reasons.any { it.contains("not protected by HTTPS") })
    }

    @Test fun invalidPortIsRejected() {
        assertFalse(UrlRiskAnalyzer.analyze("https://example.com:70000").isValid)
    }
}
