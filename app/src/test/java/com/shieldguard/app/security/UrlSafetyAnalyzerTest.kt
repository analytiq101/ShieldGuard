package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlSafetyAnalyzerTest {
    @Test fun httpsDomainHasNoHeuristicWarningButIsNotDeclaredSafe() {
        val result = UrlSafetyAnalyzer.analyze("https://example.com/path")
        assertEquals(UrlRisk.NO_LOCAL_WARNING, result.risk)
        assertEquals("example.com", result.host)
        assertTrue(result.explanation.contains("does not prove"))
    }

    @Test fun verifiedThreatFeedMatchRaisesHighRisk() {
        val feed = VerifiedThreatFeed(
            version = 2,
            generatedAtEpochSeconds = 100,
            expiresAtEpochSeconds = 200,
            blockedDomains = setOf("danger.example"),
            payloadSha256 = "test"
        )
        val result = UrlSafetyAnalyzer.analyze("https://login.danger.example/", feed)
        assertEquals(UrlRisk.HIGH_RISK, result.risk)
        assertTrue(result.findings.any { it.title == "Known malicious domain" })
    }

    @Test fun missingSchemeDefaultsToHttpsForInspection() {
        val result = UrlSafetyAnalyzer.analyze("example.com")
        assertEquals("https://example.com/", result.normalizedUrl)
    }

    @Test fun hostnameWithPortIsNotMistakenForAScheme() {
        val result = UrlSafetyAnalyzer.analyze("example.com:8443/path")
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertEquals("example.com", result.host)
        assertTrue(result.findings.any { it.title == "Unusual web port" })
    }

    @Test fun externalRedirectParameterIsFlaggedForReview() {
        val result = UrlSafetyAnalyzer.analyze(
            "https://portal.example/login?continue=https%3A%2F%2Fevil.example%2Faccount"
        )
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertTrue(result.findings.any { it.title == "External redirect parameter" })
    }

    @Test fun sameHostRedirectAndOrdinaryQueryAreNotFlagged() {
        val sameHost = UrlSafetyAnalyzer.analyze(
            "https://portal.example/login?next=https%3A%2F%2Fportal.example%2Fhome"
        )
        val ordinary = UrlSafetyAnalyzer.analyze("https://portal.example/search?q=next")
        assertFalse(sameHost.findings.any { it.title == "External redirect parameter" })
        assertFalse(ordinary.findings.any { it.title == "External redirect parameter" })
    }

    @Test fun schemeRelativeExternalRedirectIsFlagged() {
        val result = UrlSafetyAnalyzer.analyze("https://portal.example/out?url=%2F%2Fevil.example%2F")
        assertTrue(result.findings.any { it.title == "External redirect parameter" })
    }

    @Test fun plainHttpRequiresReview() {
        val result = UrlSafetyAnalyzer.analyze("http://example.com")
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertTrue(result.findings.any { it.title == "Unencrypted HTTP" })
    }

    @Test fun singleLabelHostnamesAreTreatedAsPotentialInternalDestinations() {
        val result = UrlSafetyAnalyzer.analyze("http://printer/")
        assertEquals(UrlRisk.HIGH_RISK, result.risk)
        assertTrue(result.findings.any { it.title == "Single-label hostname" })
    }

    @Test fun multipleTrailingDotsAreRejectedInsteadOfSilentlyNormalized() {
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("https://example.com../").risk)
        assertEquals("https://example.com/", UrlSafetyAnalyzer.analyze("https://example.com./").normalizedUrl)
    }

    @Test fun userInfoDisguiseIsHighRisk() {
        val result = UrlSafetyAnalyzer.analyze("https://trusted.example@evil.example/login")
        assertEquals(UrlRisk.HIGH_RISK, result.risk)
        assertEquals("evil.example", result.host)
        assertTrue(result.findings.any { it.title == "Embedded login information" })
    }

    @Test fun privateNetworkAddressesAreFlagged() {
        val result = UrlSafetyAnalyzer.analyze("http://192.168.1.1/admin")
        assertEquals(UrlRisk.HIGH_RISK, result.risk)
        assertTrue(result.findings.any { it.title == "Local or private network destination" })
    }

    @Test fun invalidIpv4OctetsAreRejected() {
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("http://999.1.1.1").risk)
    }

    @Test fun ipv6LoopbackIsFlaggedAsAnIpDestination() {
        val result = UrlSafetyAnalyzer.analyze("http://[::1]/")
        assertTrue(result.risk == UrlRisk.HIGH_RISK || result.risk == UrlRisk.REVIEW)
        assertTrue(result.findings.any { it.title == "IP-address destination" })
    }

    @Test fun ipv6LoopbackAndUniqueLocalAddressesAreHighRisk() {
        val loopback = UrlSafetyAnalyzer.analyze("http://[::1]/")
        val uniqueLocal = UrlSafetyAnalyzer.analyze("http://[fd12:3456::1]/")
        assertEquals(UrlRisk.HIGH_RISK, loopback.risk)
        assertEquals(UrlRisk.HIGH_RISK, uniqueLocal.risk)
        assertTrue(uniqueLocal.findings.any { it.title == "Local or private network destination" })
    }

    @Test fun ipv6LinkLocalAddressIsHighRisk() {
        val result = UrlSafetyAnalyzer.analyze("http://[fe80::1]/")
        assertEquals(UrlRisk.HIGH_RISK, result.risk)
        assertTrue(result.findings.any { it.title == "Local or private network destination" })
    }

    @Test fun internationalizedHostnamesAreFlaggedForHumanReview() {
        val result = UrlSafetyAnalyzer.analyze("https://пример.рф")
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertTrue(result.findings.any { it.title == "Internationalized hostname" })
        assertTrue(result.host?.contains("xn--") == true)
    }

    @Test fun mixedLatinAndCyrillicLabelGetsSpecificLookalikeWarning() {
        val result = UrlSafetyAnalyzer.analyze("https://раypal.example/")
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertTrue(result.findings.any { it.title == "Internationalized hostname" })
        assertTrue(result.findings.any { it.title == "Mixed-script hostname label" })
        assertTrue(result.findings.any { it.detail.contains("not proof") })
    }

    @Test fun singleScriptInternationalizedLabelIsNotCalledMixedScript() {
        val result = UrlSafetyAnalyzer.analyze("https://пример.рф/")
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertTrue(result.findings.any { it.title == "Internationalized hostname" })
        assertFalse(result.findings.any { it.title == "Mixed-script hostname label" })
    }

    @Test fun ordinaryAsciiHostnameIsNotCalledMixedScript() {
        val result = UrlSafetyAnalyzer.analyze("https://paypal.example/")
        assertEquals(UrlRisk.NO_LOCAL_WARNING, result.risk)
        assertFalse(result.findings.any { it.title == "Mixed-script hostname label" })
    }

    @Test fun nonWebSchemesAreRejected() {
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("javascript:alert(1)").risk)
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("file:///etc/passwd").risk)
    }

    @Test fun malformedAndOversizedInputAreRejected() {
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("").risk)
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("x".repeat(4097)).risk)
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("https://").risk)
    }

    @Test fun unusualPortAndDeepSubdomainsAreReported() {
        val result = UrlSafetyAnalyzer.analyze("https://a.b.c.d.example.com:8443/")
        assertTrue(result.findings.any { it.title == "Unusual web port" })
        assertTrue(result.findings.any { it.title == "Deeply nested hostname" })
    }
    @Test fun malformedPortsAreRejectedInsteadOfDropped() {
        listOf(
            "https://example.com:",
            "https://example.com:abc/",
            "https://example.com:99999/",
            "https://example.com:0/"
        ).forEach { value ->
            assertEquals(value, UrlRisk.INVALID, UrlSafetyAnalyzer.analyze(value).risk)
        }
    }

    @Test fun bracketedIpv6PortIsValidatedAndNormalized() {
        val valid = UrlSafetyAnalyzer.analyze("https://[2001:4860:4860::8888]:8443/")
        assertEquals(UrlRisk.REVIEW, valid.risk)
        assertEquals("https://[2001:4860:4860::8888]:8443/", valid.normalizedUrl)
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("https://[2001:4860::1]:bad/").risk)
        assertEquals(UrlRisk.INVALID, UrlSafetyAnalyzer.analyze("https://2001:4860::1/").risk)
    }

    @Test fun legacyNumericIpRepresentationsAreRejected() {
        listOf(
            "http://2130706433/",
            "http://127.1/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://192.168.001.1/"
        ).forEach { value ->
            assertEquals(value, UrlRisk.INVALID, UrlSafetyAnalyzer.analyze(value).risk)
        }
    }

    @Test fun ordinaryNumericLeadingDomainLabelRemainsValid() {
        val result = UrlSafetyAnalyzer.analyze("https://123.example.com/")
        assertEquals(UrlRisk.NO_LOCAL_WARNING, result.risk)
    }

    @Test fun reservedAndSpecialPurposeIpv4RangesAreHighRisk() {
        listOf(
            "0.1.2.3", "100.64.0.1", "192.0.2.1", "198.18.0.1",
            "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1"
        ).forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("http://$host/")
            assertEquals(host, UrlRisk.HIGH_RISK, result.risk)
            assertTrue(result.findings.any { it.title == "Local or private network destination" })
        }
    }

    @Test fun ipv4SpecialPurposeClassificationDoesNotOverreach192Dot0Ranges() {
        listOf("192.0.0.1", "192.0.0.8", "192.0.0.170", "192.0.2.1").forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("http://$host/")
            assertEquals(host, UrlRisk.HIGH_RISK, result.risk)
            assertTrue(result.findings.any { it.title == "Local or private network destination" })
        }

        listOf("192.0.0.9", "192.0.0.10", "192.0.1.1").forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("https://$host/")
            assertEquals(host, UrlRisk.REVIEW, result.risk)
            assertFalse(result.findings.any { it.title == "Local or private network destination" })
        }
    }

    @Test fun ipv6MulticastAndDocumentationRangesAreHighRisk() {
        listOf("ff02::1", "2001:db8::1").forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("http://[$host]/")
            assertEquals(host, UrlRisk.HIGH_RISK, result.risk)
            assertTrue(result.findings.any { it.title == "Local or private network destination" })
        }
    }

    @Test fun nonGloballyReachableIpv6SpecialPurposeRangesAreHighRisk() {
        listOf(
            "64:ff9b:1::1",
            "100::1",
            "100:0:0:1::1",
            "2001:2::1",
            "2001:10::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1"
        ).forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("https://[$host]/")
            assertEquals(host, UrlRisk.HIGH_RISK, result.risk)
            assertTrue(result.findings.any { it.title == "Local or private network destination" })
        }
    }

    @Test fun globallyReachableIpv6ExceptionsAreNotMisclassifiedAsPrivate() {
        listOf(
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:30::1"
        ).forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("https://[$host]/")
            assertEquals(host, UrlRisk.REVIEW, result.risk)
            assertFalse(result.findings.any { it.title == "Local or private network destination" })
        }
    }

    @Test fun globallyReachableIpv4SpecialPurposeRangesRemainUnflaggedAsPrivate() {
        listOf("192.31.196.1", "192.52.193.1", "192.175.48.1").forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("https://$host/")
            assertEquals(host, UrlRisk.REVIEW, result.risk)
            assertFalse(result.findings.any { it.title == "Local or private network destination" })
        }
    }

    @Test fun globalUnicastIpv6IsNotMisclassifiedAsPrivate() {
        val result = UrlSafetyAnalyzer.analyze("https://[2606:4700:4700::1111]/")
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertFalse(result.findings.any { it.title == "Local or private network destination" })
    }

    @Test fun ipv6TransitionAndNat64PrivateTargetsAreHighRisk() {
        listOf(
            "2002:c0a8:0101::1", // 6to4 transition address
            "64:ff9b::c0a8:0101", // NAT64 embedding 192.168.1.1
            "64:ff9b::7f00:1" // NAT64 embedding 127.0.0.1
        ).forEach { host ->
            val result = UrlSafetyAnalyzer.analyze("https://[$host]/")
            assertEquals(host, UrlRisk.HIGH_RISK, result.risk)
            assertTrue(result.findings.any { it.title == "Local or private network destination" })
        }
    }

    @Test fun nat64PublicIpv4TargetIsNotMisclassifiedAsPrivate() {
        val result = UrlSafetyAnalyzer.analyze("https://[64:ff9b::808:808]/")
        assertEquals(UrlRisk.REVIEW, result.risk)
        assertFalse(result.findings.any { it.title == "Local or private network destination" })
    }

}
