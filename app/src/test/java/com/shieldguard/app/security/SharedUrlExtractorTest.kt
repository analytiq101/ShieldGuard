package com.shieldguard.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SharedUrlExtractorTest {
    @Test fun extractsOneHttpsLinkFromSharedMessage() {
        assertEquals(
            "https://example.com/login?next=%2Fhome",
            SharedUrlExtractor.extract("Please check this link: https://example.com/login?next=%2Fhome.")
        )
    }

    @Test fun extractsWwwLinkAndLeavesSchemeNormalizationToAnalyzer() {
        assertEquals("www.example.com/path", SharedUrlExtractor.extract("www.example.com/path"))
    }

    @Test fun rejectsMultipleLinksAsAmbiguous() {
        assertNull(SharedUrlExtractor.extract("https://first.example and https://second.example"))
    }

    @Test fun rejectsTextWithoutExplicitWebLink() {
        assertNull(SharedUrlExtractor.extract("Please check example.com"))
        assertNull(SharedUrlExtractor.extract("javascript:alert(1)"))
        assertNull(SharedUrlExtractor.extract("nothttps://evil.example"))
    }

    @Test fun preservesMalformedTrailingPortForUrlAnalyzerToReject() {
        assertEquals("https://example.com:", SharedUrlExtractor.extract("https://example.com:"))
    }

    @Test fun rejectsOversizedSharedTextAndOversizedLink() {
        assertNull(SharedUrlExtractor.extract("x".repeat(SharedUrlExtractor.MAX_SHARED_TEXT_LENGTH + 1)))
        assertNull(SharedUrlExtractor.extract("https://" + "a".repeat(SharedUrlExtractor.MAX_URL_LENGTH)))
    }

    @Test fun trimsOnlyUnmatchedClosingPunctuation() {
        assertEquals("https://example.com/a(b)", SharedUrlExtractor.extract("https://example.com/a(b)."))
    }

    @Test fun rejectsControlCharactersOtherThanTextSeparators() {
        assertNull(SharedUrlExtractor.extract("https://example.com/\u0001"))
    }
}
