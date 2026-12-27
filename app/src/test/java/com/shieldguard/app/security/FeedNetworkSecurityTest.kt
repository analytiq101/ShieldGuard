package com.shieldguard.app.security

import java.net.InetAddress
import java.net.UnknownHostException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class FeedNetworkSecurityTest {
    private fun address(value: String): InetAddress = InetAddress.getByName(value)

    @Test fun acceptsPublicIpv4AndIpv6Answers() {
        val answers = listOf(address("1.1.1.1"), address("2606:4700:4700::1111"))
        val dns = PublicOnlyFeedDns { answers }
        assertEquals(answers, dns.lookup("feeds.example.org"))
    }

    @Test fun rejectsMixedPublicAndPrivateDnsAnswersAsAWhole() {
        val dns = PublicOnlyFeedDns {
            listOf(address("1.1.1.1"), address("192.168.1.10"))
        }
        assertThrows(UnknownHostException::class.java) {
            dns.lookup("feeds.example.org")
        }
    }

    @Test fun rejectsLoopbackLinkLocalAndSpecialPurposeAnswers() {
        val unsafe = listOf(
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1"
        )
        unsafe.forEach { value ->
            assertTrue("$value must not be considered public", !FeedAddressPolicy.isPublic(address(value)))
        }
    }

    @Test fun rejectsIpv6TransitionAndPrivateNat64Destinations() {
        assertTrue(!FeedAddressPolicy.isPublic(address("2002:7f00:1::1")))
        assertTrue(!FeedAddressPolicy.isPublic(address("2001:0:4136:e378:8000:63bf:3fff:fdd2")))
        assertTrue(!FeedAddressPolicy.isPublic(address("64:ff9b::7f00:1")))
    }

    @Test fun emptyDnsAnswerIsRejected() {
        assertThrows(UnknownHostException::class.java) {
            PublicOnlyFeedDns { emptyList() }.lookup("feeds.example.org")
        }
    }
}
