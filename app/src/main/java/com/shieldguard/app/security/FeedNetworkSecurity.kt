package com.shieldguard.app.security

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException
import okhttp3.Dns

/**
 * DNS policy for the signed-feed transport.
 *
 * Every answer is checked before OkHttp is allowed to connect. Returning this exact
 * checked address list to OkHttp binds route selection to the checked DNS result;
 * the HTTP client does not perform a second, independent hostname resolution.
 */
internal class PublicOnlyFeedDns(
    private val resolver: (String) -> List<InetAddress> = { InetAddress.getAllByName(it).toList() }
) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val addresses = try {
            resolver(hostname)
        } catch (failure: UnknownHostException) {
            throw failure
        } catch (failure: Exception) {
            throw UnknownHostException("Threat-feed hostname could not be resolved.").also {
                it.initCause(failure)
            }
        }
        if (addresses.isEmpty()) {
            throw UnknownHostException("Threat-feed hostname returned no addresses.")
        }
        if (addresses.any { !FeedAddressPolicy.isPublic(it) }) {
            throw UnknownHostException("Threat-feed hostname resolved to a non-public or special-purpose address.")
        }
        return addresses.toList()
    }
}

internal object FeedAddressPolicy {
    fun isPublic(address: InetAddress): Boolean {
        if (address.isAnyLocalAddress || address.isLoopbackAddress ||
            address.isLinkLocalAddress || address.isSiteLocalAddress ||
            address.isMulticastAddress
        ) return false

        val bytes = address.address
        if (address is Inet6Address && bytes.size == 16) {
            // Do not permit deprecated transition tunnels as feed-server routes.
            // They can encode another IPv4 endpoint and complicate destination policy.
            if (hasPrefix(bytes, byteArrayOf(0x20, 0x02))) return false // 6to4
            if (hasPrefix(bytes, byteArrayOf(0x20, 0x01, 0x00, 0x00))) return false // Teredo

            // Well-known NAT64 embeds an IPv4 destination in the final 32 bits.
            // Reject private/special IPv4 destinations even when DNS64 synthesizes IPv6.
            val nat64Prefix = byteArrayOf(
                0x00, 0x64, 0xff.toByte(), 0x9b.toByte(),
                0, 0, 0, 0, 0, 0, 0, 0
            )
            if (hasPrefix(bytes, nat64Prefix)) {
                val embedded = InetAddress.getByAddress(bytes.copyOfRange(12, 16))
                if (!isPublicIpv4(embedded)) return false
            }
        }

        val literal = when (address) {
            is Inet4Address -> address.hostAddress
            is Inet6Address -> "[${address.hostAddress.substringBefore('%')}]"
            else -> return false
        }
        // Reuse the same IANA-backed special-purpose classification used by URL review.
        return UrlSafetyAnalyzer.analyze("https://$literal").findings.none {
            it.title == "Local or private network destination"
        }
    }

    private fun isPublicIpv4(address: InetAddress): Boolean {
        if (address !is Inet4Address) return false
        return isPublic(address)
    }

    private fun hasPrefix(address: ByteArray, prefix: ByteArray): Boolean =
        address.size >= prefix.size && prefix.indices.all { address[it] == prefix[it] }
}
