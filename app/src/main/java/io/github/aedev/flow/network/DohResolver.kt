package io.github.aedev.flow.network

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/** Shared TTL answer cache for the encrypted-DNS resolvers. */
internal class DnsAnswerCache {
    private data class Entry(
        val addresses: List<InetAddress>,
        val expiresAtMs: Long,
    )

    private val entries = ConcurrentHashMap<String, Entry>()

    fun get(host: String): List<InetAddress>? =
        entries[host]?.takeIf { System.currentTimeMillis() < it.expiresAtMs }?.addresses

    fun put(
        host: String,
        addresses: List<InetAddress>,
        ttlSeconds: Long,
    ) {
        if (addresses.isEmpty() || ttlSeconds <= 0L) return
        val capped = minOf(ttlSeconds, MAX_TTL_SECONDS)
        entries[host] = Entry(addresses, System.currentTimeMillis() + capped * 1000L)
    }

    private companion object {
        const val MAX_TTL_SECONDS = 300L
    }
}

/** The one client allowed to talk to a DoH/ODoH endpoint: it resolves through the system DNS. */
internal val encryptedDnsBootstrapClient: OkHttpClient by lazy {
    OkHttpClient
        .Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .writeTimeout(5, TimeUnit.SECONDS)
        .callTimeout(10, TimeUnit.SECONDS)
        .build()
}

/** DNS-over-HTTPS (RFC 8484, wire format) against one endpoint. Throws on any failure. */
internal class DohResolver(
    private val endpoint: String,
) {
    private val cache = DnsAnswerCache()
    private val mediaType = "application/dns-message".toMediaType()

    fun lookup(host: String): List<InetAddress> {
        cache.get(host)?.let { return it }
        val ipv4 = query(host, ipv6 = false)
        val ipv6 = query(host, ipv6 = true)
        val addresses = ipv4.addresses + ipv6.addresses
        if (addresses.isEmpty()) throw UnknownHostException(host)
        val ttl = minOf(ipv4.minTtlSeconds.takeIf { it > 0L } ?: LONG_TTL, ipv6.minTtlSeconds.takeIf { it > 0L } ?: LONG_TTL)
        cache.put(host, addresses, ttl)
        return addresses
    }

    private fun query(
        host: String,
        ipv6: Boolean,
    ): DnsWire.Answers {
        val wire = DnsWire.buildQuery(host, ipv6)
        val request =
            Request
                .Builder()
                .url(endpoint)
                .header("Accept", "application/dns-message")
                .post(wire.toRequestBody(mediaType))
                .build()
        encryptedDnsBootstrapClient.newCall(request).execute().use { response ->
            if (!response.isSuccessful) throw IOException("DoH ${response.code} for $host")
            val body = response.body?.bytes() ?: throw IOException("DoH empty body for $host")
            return DnsWire.parseAnswers(body) ?: EMPTY
        }
    }

    private companion object {
        const val LONG_TTL = 300L
        val EMPTY = DnsWire.Answers(emptyList(), 0L)
    }
}
