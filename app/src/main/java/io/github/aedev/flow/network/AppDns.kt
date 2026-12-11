package io.github.aedev.flow.network

import okhttp3.Dns
import java.net.InetAddress

/**
 * The one [Dns] every app client shares. It delegates per lookup to the resolver in force, so a
 * settings change applies to new connections without rebuilding any client (the analogue of
 * [AppProxySelector] reading the proxy per route). Local and literal hosts always resolve through
 * the system, and any encrypted-DNS failure falls open to the system resolver: DoH/ODoH trouble
 * must never become a playback outage.
 */
object AppDns : Dns {
    private fun interface HostResolver {
        fun lookup(host: String): List<InetAddress>
    }

    private data class State(
        val config: DnsConfig,
        val resolver: HostResolver?,
    )

    private val lock = Any()

    @Volatile
    private var state = State(DnsConfig(), null)

    fun update(newConfig: DnsConfig) {
        val normalized = newConfig.normalized()
        var changed = false
        synchronized(lock) {
            if (state.config.signature() != normalized.signature()) {
                state = State(normalized, resolverFor(normalized))
                changed = true
            }
        }
        // Pooled connections are keyed by DNS identity; drop them so the first request after the
        // switch resolves (and connects) through the new route instead of a kept-alive socket.
        if (changed) SharedConnectionPool.pool.evictAll()
    }

    fun currentConfig(): DnsConfig = state.config

    override fun lookup(hostname: String): List<InetAddress> {
        if (isLocalHost(hostname)) return Dns.SYSTEM.lookup(hostname)
        val resolver = state.resolver ?: return Dns.SYSTEM.lookup(hostname)
        return try {
            resolver.lookup(hostname).takeIf { it.isNotEmpty() } ?: Dns.SYSTEM.lookup(hostname)
        } catch (e: Exception) {
            Dns.SYSTEM.lookup(hostname)
        }
    }

    private fun resolverFor(config: DnsConfig): HostResolver? =
        when (config.mode) {
            DnsMode.SYSTEM -> {
                null
            }

            DnsMode.DOH -> {
                val resolver = DohResolver(config.dohEndpoint)
                HostResolver { host -> resolver.lookup(host) }
            }

            DnsMode.ODOH -> {
                val resolver = OdohResolver(config.odohTarget, config.odohProxy)
                HostResolver { host -> resolver.lookup(host) }
            }
        }
}
