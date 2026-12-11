package io.github.aedev.flow.network

import io.github.aedev.flow.R

/** How hostname resolution happens for the app's own HTTP traffic. */
enum class DnsMode(
    val storageValue: String,
) {
    SYSTEM("system"),
    DOH("doh"),
    ODOH("odoh"),
    ;

    companion object {
        fun fromStorageValue(value: String?): DnsMode =
            when (value?.lowercase()) {
                DOH.storageValue -> DOH
                ODOH.storageValue -> ODOH
                else -> SYSTEM
            }
    }
}

/**
 * The saved DNS choice. [dohEndpoint] is only consulted in [DnsMode.DOH]; the ODoH target and
 * relay keep their defaults (no public ODoH target answered a config fetch when this shipped:
 * Cloudflare's endpoint returned 404, so ODoH is configurable-ready but falls back to system
 * DNS whenever its target is unreachable).
 */
data class DnsConfig(
    val mode: DnsMode = DnsMode.SYSTEM,
    val dohEndpoint: String = DOH_PRESETS.first().url,
    val odohTarget: String = DEFAULT_ODOH_TARGET,
    val odohProxy: String = DEFAULT_ODOH_PROXY,
) {
    fun normalized(): DnsConfig =
        copy(
            dohEndpoint = dohEndpoint.trim().ifBlank { DOH_PRESETS.first().url },
            odohTarget = odohTarget.trim().trimEnd('/').ifBlank { DEFAULT_ODOH_TARGET },
            odohProxy = odohProxy.trim().trimEnd('/').ifBlank { DEFAULT_ODOH_PROXY },
        )

    fun signature(): String =
        listOf(
            mode.storageValue,
            dohEndpoint,
            odohTarget,
            odohProxy,
        ).joinToString(separator = "|")

    companion object {
        val DOH_PRESETS: List<DohPreset> =
            listOf(
                DohPreset("https://cloudflare-dns.com/dns-query", R.string.dns_endpoint_cloudflare),
                DohPreset("https://dns.google/dns-query", R.string.dns_endpoint_google),
                DohPreset("https://dns.quad9.net/dns-query", R.string.dns_endpoint_quad9),
            )

        const val DEFAULT_ODOH_TARGET = "https://odoh.cloudflare-dns.com"
        const val DEFAULT_ODOH_PROXY = "https://odoh.cloudflare-dns.com"
    }
}

data class DohPreset(
    val url: String,
    val label: Int,
)
