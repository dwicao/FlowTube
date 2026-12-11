package io.github.aedev.flow.network

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.json.JSONObject
import java.io.IOException
import java.net.InetAddress
import java.net.UnknownHostException
import java.security.SecureRandom
import java.util.Base64

/**
 * DNS-over-Oblivious-HTTP (RFC 9230 target over an RFC 9458 relay): the query is HPKE-sealed to the
 * target resolver's advertised key and POSTed through a relay that learns only the client IP, while
 * the target learns only the query. Requests use HPKE base mode (X25519 + HKDF-SHA256 +
 * AES-128-GCM, the suite public configs advertise); responses are opened against the per-query
 * ephemeral pair the request was sealed with.
 *
 * Interop note: no public target answered a config fetch when this was written (Cloudflare's
 * endpoint returned 404), so the exchange could not be validated against a live server. Every
 * failure throws and [AppDns] falls back to system DNS, so a dead or non-conformant target degrades
 * to today's behavior instead of breaking resolution.
 */
internal class OdohResolver(
    private val target: String,
    private val proxy: String,
) {
    private val cache = DnsAnswerCache()
    private val mediaType = "application/oblivioushttp".toMediaType()

    @Volatile
    private var config: OdohConfig? = null

    @Volatile
    private var configFetchedAtMs = 0L

    fun lookup(host: String): List<InetAddress> {
        cache.get(host)?.let { return it }
        val cfg = currentConfig()
        val ipv4 = query(host, ipv6 = false, cfg)
        val ipv6 = query(host, ipv6 = true, cfg)
        val addresses = ipv4.addresses + ipv6.addresses
        if (addresses.isEmpty()) throw UnknownHostException(host)
        val ttl = minOf(ipv4.minTtlSeconds.takeIf { it > 0L } ?: LONG_TTL, ipv6.minTtlSeconds.takeIf { it > 0L } ?: LONG_TTL)
        cache.put(host, addresses, ttl)
        return addresses
    }

    private fun query(
        host: String,
        ipv6: Boolean,
        cfg: OdohConfig,
    ): DnsWire.Answers {
        val ephemeralSecret = ByteArray(KEY_SIZE).also { RANDOM.nextBytes(it) }
        val ephemeralPair = keyPair(ephemeralSecret)
        val hpke = hpke()
        val requestContext = hpke.setupBaseS(publicKey(cfg.publicKey), requestInfo(cfg.keyId), ephemeralPair)
        val encrypted = requestContext.encapsulation + requestContext.seal(ByteArray(0), DnsWire.buildQuery(host, ipv6))
        val odohRequest = lengthPrefixed(cfg.keyId) + lengthPrefixed(encrypted)
        val body = byteArrayOf(0) + lengthPrefixed(odohRequest)
        val request =
            Request
                .Builder()
                .url("$proxy/dns-query")
                .header("Accept", "application/oblivioushttp")
                .post(body.toRequestBody(mediaType))
                .build()
        val responseBytes =
            encryptedDnsBootstrapClient.newCall(request).execute().use { response ->
                if (!response.isSuccessful) throw IOException("ODoH ${response.code} for $host")
                response.body?.bytes() ?: throw IOException("ODoH empty body for $host")
            }
        val payload = obliviousPayload(responseBytes)
        val enc = payload.copyOfRange(0, KEY_SIZE)
        val cipherText = payload.copyOfRange(KEY_SIZE, payload.size)
        val plain =
            hpke
                .setupBaseR(enc, ephemeralPair, RESPONSE_INFO)
                .open(ByteArray(0), cipherText)
        val dnsMessage = lengthPrefixedBytes(plain)
        return DnsWire.parseAnswers(dnsMessage) ?: EMPTY
    }

    private fun currentConfig(): OdohConfig {
        val now = System.currentTimeMillis()
        config?.takeIf { now - configFetchedAtMs < CONFIG_TTL_MS }?.let { return it }
        val fetched = fetchConfig()
        config = fetched
        configFetchedAtMs = now
        return fetched
    }

    private fun fetchConfig(): OdohConfig {
        val request =
            Request
                .Builder()
                .url("$target/.well-known/odoh")
                .header("Accept", "application/json")
                .build()
        encryptedDnsBootstrapClient.newCall(request).execute().use { response ->
            if (!response.isSuccessful) throw IOException("ODoH config ${response.code}")
            val body =
                response.body?.string() ?: throw IOException("ODoH config empty body")
            val contents =
                JSONObject(body)
                    .getJSONArray("configs")
                    .getJSONObject(0)
                    .getString("content")
            return parseConfigContents(Base64.getDecoder().decode(contents))
        }
    }

    internal data class OdohConfig(
        val keyId: ByteArray,
        val publicKey: ByteArray,
    )

    companion object {
        const val KEY_SIZE = 32
        const val CONFIG_TTL_MS = 3_600_000L
        const val LONG_TTL = 300L
        val EMPTY = DnsWire.Answers(emptyList(), 0L)
        val RESPONSE_INFO = "odoh-response".toByteArray(Charsets.US_ASCII)
        val RANDOM = SecureRandom()

        fun hpke() = HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128)

        fun requestInfo(keyId: ByteArray): ByteArray = "odoh".toByteArray(Charsets.US_ASCII) + keyId

        fun publicKey(bytes: ByteArray): X25519PublicKeyParameters {
            require(bytes.size == KEY_SIZE)
            return X25519PublicKeyParameters(bytes, 0)
        }

        fun keyPair(secret: ByteArray): AsymmetricCipherKeyPair {
            require(secret.size == KEY_SIZE)
            val private = X25519PrivateKeyParameters(secret, 0)
            return AsymmetricCipherKeyPair(private.generatePublicKey(), private)
        }

        fun lengthPrefixed(bytes: ByteArray): ByteArray =
            byteArrayOf((bytes.size shr 8).toByte(), bytes.size.toByte()) + bytes

        fun lengthPrefixedBytes(bytes: ByteArray): ByteArray {
            require(bytes.size >= 2)
            val length = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
            require(bytes.size >= 2 + length)
            return bytes.copyOfRange(2, 2 + length)
        }

        /** The encapsulated message of an Oblivious HTTP response: key-id byte, then a length-prefixed payload. */
        fun obliviousPayload(body: ByteArray): ByteArray {
            require(body.size >= 3)
            val length = ((body[1].toInt() and 0xFF) shl 8) or (body[2].toInt() and 0xFF)
            require(body.size >= 3 + length)
            return body.copyOfRange(3, 3 + length)
        }

        /** The first advertised X25519/HKDF-SHA256/AES-128-GCM config in an ObliviousDoHConfigContents blob. */
        internal fun parseConfigContents(bytes: ByteArray): OdohConfig {
            var pos = 0
            fun u16(): Int {
                val value = ((bytes[pos].toInt() and 0xFF) shl 8) or (bytes[pos + 1].toInt() and 0xFF)
                pos += 2
                return value
            }
            u16() // version
            while (pos + 6 <= bytes.size) {
                val kemId = u16()
                val kdfId = u16()
                val aeadId = u16()
                val keyIdLength = u16()
                val keyId = bytes.copyOfRange(pos, pos + keyIdLength)
                pos += keyIdLength
                val publicKeyLength = u16()
                val publicKey = bytes.copyOfRange(pos, pos + publicKeyLength)
                pos += publicKeyLength
                if (kemId == KEM_X25519 && kdfId == KDF_HKDF_SHA256 && aeadId == AEAD_AES_128_GCM) {
                    return OdohConfig(keyId, publicKey)
                }
            }
            throw IOException("ODoH config advertises no supported suite")
        }

        const val KEM_X25519 = 0x0020
        const val KDF_HKDF_SHA256 = 0x0001
        const val AEAD_AES_128_GCM = 0x0001
    }
}
