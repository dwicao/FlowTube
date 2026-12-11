package io.github.aedev.flow.network

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import kotlin.random.Random

/** Minimal RFC 1035 wire helpers shared by the DoH and ODoH resolvers. */
internal object DnsWire {
    private const val TYPE_A = 1
    private const val TYPE_AAAA = 28
    private const val CLASS_IN = 1
    private const val FLAG_RD = 0x0100
    private const val HEADER_SIZE = 12

    data class Answers(
        val addresses: List<InetAddress>,
        val minTtlSeconds: Long,
    )

    fun buildQuery(
        host: String,
        ipv6: Boolean,
    ): ByteArray {
        val labels = host.removeSuffix(".").split('.').filter { it.isNotEmpty() }
        require(labels.isNotEmpty()) { "empty hostname" }
        val questionSize = labels.sumOf { it.length + 1 } + 1 + 4
        val query = ByteArray(HEADER_SIZE + questionSize)
        var pos = 0

        fun u16(value: Int) {
            query[pos++] = (value shr 8).toByte()
            query[pos++] = value.toByte()
        }
        u16(Random.nextInt(65536))
        u16(FLAG_RD)
        u16(1)
        u16(0)
        u16(0)
        u16(0)
        for (label in labels) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            query[pos++] = bytes.size.toByte()
            bytes.copyInto(query, pos)
            pos += bytes.size
        }
        query[pos++] = 0
        u16(if (ipv6) TYPE_AAAA else TYPE_A)
        u16(CLASS_IN)
        return query
    }

    /**
     * The A/AAAA answers of a response message with the smallest TTL among them, or null when the
     * message is malformed or carries none. CNAME/NS/additional records are skipped; collected
     * addresses keep wire order regardless of the record name they arrived under.
     */
    fun parseAnswers(bytes: ByteArray): Answers? =
        try {
            if (bytes.size < HEADER_SIZE) {
                null
            } else {
                fun u16At(offset: Int): Int = ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)

                val questions = u16At(4)
                val answers = u16At(6)
                val authority = u16At(8)
                val additional = u16At(10)
                var pos = HEADER_SIZE

                fun u16(): Int {
                    val value = u16At(pos)
                    pos += 2
                    return value
                }

                fun u32(): Long {
                    var value = 0L
                    repeat(4) {
                        value = (value shl 8) or (bytes[pos].toLong() and 0xFF)
                        pos++
                    }
                    return value
                }

                fun skipName() {
                    while (true) {
                        val length = bytes[pos].toInt() and 0xFF
                        pos++
                        when {
                            length == 0 -> {
                                return
                            }

                            length and 0xC0 == 0xC0 -> {
                                pos++
                                return
                            }

                            else -> {
                                pos += length
                            }
                        }
                    }
                }

                repeat(questions) {
                    skipName()
                    pos += 4
                }
                val addresses = mutableListOf<InetAddress>()
                var minTtl = Long.MAX_VALUE
                repeat(answers + authority + additional) {
                    skipName()
                    val type = u16()
                    u16()
                    val ttl = u32()
                    val rdLength = u16()
                    val rdata = bytes.copyOfRange(pos, pos + rdLength)
                    pos += rdLength
                    when (type) {
                        TYPE_A -> {
                            if (rdLength == 4) {
                                addresses += Inet4Address.getByAddress(rdata)
                                minTtl = minOf(minTtl, ttl)
                            }
                        }

                        TYPE_AAAA -> {
                            if (rdLength == 16) {
                                addresses += Inet6Address.getByAddress(rdata)
                                minTtl = minOf(minTtl, ttl)
                            }
                        }
                    }
                }
                if (addresses.isEmpty()) {
                    null
                } else {
                    Answers(addresses, if (minTtl == Long.MAX_VALUE) 0L else minTtl)
                }
            }
        } catch (e: Exception) {
            null
        }
}
