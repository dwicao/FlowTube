package io.github.aedev.flow.network

import com.google.common.truth.Truth.assertThat
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsWireTest {
    @Test
    fun `a query carries the header flags and the question`() {
        val query = DnsWire.buildQuery("youtubei.googleapis.com", ipv6 = false)

        assertThat(query.size).isGreaterThan(12)
        // QDCOUNT=1, ANCOUNT/NSCOUNT/ARCOUNT=0, RD set.
        assertThat(query.u16At(2)).isEqualTo(0x0100)
        assertThat(query.u16At(4)).isEqualTo(1)
        assertThat(query.u16At(6)).isEqualTo(0)
        assertThat(query.u16At(8)).isEqualTo(0)
        assertThat(query.u16At(10)).isEqualTo(0)
        assertThat(query.decodeName(12)).isEqualTo("youtubei.googleapis.com")
        val questionEnd = 12 + "youtubei.googleapis.com".length + 2
        assertThat(query.u16At(questionEnd)).isEqualTo(1)
        assertThat(query.u16At(questionEnd + 2)).isEqualTo(1)
    }

    @Test
    fun `an ipv6 query asks for AAAA`() {
        val query = DnsWire.buildQuery("example.com", ipv6 = true)
        val questionEnd = 12 + "example.com".length + 2

        assertThat(query.u16At(questionEnd)).isEqualTo(28)
    }

    @Test
    fun `answers are read past compression pointers with the smallest ttl`() {
        val parsed = DnsWire.parseAnswers(response())

        assertThat(parsed).isNotNull()
        assertThat(parsed!!.addresses.map { it.hostAddress }).containsExactly("1.2.3.4", "0:0:0:0:0:0:0:1").inOrder()
        assertThat(parsed.minTtlSeconds).isEqualTo(60L)
    }

    @Test
    fun `malformed and empty responses parse to nothing`() {
        assertThat(DnsWire.parseAnswers(ByteArray(0))).isNull()
        assertThat(DnsWire.parseAnswers(byteArrayOf(1, 2, 3))).isNull()
        assertThat(DnsWire.parseAnswers(response(answers = 0))).isNull()
    }

    private fun ByteArray.u16At(offset: Int): Int =
        ((this[offset].toInt() and 0xFF) shl 8) or (this[offset + 1].toInt() and 0xFF)

    private fun ByteArray.decodeName(offset: Int): String {
        val labels = mutableListOf<String>()
        var pos = offset
        while (true) {
            val length = this[pos].toInt() and 0xFF
            pos++
            if (length == 0) break
            labels += String(copyOfRange(pos, pos + length), Charsets.US_ASCII)
            pos += length
        }
        return labels.joinToString(".")
    }

    private fun response(answers: Int = 2): ByteArray {
        val out = ByteArrayOutputStream()

        fun u16(value: Int) {
            out.write(value shr 8)
            out.write(value)
        }

        fun u32(value: Int) {
            u16(value shr 16)
            u16(value)
        }
        u16(0x1234)
        u16(0x8180)
        u16(1)
        u16(answers)
        u16(0)
        u16(0)
        for (label in listOf("youtubei", "googleapis", "com")) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        u16(1)
        u16(1)
        if (answers >= 1) {
            out.write(0xC0)
            out.write(0x0C)
            u16(1)
            u16(1)
            u32(300)
            u16(4)
            out.write(byteArrayOf(1, 2, 3, 4))
        }
        if (answers >= 2) {
            out.write(0xC0)
            out.write(0x0C)
            u16(28)
            u16(1)
            u32(60)
            u16(16)
            out.write(ByteArray(15))
            out.write(1)
        }
        return out.toByteArray()
    }
}
