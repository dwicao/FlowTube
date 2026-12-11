package io.github.aedev.flow.network

import com.google.common.truth.Truth.assertThat
import org.junit.After
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.IOException
import java.net.UnknownHostException

class AppDnsTest {
    @After
    fun reset() {
        AppDns.update(DnsConfig())
    }

    @Test
    fun `local and literal hosts bypass encrypted dns`() {
        AppDns.update(DnsConfig(mode = DnsMode.DOH))

        assertThat(AppDns.lookup("192.168.1.1").map { it.hostAddress }).containsExactly("192.168.1.1")
        assertThat(AppDns.lookup("localhost").map { it.hostAddress }).containsAnyOf("127.0.0.1", "0:0:0:0:0:0:0:1")
    }

    @Test
    fun `an unreachable oblivious target falls open to system dns`() {
        AppDns.update(
            DnsConfig(
                mode = DnsMode.ODOH,
                odohTarget = "http://127.0.0.1:9",
                odohProxy = "http://127.0.0.1:9",
            ),
        )

        // The ODoH config fetch is refused, so resolution falls through to the system resolver,
        // which itself has no answer for this name.
        assertThrows(UnknownHostException::class.java) {
            AppDns.lookup("does-not-exist.invalid")
        }
    }

    @Test
    fun `odoh config picks the first supported suite`() {
        val contents =
            configBytes(
                suite(kem = 0x0020, kdf = 0x0009, aead = 0x0001, keyId = byteArrayOf(0x61, 0x62), publicKey = byteArrayOf(1, 2, 3)),
                suite(
                    kem = 0x0020,
                    kdf = 0x0001,
                    aead = 0x0001,
                    keyId = byteArrayOf(0x63, 0x64),
                    publicKey = ByteArray(32) { it.toByte() },
                ),
            )

        val parsed = OdohResolver.parseConfigContents(contents)

        assertThat(parsed.keyId.toList()).containsExactly(0x63.toByte(), 0x64.toByte()).inOrder()
        assertThat(parsed.publicKey).hasLength(32)
        assertThat(parsed.publicKey[0]).isEqualTo(0.toByte())
        assertThat(parsed.publicKey[31]).isEqualTo(31.toByte())
    }

    @Test
    fun `odoh config without a supported suite is rejected`() {
        val contents =
            configBytes(
                suite(kem = 0x0020, kdf = 0x0009, aead = 0x0001, keyId = byteArrayOf(1), publicKey = byteArrayOf(2)),
            )

        assertThrows(IOException::class.java) {
            OdohResolver.parseConfigContents(contents)
        }
    }

    private fun suite(
        kem: Int,
        kdf: Int,
        aead: Int,
        keyId: ByteArray,
        publicKey: ByteArray,
    ): ByteArray {
        val out = mutableListOf<Byte>()

        fun u16(value: Int) {
            out += (value shr 8).toByte()
            out += value.toByte()
        }
        u16(kem)
        u16(kdf)
        u16(aead)
        u16(keyId.size)
        out += keyId.toList()
        u16(publicKey.size)
        out += publicKey.toList()
        return out.toByteArray()
    }

    private fun configBytes(vararg suites: ByteArray): ByteArray {
        val out = mutableListOf<Byte>(0, 1)
        suites.forEach { out += it.toList() }
        return out.toByteArray()
    }
}
