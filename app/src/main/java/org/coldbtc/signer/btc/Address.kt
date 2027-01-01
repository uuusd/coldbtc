package org.coldbtc.signer.btc

import org.bouncycastle.crypto.digests.RIPEMD160Digest
import org.coldbtc.signer.crypto.toHex
import java.math.BigInteger
import java.security.MessageDigest

fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
fun sha256d(b: ByteArray): ByteArray = sha256(sha256(b))
fun hash160(b: ByteArray): ByteArray = sha256(b).let { s ->
    ByteArray(20).also { out -> RIPEMD160Digest().run { update(s, 0, s.size); doFinal(out, 0) } }
}

object Base58 {
    private const val ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    private val FIFTY_EIGHT = BigInteger.valueOf(58)

    fun encodeCheck(payload: ByteArray): String {
        val data = payload + sha256d(payload).copyOfRange(0, 4)
        var n = BigInteger(1, data)
        val sb = StringBuilder()
        while (n.signum() > 0) { val (q, r) = n.divideAndRemainder(FIFTY_EIGHT); sb.append(ALPHABET[r.toInt()]); n = q }
        data.takeWhile { it == 0.toByte() }.forEach { _ -> sb.append('1') }
        return sb.reverse().toString()
    }
}

/** BIP173 (bech32, witness v0) and BIP350 (bech32m, witness v1) address encoding, mainnet only. */
object Segwit {
    private const val CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    private const val HRP = "bc"

    private fun polymod(values: List<Int>): Int {
        val gen = intArrayOf(0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        var chk = 1
        for (v in values) {
            val top = chk ushr 25
            chk = ((chk and 0x1ffffff) shl 5) xor v
            for (i in 0 until 5) if ((top ushr i) and 1 == 1) chk = chk xor gen[i]
        }
        return chk
    }

    fun encode(version: Int, program: ByteArray): String {
        val data = mutableListOf(version)
        var acc = 0; var bits = 0
        for (b in program) {
            acc = ((acc shl 8) or (b.toInt() and 0xff)) and 0xfff
            bits += 8
            while (bits >= 5) { bits -= 5; data += (acc ushr bits) and 31 }
        }
        if (bits > 0) data += (acc shl (5 - bits)) and 31
        val expanded = HRP.map { it.code ushr 5 } + 0 + HRP.map { it.code and 31 }
        val pm = polymod(expanded + data + List(6) { 0 }) xor (if (version == 0) 1 else 0x2bc830a3)
        val checksum = List(6) { (pm ushr (5 * (5 - it))) and 31 }
        return HRP + "1" + (data + checksum).joinToString("") { CHARSET[it].toString() }
    }
}

/** What an output script is. Only standard forms are recognised; anything else makes the request unsignable. */
sealed class Script {
    class Pay(val address: String, val type: String) : Script()
    /** OP_RETURN: carries data, any value on it is destroyed. */
    class Data(val data: ByteArray) : Script()

    companion object {
        fun p2wpkh(pubKeyHash: ByteArray): ByteArray = byteArrayOf(0x00, 0x14) + pubKeyHash

        fun parse(s: ByteArray): Script? {
            fun at(i: Int) = s[i].toInt() and 0xff
            return when {
                s.size == 22 && at(0) == 0x00 && at(1) == 0x14 -> Pay(Segwit.encode(0, s.copyOfRange(2, 22)), "P2WPKH")
                s.size == 34 && at(0) == 0x00 && at(1) == 0x20 -> Pay(Segwit.encode(0, s.copyOfRange(2, 34)), "P2WSH")
                s.size == 34 && at(0) == 0x51 && at(1) == 0x20 -> Pay(Segwit.encode(1, s.copyOfRange(2, 34)), "Taproot")
                s.size == 25 && at(0) == 0x76 && at(1) == 0xa9 && at(2) == 0x14 && at(23) == 0x88 && at(24) == 0xac ->
                    Pay(Base58.encodeCheck(byteArrayOf(0x00) + s.copyOfRange(3, 23)), "P2PKH")
                s.size == 23 && at(0) == 0xa9 && at(1) == 0x14 && at(22) == 0x87 ->
                    Pay(Base58.encodeCheck(byteArrayOf(0x05) + s.copyOfRange(2, 22)), "P2SH")
                s.isNotEmpty() && at(0) == 0x6a -> Data(s.copyOfRange(1, s.size))
                else -> null
            }
        }
    }
}

/** The previous output an input spends. [txid] is in the usual display order (reversed hash). */
data class OutPoint(val txid: String, val vout: Long) {
    override fun toString() = "$txid:$vout"

    companion object {
        fun of(hash: ByteArray, vout: Long) = OutPoint(hash.reversedArray().toHex(), vout)
    }
}
