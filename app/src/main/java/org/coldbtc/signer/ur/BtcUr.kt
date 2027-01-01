package org.coldbtc.signer.ur

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.Array as CborArray
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnsignedInteger
import org.coldbtc.signer.crypto.DerivationPath
import java.io.ByteArrayOutputStream

/** The two QR payloads exchanged with BlueWallet: crypto-account (pairing) and crypto-psbt (both directions). */
object BtcUr {
    const val TYPE_ACCOUNT = "crypto-account"
    const val TYPE_PSBT = "crypto-psbt"

    private const val TAG_HDKEY = 303L
    private const val TAG_KEYPATH = 304L
    private const val TAG_COIN_INFO = 305L
    private const val TAG_WPKH = 404L

    /**
     * crypto-account with a single wpkh() output, byte for byte what the Keystone 3 firmware sends BlueWallet for that
     * output. No other script types: this device could not sign for them.
     */
    fun encodeAccount(masterFingerprint: ByteArray, path: DerivationPath, key: ByteArray, chainCode: ByteArray, parentFingerprint: ByteArray): ByteArray {
        val coinInfo = CborMap().put(uint(1), uint(0)).put(uint(2), uint(0)).also { it.setTag(TAG_COIN_INFO) }
        val comps = CborArray()
        path.components.forEach { comps.add(uint(it.index)); comps.add(bool(it.hardened)) }
        val origin = CborMap().put(uint(1), comps).put(uint(2), UnsignedInteger(u32(masterFingerprint)))
            .put(uint(3), uint(path.components.size)).also { it.setTag(TAG_KEYPATH) }
        // Children 0/*: receive addresses.
        val children = CborMap()
            .put(uint(1), CborArray().apply { add(uint(0)); add(bool(false)); add(CborArray()); add(bool(false)) })
            .put(uint(3), uint(0)).also { it.setTag(TAG_KEYPATH) }
        val hdKey = CborMap()
            .put(uint(2), bool(false))
            .put(uint(3), ByteString(key))
            .put(uint(4), ByteString(chainCode))
            .put(uint(5), coinInfo)
            .put(uint(6), origin)
            .put(uint(7), children)
            .put(uint(8), UnsignedInteger(u32(parentFingerprint)))
        hdKey.setTag(TAG_HDKEY)
        // The encoder writes one tag per item, so the outer wpkh tag (two bytes of argument) goes in front by hand.
        val output = byteArrayOf(0xd9.toByte(), (TAG_WPKH shr 8).toByte(), TAG_WPKH.toByte()) + encode(hdKey)
        val head = byteArrayOf(0xa2.toByte(), 0x01) + encode(UnsignedInteger(u32(masterFingerprint))) + byteArrayOf(0x02, 0x81.toByte())
        return head + output
    }

    fun decodePsbt(cbor: ByteArray): ByteArray {
        CborGuard.check(cbor)
        return (CborDecoder.decode(cbor).singleOrNull() as? ByteString)?.bytes ?: throw IllegalArgumentException("Malformed signing request")
    }

    fun encodePsbt(psbt: ByteArray): ByteArray = encode(ByteString(psbt))

    private fun uint(v: Int) = UnsignedInteger(v.toLong())

    // Fresh instances: the library's SimpleValue.TRUE/FALSE are shared, mutable (tag) singletons.
    private fun bool(v: Boolean) = SimpleValue(if (v) SimpleValueType.TRUE else SimpleValueType.FALSE)

    private fun u32(b: ByteArray): Long = b.fold(0L) { a, x -> (a shl 8) or (x.toLong() and 0xff) }

    private fun encode(item: DataItem): ByteArray = ByteArrayOutputStream().also { CborEncoder(it).encode(item) }.toByteArray()
}
