package org.coldbtc.signer.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.math.ec.ECPoint
import java.math.BigInteger

/** secp256k1 ECDSA as Bitcoin uses it: RFC 6979 nonces, low-s (BIP146) and strict DER (BIP66). */
object Secp256k1 {
    private val params = CustomNamedCurves.getByName("secp256k1")
    val domain = ECDomainParameters(params.curve, params.g, params.n, params.h)
    val n: BigInteger = params.n
    private val halfN: BigInteger = n.shiftRight(1)

    class Signature(val r: BigInteger, val s: BigInteger) {
        fun der(): ByteArray {
            fun int(v: BigInteger) = v.toByteArray().let { byteArrayOf(0x02, it.size.toByte()) + it }
            val body = int(r) + int(s)
            return byteArrayOf(0x30, body.size.toByte()) + body
        }
    }

    fun publicKey(priv: ByteArray): ByteArray = domain.g.multiply(BigInteger(1, priv)).normalize().getEncoded(true)

    fun decodePoint(encoded: ByteArray): ECPoint = domain.curve.decodePoint(encoded).normalize()

    fun sign(priv: ByteArray, hash: ByteArray): Signature {
        require(hash.size == 32) { "hash must be 32 bytes" }
        val d = BigInteger(1, priv)
        require(d.signum() > 0 && d < n) { "invalid private key" }
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(d, domain))
        val (r, s) = signer.generateSignature(hash).let { it[0] to it[1] }
        return Signature(r, if (s > halfN) n.subtract(s) else s)
    }

    fun verify(pub: ByteArray, hash: ByteArray, sig: Signature): Boolean {
        if (sig.s > halfN) return false
        val v = ECDSASigner()
        v.init(false, ECPublicKeyParameters(decodePoint(pub), domain))
        return v.verifySignature(hash, sig.r, sig.s)
    }

    fun to32(v: BigInteger): ByteArray {
        val b = v.toByteArray()
        return when {
            b.size == 32 -> b
            b.size == 33 && b[0] == 0.toByte() -> b.copyOfRange(1, 33)
            b.size < 32 -> ByteArray(32 - b.size) + b
            else -> throw IllegalArgumentException("value does not fit in 32 bytes")
        }
    }
}
