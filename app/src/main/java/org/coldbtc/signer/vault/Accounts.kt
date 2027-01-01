package org.coldbtc.signer.vault

import org.coldbtc.signer.btc.Base58
import org.coldbtc.signer.btc.Script
import org.coldbtc.signer.btc.Segwit
import org.coldbtc.signer.btc.hash160
import org.coldbtc.signer.btc.sha256
import org.coldbtc.signer.crypto.Bip32
import org.coldbtc.signer.crypto.DerivationPath
import org.coldbtc.signer.crypto.Secp256k1
import org.coldbtc.signer.crypto.hexToBytes
import org.coldbtc.signer.crypto.toHex
import org.coldbtc.signer.ur.BtcUr

/** One address of the wallet: m/84'/0'/0'/change/index, native segwit (bc1q). */
class Account(val change: Boolean, val index: Int, val publicKey: ByteArray) {
    val pubKeyHash: ByteArray = hash160(publicKey)
    val script: ByteArray get() = Script.p2wpkh(pubKeyHash)
    val address: String = Segwit.encode(0, pubKeyHash)
    val path: DerivationPath get() = BtcKeys.PATH.child(if (change) 1 else 0).child(index)
    val label: String get() = if (change) "Change #$index" else "Receive #$index"
}

/**
 * Public key material of one wallet: the extended public key of m/84'/0'/0' and its parent's fingerprint. Everything
 * needed to show addresses, pair with BlueWallet and check sign requests, without the seed.
 */
class BtcKeys(val parentFingerprint: ByteArray, val node: Bip32.PublicNode) {
    private val receiveNode by lazy { Bip32.publicChild(node, 0) }
    private val changeNode by lazy { Bip32.publicChild(node, 1) }

    fun account(change: Boolean, index: Int) = Account(change, index, Bip32.publicChild(if (change) changeNode else receiveNode, index).key)

    /** The first receive address: what a restored wallet is compared by. */
    val first: Account by lazy { account(false, 0) }

    /** The account for a path declared in a PSBT, or null when the path is not one of this wallet's. */
    fun resolve(p: DerivationPath): Account? {
        val c = p.components
        if (c.size != 5 || c.take(3) != PATH.components || c[3].hardened || c[4].hardened || c[3].index !in 0..1) return null
        return account(c[3].index == 1, c[4].index)
    }

    /**
     * The first [WINDOW] receive and change addresses by script, to recognise payments to oneself that carry no path
     * (BlueWallet only declares it for change). A later address is simply shown as an ordinary recipient.
     */
    val window: Map<String, Account> by lazy {
        listOf(false, true).flatMap { c -> (0 until WINDOW).map { account(c, it) } }.associateBy { it.script.toHex() }
    }

    fun accountUr(masterFingerprint: ByteArray): ByteArray =
        BtcUr.encodeAccount(masterFingerprint, PATH, node.key, node.chainCode, parentFingerprint)

    /** SLIP-132 zpub, for comparing with the one BlueWallet shows. */
    val zpub: String get() = Base58.encodeCheck("04b24746".hexToBytes() + byteArrayOf(3) + parentFingerprint + "80000000".hexToBytes() + node.chainCode + node.key)

    fun serialize(): String = listOf(parentFingerprint, node.key, node.chainCode).joinToString(":") { it.toHex() }

    companion object {
        const val WINDOW = 100
        val PATH = DerivationPath.parse("m/84'/0'/0'")

        fun derive(seed: ByteArray): BtcKeys {
            val parent = Bip32.derive(seed, DerivationPath.parse("m/84'/0'"))
            val fp = try { Bip32.fingerprint(Secp256k1.publicKey(parent.key)) } finally { parent.wipe() }
            val node = Bip32.derive(seed, PATH)
            return BtcKeys(fp, try { Bip32.publicNode(node) } finally { node.wipe() })
        }

        /** Detects accidental damage to a stored record. Not a seal: whoever can rewrite app data can recompute it. */
        fun checksum(id: String, fingerprintHex: String, keys: String): String =
            sha256("$id|$fingerprintHex|$keys".toByteArray()).toHex()

        fun deserialize(s: String): BtcKeys {
            val (fp, key, chain) = s.split(":").also { require(it.size == 3) }.map { it.hexToBytes() }
            require(fp.size == 4 && key.size == 33 && chain.size == 32) { "stored key sizes" }
            Secp256k1.decodePoint(key) // throws when it is not a point on the curve
            return BtcKeys(fp, Bip32.PublicNode(key, chain))
        }
    }
}
