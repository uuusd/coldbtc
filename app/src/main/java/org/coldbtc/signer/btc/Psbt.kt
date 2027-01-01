package org.coldbtc.signer.btc

import org.coldbtc.signer.crypto.DerivationPath
import org.coldbtc.signer.crypto.PathComponent
import org.coldbtc.signer.crypto.toHex

/** A key origin declared in a PSBT. Untrusted: it only says which key to derive and compare. */
class KeyOrigin(val pubKey: ByteArray, val fingerprint: ByteArray, val path: DerivationPath)

class PsbtInput(
    /** The spent output as the online wallet states it. */
    val utxo: TxOut,
    /** True when the full previous transaction was supplied and its txid matches, which proves [utxo]. */
    val proven: Boolean,
    val origins: List<KeyOrigin>,
)

class PsbtOutput(val origins: List<KeyOrigin>)

/**
 * BIP174 (version 0) PSBT as an online wallet sends it for a single-signature P2WPKH spend. Strict: duplicate keys,
 * non-minimal lengths, trailing bytes, other script types, other sighash types and existing signatures are refused.
 */
class Psbt private constructor(
    val tx: Tx,
    val inputs: List<PsbtInput>,
    val outputs: List<PsbtOutput>,
    private val globalMap: List<Entry>,
    private val inputMaps: List<List<Entry>>,
    private val outputMaps: List<List<Entry>>,
) {
    class Entry(val key: ByteArray, val value: ByteArray) {
        val type: Int get() = key[0].toInt() and 0xff
    }

    /**
     * The PSBT to hand back: the transaction and one signature per input ([signatures]: public key to DER signature
     * with its sighash byte). Everything else is left out because the online wallet still has it, which keeps the
     * animated QR short.
     *
     * BlueWallet takes a scanned text without '+' and '=' for a raw transaction in hex instead of a base64 PSBT.
     * In the rare case the short form has neither, a form with more of the original fields is used.
     */
    fun signed(signatures: List<Pair<ByteArray, ByteArray>>): ByteArray {
        require(signatures.size == inputs.size)
        val sigEntries = signatures.map { (pub, sig) -> Entry(byteArrayOf(IN_PARTIAL_SIG.toByte()) + pub, sig) }
        val txOnly = globalMap.filter { it.type == GLOBAL_TX }
        val none = outputMaps.map { emptyList<Entry>() }
        val forms = sequenceOf(
            { serialize(txOnly, sigEntries.map { listOf(it) }, none) },
            { serialize(txOnly, sigEntries.mapIndexed { i, s -> inputMaps[i].filter { it.type == IN_WITNESS_UTXO } + s }, none) },
            { serialize(txOnly, sigEntries.mapIndexed { i, s -> inputMaps[i] + s }, outputMaps) },
        )
        return forms.map { it() }.firstOrNull(::looksLikeBase64) ?: serialize(txOnly, sigEntries.map { listOf(it) }, none)
    }

    companion object {
        private val MAGIC = byteArrayOf(0x70, 0x73, 0x62, 0x74, 0xff.toByte())
        const val MAX_INPUTS = 500
        const val MAX_OUTPUTS = 500

        private const val GLOBAL_TX = 0x00
        private const val GLOBAL_VERSION = 0xfb
        private const val IN_NON_WITNESS_UTXO = 0x00
        private const val IN_WITNESS_UTXO = 0x01
        private const val IN_PARTIAL_SIG = 0x02
        private const val IN_SIGHASH = 0x03
        private const val IN_BIP32 = 0x06
        private const val OUT_BIP32 = 0x02
        /** Fields that exist only in PSBT version 2 (BIP370): in a version 0 request they contradict the transaction. */
        private val GLOBAL_V2 = setOf(0x02, 0x03, 0x04, 0x05, 0x06)
        private val IN_V2 = setOf(0x0e, 0x0f, 0x10, 0x11, 0x12)
        private val OUT_V2 = setOf(0x03, 0x04)
        /** Input fields of other script types, or of an input that is already final. */
        private val IN_REFUSED = mapOf(
            0x04 to "a nested script (redeem script)", 0x05 to "a script or multisig (witness script)", 0x07 to "a completed signature", 0x08 to "a completed signature",
            0x13 to "Taproot", 0x14 to "Taproot", 0x15 to "Taproot", 0x16 to "Taproot", 0x17 to "Taproot", 0x18 to "Taproot",
        )

        internal fun looksLikeBase64(psbt: ByteArray): Boolean =
            java.util.Base64.getEncoder().encodeToString(psbt).any { it == '+' || it == '=' }

        fun parse(b: ByteArray): Psbt {
            val r = Reader(b)
            if (r.remaining < MAGIC.size || !r.bytes(MAGIC.size).contentEquals(MAGIC)) throw FormatException("Not PSBT data")
            val global = readMap(r)
            global.single(GLOBAL_VERSION)?.let { v -> if (v.size != 4 || v.any { it != 0.toByte() }) throw FormatException("Only PSBT version 0 is supported") }
            noV2(global, GLOBAL_V2)
            val tx = Tx.parse(global.single(GLOBAL_TX) ?: throw FormatException("The PSBT contains no transaction (only version 0 is supported)"), allowWitness = false)
            if (tx.inputs.size > MAX_INPUTS || tx.outputs.size > MAX_OUTPUTS) throw FormatException("Too many inputs or outputs")
            if (tx.inputs.any { it.scriptSig.isNotEmpty() }) throw FormatException("The transaction already contains signature scripts")
            if (tx.inputs.any { t -> t.vout == 0xffffffffL && t.hash.all { it == 0.toByte() } }) throw FormatException("An input does not refer to any coin")
            if (tx.inputs.map { it.outPoint }.toSet().size != tx.inputs.size) throw FormatException("The same coin is used more than once")

            val inMaps = tx.inputs.map { readMap(r) }
            val outMaps = tx.outputs.map { readMap(r) }
            r.end("PSBT")
            inMaps.forEach { noV2(it, IN_V2) }; outMaps.forEach { noV2(it, OUT_V2) }
            return Psbt(tx, inMaps.mapIndexed { i, m -> input(i, tx.inputs[i], m) }, outMaps.map { PsbtOutput(origins(it, OUT_BIP32)) }, global, inMaps, outMaps)
        }

        private fun noV2(m: List<Entry>, types: Set<Int>) {
            if (m.any { it.type in types }) throw FormatException("The PSBT version 0 request contains version 2 fields")
        }

        private fun input(i: Int, txIn: TxIn, m: List<Entry>): PsbtInput {
            val n = i + 1
            m.firstNotNullOfOrNull { IN_REFUSED[it.type] }?.let { throw FormatException("Input $n contains $it; this device only signs bc1q single-sig") }
            if (m.any { it.type == IN_PARTIAL_SIG }) throw FormatException("Input $n is already signed")
            m.single(IN_SIGHASH)?.let { v ->
                if (v.size != 4 || Reader(v).u32() != Tx.SIGHASH_ALL.toLong()) throw FormatException("Input $n asks for a special signature type; only SIGHASH_ALL is allowed")
            }
            val declared = m.single(IN_WITNESS_UTXO)?.let { v ->
                val r = Reader(v)
                TxOut(r.amount(), r.varBytes()).also { r.end("the coin data of input $n") }
            }
            val proven = m.single(IN_NON_WITNESS_UTXO)?.let { v ->
                val prev = Tx.parse(v, allowWitness = true)
                if (!prev.txidHash.contentEquals(txIn.hash)) throw FormatException("The previous transaction of input $n does not match its reference")
                if (txIn.vout >= prev.outputs.size) throw FormatException("Input $n refers to an output that does not exist")
                prev.outputs[txIn.vout.toInt()]
            }
            if (declared != null && proven != null && (declared.value != proven.value || !declared.script.contentEquals(proven.script)))
                throw FormatException("The amount declared for input $n does not match the previous transaction; the online device may be compromised")
            return PsbtInput(proven ?: declared ?: throw FormatException("Input $n has no amount"), proven != null, origins(m, IN_BIP32))
        }

        private fun origins(m: List<Entry>, type: Int): List<KeyOrigin> = m.filter { it.type == type }.map { e ->
            if (e.key.size != 34 || e.value.size < 4 || e.value.size % 4 != 0 || e.value.size > 4 * 11) throw FormatException("Malformed derivation path")
            val r = Reader(e.value)
            val fp = r.bytes(4)
            val path = List(r.remaining / 4) { r.u32().let { v -> PathComponent((v and 0x7fffffffL).toInt(), v and 0x80000000L != 0L) } }
            KeyOrigin(e.key.copyOfRange(1, 34), fp, DerivationPath(path))
        }

        /** The value of a field that has no key data, or null when absent. */
        private fun List<Entry>.single(type: Int): ByteArray? = filter { it.type == type }.let { found ->
            if (found.any { it.key.size != 1 }) throw FormatException("Malformed PSBT field")
            found.singleOrNull()?.value
        }

        private fun readMap(r: Reader): List<Entry> {
            val entries = mutableListOf<Entry>()
            val seen = HashSet<String>()
            while (true) {
                val key = r.varBytes()
                if (key.isEmpty()) return entries
                Reader(key).compactSize() // the field type: shortest encoding only
                if (!seen.add(key.toHex())) throw FormatException("Duplicate field in the PSBT")
                entries += Entry(key, r.varBytes())
            }
        }

        private fun serialize(global: List<Entry>, ins: List<List<Entry>>, outs: List<List<Entry>>): ByteArray {
            val w = Writer().raw(MAGIC)
            (listOf(global) + ins + outs).forEach { map ->
                map.sortedBy { it.type }.forEach { w.varBytes(it.key).varBytes(it.value) }
                w.u8(0)
            }
            return w.toByteArray()
        }
    }
}
