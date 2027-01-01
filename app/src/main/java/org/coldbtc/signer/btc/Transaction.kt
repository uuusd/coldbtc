package org.coldbtc.signer.btc

import java.io.ByteArrayOutputStream

class FormatException(message: String) : IllegalArgumentException(message)

const val COIN = 100_000_000L
const val MAX_MONEY = 21_000_000L * COIN

/** Bounds-checked little-endian reader over untrusted bytes; compact sizes must use their shortest form. */
class Reader(private val b: ByteArray) {
    var pos = 0
        private set
    val remaining: Int get() = b.size - pos

    fun bytes(n: Int): ByteArray {
        if (n < 0 || n > remaining) throw FormatException("Data is truncated")
        return b.copyOfRange(pos, pos + n).also { pos += n }
    }

    fun peek(offset: Int = 0): Int {
        if (offset >= remaining) throw FormatException("Data is truncated")
        return b[pos + offset].toInt() and 0xff
    }

    private fun le(n: Int): Long {
        var v = 0L
        bytes(n).forEachIndexed { i, x -> v = v or ((x.toLong() and 0xff) shl (8 * i)) }
        return v
    }

    fun u32(): Long = le(4)

    fun amount(): Long = le(8).also { if (it !in 0..MAX_MONEY) throw FormatException("Amount exceeds the total Bitcoin supply") }

    fun compactSize(): Long {
        val first = le(1)
        val (v, min) = when (first) {
            0xfdL -> le(2) to 0xfdL
            0xfeL -> le(4) to 0x10000L
            0xffL -> le(8) to 0x100000000L
            else -> return first
        }
        if (v < min) throw FormatException("Non-canonical length encoding")
        return v
    }

    /** A length or count, which can never exceed the bytes that are left. */
    fun length(): Int = compactSize().also { if (it < 0 || it > remaining) throw FormatException("Declared length exceeds the data") }.toInt()

    fun varBytes(): ByteArray = bytes(length())

    fun end(what: String) { if (remaining != 0) throw FormatException("Trailing bytes after $what") }
}

class Writer {
    private val out = ByteArrayOutputStream()
    fun raw(b: ByteArray) = apply { out.write(b) }
    private fun le(v: Long, n: Int) = apply { for (i in 0 until n) out.write((v ushr (8 * i)).toInt() and 0xff) }
    fun u8(v: Int) = le(v.toLong(), 1)
    fun u32(v: Long) = le(v, 4)
    fun u64(v: Long) = le(v, 8)
    fun compactSize(v: Long) = when {
        v < 0xfd -> le(v, 1)
        v <= 0xffff -> { u8(0xfd); le(v, 2) }
        else -> { u8(0xfe); le(v, 4) }
    }
    fun varBytes(b: ByteArray) = compactSize(b.size.toLong()).raw(b)
    fun toByteArray(): ByteArray = out.toByteArray()
}

class TxIn(val hash: ByteArray, val vout: Long, val scriptSig: ByteArray, val sequence: Long) {
    val outPoint = OutPoint.of(hash, vout)
}

class TxOut(val value: Long, val script: ByteArray) {
    fun write(w: Writer) = w.u64(value).varBytes(script)
}

class Tx(val version: Long, val inputs: List<TxIn>, val outputs: List<TxOut>, val lockTime: Long) {
    /** Serialization without witness data: what the txid commits to. */
    fun serializeBase(): ByteArray {
        val w = Writer().u32(version).compactSize(inputs.size.toLong())
        inputs.forEach { w.raw(it.hash).u32(it.vout).varBytes(it.scriptSig).u32(it.sequence) }
        w.compactSize(outputs.size.toLong())
        outputs.forEach { it.write(w) }
        return w.u32(lockTime).toByteArray()
    }

    val txidHash: ByteArray by lazy { sha256d(serializeBase()) }

    /** BIP143 signature hash of a P2WPKH input with SIGHASH_ALL. */
    fun p2wpkhSigHash(index: Int, pubKeyHash: ByteArray, value: Long): ByteArray {
        val input = inputs[index]
        val prevouts = Writer().also { w -> inputs.forEach { w.raw(it.hash).u32(it.vout) } }.toByteArray()
        val sequences = Writer().also { w -> inputs.forEach { w.u32(it.sequence) } }.toByteArray()
        val outs = Writer().also { w -> outputs.forEach { it.write(w) } }.toByteArray()
        val scriptCode = byteArrayOf(0x76, 0xa9.toByte(), 0x14) + pubKeyHash + byteArrayOf(0x88.toByte(), 0xac.toByte())
        return sha256d(
            Writer().u32(version).raw(sha256d(prevouts)).raw(sha256d(sequences))
                .raw(input.hash).u32(input.vout).varBytes(scriptCode).u64(value).u32(input.sequence)
                .raw(sha256d(outs)).u32(lockTime).u32(SIGHASH_ALL.toLong()).toByteArray()
        )
    }

    /** Size in vbytes once every input carries a P2WPKH witness (72-byte signature, 33-byte key). */
    val signedVsize: Long get() {
        val weight = serializeBase().size * 4L + 2 + inputs.size * (1 + 1 + 72 + 1 + 33)
        return (weight + 3) / 4
    }

    companion object {
        const val SIGHASH_ALL = 1

        fun parse(b: ByteArray, allowWitness: Boolean): Tx {
            val r = Reader(b)
            val version = r.u32()
            val segwit = allowWitness && r.remaining >= 2 && r.peek() == 0 && r.peek(1) == 1
            if (segwit) r.bytes(2)
            val inputs = List(r.length()) { TxIn(r.bytes(32), r.u32(), r.varBytes(), r.u32()) }
            val outputs = List(r.length()) { TxOut(r.amount(), r.varBytes()) }
            if (segwit) inputs.forEach { _ -> repeat(r.length()) { r.varBytes() } }
            val lockTime = r.u32()
            r.end("the transaction")
            if (inputs.isEmpty() || outputs.isEmpty()) throw FormatException("The transaction has no inputs or outputs")
            return Tx(version, inputs, outputs, lockTime)
        }
    }
}
