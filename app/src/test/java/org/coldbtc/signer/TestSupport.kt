package org.coldbtc.signer

import org.coldbtc.signer.btc.OutPoint
import org.coldbtc.signer.btc.Psbt
import org.coldbtc.signer.btc.Writer
import org.coldbtc.signer.crypto.Bip32
import org.coldbtc.signer.crypto.Bip39
import org.coldbtc.signer.crypto.DerivationPath
import org.coldbtc.signer.crypto.hexToBytes
import org.coldbtc.signer.vault.Account
import org.coldbtc.signer.vault.BtcKeys
import org.coldbtc.signer.vault.OwnWallet
import org.coldbtc.signer.vault.Review
import org.coldbtc.signer.vault.SignLogic
import java.io.File

val ABANDON = (List(11) { "abandon" } + "about")
val bip39 = Bip39(File("src/main/assets/bip39_english.txt").readLines().map { it.trim() }.filter { it.isNotEmpty() })
val SEED: ByteArray get() = Bip39.toSeed(ABANDON, "")
val KEYS: BtcKeys by lazy { BtcKeys.derive(SEED) }
val MFP: ByteArray by lazy { Bip32.masterFingerprint(SEED) }
val WALLET by lazy { OwnWallet("A", MFP, KEYS) }
val OTHER by lazy { Bip39.toSeed(ABANDON, "other").let { OwnWallet("B", Bip32.masterFingerprint(it), BtcKeys.derive(it)) } }

/** P2WPKH script of an address nobody here owns. */
val STRANGER: ByteArray = "0014".hexToBytes() + ByteArray(20) { (it + 1).toByte() }

typealias Kv = Pair<ByteArray, ByteArray>

fun u32(v: Long) = Writer().u32(v).toByteArray()
fun txOut(value: Long, script: ByteArray) = Writer().u64(value).varBytes(script).toByteArray()
fun origin(a: Account, type: Int, fp: ByteArray = MFP, path: DerivationPath = a.path): Kv =
    byteArrayOf(type.toByte()) + a.publicKey to fp + path.components.map { u32(it.raw) }.reduce { x, y -> x + y }

class In(
    val account: Account, val value: Long, val seq: Long = 0x80000000L, val hash: ByteArray = ByteArray(32) { 7 }, val vout: Long = 0,
    val fields: List<Kv> = listOf(byteArrayOf(1) to txOut(value, account.script), origin(account, 6)),
)

class Out(val value: Long, val script: ByteArray, val fields: List<Kv> = emptyList())

fun changeOut(value: Long, index: Int = 0) = KEYS.account(true, index).let { Out(value, it.script, listOf(origin(it, 2))) }

fun map(kv: List<Kv>) = Writer().also { w -> kv.forEach { w.varBytes(it.first).varBytes(it.second) }; w.u8(0) }.toByteArray()

fun rawTx(ins: List<In>, outs: List<Out>, version: Long = 2, lockTime: Long = 0): ByteArray = Writer().u32(version).apply {
    compactSize(ins.size.toLong()); ins.forEach { raw(it.hash).u32(it.vout).u8(0).u32(it.seq) }
    compactSize(outs.size.toLong()); outs.forEach { u64(it.value).varBytes(it.script) }
    u32(lockTime)
}.toByteArray()

fun psbt(ins: List<In>, outs: List<Out>, version: Long = 2, lockTime: Long = 0, global: List<Kv> = emptyList()): ByteArray =
    "70736274ff".hexToBytes() + map(listOf(byteArrayOf(0) to rawTx(ins, outs, version, lockTime)) + global) +
        ins.map { map(it.fields) }.reduce { a, b -> a + b } + outs.map { map(it.fields) }.reduce { a, b -> a + b }

fun review(bytes: ByteArray, history: Map<String, Int> = emptyMap(), coins: Map<OutPoint, Long> = emptyMap()): Review =
    SignLogic.parse(bytes).let { p: Psbt -> SignLogic.review(p, SignLogic.route(p, listOf(WALLET, OTHER)), listOf(WALLET, OTHER), history) { coins[it] } }
