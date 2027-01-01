package org.coldbtc.signer.vault

import org.coldbtc.signer.btc.Change
import org.coldbtc.signer.btc.Field
import org.coldbtc.signer.btc.FormatException
import org.coldbtc.signer.btc.KeyOrigin
import org.coldbtc.signer.btc.MAX_MONEY
import org.coldbtc.signer.btc.OutPoint
import org.coldbtc.signer.btc.Payment
import org.coldbtc.signer.btc.Psbt
import org.coldbtc.signer.btc.RecipientStatus
import org.coldbtc.signer.btc.Risk
import org.coldbtc.signer.btc.Script
import org.coldbtc.signer.btc.Tx
import org.coldbtc.signer.btc.TxSummary
import org.coldbtc.signer.btc.formatBtc
import org.coldbtc.signer.btc.formatOneDecimal
import org.coldbtc.signer.btc.formatSats
import org.coldbtc.signer.crypto.Bip32
import org.coldbtc.signer.crypto.Secp256k1
import org.coldbtc.signer.crypto.toHex

class RejectedException(message: String) : Exception(message)

/** The public side of one wallet on this device, as the review needs it. */
class OwnWallet(val name: String, val fingerprint: ByteArray, val keys: BtcKeys)

/** A reviewed request: [accounts] holds the signing address of every input, in order; [conflicts] see [SignLogic]. */
class Review(val psbt: Psbt, val accounts: List<Account>, val summary: TxSummary, val conflicts: Set<Int>) {
    /** The amount this signature commits to for each input. */
    val coins: Map<OutPoint, Long> get() = psbt.tx.inputs.mapIndexed { i, t -> t.outPoint to psbt.inputs[i].utxo.value }.toMap()
}

/** Everything that decides whether a request may be signed. Pure Kotlin so it can be unit tested. */
object SignLogic {
    /**
     * Own addresses from this index on are flagged: they are easily missed when the wallet is restored (wallets stop
     * after 20 unused addresses). The wallet screen lists exactly the addresses below it, so all others can be checked.
     */
    const val MAX_INDEX = 500

    fun parse(bytes: ByteArray): Psbt = try {
        Psbt.parse(bytes)
    } catch (e: FormatException) {
        throw RejectedException("${e.message}，拒绝签名")
    } catch (e: Exception) {
        throw RejectedException("无法解析签名请求（${e.message}），拒绝盲签")
    }

    /**
     * The one wallet every input names by its master fingerprint. A fingerprint is only 4 bytes, so among wallets that
     * share it the one that really holds the first input's key is taken.
     */
    fun route(psbt: Psbt, wallets: List<OwnWallet>): OwnWallet {
        val declared = psbt.inputs.map { i -> i.origins.map { it.fingerprint.toHex() }.toSet() }
        if (declared.any { it.isEmpty() }) throw RejectedException("请求中缺少派生路径，无法确认用哪个钱包签名。请用本机的连接二维码重新导入 BlueWallet。")
        val named = wallets.filter { w -> val fp = w.fingerprint.toHex(); declared.all { fp in it } }
        if (named.isNotEmpty()) return named.firstOrNull { ownAccount(psbt.inputs[0].origins, it) != null } ?: named[0]
        val all = declared.flatten().toSet()
        if (all == setOf("00000000")) throw RejectedException("BlueWallet 里的这个钱包没有主指纹（可能是手动粘贴 zpub 导入的）。请删除后扫描本机的连接二维码重新导入。")
        throw RejectedException("本机没有主指纹为 ${all.joinToString("、")} 的钱包，或请求混用了多个钱包的资金。")
    }

    /**
     * @param all every wallet on this device, to recognise transfers between them.
     * @param history how often each address was signed for before.
     * @param signedAmount the highest amount ever signed for a coin, or null (see [SignedCoins]).
     * @param historyLost the record behind [signedAmount] was damaged or lost at some point.
     */
    fun review(psbt: Psbt, wallet: OwnWallet, all: List<OwnWallet>, history: Map<String, Int>, historyLost: Boolean = false, signedAmount: (OutPoint) -> Long?): Review {
        val tx = psbt.tx
        if (tx.version !in 1L..3L) throw RejectedException("不支持的交易版本 ${tx.version}，拒绝签名")
        val warnings = mutableListOf<Pair<Risk, String>>()

        val accounts = psbt.inputs.mapIndexed { i, input ->
            ownAccount(input.origins, wallet)?.takeIf { it.script.contentEquals(input.utxo.script) }
                ?: throw RejectedException("输入 ${i + 1} 不是本钱包（${wallet.name}）的 bc1q 地址，拒绝签名")
        }

        val payments = mutableListOf<Payment>()
        val change = mutableListOf<Change>()
        val ownAddresses by lazy { all.flatMap { w -> w.keys.window.values.map { it.address } }.toSet() }
        tx.outputs.forEachIndexed { i, out ->
            val declared = ownAccount(psbt.outputs[i].origins, wallet)
            // An honest wallet never claims our key for a script that is not ours.
            if (psbt.outputs[i].origins.any { it.fingerprint.contentEquals(wallet.fingerprint) } && declared?.script?.contentEquals(out.script) != true)
                throw RejectedException("输出 ${i + 1} 冒充本钱包的找零，但地址不是由本机密钥推导出来的。联网手机可能被篡改，拒绝签名。")
            val hex = out.script.toHex()
            val here = declared ?: wallet.keys.window[hex]
            when (val s = Script.parse(out.script)) {
                null -> throw RejectedException("输出 ${i + 1} 使用了无法识别的脚本，拒绝盲签")
                is Script.Data -> payments += Payment(out.value, null, RecipientStatus.NEW, data = describeData(s.data),
                    alert = if (out.value > 0) "这个输出里的 ${formatBtc(out.value)} 会被永久销毁" else null)
                is Script.Pay -> when {
                    here != null && here.change -> {
                        change += Change(out.value, here.address, here.label)
                        if (here.index >= MAX_INDEX) warnings += Risk.DANGER to
                            "找零地址的序号异常大（#${here.index}）。用助记词恢复钱包时可能扫描不到这笔钱，不正常，建议拒绝。"
                    }
                    here != null -> {
                        payments += Payment(out.value, s.address, RecipientStatus.SELF, ownLabel = "${wallet.name} ${here.label}")
                        if (here.index >= MAX_INDEX) warnings += Risk.DANGER to
                            "收款地址的序号异常大（#${here.index}）。用助记词恢复钱包时可能扫描不到这笔钱，不正常，建议拒绝。"
                    }
                    else -> {
                        val other = all.firstNotNullOfOrNull { w -> w.keys.window[hex]?.let { "${w.name} ${it.label}" } }
                        val times = history[s.address] ?: 0
                        val twin = if (other != null) null else (ownAddresses + history.keys).firstOrNull { looksAlike(it, s.address) }
                        payments += Payment(out.value, s.address,
                            status = when { other != null -> RecipientStatus.OTHER_WALLET; times > 0 -> RecipientStatus.KNOWN; else -> RecipientStatus.NEW },
                            ownLabel = other, timesBefore = times,
                            alert = twin?.let { "疑似地址投毒：和本机地址或以前的收款地址 $it 首尾相同，但中间不同" })
                    }
                }
            }
        }

        // Listed with the other warnings on top as well: with many outputs the payment itself may be off screen.
        payments.forEachIndexed { i, p -> p.alert?.let { warnings += Risk.DANGER to "第 ${i + 1} 个收款：$it" } }

        val totalIn = psbt.inputs.sumOf { it.utxo.value }
        val totalOut = tx.outputs.sumOf { it.value }
        val fee = totalIn - totalOut
        if (totalIn > MAX_MONEY || totalOut > MAX_MONEY) throw RejectedException("金额合计超出比特币总量，拒绝签名")
        if (fee < 0) throw RejectedException("输出总额大于输入总额，交易无效，拒绝签名")

        // BIP143 signatures commit to the amount of their own input only. By lying about a different input in each of
        // two requests, an online phone could collect one valid signature per input for a transaction whose real fee
        // was never shown. The real amount of a coin with a valid signature is always one that was signed for it, so
        // the highest amount signed so far bounds the fee.
        val conflicts = conflicts(psbt, signedAmount)
        conflicts.forEach { i ->
            warnings += Risk.DANGER to
                "输入 ${i + 1} 的金额前后不一致：这次声明 ${formatBtc(psbt.inputs[i].utxo.value)}，本机以前为同一笔资金签过 ${formatBtc(signedAmount(tx.inputs[i].outPoint)!!)}。" +
                    "联网手机可能在伪造金额以骗取高额手续费，建议拒绝。"
        }
        // With a single input a false amount only makes the signature invalid.
        val unproven = psbt.inputs.count { !it.proven }
        if (unproven > 0 && psbt.inputs.size > 1) warnings +=
            if (historyLost) Risk.WARN to "$unproven 笔输入的金额只是联网手机的声明，而本机的金额记录曾经损坏或丢失，可能发现不了前后谎报。签名前请在可信的区块浏览器上核对每笔输入的金额。"
            else Risk.INFO to "$unproven 笔输入的金额只是联网手机的声明，本机无法证实。下面的手续费按这些金额和本机的签名记录计算。"
        val worstFee = worstFee(psbt, signedAmount)

        val vsize = tx.signedVsize
        val rate = worstFee.toDouble() / vsize
        val paid = payments.filter { it.status != RecipientStatus.SELF }.sumOf { it.amount }
        // What the fee takes out of the coins being spent. This is all there is to compare with when nothing is paid
        // to anyone else, so the limits are tighter then.
        val share = worstFee.toDouble() / (totalOut + worstFee)
        val feeRisk = when {
            rate > 500 || worstFee > 1_000_000 || (paid > 0 && worstFee >= paid && worstFee > 20_000) -> Risk.DANGER
            share >= 0.5 || (paid == 0L && share >= 0.25) -> Risk.DANGER
            rate > 100 || (paid > 0 && worstFee > paid / 10) || (paid == 0L && share > 0.05) -> Risk.WARN
            else -> Risk.INFO
        }
        if (feeRisk != Risk.INFO) warnings += feeRisk to "手续费偏高：${formatBtc(worstFee)}，费率约 ${formatOneDecimal(rate)} 聪/vB" +
            (if (paid > 0) "，相当于付款金额的 ${formatOneDecimal(worstFee * 100.0 / paid)}%" else "，占这次动用资金的 ${formatOneDecimal(share * 100)}%") + "。请和 BlueWallet 中设置的手续费核对。"
        if (rate < 1) warnings += Risk.WARN to "手续费率低于 1 聪/vB，可能很久都不会确认，或不被网络转发。"

        if (tx.lockTime != 0L && tx.inputs.any { it.sequence != 0xffffffffL }) warnings += Risk.WARN to
            (if (tx.lockTime < 500_000_000) "这笔交易在区块高度 ${tx.lockTime} 之后才能上链。" else "这笔交易在指定时间（Unix ${tx.lockTime}）之后才能上链。")
        if (tx.version >= 2 && tx.inputs.any { it.sequence and 0x80000000L == 0L && it.sequence and 0xffff != 0L })
            warnings += Risk.WARN to "这笔交易带有相对时间锁，需要等待一段时间才能上链。"

        val replaceable = tx.inputs.any { it.sequence < 0xfffffffeL }
        val fields = buildList {
            add(Field("输入总额（${tx.inputs.size} 个输入）", "${formatBtc(totalIn)}\n${formatSats(totalIn)}"))
            psbt.inputs.forEachIndexed { i, input ->
                add(Field("输入 ${i + 1} · ${accounts[i].label} · ${if (input.proven) "金额已由前序交易证实" else "金额由联网端声明"}",
                    "${formatBtc(input.utxo.value)}\n${accounts[i].address}\n${tx.inputs[i].outPoint}"))
            }
            add(Field("输出总额（${tx.outputs.size} 个输出）", "${formatBtc(totalOut)}\n${formatSats(totalOut)}"))
            change.forEach { add(Field("${it.label}（由本机推导）", "${formatBtc(it.amount)}\n${it.address}")) }
            add(Field("大小", "约 $vsize vB"))
            add(Field("加速 (RBF)", if (replaceable) "已声明可替换：未确认前可以提高手续费重发" else "未声明可替换（部分节点仍可能接受替换）"))
            add(Field("交易 ID", tx.txidHash.reversedArray().toHex()))
        }
        return Review(psbt, accounts, TxSummary(payments, change, fee, worstFee, rate, feeRisk, warnings, fields), conflicts)
    }

    /** Unproven inputs (as indexes) whose amount now differs from what was signed for the same coin before. */
    private fun conflicts(psbt: Psbt, signedAmount: (OutPoint) -> Long?): Set<Int> =
        psbt.inputs.indices.filter { i ->
            !psbt.inputs[i].proven && signedAmount(psbt.tx.inputs[i].outPoint).let { it != null && it != psbt.inputs[i].utxo.value }
        }.toSet()

    /** The fee if every input is really worth the most that was ever signed for it. Proven amounts are exact. */
    private fun worstFee(psbt: Psbt, signedAmount: (OutPoint) -> Long?): Long =
        psbt.inputs.withIndex().sumOf { (i, input) ->
            if (input.proven) input.utxo.value else maxOf(input.utxo.value, signedAmount(psbt.tx.inputs[i].outPoint) ?: 0)
        } - psbt.tx.outputs.sumOf { it.value }

    /** Refuses to release a signature when the fee bound or the amount conflicts that were reviewed have changed. */
    fun requireStillValid(review: Review, signedAmount: (OutPoint) -> Long?) {
        if (worstFee(review.psbt, signedAmount) != review.summary.worstFee || conflicts(review.psbt, signedAmount) != review.conflicts)
            throw RejectedException("审阅之后，本机的金额记录发生了变化，这次签名已作废。请重新扫描并审阅。")
    }

    /**
     * Signs every input with SIGHASH_ALL over the parsed transaction that was reviewed and returns the PSBT for the
     * online wallet. Each key is derived again from the seed and compared with the reviewed one, and each signature
     * is verified before it is returned.
     */
    fun sign(seed: ByteArray, review: Review): ByteArray {
        val sigs = review.accounts.mapIndexed { i, account ->
            val node = Bip32.derive(seed, account.path)
            try {
                if (!Secp256k1.publicKey(node.key).contentEquals(account.publicKey)) throw RejectedException("派生出的公钥与地址不一致，拒绝签名")
                val hash = review.psbt.tx.p2wpkhSigHash(i, account.pubKeyHash, review.psbt.inputs[i].utxo.value)
                val sig = Secp256k1.sign(node.key, hash)
                check(Secp256k1.verify(account.publicKey, hash, sig)) { "签名自检失败" }
                account.publicKey to sig.der() + byteArrayOf(Tx.SIGHASH_ALL.toByte())
            } finally {
                node.wipe()
            }
        }
        return review.psbt.signed(sigs)
    }

    /** The account an origin names, only when its declared public key is the one derived here. */
    private fun ownAccount(origins: List<KeyOrigin>, wallet: OwnWallet): Account? =
        origins.filter { it.fingerprint.contentEquals(wallet.fingerprint) }.firstNotNullOfOrNull { o ->
            wallet.keys.resolve(o.path)?.takeIf { it.publicKey.contentEquals(o.pubKey) }
        }

    /** Same kind of address with the same first and last 3 significant characters, but not the same address. */
    fun looksAlike(a: String, b: String): Boolean {
        if (a == b) return false
        fun prefix(s: String) = if (s.startsWith("bc1")) s.take(4) else s.take(1)
        val p = prefix(a)
        return p == prefix(b) && a.drop(p.length).take(3) == b.drop(p.length).take(3) && a.takeLast(3) == b.takeLast(3)
    }

    private fun describeData(d: ByteArray): String = if (d.isEmpty()) "（空）" else d.toHex().chunked(64).joinToString("\n")
}
