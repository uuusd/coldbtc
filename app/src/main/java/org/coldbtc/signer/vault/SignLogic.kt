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
        throw RejectedException("${e.message}. Refusing to sign")
    } catch (e: Exception) {
        throw RejectedException("Cannot parse the signing request (${e.message}). Refusing to sign blindly")
    }

    /**
     * The one wallet every input names by its master fingerprint. A fingerprint is only 4 bytes, so among wallets that
     * share it the one that really holds the first input's key is taken.
     */
    fun route(psbt: Psbt, wallets: List<OwnWallet>): OwnWallet {
        val declared = psbt.inputs.map { i -> i.origins.map { it.fingerprint.toHex() }.toSet() }
        if (declared.any { it.isEmpty() }) throw RejectedException("The request has no derivation path, so the wallet for signing cannot be determined. Import the wallet into BlueWallet again with the connect QR code of this device.")
        val named = wallets.filter { w -> val fp = w.fingerprint.toHex(); declared.all { fp in it } }
        if (named.isNotEmpty()) return named.firstOrNull { ownAccount(psbt.inputs[0].origins, it) != null } ?: named[0]
        val all = declared.flatten().toSet()
        if (all == setOf("00000000")) throw RejectedException("This wallet has no master fingerprint in BlueWallet (it may have been imported by pasting a zpub). Delete it there and import it again with the connect QR code of this device.")
        throw RejectedException("There is no wallet with master fingerprint ${all.joinToString(", ")} on this device, or the request mixes coins of several wallets.")
    }

    /**
     * @param all every wallet on this device, to recognise transfers between them.
     * @param history how often each address was signed for before.
     * @param signedAmount the highest amount ever signed for a coin, or null (see [SignedCoins]).
     * @param historyLost the record behind [signedAmount] was damaged or lost at some point.
     */
    fun review(psbt: Psbt, wallet: OwnWallet, all: List<OwnWallet>, history: Map<String, Int>, historyLost: Boolean = false, signedAmount: (OutPoint) -> Long?): Review {
        val tx = psbt.tx
        if (tx.version !in 1L..3L) throw RejectedException("Unsupported transaction version ${tx.version}. Refusing to sign")
        val warnings = mutableListOf<Pair<Risk, String>>()

        val accounts = psbt.inputs.mapIndexed { i, input ->
            ownAccount(input.origins, wallet)?.takeIf { it.script.contentEquals(input.utxo.script) }
                ?: throw RejectedException("Input ${i + 1} is not a bc1q address of this wallet (${wallet.name}). Refusing to sign")
        }

        val payments = mutableListOf<Payment>()
        val change = mutableListOf<Change>()
        val ownAddresses by lazy { all.flatMap { w -> w.keys.window.values.map { it.address } }.toSet() }
        tx.outputs.forEachIndexed { i, out ->
            val declared = ownAccount(psbt.outputs[i].origins, wallet)
            // An honest wallet never claims our key for a script that is not ours.
            if (psbt.outputs[i].origins.any { it.fingerprint.contentEquals(wallet.fingerprint) } && declared?.script?.contentEquals(out.script) != true)
                throw RejectedException("Output ${i + 1} claims to be change of this wallet, but its address was not derived from the keys on this device. The online phone may be compromised. Refusing to sign.")
            val hex = out.script.toHex()
            val here = declared ?: wallet.keys.window[hex]
            when (val s = Script.parse(out.script)) {
                null -> throw RejectedException("Output ${i + 1} uses an unknown script. Refusing to sign blindly")
                is Script.Data -> payments += Payment(out.value, null, RecipientStatus.NEW, data = describeData(s.data),
                    alert = if (out.value > 0) "The ${formatBtc(out.value)} in this output will be destroyed permanently" else null)
                is Script.Pay -> when {
                    here != null && here.change -> {
                        change += Change(out.value, here.address, here.label)
                        if (here.index >= MAX_INDEX) warnings += Risk.DANGER to
                            "The number of the change address is abnormally high (#${here.index}). A wallet restored from the recovery words may not find this money. This is not normal; you should reject it."
                    }
                    here != null -> {
                        payments += Payment(out.value, s.address, RecipientStatus.SELF, ownLabel = "${wallet.name} ${here.label}")
                        if (here.index >= MAX_INDEX) warnings += Risk.DANGER to
                            "The number of the receive address is abnormally high (#${here.index}). A wallet restored from the recovery words may not find this money. This is not normal; you should reject it."
                    }
                    else -> {
                        val other = all.firstNotNullOfOrNull { w -> w.keys.window[hex]?.let { "${w.name} ${it.label}" } }
                        val times = history[s.address] ?: 0
                        val twin = if (other != null) null else (ownAddresses + history.keys).firstOrNull { looksAlike(it, s.address) }
                        payments += Payment(out.value, s.address,
                            status = when { other != null -> RecipientStatus.OTHER_WALLET; times > 0 -> RecipientStatus.KNOWN; else -> RecipientStatus.NEW },
                            ownLabel = other, timesBefore = times,
                            alert = twin?.let { "Possible address poisoning: same start and end as your own or an earlier recipient address $it, but a different middle" })
                    }
                }
            }
        }

        // Listed with the other warnings on top as well: with many outputs the payment itself may be off screen.
        payments.forEachIndexed { i, p -> p.alert?.let { warnings += Risk.DANGER to "Payment ${i + 1}: $it" } }

        val totalIn = psbt.inputs.sumOf { it.utxo.value }
        val totalOut = tx.outputs.sumOf { it.value }
        val fee = totalIn - totalOut
        if (totalIn > MAX_MONEY || totalOut > MAX_MONEY) throw RejectedException("The amounts add up to more than the total Bitcoin supply. Refusing to sign")
        if (fee < 0) throw RejectedException("The outputs exceed the inputs, so the transaction is invalid. Refusing to sign")

        // BIP143 signatures commit to the amount of their own input only. By lying about a different input in each of
        // two requests, an online phone could collect one valid signature per input for a transaction whose real fee
        // was never shown. The real amount of a coin with a valid signature is always one that was signed for it, so
        // the highest amount signed so far bounds the fee.
        val conflicts = conflicts(psbt, signedAmount)
        conflicts.forEach { i ->
            warnings += Risk.DANGER to
                "The amount of input ${i + 1} is inconsistent: the request now declares ${formatBtc(psbt.inputs[i].utxo.value)}, but this device signed ${formatBtc(signedAmount(tx.inputs[i].outPoint)!!)} for the same coin before. " +
                    "The online phone may be faking amounts to cause a very high fee. You should reject this."
        }
        // With a single input a false amount only makes the signature invalid.
        val unproven = psbt.inputs.count { !it.proven }
        if (unproven > 0 && psbt.inputs.size > 1) warnings +=
            if (historyLost) Risk.DANGER to "The amounts of $unproven input(s) are only claims of the online phone, and this device's record of amounts was damaged or lost, so it may miss a false claim. Before signing, check the amount of every input in a block explorer you trust."
            else Risk.INFO to "The amounts of $unproven input(s) are only claims of the online phone; this device cannot prove them. The fee below is based on these amounts and on this device's signing record."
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
        if (feeRisk != Risk.INFO) warnings += feeRisk to "High fee: ${formatBtc(worstFee)}, about ${formatOneDecimal(rate)} sat/vB" +
            (if (paid > 0) ", ${formatOneDecimal(worstFee * 100.0 / paid)}% of the payment" else ", ${formatOneDecimal(share * 100)}% of the coins spent") + ". Compare it with the fee set in BlueWallet."
        if (rate < 1) warnings += Risk.WARN to "The fee rate is below 1 sat/vB: the transaction may stay unconfirmed for a long time or not be relayed."

        if (tx.lockTime != 0L && tx.inputs.any { it.sequence != 0xffffffffL }) warnings += Risk.WARN to
            (if (tx.lockTime < 500_000_000) "This transaction can only be mined after block height ${tx.lockTime}." else "This transaction can only be mined after a certain time (Unix ${tx.lockTime}).")
        if (tx.version >= 2 && tx.inputs.any { it.sequence and 0x80000000L == 0L && it.sequence and 0xffff != 0L })
            warnings += Risk.WARN to "This transaction has a relative time lock and can only be mined after a waiting time."

        val replaceable = tx.inputs.any { it.sequence < 0xfffffffeL }
        val fields = buildList {
            add(Field("Total of ${tx.inputs.size} input(s)", "${formatBtc(totalIn)}\n${formatSats(totalIn)}"))
            psbt.inputs.forEachIndexed { i, input ->
                add(Field("Input ${i + 1} · ${accounts[i].label} · ${if (input.proven) "amount proven by the previous transaction" else "amount declared by the online device"}",
                    "${formatBtc(input.utxo.value)}\n${accounts[i].address}\n${tx.inputs[i].outPoint}"))
            }
            add(Field("Total of ${tx.outputs.size} output(s)", "${formatBtc(totalOut)}\n${formatSats(totalOut)}"))
            change.forEach { add(Field("${it.label} (derived on this device)", "${formatBtc(it.amount)}\n${it.address}")) }
            add(Field("Size", "about $vsize vB"))
            add(Field("Replace-by-fee (RBF)", if (replaceable) "Signalled: can be sent again with a higher fee until confirmed" else "Not signalled (some nodes may still accept a replacement)"))
            add(Field("Transaction ID", tx.txidHash.reversedArray().toHex()))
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
            throw RejectedException("This device's record of amounts changed after the review, so this signature was discarded. Please scan and review again.")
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
                if (!Secp256k1.publicKey(node.key).contentEquals(account.publicKey)) throw RejectedException("The derived public key does not match the address. Refusing to sign")
                val hash = review.psbt.tx.p2wpkhSigHash(i, account.pubKeyHash, review.psbt.inputs[i].utxo.value)
                val sig = Secp256k1.sign(node.key, hash)
                check(Secp256k1.verify(account.publicKey, hash, sig)) { "The self-check of the signature failed" }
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

    private fun describeData(d: ByteArray): String = if (d.isEmpty()) "(empty)" else d.toHex().chunked(64).joinToString("\n")
}
