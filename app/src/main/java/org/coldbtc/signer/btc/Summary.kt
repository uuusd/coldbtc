package org.coldbtc.signer.btc

enum class Risk { INFO, WARN, DANGER }

/** SELF is the signing wallet itself; OTHER_WALLET another wallet on this device, which the signing wallet still pays. */
enum class RecipientStatus { SELF, OTHER_WALLET, KNOWN, NEW }

/** An output that is not change of the signing wallet. [address] is null for OP_RETURN data. */
class Payment(
    val amount: Long,
    val address: String?,
    val status: RecipientStatus,
    val ownLabel: String? = null,
    val timesBefore: Int = 0,
    /** Shown in red: look-alike address, destroyed value. */
    val alert: String? = null,
    val data: String? = null,
)

/** An output on this wallet's change branch, proven by deriving it on this device. */
class Change(val amount: Long, val address: String, val label: String)

class Field(val label: String, val value: String, val highlight: Boolean = false)

class TxSummary(
    val payments: List<Payment>,
    val change: List<Change>,
    val fee: Long,
    /** The most this transaction can really cost given every amount ever signed for its inputs; [fee] when no conflict. */
    val worstFee: Long,
    val feeRate: Double,
    val feeRisk: Risk,
    val warnings: List<Pair<Risk, String>>,
    val fields: List<Field>,
) {
    val worstRisk: Risk = (warnings.map { it.first } + feeRisk).max()
    val needsAcknowledgement: Boolean get() = worstRisk == Risk.DANGER
    /** What leaves the signing wallet, without the fee. */
    val sent: Long get() = payments.filter { it.status != RecipientStatus.SELF }.sumOf { it.amount }
    /** Everything the signing wallet loses, at worst. */
    val spent: Long get() = sent + worstFee
    /**
     * Payments (as indexes) to confirm one by one before signing: all that leave the wallet when there is more than one,
     * because an extra or changed recipient is easily missed in a list that scrolls. Empty for an ordinary payment.
     */
    val toConfirm: List<Int> get() = leaving.takeIf { it.size > 1 }.orEmpty()
    /** Every payment (as indexes) that leaves the signing wallet. */
    val leaving: List<Int> get() = payments.indices.filter { payments[it].status != RecipientStatus.SELF }
    /** Addresses to remember once signed. */
    val recipients: List<String> get() = payments.filter { it.status != RecipientStatus.SELF && it.status != RecipientStatus.OTHER_WALLET }.mapNotNull { it.address }
}

// Fixed locale: some system languages write numbers in their own digits, which cannot be compared with BlueWallet.
fun formatBtc(sats: Long): String = "%d.%08d BTC".format(java.util.Locale.US, sats / COIN, sats % COIN)
fun formatOneDecimal(v: Double): String = "%.1f".format(java.util.Locale.US, v)
fun formatSats(sats: Long): String = "%,d sat".format(java.util.Locale.US, sats)
