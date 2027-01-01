package org.coldbtc.signer.vault

import android.content.Context
import android.content.SharedPreferences
import org.coldbtc.signer.btc.OutPoint

/**
 * Addresses this device has signed payments to, with a count. Used to tell a first-time recipient from a known one
 * and to flag look-alike (address-poisoning) recipients. Public data only.
 */
class AddressBook(context: Context) {
    private val prefs = context.getSharedPreferences("recipients", Context.MODE_PRIVATE)

    fun history(): Map<String, Int> = prefs.all.mapNotNull { (k, v) -> (v as? Int)?.let { k to it } }.toMap()

    /** Records the recipients of a signed transaction. Returns false when the write did not reach the disk. */
    fun remember(recipients: List<String>): Boolean {
        if (recipients.isEmpty()) return true
        return saved { recipients.distinct().forEach { putInt(it, prefs.getInt(it, 0) + 1) } }
    }

    /** False when the records could not be cleared; they are then still shown. */
    fun clear(): Boolean = saved { clear() }

    private fun saved(block: android.content.SharedPreferences.Editor.() -> Unit): Boolean =
        try { prefs.commitOrRestore(block); true } catch (_: StorageException) { false }

    val size: Int get() = prefs.all.size
}

/**
 * The highest amount ever signed for each coin (previous output). BlueWallet does not send the previous transactions,
 * so amounts are only claims; remembering them bounds the fee a dishonest online phone could obtain by combining
 * signatures from several requests (see [SignLogic.review]). Security data, so it is not part of "clear records".
 */
class SignedCoins internal constructor(private val prefs: SharedPreferences, private val mark: SharedPreferences) {
    constructor(context: Context) : this(
        context.getSharedPreferences("signed_coins", Context.MODE_PRIVATE), context.getSharedPreferences("signed_coins_mark", Context.MODE_PRIVATE))

    /**
     * True when the record was there once and is gone. Android opens a damaged settings file as an empty one without
     * any error, so a separate file remembers that there was something. Stays true: older amounts cannot come back.
     */
    val lost: Boolean

    init {
        val state = mark.getString(STATE, null)
        when {
            prefs.all.isEmpty() && state == KEPT -> { lost = true; setState(LOST) }
            else -> { lost = state == LOST; if (prefs.all.isNotEmpty() && state == null) setState(KEPT) }
        }
    }

    /** Best effort: when it fails, the next start or signature tries again. */
    private fun setState(s: String) { try { mark.commitOrRestore { putString(STATE, s) } } catch (_: StorageException) {} }

    fun amount(coin: OutPoint): Long? = prefs.getLong(coin.toString(), -1).takeIf { it >= 0 }

    /**
     * Checks that the reviewed fee bound still holds and records the signed amounts, as one step. Must succeed before
     * the signature is shown; throws [RejectedException] or [StorageException] otherwise.
     */
    fun release(review: Review) = synchronized(LOCK) {
        SignLogic.requireStillValid(review, ::amount)
        prefs.commitOrRestore { review.coins.forEach { (c, v) -> putLong(c.toString(), maxOf(v, amount(c) ?: 0)) } }
        if (!mark.contains(STATE)) setState(KEPT)
    }

    private companion object {
        val LOCK = Any()
        const val STATE = "state"
        const val KEPT = "kept"
        const val LOST = "lost"
    }
}
