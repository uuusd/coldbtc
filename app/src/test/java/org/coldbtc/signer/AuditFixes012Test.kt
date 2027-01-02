package org.coldbtc.signer

import org.coldbtc.signer.btc.OutPoint
import org.coldbtc.signer.btc.RecipientStatus
import org.coldbtc.signer.btc.Risk
import org.coldbtc.signer.crypto.hexToBytes
import org.coldbtc.signer.vault.RejectedException
import org.coldbtc.signer.vault.SignedCoins
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Reviews of 0.1.2 (R numbers): the behaviour 0.1.3 must have instead. */
class AuditFixes012Test {
    private val r0 = KEYS.account(false, 0)
    private val r1 = KEYS.account(false, 1)
    private fun rejected(f: () -> Unit) = runCatching(f).exceptionOrNull().let { assertTrue("$it", it is RejectedException); it!!.message!! }

    // R02
    @Test fun payingAnotherWalletOnThisDeviceCountsAsSpent() {
        for (i in listOf(0, 99, 100)) {
            val s = review(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, OTHER.keys.account(false, i).script)))).summary
            assertEquals("#$i", 99_000L, s.sent); assertEquals("#$i", 100_000L, s.spent)
            assertEquals(if (i < 100) RecipientStatus.OTHER_WALLET else RecipientStatus.NEW, s.payments.single().status)
            assertEquals(if (i < 100) 0 else 1, s.recipients.size)
        }
        val self = review(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, r1.script)))).summary
        assertEquals(0L, self.sent); assertEquals(1_000L, self.spent)
    }

    // R01
    @Test fun severalPaymentsAreConfirmedOneByOne() {
        fun steps(vararg o: Out) = review(psbt(listOf(In(r0, 100_000)), o.toList())).summary.toConfirm
        val pay = Out(10_000, STRANGER)
        assertEquals(emptyList<Int>(), steps(pay, changeOut(89_000)))
        assertEquals(emptyList<Int>(), steps(pay, Out(50_000, r1.script), changeOut(39_000))) // own address: nothing leaves
        assertEquals(listOf(0, 2), steps(pay, Out(50_000, r1.script), Out(39_000, OTHER.keys.first.script)))
        assertEquals(listOf(0, 1), steps(pay, Out(0, "6a0101".hexToBytes()), changeOut(89_000)))
        assertEquals(12, steps(*Array(12) { Out(8_000, STRANGER) }).size)
    }

    // R04
    private val two = psbt(listOf(In(r0, 60_000), In(r1, 40_000, vout = 1)), listOf(Out(50_000, STRANGER), changeOut(49_000)))

    @Test fun unprovenAmountsAreSaidOutsideTheDetails() {
        val s = review(two).summary
        assertEquals(Risk.INFO, s.worstRisk)
        assertTrue(s.warnings.single().let { it.first == Risk.INFO && it.second.startsWith("The amounts of 2 input(s)") })
        assertTrue(review(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, STRANGER)))).summary.warnings.isEmpty())
    }

    @Test fun lostAmountRecordNeedsAnAcknowledgement() {
        val p = org.coldbtc.signer.vault.SignLogic.parse(two)
        val s = org.coldbtc.signer.vault.SignLogic.review(p, WALLET, listOf(WALLET), emptyMap(), historyLost = true) { null }.summary
        assertEquals(Risk.DANGER, s.worstRisk); assertTrue(s.needsAcknowledgement); assertTrue(s.warnings.single().second.contains("damaged or lost"))
        // A single input needs no record: a false amount only makes the signature invalid.
        val one = org.coldbtc.signer.vault.SignLogic.parse(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, STRANGER))))
        assertFalse(org.coldbtc.signer.vault.SignLogic.review(one, WALLET, listOf(WALLET), emptyMap(), historyLost = true) { null }.summary.needsAcknowledgement)
    }

    @Test fun lossOfTheAmountRecordIsNoticed() {
        val coins = StoreRepairTest.FakePrefs(); val mark = StoreRepairTest.FakePrefs()
        val rv = review(two)
        assertFalse(SignedCoins(coins, mark).lost) // new device
        assertFalse(SignedCoins(coins, mark).also { it.release(rv) }.lost)
        assertFalse(SignedCoins(coins, mark).lost)
        coins.map.clear() // what Android makes of a damaged file
        assertTrue(SignedCoins(coins, mark).lost)
        SignedCoins(coins, mark).release(rv)
        assertTrue(SignedCoins(coins, mark).lost) // the older amounts are still missing
        // Upgrade from 0.1.2: records without a mark.
        val old = StoreRepairTest.FakePrefs().also { it.map["${OutPoint("aa", 0)}"] = 5L }; val m2 = StoreRepairTest.FakePrefs()
        assertFalse(SignedCoins(old, m2).lost)
        old.map.clear(); assertTrue(SignedCoins(old, m2).lost)
    }

    // R10
    @Test fun version2FieldsAreRefusedInVersion0() {
        val ins = listOf(In(r0, 100_000)); val outs = listOf(Out(99_000, STRANGER))
        for (t in 2..6) assertTrue(rejected { review(psbt(ins, outs, global = listOf(byteArrayOf(t.toByte()) to u32(2)))) }.contains("version 2"))
        for (t in 0x0e..0x12) assertTrue(rejected { review(psbt(listOf(In(r0, 100_000, fields = ins[0].fields + (byteArrayOf(t.toByte()) to u32(0)))), outs)) }.contains("version 2"))
        for (t in 3..4) assertTrue(rejected { review(psbt(ins, listOf(Out(99_000, STRANGER, listOf(byteArrayOf(t.toByte()) to u32(0)))))) }.contains("version 2"))
        // Field types use the shortest encoding; unknown but well-formed fields are still allowed.
        assertTrue(rejected { review(psbt(ins, outs, global = listOf("fd0200".hexToBytes() to u32(2)))) }.contains("Non-canonical"))
        review(psbt(ins, outs, global = listOf("fdfe00".hexToBytes() to u32(2), "fc0161".hexToBytes() to u32(2))))
    }
}
