package org.coldbtc.signer

import org.coldbtc.signer.btc.OutPoint
import org.coldbtc.signer.btc.Risk
import org.coldbtc.signer.btc.TxSummary
import org.coldbtc.signer.crypto.hexToBytes
import org.coldbtc.signer.crypto.toHex
import org.coldbtc.signer.vault.BtcKeys
import org.coldbtc.signer.vault.OwnWallet
import org.coldbtc.signer.vault.RejectedException
import org.coldbtc.signer.vault.SignLogic
import org.coldbtc.signer.vault.WalletStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** Review of 0.1.0: the behaviour 0.1.1 must have instead. */
class AuditFixes20270101Test {
    private val r0 = KEYS.account(false, 0)
    private val r1 = KEYS.account(false, 1)
    private fun rejected(f: () -> Unit) = runCatching(f).exceptionOrNull().let { assertTrue("$it", it is RejectedException); it!!.message!! }

    // M01
    private fun consolidate(input: Long, back: Long): TxSummary = review(psbt(listOf(In(r0, input)), listOf(changeOut(back)))).summary

    @Test fun consolidationFeeIsComparedWithTheCoinsSpent() {
        val report = consolidate(10_000, 1_000) // the report's sample: 90 % fee, nothing paid out
        assertEquals(Risk.DANGER, report.feeRisk); assertTrue(report.needsAcknowledgement)
        assertEquals(9_000L, report.spent); assertEquals(0L, report.sent)
        assertTrue(report.warnings.any { it.second.contains("90.0% of the coins spent") })
        assertEquals(Risk.DANGER, consolidate(10_000, 5_000).feeRisk)
        assertEquals(Risk.DANGER, consolidate(10_000, 7_500).feeRisk)
        assertEquals(Risk.WARN, consolidate(10_000, 9_000).feeRisk)
        assertEquals(Risk.INFO, consolidate(100_000, 99_000).feeRisk)
    }

    @Test fun feeShareCoversSelfTransfersMixedOutputsAndSeveralInputs() {
        // To another wallet on this device.
        assertTrue(review(psbt(listOf(In(r0, 10_000)), listOf(Out(1_000, OTHER.keys.first.script)))).summary.needsAcknowledgement)
        // A token payment next to a large fee.
        assertTrue(review(psbt(listOf(In(r0, 20_000)), listOf(Out(1_000, STRANGER)))).summary.needsAcknowledgement)
        assertTrue(review(psbt(listOf(In(r0, 5_000), In(r1, 5_000, vout = 1)), listOf(changeOut(3_000)))).summary.needsAcknowledgement)
        // An ordinary payment stays quiet.
        assertFalse(review(psbt(listOf(In(r0, 100_000)), listOf(Out(50_000, STRANGER), changeOut(49_000)))).summary.needsAcknowledgement)
    }

    // H01
    @Test fun alertOnALatePaymentIsAlsoAWarningOnTop() {
        val outs = List(12) { Out(8_000, "0014".hexToBytes() + ByteArray(20) { i -> (it * 20 + i).toByte() }) } + Out(500, "6a0101".hexToBytes())
        val s = review(psbt(listOf(In(r0, 100_000)), outs)).summary
        assertTrue(s.warnings.any { it.first == Risk.DANGER && it.second.startsWith("Payment 13") && it.second.contains("destroyed permanently") })
        assertTrue(s.needsAcknowledgement); assertEquals(100_000L, s.spent)
    }

    @Test fun fullChangeAddressIsInTheDetails() {
        val s = review(psbt(listOf(In(r0, 100_000)), listOf(Out(50_000, STRANGER), changeOut(49_000, 7)))).summary
        assertTrue(s.fields.single { it.label.startsWith("Change #7") }.value.contains(KEYS.account(true, 7).address))
    }

    // M03
    @Test fun ownIndexesTheWalletScreenCannotListAreRed() {
        for (i in listOf(0, 20, 499, 500, 999, 2_000_000)) {
            val c = review(psbt(listOf(In(r0, 100_000)), listOf(changeOut(99_000, i)))).summary
            val a = KEYS.account(false, i)
            val r = review(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, a.script, listOf(origin(a, 2)))))).summary
            assertEquals("change $i", i >= 500, c.needsAcknowledgement); assertEquals("receive $i", i >= 500, r.needsAcknowledgement)
        }
    }

    // M02
    @Test fun signatureIsNotReleasedWhenTheFeeBoundMoved() {
        val rv = review(psbt(listOf(In(r0, 51_000), In(r1, 100, vout = 1)), listOf(Out(50_000, STRANGER))))
        val b = rv.psbt.tx.inputs[1].outPoint
        fun check(m: Map<OutPoint, Long>) = SignLogic.requireStillValid(rv) { m[it] }
        check(emptyMap()); check(rv.coins) // nothing changed
        // A new conflict, even one that does not raise the bound (0.1.2 audit, R04).
        assertTrue(rejected { check(mapOf(b to 50L)) }.contains("scan and review again"))
        assertTrue(rejected { check(mapOf(b to 100_000_000L)) }.contains("scan and review again"))
    }

    // H02
    @Test fun checksumCoversEveryPartOfTheRecord() {
        val k = KEYS.serialize(); val fp = MFP.toHex(); val sum = BtcKeys.checksum("0a0b0c0d", fp, k)
        assertEquals(sum, BtcKeys.checksum("0a0b0c0d", fp, k))
        val foreign = OTHER.keys.serialize() // valid keys, wrong wallet
        for (other in listOf(BtcKeys.checksum("0a0b0c0e", fp, k), BtcKeys.checksum("0a0b0c0d", OTHER.fingerprint.toHex(), k), BtcKeys.checksum("0a0b0c0d", fp, foreign)))
            assertFalse(sum == other)
    }

    // L04
    @Test fun damagedKeyRecordsAreRefused() {
        val good = KEYS.serialize(); val (fp, key, chain) = good.split(":")
        assertEquals(good, BtcKeys.deserialize(good).serialize())
        for (bad in listOf("", "$fp:$key", "${fp}00:$key:$chain", "$fp:${key.drop(2)}:$chain", "$fp:$key:${chain.dropLast(2)}", "$fp:05${key.drop(2)}:$chain", "$fp:02${"ff".repeat(32)}:$chain", "zz${fp.drop(2)}:$key:$chain"))
            assertTrue(bad, runCatching { BtcKeys.deserialize(bad) }.isFailure)
    }

    // L01
    @Test fun walletIdInUseIsNeverReused() {
        val ids = listOf("aaaaaaaa", "bbbbbbbb", "aaaaaaaa", "cccccccc").iterator()
        assertEquals("cccccccc", WalletStore.freshId({ ids.next() }) { it in setOf("aaaaaaaa", "bbbbbbbb") })
    }

    @Test fun fingerprintCollisionIsSettledByTheKey() {
        val twin = OwnWallet("twin", MFP, OTHER.keys) // same 4-byte fingerprint, other keys
        val p = SignLogic.parse(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, STRANGER))))
        assertSame(WALLET, SignLogic.route(p, listOf(twin, WALLET)))
        // Without the right wallet the request is still refused, not signed with the wrong keys.
        assertTrue(rejected { SignLogic.review(p, SignLogic.route(p, listOf(twin)), listOf(twin), emptyMap()) { null } }.contains("not a bc1q address of this wallet"))
    }

    // L02
    @Test fun strictFieldsTotalsAndEmptyReferences() {
        val f = In(r0, 100_000).fields
        val late = psbt(listOf(In(r0, 100_000, fields = f + (byteArrayOf(1, 9) to txOut(5, r0.script)))), listOf(Out(99_000, STRANGER)))
        assertTrue(rejected { review(late) }.contains("Malformed PSBT field"))
        val max = 21_000_000L * 100_000_000
        assertTrue(rejected { review(psbt(listOf(In(r0, max), In(r1, max, vout = 1)), listOf(Out(max, STRANGER)))) }.contains("add up to more"))
        assertTrue(rejected { review(psbt(listOf(In(r0, 100_000, hash = ByteArray(32), vout = 0xffffffffL)), listOf(Out(99_000, STRANGER)))) }.contains("does not refer to any coin"))
    }

    // L03
    @Test fun replaceabilityIsWordedAsADeclaration() {
        fun rbf(seq: Long) = review(psbt(listOf(In(r0, 100_000, seq)), listOf(Out(99_000, STRANGER)))).summary.fields.single { "RBF" in it.label }.value
        assertTrue(rbf(0x80000000L).startsWith("Signalled")); assertTrue(rbf(0xffffffffL).startsWith("Not signalled"))
    }
}
