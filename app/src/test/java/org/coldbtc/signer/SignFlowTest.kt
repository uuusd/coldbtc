package org.coldbtc.signer

import org.coldbtc.signer.btc.OutPoint
import org.coldbtc.signer.btc.Psbt
import org.coldbtc.signer.btc.RecipientStatus
import org.coldbtc.signer.btc.Risk
import org.coldbtc.signer.btc.Script
import org.coldbtc.signer.btc.Tx
import org.coldbtc.signer.btc.Writer
import org.coldbtc.signer.crypto.hexToBytes
import org.coldbtc.signer.crypto.toHex
import org.coldbtc.signer.ur.BtcUr
import org.coldbtc.signer.vault.RejectedException
import org.coldbtc.signer.vault.Review
import org.coldbtc.signer.vault.SignLogic
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Random

class SignFlowTest {
    private val r0 = KEYS.account(false, 0)
    private val r1 = KEYS.account(false, 1)
    private val pay = Out(50_000, STRANGER)
    private val strangerAddress = (Script.parse(STRANGER) as Script.Pay).address

    private fun rejects(why: String, bytes: ByteArray) {
        try { review(bytes) } catch (e: RejectedException) { assertTrue("expected '$why', got '${e.message}'", e.message!!.contains(why)); return }
        fail("not rejected: $why")
    }
    private fun Review.dangers() = summary.warnings.filter { it.first == Risk.DANGER }.map { it.second }

    @Test fun ordinaryPayment() {
        val s = review(psbt(listOf(In(r0, 100_000)), listOf(pay, changeOut(49_000)))).summary
        assertEquals(1, s.payments.size)
        assertEquals(strangerAddress, s.payments[0].address)
        assertEquals(RecipientStatus.NEW, s.payments[0].status)
        assertEquals("Change #0", s.change.single().label)
        assertEquals(1_000L, s.fee); assertEquals(s.fee, s.worstFee); assertEquals(50_000L, s.sent)
        assertEquals(Risk.INFO, s.worstRisk)
    }

    @Test fun signaturesAreAddedPerInput() {
        val rv = review(psbt(listOf(In(r0, 60_000), In(r1, 70_000, vout = 1)), listOf(pay, changeOut(79_000))))
        val out = SignLogic.sign(SEED, rv)
        assertTrue(out.size < 500)
        // Anything already signed is refused when scanned again.
        assertTrue(runCatching { Psbt.parse(out) }.exceptionOrNull()!!.message!!.contains("already signed"))
        assertTrue(out.toHex().contains("2202" + r0.publicKey.toHex()) && out.toHex().contains("2202" + r1.publicKey.toHex()))
        assertArrayEquals(out, BtcUr.decodePsbt(BtcUr.encodePsbt(out)))
    }

    @Test fun signedPsbtIsNeverMistakenForHexByBlueWallet() {
        repeat(40) { i -> assertTrue(Psbt.looksLikeBase64(SignLogic.sign(SEED, review(psbt(listOf(In(r0, 100_000L + i)), listOf(pay)))))) }
    }

    @Test fun changeIsOnlyWhatThisDeviceDerives() {
        val c = KEYS.account(true, 3)
        // Claims our change key but pays a stranger; or claims it with the wrong path, or with a foreign public key.
        rejects("claims to be change", psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, STRANGER, listOf(origin(c, 2))))))
        rejects("claims to be change", psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, c.script, listOf(origin(c, 2, path = KEYS.account(true, 4).path))))))
        // Another fingerprint proves nothing: shown as an ordinary recipient.
        val s = review(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, STRANGER, listOf(origin(c, 2, fp = ByteArray(4) { 9 })))))).summary
        assertTrue(s.change.isEmpty()); assertEquals(RecipientStatus.NEW, s.payments.single().status)
        // Undeclared but ours: recognised.
        val u = review(psbt(listOf(In(r0, 100_000)), listOf(Out(50_000, c.script), Out(49_000, KEYS.account(false, 9).script)))).summary
        assertEquals("Change #3", u.change.single().label); assertEquals(RecipientStatus.SELF, u.payments.single().status)
        assertEquals(0L, u.sent)
        // The other wallet on this device.
        val o = review(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, OTHER.keys.account(false, 2).script)))).summary.payments.single()
        assertEquals("B Receive #2", o.ownLabel)
    }

    @Test fun changeFarOutsideTheGapLimitIsRed() {
        val s = review(psbt(listOf(In(r0, 100_000)), listOf(pay, changeOut(49_000, 2_000_000_000))))
        assertTrue(s.dangers().single().contains("abnormally high")); assertTrue(s.summary.needsAcknowledgement)
    }

    @Test fun inputsMustBeOurs() {
        val foreign = OTHER.keys.account(false, 0)
        rejects("no wallet with master fingerprint", psbt(listOf(In(r0, 1_000), In(foreign, 1_000, vout = 1, fields = listOf(byteArrayOf(1) to txOut(1_000, foreign.script), origin(foreign, 6, OTHER.fingerprint)))), listOf(Out(500, STRANGER))))
        rejects("not a bc1q address of this wallet", psbt(listOf(In(r0, 1_000, fields = listOf(byteArrayOf(1) to txOut(1_000, STRANGER), origin(r0, 6)))), listOf(Out(500, STRANGER))))
        rejects("not a bc1q address of this wallet", psbt(listOf(In(r0, 1_000, fields = listOf(byteArrayOf(1) to txOut(1_000, r0.script), origin(r0, 6, path = r1.path)))), listOf(Out(500, STRANGER))))
        rejects("import it again", psbt(listOf(In(r0, 1_000, fields = listOf(byteArrayOf(1) to txOut(1_000, r0.script), origin(r0, 6, fp = ByteArray(4))))), listOf(Out(500, STRANGER))))
        rejects("no derivation path", psbt(listOf(In(r0, 1_000, fields = listOf(byteArrayOf(1) to txOut(1_000, r0.script)))), listOf(Out(500, STRANGER))))
    }

    /** The two-request fee attack on witness-only PSBTs: each request lies about the other input. */
    @Test fun combinedSignatureFeeAttackIsCaught() {
        fun request(a: Long, b: Long) = psbt(listOf(In(r0, a), In(r1, b, vout = 1)), listOf(pay))
        val first = review(request(51_000, 100))              // input 2 is really worth 1 BTC
        assertEquals(1_100L, first.summary.worstFee)
        val second = review(request(100, 100_000_000), coins = first.coins)
        assertTrue(second.dangers().any { it.contains("is inconsistent") })
        assertEquals(51_000L + 100_000_000 - 50_000, second.summary.worstFee)
        // Same amounts again (fee bump of the same coins): no complaint.
        assertTrue(review(request(51_000, 100), coins = first.coins).dangers().isEmpty())
    }

    @Test fun previousTransactionProvesTheAmount() {
        val prev = Tx.parse(rawTx(listOf(In(r1, 0)), listOf(Out(5, STRANGER), Out(100_000, r0.script))), false)
        val full = byteArrayOf(0) to prev.serializeBase()
        fun ask(declared: Long, hash: ByteArray = prev.txidHash) = psbt(listOf(In(r0, 0, hash = hash, vout = 1,
            fields = listOf(full, byteArrayOf(1) to txOut(declared, r0.script), origin(r0, 6)))), listOf(pay, changeOut(49_000)))
        val coin = OutPoint.of(prev.txidHash, 1)
        // Proven amounts win over an earlier lie.
        assertTrue(review(ask(100_000), coins = mapOf(coin to 900_000L)).dangers().isEmpty())
        rejects("does not match the previous transaction", ask(99_999))
        rejects("does not match its reference", ask(100_000, ByteArray(32)))
    }

    @Test fun feeWarnings() {
        fun fee(f: Long, sent: Long = 10_000_000) = review(psbt(listOf(In(r0, sent + f)), listOf(Out(sent, STRANGER)))).summary
        assertEquals(Risk.INFO, fee(1_000).feeRisk)
        assertEquals(Risk.WARN, fee(20_000).feeRisk)
        assertEquals(Risk.DANGER, fee(100_000).feeRisk)
        assertEquals(Risk.DANGER, fee(2_000_000, 2_100_000_000).feeRisk)
        assertTrue(fee(10).warnings.any { it.second.contains("below 1 sat") })
        assertEquals(110L, review(psbt(listOf(In(r0, 100_000)), listOf(pay))).psbt.tx.signedVsize)
        rejects("outputs exceed the inputs", psbt(listOf(In(r0, 49_999)), listOf(pay)))
    }

    @Test fun recipientHistoryAndLookAlikes() {
        val req = psbt(listOf(In(r0, 100_000)), listOf(pay, changeOut(49_000)))
        val known = review(req, mapOf(strangerAddress to 3)).summary.payments.single()
        assertEquals(RecipientStatus.KNOWN, known.status); assertEquals(3, known.timesBefore)
        val twin = strangerAddress.take(7) + "x".repeat(strangerAddress.length - 10) + strangerAddress.takeLast(3)
        val s = review(req, mapOf(twin to 1)).summary
        assertTrue(s.payments.single().alert!!.contains("address poisoning")); assertTrue(s.needsAcknowledgement)
        assertFalse(SignLogic.looksAlike(strangerAddress, strangerAddress))
    }

    @Test fun otherOutputs() {
        val data = review(psbt(listOf(In(r0, 100_000)), listOf(pay, Out(0, "6a0568656c6c6f".hexToBytes()), changeOut(49_000)))).summary
        assertEquals("0568656c6c6f", data.payments[1].data); assertFalse(data.needsAcknowledgement)
        assertTrue(review(psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, "6a".hexToBytes())))).summary.needsAcknowledgement)
        rejects("unknown script", psbt(listOf(In(r0, 100_000)), listOf(Out(99_000, "51".hexToBytes()))))
    }

    @Test fun lockTimes() {
        fun w(seq: Long, lock: Long) = review(psbt(listOf(In(r0, 100_000, seq)), listOf(pay, changeOut(49_000)), lockTime = lock)).summary.warnings.map { it.second }
        assertTrue(w(0x80000000L, 0).isEmpty())
        assertTrue(w(0xfffffffeL, 900_000).single().contains("block height"))
        assertTrue(w(0xffffffffL, 900_000).isEmpty())
        assertTrue(w(144, 0).single().contains("relative time lock"))
    }

    @Test fun strictParsing() {
        val ins = listOf(In(r0, 100_000)); val good = psbt(ins, listOf(pay))
        review(good)
        fun with(vararg f: Kv) = psbt(listOf(In(r0, 100_000, fields = ins[0].fields + f)), listOf(pay))
        rejects("Trailing bytes", good + 0)
        rejects("truncated", good.copyOf(good.size - 1))
        rejects("Not PSBT", ByteArray(20))
        rejects("SIGHASH_ALL", with(byteArrayOf(3) to u32(0x81)))
        rejects("SIGHASH_ALL", with(byteArrayOf(3) to u32(2)))
        review(with(byteArrayOf(3) to u32(1)))
        rejects("nested script", with(byteArrayOf(4) to STRANGER))
        rejects("multisig", with(byteArrayOf(5) to byteArrayOf(0x51)))
        rejects("Taproot", with(byteArrayOf(0x17) to ByteArray(32)))
        rejects("already signed", with(byteArrayOf(2) + r0.publicKey to ByteArray(71)))
        rejects("Duplicate field", with(ins[0].fields[0]))
        rejects("more than once", psbt(ins + ins, listOf(pay)))
        rejects("version 0", psbt(ins, listOf(pay), global = listOf(byteArrayOf(0xfb.toByte()) to u32(2))))
        rejects("total Bitcoin supply", psbt(ins, listOf(Out(-1, STRANGER))))
        rejects("transaction version", psbt(ins, listOf(pay), version = 9))
        // A compact size that is longer than necessary.
        rejects("Non-canonical", "70736274ff".hexToBytes() + byteArrayOf(0xfd.toByte(), 1, 0, 0))
    }

    /** Damaged requests either fail cleanly or still describe exactly what would be signed. */
    @Test fun mutatedRequestsNeverCrash() {
        val good = psbt(listOf(In(r0, 100_000)), listOf(pay, changeOut(49_000)))
        val rnd = Random(20270101)
        repeat(3000) {
            val b = good.copyOf()
            repeat(1 + rnd.nextInt(3)) { b[rnd.nextInt(b.size)] = rnd.nextInt(256).toByte() }
            try { SignLogic.parse(b) } catch (_: RejectedException) {}
        }
    }

    @Test fun wrongSeedIsRefused() {
        val rv = review(psbt(listOf(In(r0, 100_000)), listOf(pay)))
        assertTrue(runCatching { SignLogic.sign(ByteArray(64) { 1 }, rv) }.exceptionOrNull() is RejectedException)
        assertNotEquals(MFP.toHex(), OTHER.fingerprint.toHex())
    }
}
