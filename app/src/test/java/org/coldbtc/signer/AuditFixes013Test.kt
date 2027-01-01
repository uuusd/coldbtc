package org.coldbtc.signer

import org.coldbtc.signer.btc.formatBtc
import org.coldbtc.signer.btc.formatOneDecimal
import org.coldbtc.signer.btc.formatSats
import org.coldbtc.signer.vault.SeedStore
import org.coldbtc.signer.vault.StoreRepair
import org.coldbtc.signer.vault.WalletStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

/** Audit of 0.1.3: the behaviour 0.1.4 must have. The taps on the review screen are tested on the emulator. */
class AuditFixes013Test {
    @Test fun onlyTheExactSeedFileLayoutIsReadable() {
        val good = ByteArray(95).also { it[0] = 2; it[1] = 1; it[2] = 12 }
        fun with(i: Int, v: Int) = good.copyOf().also { it[i] = v.toByte() }
        assertTrue(SeedStore.wellFormed(good)); assertTrue(SeedStore.wellFormed(with(1, 0)))
        for (v in 0..255) if (v != 12) assertFalse("iv $v", SeedStore.wellFormed(with(2, v)))
        assertFalse(SeedStore.wellFormed(with(0, 1))); assertFalse(SeedStore.wellFormed(with(1, 2)))
        for (n in 0..200) if (n != 95) assertFalse("size $n", SeedStore.wellFormed(good.copyOf(n)))
    }

    @Test fun seedFilesWithoutARecordAreFound() {
        val files = listOf("seed-0000000a.enc", "seed-0000000b.enc", "seed-0000000c.enc", "seed-0000000d.enc.tmp", "other", "seed-x.enc")
        assertEquals(listOf("0000000c"), StoreRepair.unrecorded(files, listOf("0000000a"), listOf("0000000b")))
        assertEquals(listOf("0000000a", "0000000b", "0000000c"), StoreRepair.unrecorded(files, emptyList(), emptyList()))
    }

    @Test fun defaultNamesAreNotReused() {
        assertEquals("Wallet 1", WalletStore.freeName(1, emptyList()))
        assertEquals("Wallet 4", WalletStore.freeName(3, listOf("Wallet 2", "Wallet 3")))
        assertEquals("Wallet 2", WalletStore.freeName(2, listOf("Wallet 1", "savings")))
    }

    @Test fun amountsUseTheSameDigitsInEveryLanguage() {
        val old = Locale.getDefault()
        try {
            for (t in listOf("zh-CN", "de-DE", "ar-EG", "fa-IR", "bn-BD")) {
                Locale.setDefault(Locale.forLanguageTag(t))
                assertEquals("1.23456789 BTC", formatBtc(123_456_789)); assertEquals("1,234,567 sat", formatSats(1_234_567)); assertEquals("71.8", formatOneDecimal(71.77))
            }
        } finally { Locale.setDefault(old) }
    }

    @Test fun aSinglePaymentIsKnownToLeaveTheWallet() {
        val r0 = KEYS.account(false, 0)
        val s = review(psbt(listOf(In(r0, 100_000)), listOf(Out(30_000, KEYS.account(false, 1).script), Out(20_000, STRANGER), changeOut(49_000)))).summary
        assertEquals(listOf(1), s.leaving); assertTrue(s.toConfirm.isEmpty())
    }
}
