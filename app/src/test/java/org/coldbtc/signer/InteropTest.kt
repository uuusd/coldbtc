package org.coldbtc.signer

import com.sparrowwallet.hummingbird.UR
import com.sparrowwallet.hummingbird.UREncoder
import org.coldbtc.signer.ur.BtcUr
import org.coldbtc.signer.ur.UrSession
import org.coldbtc.signer.vault.SignLogic
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** Exchanges QR payloads with BlueWallet's own code (tools/interop). Skipped unless COLDBTC_INTEROP_DIR is set. */
class InteropTest {
    private val dir = System.getenv("COLDBTC_INTEROP_DIR")?.let(::File)

    private fun write(name: String, ur: UR, len: Int) {
        val enc = UREncoder(ur, len, 10, 0)
        File(dir, name).writeText((0 until enc.seqLen * 3).joinToString("\n") { enc.nextPart().uppercase() })
    }

    @Test fun writeAccount() { assumeTrue(dir != null); write("account.txt", UR(BtcUr.TYPE_ACCOUNT, KEYS.accountUr(MFP)), 400) }

    @Test fun signRequests() {
        assumeTrue(dir != null)
        // A missing or extra request must fail the run, not shorten it.
        val requests = checkNotNull(dir!!.listFiles { f -> f.name.startsWith("req-") && f.extension == "txt" }) { "cannot read $dir" }
        assertEquals(setOf("req-single.txt", "req-many.txt", "req-max.txt"), requests.map { it.name }.toSet())
        requests.forEach { f ->
            val session = UrSession(setOf(BtcUr.TYPE_PSBT), 128 * 1024)
            val ur = f.readLines().firstNotNullOf { (session.receive(it) as? UrSession.Step.Done)?.ur }
            val rv = review(BtcUr.decodePsbt(ur.cborBytes))
            val s = rv.summary
            File(dir, f.name.replace("req-", "review-")).writeText("${s.fee} ${s.sent} ${s.change.sumOf { it.amount }} ${s.worstRisk}\n")
            write(f.name.replace("req-", "sig-"), UR(BtcUr.TYPE_PSBT, BtcUr.encodePsbt(SignLogic.sign(SEED, rv))), 200)
        }
    }
}
