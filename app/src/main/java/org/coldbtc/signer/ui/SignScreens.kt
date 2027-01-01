package org.coldbtc.signer.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sparrowwallet.hummingbird.UR
import org.coldbtc.signer.btc.Payment
import org.coldbtc.signer.btc.formatBtc
import org.coldbtc.signer.btc.formatOneDecimal
import org.coldbtc.signer.btc.formatSats
import org.coldbtc.signer.btc.RecipientStatus
import org.coldbtc.signer.btc.Risk
import org.coldbtc.signer.btc.TxSummary
import org.coldbtc.signer.vault.Review
import kotlinx.coroutines.delay

private val SmallSize = 12.sp
private val AddressSize = 13.sp

/** How long a confirm button stays off after the next recipient appears, so a double tap cannot skip one. */
private const val STEP_PAUSE_MS = 600L

/**
 * Compact review: every payment, the change, the fee and every warning on one screen; the raw fields are one
 * tap away (opened automatically when something is red). Sign and reject stay fixed at the bottom. With more than one recipient
 * each of them has to be confirmed on its own screen before the sign button works; so has a single recipient whose address
 * has not been on the screen yet (large font, many warnings).
 */
@Composable
fun ReviewScreen(review: Review, walletName: String, fingerprint: String, onReject: () -> Unit, onSign: () -> Unit) {
    var acknowledged by remember { mutableStateOf(false) }
    val s = review.summary
    var details by remember { mutableStateOf(s.worstRisk == Risk.DANGER) }
    var addressSeen by remember { mutableStateOf(false) }
    val steps = s.toConfirm.ifEmpty { if (addressSeen) emptyList() else s.leaving }
    var confirmed by remember { mutableIntStateOf(0) }
    var stepping by remember { mutableStateOf(false) }

    // The list can become empty in the moment of the tap, when the address scrolls into view.
    if (stepping && confirmed < steps.size) {
        BackHandler { stepping = false }
        val shown = confirmed
        ConfirmPayment(s, walletName, steps[shown], shown + 1, steps.size, onBack = { stepping = false }) {
            // Counts only for the recipient on the screen: a second tap can arrive before the next one is drawn.
            if (confirmed == shown) {
                confirmed = shown + 1
                if (confirmed == steps.size) stepping = false
            }
        }
        return
    }

    Page(
        "Review transaction",
        onReject,
        bottomBar = { SignBar(s, walletName, steps.size, steps.size - confirmed, acknowledged, { acknowledged = it }, onReject, { stepping = true }, onSign) },
    ) {
        // Warnings first: below a long list of payments they would start off screen.
        RiskLines(s)
        SummaryCard(s) { addressSeen = true }
        Small("$walletName · master fingerprint $fingerprint · Bitcoin mainnet · ${review.accounts.size} input(s)")

        TextButton(onClick = { details = !details }, modifier = Modifier.padding(0.dp)) {
            Text(if (details) "Hide details ▲" else "Show all details ▼", fontSize = 13.sp)
        }
        if (details) Details(review)
    }
}

/** One recipient alone on the screen; only this button counts it as checked. */
@Composable
private fun ConfirmPayment(s: TxSummary, walletName: String, index: Int, number: Int, of: Int, onBack: () -> Unit, onConfirm: () -> Unit) {
    var ready by remember(index) { mutableStateOf(false) }
    LaunchedEffect(index) { delay(STEP_PAUSE_MS); ready = true }
    Page("Check payment $number / $of", onBack, bottomBar = {
        HorizontalDivider()
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = onBack, modifier = Modifier.weight(1f)) { Text("Back") }
            Button(onClick = { if (ready) onConfirm() }, enabled = ready, modifier = Modifier.weight(2f)) {
                Text(if (number == of) "Address and amount are correct" else "Correct, next")
            }
        }
    }) {
        Text(if (of == 1) "This transaction pays from $walletName to the address below. Check the complete address and the amount, character by character."
            else "This transaction pays from $walletName to $of outputs. If you meant to pay only some of them, do not sign.")
        InfoCard { PaymentRow(s.payments[index]) }
    }
}

@Composable
private fun Small(text: String) {
    Text(text, fontSize = SmallSize, color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f))
}

/** Fixed bottom bar, visible however long the review is: the totals, the acknowledgement (when needed) and the buttons. */
@Composable
private fun ColumnScope.SignBar(
    s: TxSummary, walletName: String, toConfirm: Int, unconfirmed: Int, acknowledged: Boolean, onAck: (Boolean) -> Unit,
    onReject: () -> Unit, onConfirm: () -> Unit, onSign: () -> Unit,
) {
    val needsAck = s.needsAcknowledgement
    HorizontalDivider()
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.background).padding(horizontal = 16.dp, vertical = 8.dp)) {
        val feeColor = when (s.feeRisk) { Risk.DANGER -> DangerColor; Risk.WARN -> WarnColor; Risk.INFO -> MaterialTheme.colorScheme.onSurface }
        Text("$walletName spends ${formatBtc(s.spent)} in total", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        Text("including a fee of${if (s.worstFee != s.fee) " (worst case)" else ""} ${formatBtc(s.worstFee)}", color = feeColor, fontSize = 13.sp)
        val fresh = s.payments.count { it.address != null && it.status == RecipientStatus.NEW }
        Small("${s.payments.size} payment output(s)" + (if (fresh > 0) ", $fresh to new address(es)" else "") + (if (toConfirm > 0) (if (unconfirmed > 0) " · $unconfirmed still to check" else " · all checked one by one") else ""))
        if (needsAck) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { onAck(!acknowledged) }) {
                Checkbox(checked = acknowledged, onCheckedChange = onAck)
                Text("I have checked this and understand the warnings above", color = DangerColor, fontSize = 13.sp)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = onReject, modifier = Modifier.weight(1f)) { Text("Reject") }
            if (unconfirmed > 0) Button(onClick = onConfirm, modifier = Modifier.weight(2f)) { Text(if (toConfirm == 1) "Check the recipient" else "Check the payments ($unconfirmed)") }
            else Button(
                onClick = onSign,
                enabled = !needsAck || acknowledged,
                colors = if (s.worstRisk == Risk.DANGER) ButtonDefaults.buttonColors(containerColor = DangerColor) else ButtonDefaults.buttonColors(),
                modifier = Modifier.weight(2f),
            ) { Text("Authenticate and sign") }
        }
    }
}

/** Everything that decides where the money goes: each payment, the change that comes back, and the fee. */
@Composable
private fun SummaryCard(s: TxSummary, onAddressSeen: () -> Unit) {
    val color = when (s.worstRisk) { Risk.DANGER -> DangerColor; Risk.WARN -> WarnColor; Risk.INFO -> Green }
    InfoCard(color = color.copy(alpha = 0.12f)) {
        if (s.payments.isEmpty()) Text("Everything returns to this wallet (consolidation)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        if (s.payments.count { it.address != null } > 1) {
            Text("${s.payments.size} payment output(s), ${formatBtc(s.sent)} sent in total", fontWeight = FontWeight.Bold)
            HorizontalDivider()
        }
        s.payments.forEachIndexed { i, p -> if (i > 0) HorizontalDivider(); PaymentRow(p, if (i in s.leaving) Modifier.onFullyVisible(onAddressSeen) else Modifier) }
        HorizontalDivider()
        val feeColor = when (s.feeRisk) { Risk.DANGER -> DangerColor; Risk.WARN -> WarnColor; Risk.INFO -> MaterialTheme.colorScheme.onSurface }
        val feeLabel = if (s.worstFee != s.fee) "Worst-case fee" else "Fee"
        Text("$feeLabel ${formatBtc(s.worstFee)}", color = feeColor, fontWeight = if (s.feeRisk == Risk.INFO) FontWeight.Normal else FontWeight.Bold, fontSize = 15.sp)
        Small("${formatSats(s.worstFee)} · about ${formatOneDecimal(s.feeRate)} sat/vB")
        s.change.forEach { c ->
            HorizontalDivider()
            Text("Change ${formatBtc(c.amount)}", fontSize = 15.sp)
            Status("✓ Returns to this wallet (${c.label}); the address was derived and checked on this device", Green)
        }
    }
}

/** Calls [seen] once the whole element is on the screen: its visible part, cut by the scrolling area, is all of it. */
private fun Modifier.onFullyVisible(seen: () -> Unit): Modifier = onGloballyPositioned { c ->
    if (c.isAttached && c.size.height > 0 && c.boundsInWindow().height >= c.size.height - 1) seen()
}

/** [target] goes on what has to be compared: the address, or the data of an OP_RETURN. */
@Composable
private fun PaymentRow(p: Payment, target: Modifier = Modifier) {
    if (p.address == null) {
        Text("Attached data (OP_RETURN)" + (if (p.amount > 0) " ${formatBtc(p.amount)}" else ""), fontWeight = FontWeight.Bold)
        Mono(p.data.orEmpty(), fontSize = SmallSize, modifier = target)
        Status("Will be written to the blockchain publicly", WarnColor)
        p.alert?.let { Text(it, color = DangerColor, fontWeight = FontWeight.Bold, fontSize = 13.sp) }
        return
    }
    Text("${when (p.status) { RecipientStatus.SELF -> "Back to this wallet"; RecipientStatus.OTHER_WALLET -> "To another wallet on this device"; else -> "Send" }} ${formatBtc(p.amount)}", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    Small(formatSats(p.amount))
    Label("Recipient address")
    Mono(p.address, highlight = p.alert == null, fontSize = AddressSize, modifier = target)
    when {
        p.alert != null -> Text(p.alert, color = DangerColor, fontWeight = FontWeight.Bold, fontSize = 13.sp)
        p.status == RecipientStatus.SELF -> Status("✓ This wallet's own address (${p.ownLabel})", Green)
        p.status == RecipientStatus.OTHER_WALLET -> Status("Address of another wallet on this device (${p.ownLabel}). The money leaves the current wallet and is included in the total", WarnColor)
        p.status == RecipientStatus.KNOWN -> Status("✓ This device signed ${p.timesBefore} payment(s) to this address before (signed does not mean received). If you are retrying the last one, first make sure it was not broadcast, or you may pay twice", Green)
        else -> Status("This device never signed a payment to this address: check the complete address character by character, not only its start and end", WarnColor)
    }
}

@Composable
private fun Status(text: String, color: Color) {
    Text(text, color = color, fontSize = 13.sp)
}

/** Every warning, one short line each. The details are collapsed by default, so nothing important may live only there. */
@Composable
private fun RiskLines(s: TxSummary) {
    if (s.warnings.isEmpty()) return
    InfoCard {
        s.warnings.sortedByDescending { it.first }.forEach { (r, text) ->
            val (prefix, c) = when (r) { Risk.DANGER -> "⛔ " to DangerColor; Risk.WARN -> "⚠ " to WarnColor; Risk.INFO -> "ℹ " to MaterialTheme.colorScheme.onSurface }
            Text(formatAddresses(prefix + text, c), color = c, fontSize = 13.sp)
        }
    }
}

@Composable
private fun Details(review: Review) {
    InfoCard {
        review.summary.fields.forEach { f ->
            Label(f.label)
            Mono(f.value, f.highlight, fontSize = SmallSize)
        }
    }
}

@Composable
fun SignatureScreen(ur: UR, onDone: () -> Unit) {
    Page("Signed") {
        Text("In BlueWallet tap “Scan signed transaction”, scan the QR code below, check it and tap Send. BlueWallet broadcasts it.")
        AnimatedUrQr(ur)
        Label("The signature QR code contains no private key, but anyone who has it can broadcast this transaction. If you change your mind, do not let any device scan it.")
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Done") }
    }
}
