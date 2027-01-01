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
        "审阅交易",
        onReject,
        bottomBar = { SignBar(s, walletName, steps.size, steps.size - confirmed, acknowledged, { acknowledged = it }, onReject, { stepping = true }, onSign) },
    ) {
        // Warnings first: below a long list of payments they would start off screen.
        RiskLines(s)
        SummaryCard(s) { addressSeen = true }
        Small("$walletName · 主指纹 $fingerprint · 比特币主网 · ${review.accounts.size} 个输入")

        TextButton(onClick = { details = !details }, modifier = Modifier.padding(0.dp)) {
            Text(if (details) "收起明细 ▲" else "查看全部明细 ▼", fontSize = 13.sp)
        }
        if (details) Details(review)
    }
}

/** One recipient alone on the screen; only this button counts it as checked. */
@Composable
private fun ConfirmPayment(s: TxSummary, walletName: String, index: Int, number: Int, of: Int, onBack: () -> Unit, onConfirm: () -> Unit) {
    var ready by remember(index) { mutableStateOf(false) }
    LaunchedEffect(index) { delay(STEP_PAUSE_MS); ready = true }
    Page("核对收款 $number / $of", onBack, bottomBar = {
        HorizontalDivider()
        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = onBack, modifier = Modifier.weight(1f)) { Text("返回") }
            Button(onClick = { if (ready) onConfirm() }, enabled = ready, modifier = Modifier.weight(2f)) {
                Text(if (number == of) "地址和金额正确" else "正确，下一个")
            }
        }
    }) {
        Text(if (of == 1) "这笔交易从 $walletName 付给下面的地址。请逐字核对完整地址和金额。"
            else "这笔交易从 $walletName 付给 $of 个输出。如果你只打算付给其中几个，不要签名。")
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
        Text("$walletName 总支出 ${formatBtc(s.spent)}", fontWeight = FontWeight.Bold, fontSize = 15.sp)
        Text("其中手续费${if (s.worstFee != s.fee) "（最坏情况）" else ""} ${formatBtc(s.worstFee)}", color = feeColor, fontSize = 13.sp)
        val fresh = s.payments.count { it.address != null && it.status == RecipientStatus.NEW }
        Small("${s.payments.size} 个收款输出" + (if (fresh > 0) "，其中 $fresh 个是新地址" else "") + (if (toConfirm > 0) (if (unconfirmed > 0) " · 还有 $unconfirmed 个待核对" else " · 已逐个核对") else ""))
        if (needsAck) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { onAck(!acknowledged) }) {
                Checkbox(checked = acknowledged, onCheckedChange = onAck)
                Text("我已核对，理解上面的风险提示", color = DangerColor, fontSize = 13.sp)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = onReject, modifier = Modifier.weight(1f)) { Text("拒绝") }
            if (unconfirmed > 0) Button(onClick = onConfirm, modifier = Modifier.weight(2f)) { Text(if (toConfirm == 1) "核对收款地址" else "逐个核对收款（$unconfirmed 个）") }
            else Button(
                onClick = onSign,
                enabled = !needsAck || acknowledged,
                colors = if (s.worstRisk == Risk.DANGER) ButtonDefaults.buttonColors(containerColor = DangerColor) else ButtonDefaults.buttonColors(),
                modifier = Modifier.weight(2f),
            ) { Text("验证身份并签名") }
        }
    }
}

/** Everything that decides where the money goes: each payment, the change that comes back, and the fee. */
@Composable
private fun SummaryCard(s: TxSummary, onAddressSeen: () -> Unit) {
    val color = when (s.worstRisk) { Risk.DANGER -> DangerColor; Risk.WARN -> WarnColor; Risk.INFO -> Green }
    InfoCard(color = color.copy(alpha = 0.12f)) {
        if (s.payments.isEmpty()) Text("全部转回本钱包（整理资金）", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        if (s.payments.count { it.address != null } > 1) {
            Text("共 ${s.payments.size} 个收款输出，转出合计 ${formatBtc(s.sent)}", fontWeight = FontWeight.Bold)
            HorizontalDivider()
        }
        s.payments.forEachIndexed { i, p -> if (i > 0) HorizontalDivider(); PaymentRow(p, if (i in s.leaving) Modifier.onFullyVisible(onAddressSeen) else Modifier) }
        HorizontalDivider()
        val feeColor = when (s.feeRisk) { Risk.DANGER -> DangerColor; Risk.WARN -> WarnColor; Risk.INFO -> MaterialTheme.colorScheme.onSurface }
        val feeLabel = if (s.worstFee != s.fee) "最坏情况的手续费" else "手续费"
        Text("$feeLabel ${formatBtc(s.worstFee)}", color = feeColor, fontWeight = if (s.feeRisk == Risk.INFO) FontWeight.Normal else FontWeight.Bold, fontSize = 15.sp)
        Small("${formatSats(s.worstFee)} · 约 ${formatOneDecimal(s.feeRate)} 聪/vB")
        s.change.forEach { c ->
            HorizontalDivider()
            Text("找零 ${formatBtc(c.amount)}", fontSize = 15.sp)
            Status("✓ 回到本钱包（${c.label}），地址已由本机推导核对", Green)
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
        Text("附加数据 (OP_RETURN)" + (if (p.amount > 0) " ${formatBtc(p.amount)}" else ""), fontWeight = FontWeight.Bold)
        Mono(p.data.orEmpty(), fontSize = SmallSize, modifier = target)
        Status("会公开写入区块链", WarnColor)
        p.alert?.let { Text(it, color = DangerColor, fontWeight = FontWeight.Bold, fontSize = 13.sp) }
        return
    }
    Text("${when (p.status) { RecipientStatus.SELF -> "转回本钱包"; RecipientStatus.OTHER_WALLET -> "转到本机另一个钱包"; else -> "转出" }} ${formatBtc(p.amount)}", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    Small(formatSats(p.amount))
    Label("收款地址")
    Mono(p.address, highlight = p.alert == null, fontSize = AddressSize, modifier = target)
    when {
        p.alert != null -> Text(p.alert, color = DangerColor, fontWeight = FontWeight.Bold, fontSize = 13.sp)
        p.status == RecipientStatus.SELF -> Status("✓ 本钱包自己的地址（${p.ownLabel}）", Green)
        p.status == RecipientStatus.OTHER_WALLET -> Status("本机另一个钱包的地址（${p.ownLabel}）。这笔钱会离开当前钱包，已计入总支出", WarnColor)
        p.status == RecipientStatus.KNOWN -> Status("✓ 本机以前签过 ${p.timesBefore} 笔给这个地址的付款（签过不代表已到账）。如果是重试上一笔，请先确认上一笔没有广播，以免重复付款", Green)
        else -> Status("本机从未签过给这个地址的付款：请逐字核对完整地址，不要只看开头和结尾", WarnColor)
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
    Page("签名完成") {
        Text("在 BlueWallet 中点击“扫描已签名的交易”，扫描下面的二维码，核对后点击发送，由 BlueWallet 广播。")
        AnimatedUrQr(ur)
        Label("签名二维码不含私钥，但任何人拿到它都能广播这笔交易。改变主意时，不要让任何设备扫描它。")
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("完成") }
    }
}
