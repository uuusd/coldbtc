package org.coldbtc.signer.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.coldbtc.signer.BuildConfig
import org.coldbtc.signer.vault.Account
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.LaunchedEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import com.sparrowwallet.hummingbird.UR
import org.coldbtc.signer.crypto.toHex
import org.coldbtc.signer.btc.Risk
import org.coldbtc.signer.ur.BtcUr
import org.coldbtc.signer.vault.DamagedRecord
import org.coldbtc.signer.vault.Wallet
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable

enum class Tab(val label: String) { WALLETS("钱包"), SCAN("扫描"), SETTINGS("设置") }

/** Bottom navigation, as in AirGap Vault: wallets, scan, settings. */
@Composable
fun TabBar(selected: Tab, onSelect: (Tab) -> Unit) {
    NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceVariant) {
        Tab.entries.forEach { t ->
            val icon = when (t) { Tab.WALLETS -> ColdIcons.Wallet; Tab.SCAN -> ColdIcons.Scan; Tab.SETTINGS -> ColdIcons.Settings }
            NavigationBarItem(
                selected = t == selected,
                onClick = { onSelect(t) },
                icon = { Icon(icon, contentDescription = null) },
                label = { Text(t.label) },
            )
        }
    }
}

@Composable
fun WalletsTab(wallets: List<Wallet>, damaged: List<DamagedRecord>, onOpen: (Wallet) -> Unit, onAdd: () -> Unit, onDamaged: () -> Unit) {
    Page("钱包", bottomInset = false, actions = {
        IconButton(onClick = onAdd) { Icon(ColdIcons.Add, contentDescription = "添加钱包") }
    }) {
        if (damaged.isNotEmpty()) {
            Banner(Risk.DANGER, "有 ${damaged.size} 个钱包的本机记录损坏或不完整，已停止显示它的地址，以免收款到错误地址。数据没有删除。请先用助记词重新导入，核对收款 #0 地址，再移除损坏的记录。")
            OutlinedButton(onClick = onDamaged, modifier = Modifier.fillMaxWidth()) { Text("移除损坏的记录") }
        }
        wallets.forEach { w ->
            ListCard {
                ListRow(
                    title = w.name,
                    subtitle = "BTC · ${shortAddress(w.keys.first.address)} · ${w.fingerprint.toHex()}",
                    onClick = { onOpen(w) },
                ) { WalletAvatar(w.name, w.fingerprint) }
            }
        }
        OutlinedButton(onClick = onAdd, modifier = Modifier.fillMaxWidth()) {
            Icon(ColdIcons.Add, contentDescription = null, modifier = Modifier.size(18.dp))
            Text("添加钱包", modifier = Modifier.padding(start = 6.dp))
        }
        Label("签名时按请求中的主指纹自动选择对应的钱包，不需要先切换。")
    }
}

@Composable
fun DamagedScreen(records: List<DamagedRecord>, onBack: () -> Unit, onRemove: (DamagedRecord) -> Unit) {
    Page("损坏的记录", onBack) {
        Banner(Risk.DANGER, "移除后，本机上这条记录的加密种子会被永久清除，只能用助记词恢复。请先用助记词（和 BIP39 密码，如果有）重新导入这个钱包，并核对收款 #0 地址。")
        records.forEach { r ->
            key(r.id) {
                var confirm by remember { mutableStateOf("") }
                InfoCard {
                    Text(r.name, fontWeight = FontWeight.SemiBold)
                    Label("记录编号 ${r.id}")
                    Label("输入 DELETE（或“删除”）以确认。种子还能解密时，需要验证身份。")
                    OutlinedTextField(confirm, { confirm = it }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedButton(onClick = { onRemove(r) }, enabled = isDeleteWord(confirm), modifier = Modifier.fillMaxWidth()) { Text("移除这条记录") }
                }
            }
        }
    }
}

private fun isDeleteWord(s: String) = s.trim().let { it == "DELETE" || it == "删除" }

@Composable
fun ScanTab(onScanned: (UR) -> Unit, onError: (String) -> Unit) {
    Page("扫描签名请求", bottomInset = false) {
        Label("扫描 BlueWallet 显示的动态二维码")
        UrScanner(onResult = onScanned, onError = onError)
    }
}

@Composable
fun SettingsTab(wallets: List<Wallet>, addressBookSize: Int, onClearAddressBook: () -> Unit) {
    Page("设置", bottomInset = false) {
        Label("收款地址记录")
        InfoCard {
            Text("已记住 $addressBookSize 个收款地址")
            Label("每签一笔付款，就记住它的收款地址和签名次数（只有地址和次数；签了但没广播的也算）。之后审阅时会显示“从未签过”或“签过 N 笔”，并对首尾相同但中间不同的地址（地址投毒）发出红色警告。")
        }
        OutlinedButton(onClick = onClearAddressBook, enabled = addressBookSize > 0, modifier = Modifier.fillMaxWidth()) { Text("清空记录") }

        Label("关于")
        InfoCard {
            Text("ColdBTC ${BuildConfig.VERSION_NAME}", fontWeight = FontWeight.SemiBold)
            Label("${wallets.size} 个钱包 · 无网络权限 · 只签交易，不签消息")
            ProtectionSummary(wallets)
            Label("钱包的名称、解锁方式和删除，在钱包页右上角的齿轮里。")
        }
    }
}

/** How the seeds on this device are really protected, as the Keystore reports it for each wallet. */
@Composable
private fun ProtectionSummary(wallets: List<Wallet>) {
    if (wallets.isEmpty()) return
    val levels = remember(wallets.map { it.id }) { wallets.map { it.seedStore.protection() } }
    val counts = levels.groupingBy { it }.eachCount()
    Label("种子加密：" + counts.entries.joinToString("，") { (p, n) -> if (wallets.size == 1) p.label else "${p.label} ×$n" })
    if (levels.any { !it.hardware }) Text("有钱包的种子没有确认的硬件保护，详见钱包页。", color = DangerColor, fontSize = 13.sp, fontWeight = FontWeight.Bold)
}

@Composable
fun WalletScreen(
    wallet: Wallet,
    onBack: () -> Unit,
    onConnect: () -> Unit,
    onAccount: (Account) -> Unit,
    onSettings: () -> Unit,
) {
    Page(wallet.name, onBack, actions = {
        IconButton(onClick = onSettings) { Icon(ColdIcons.Settings, contentDescription = "钱包设置") }
    }) {
        InfoCard {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                WalletAvatar(wallet.name, wallet.fingerprint, 56.dp)
                Column {
                    Text(wallet.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Label("主指纹 ${wallet.fingerprint.toHex()}")
                    Label(if (wallet.pinOnly) "仅锁屏密码" else "指纹等生物识别，或锁屏密码")
                    val protection = remember(wallet.id) { wallet.seedStore.protection() }
                    if (protection.hardware) Label(protection.label)
                    else Text(protection.label, color = DangerColor, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
        var lost by remember(wallet) { mutableStateOf(false) }
        LaunchedEffect(wallet) { lost = withContext(Dispatchers.IO) { wallet.seedStore.isLost() } }
        if (lost) Banner(Risk.DANGER, "这个钱包的系统密钥已失效（可能取消过锁屏），或加密的种子文件已损坏，不能再签名。请用助记词重新导入，会自动修复这个钱包。修复前不要再往这里收款。")
        Button(onClick = onConnect, modifier = Modifier.fillMaxWidth()) {
            Icon(ColdIcons.Sync, contentDescription = null, modifier = Modifier.size(18.dp))
            Text("连接 BlueWallet", modifier = Modifier.padding(start = 6.dp))
        }
        Label("收款前先核对：BlueWallet 显示的收款地址必须能在这里找到，序号可以不同。")
        AddressList(wallet, change = false, onAccount)
        AddressList(wallet, change = true, onAccount)
    }
}

/** Addresses in pages of ten; the change list starts closed because only the online wallet hands those out. */
@Composable
private fun AddressList(wallet: Wallet, change: Boolean, onAccount: (Account) -> Unit) {
    var count by rememberSaveable(wallet.id, change) { mutableIntStateOf(if (change) 0 else PAGE) }
    val accounts = remember(wallet.id, change, count) { (0 until count).map { wallet.keys.account(change, it) } }
    Label(if (change) "找零地址 m/84'/0'/0'/1/n（由 BlueWallet 自动使用，不要拿来收款）" else "收款地址 m/84'/0'/0'/0/n")
    if (accounts.isNotEmpty()) ListCard {
        accounts.forEachIndexed { i, a ->
            if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.background)
            ListRow(title = a.label, subtitle = shortAddress(a.address), monoSubtitle = true, onClick = { onAccount(a) }) { BtcBadge() }
        }
    }
    if (count < MAX_LISTED) OutlinedButton(onClick = { count += PAGE }, modifier = Modifier.fillMaxWidth()) {
        Text(if (count == 0) "显示找零地址" else "再显示 $PAGE 个")
    }
}

private const val PAGE = 10
private const val MAX_LISTED = org.coldbtc.signer.vault.SignLogic.MAX_INDEX

@Composable
private fun BtcBadge() {
    Box(Modifier.size(36.dp).clip(CircleShape).background(Orange.copy(alpha = 0.2f)), contentAlignment = Alignment.Center) {
        Text("BTC", color = Orange, fontWeight = FontWeight.Bold, fontSize = 11.sp)
    }
}

/** One address, as a QR the online phone can scan and compare against BlueWallet. */
@Composable
fun AccountScreen(wallet: Wallet, account: Account, onBack: () -> Unit) {
    Page("${wallet.name} · ${account.label}", onBack) {
        Box(Modifier.fillMaxWidth().padding(horizontal = 24.dp)) { StaticQr(account.address) }
        InfoCard {
            Label(if (account.change) "找零地址" else "收款地址")
            Mono(account.address)
            Label("派生路径 ${account.path}")
        }
        if (account.change) Banner(Risk.WARN, "这是找零地址，供 BlueWallet 内部使用。收款请用“收款”列表里的地址。")
        else Label("这是由本机密钥推导的地址。收款前请核对 BlueWallet 显示的地址和它逐字一致。")
    }
}

@Composable
fun ConnectScreen(wallet: Wallet, onBack: () -> Unit) {
    val ur = remember(wallet.id) { UR(BtcUr.TYPE_ACCOUNT, wallet.keys.accountUr(wallet.fingerprint)) }
    Page("连接 BlueWallet", onBack) {
        Text("${wallet.name}：在联网手机的 BlueWallet 中：添加钱包 → 导入钱包 → 扫描或导入文件，然后扫描下面的二维码。")
        AnimatedUrQr(ur, fragmentLen = 400)
        InfoCard {
            Label("导入后请核对第一个收款地址（收款 #0）")
            Mono(wallet.keys.first.address)
            Label("主指纹 ${wallet.fingerprint.toHex()}")
            Label("扩展公钥")
            Mono(wallet.keys.zpub, fontSize = 12.sp)
        }
        Label("第一次转账时，BlueWallet 会询问是否配合硬件钱包使用，请选择“是”。")
        Label("隐私提示：扩展公钥不能用来转账，但拿到它的人能看到这个钱包的全部地址和余额，不要发给别人。")
        Label("只支持 bc1q（m/84'/0'/0'）。如果这套助记词在别的钱包里用过 1、3 或 bc1p 开头的地址，那些资金不会显示，也不能用本机签名。")
    }
}

@Composable
fun WalletSettingsScreen(
    wallet: Wallet,
    onBack: () -> Unit,
    onRename: (String) -> Unit,
    onChangeAuth: (pinOnly: Boolean) -> Unit,
    onDelete: () -> Unit,
) {
    var name by remember { mutableStateOf(wallet.name) }
    var confirmText by remember { mutableStateOf("") }
    Page("钱包设置", onBack) {
        Label("名称")
        OutlinedTextField(name, { name = it.take(32) }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedButton(onClick = { onRename(name.trim()) }, enabled = name.isNotBlank() && name.trim() != wallet.name, modifier = Modifier.fillMaxWidth()) {
            Text("保存名称")
        }

        Label("签名时的身份验证")
        InfoCard {
            Text(if (wallet.pinOnly) "当前：仅锁屏密码（PIN、图案或密码）" else "当前：指纹等生物识别，或锁屏密码")
            Label("切换时会在系统密钥库中生成新密钥（优先 StrongBox 安全芯片，其次 TEE）重新加密种子，需要先后验证两次。")
        }
        OutlinedButton(onClick = { onChangeAuth(!wallet.pinOnly) }, modifier = Modifier.fillMaxWidth()) {
            Text(if (wallet.pinOnly) "改为允许生物识别" else "改为仅锁屏密码")
        }

        Label("删除钱包")
        Banner(Risk.DANGER, "删除后本机上这个钱包的加密种子会被清除，只能用备份恢复。其他钱包不受影响。")
        BackupReminder(wallet)
        Label("输入 DELETE（或“删除”）并验证身份以确认。密钥已失效或种子文件已损坏的钱包无法验证身份，输入后直接删除。")
        OutlinedTextField(confirmText, { confirmText = it }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedButton(onClick = onDelete, enabled = isDeleteWord(confirmText), modifier = Modifier.fillMaxWidth()) {
            Text("删除这个钱包")
        }
    }
}

/**
 * What a restore needs. The app never stores the BIP39 passphrase or whether one was used, so it says what to check
 * instead: a different (or forgotten) passphrase silently gives another, empty wallet.
 */
@Composable
private fun BackupReminder(wallet: Wallet) {
    InfoCard {
        Text("删除前确认你的备份", fontWeight = FontWeight.SemiBold)
        Label("· 助记词：全部单词，顺序正确。")
        Label("· BIP39 密码（第 25 个词）：如果创建时设置过，恢复时必须输入完全相同的密码（区分大小写、空格和符号）。密码不对或漏填不会报错，而是得到另一个空钱包。")
        Label("· 恢复后请核对：")
        Mono("主指纹 ${wallet.fingerprint.toHex()}\n收款 #0 ${wallet.keys.first.address}")
        Label("一致才说明恢复的是同一个钱包。")
    }
}
