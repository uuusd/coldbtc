package org.coldbtc.signer.ui

import android.app.KeyguardManager
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.runtime.DisposableEffect
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.Lifecycle
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import com.sparrowwallet.hummingbird.UR
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import org.coldbtc.signer.BuildConfig
import org.coldbtc.signer.crypto.Bip39
import org.coldbtc.signer.btc.formatBtc
import org.coldbtc.signer.crypto.toHex
import org.coldbtc.signer.ur.BtcUr
import org.coldbtc.signer.ur.UrSession
import org.coldbtc.signer.vault.AddressBook
import org.coldbtc.signer.vault.RejectedException
import org.coldbtc.signer.vault.Review
import org.coldbtc.signer.vault.OwnWallet
import org.coldbtc.signer.vault.SignedCoins
import org.coldbtc.signer.vault.SeedStore
import org.coldbtc.signer.vault.SignLogic
import org.coldbtc.signer.vault.Wallet
import org.coldbtc.signer.vault.WalletStore

private sealed class Screen {
    data object Welcome : Screen()
    data object AddWallet : Screen()
    data object Import : Screen()
    data object Generate : Screen()
    class Configure(val words: List<String>) : Screen()
    data class Tabs(val tab: Tab) : Screen()
    class Wallet(val id: String) : Screen()
    class AccountDetail(val id: String, val change: Boolean, val index: Int) : Screen()
    class Connect(val id: String) : Screen()
    class WalletSettings(val id: String) : Screen()
    class ReviewRequest(val walletId: String, val review: Review) : Screen()
    class Signed(val ur: UR) : Screen()
    data object Damaged : Screen()
}

/**
 * One operation (create, re-key, delete, sign, ...) at a time in the whole process, prompts included: a second activity
 * instance must not prepare or remove keys of a wallet while the first one is waiting for the user's PIN.
 */
private val operation = AtomicBoolean(false)

class MainActivity : FragmentActivity() {
    // Debug-only injected QR parts; a state so a new injection reaches the running UI without rebuilding it.
    private var injected by mutableStateOf<List<String>?>(null)

    /** Another app's window covered the screen during the current gesture: the rest of it is dropped. */
    private var obscuredGesture = false

    /**
     * filterTouchesWhenObscured only drops touches that pass through another window. An overlay that covers just part
     * of the screen (FLAG_WINDOW_IS_PARTIALLY_OBSCURED) can still hide what is being confirmed, so a gesture flagged
     * either way is dropped (ACTION_CANCEL to the views if it was already under way) and the user is told why.
     * Android computes these flags when a gesture starts; an overlay that appears in the middle of one is not
     * flagged, which is why overlays are also hidden outright on Android 12+ (setHideOverlayWindows in onCreate).
     */
    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        if (ev.actionMasked == MotionEvent.ACTION_DOWN) obscuredGesture = false
        val flagged = ev.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        if (flagged && !obscuredGesture) {
            obscuredGesture = true
            if (ev.actionMasked != MotionEvent.ACTION_DOWN) {
                val cancel = MotionEvent.obtain(ev).apply { action = MotionEvent.ACTION_CANCEL }
                super.dispatchTouchEvent(cancel)
                cancel.recycle()
            }
            Toast.makeText(this, "Another app's window is covering the screen, so this tap was ignored. Close the floating window and try again.", Toast.LENGTH_LONG).show()
        }
        if (obscuredGesture) return true
        return super.dispatchTouchEvent(ev)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots, no screen recording, no thumbnail in the recents list.
        // Debug builds skip this so emulator tests can capture the screen.
        if (!BuildConfig.DEBUG) window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // Other apps cannot draw over the review screen to trick a tap on "sign" (tapjacking).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        // Android 11 has no setHideOverlayWindows: drop any touch that arrives while another window covers ours.
        window.decorView.filterTouchesWhenObscured = true
        // Android 14+: only services declared as accessibility tools may read this window. The recovery words are
        // hidden from every service on every version (see Modifier.secret).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            window.decorView.setAccessibilityDataSensitive(android.view.View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        injected = debugInjectedParts(intent)
        val store = WalletStore.get(this)
        val addressBook = AddressBook(applicationContext)
        val signedCoins = SignedCoins(applicationContext)
        val bip39 = Bip39(assets.open("bip39_english.txt").bufferedReader().readLines().map { it.trim() }.filter { it.isNotEmpty() })
        setContent { ColdBtcTheme { App(this, store, addressBook, signedCoins, bip39, injected) } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        debugInjectedParts(intent)?.let { injected = it }
    }

    /** Debug builds only: `am start --esa ur_parts p1,p2,...` stands in for the camera in emulator tests. */
    private fun debugInjectedParts(intent: Intent?): List<String>? =
        if (BuildConfig.DEBUG) intent?.getStringArrayExtra("ur_parts")?.toList() else null
}

@Composable
private fun App(activity: FragmentActivity, store: WalletStore, addressBook: AddressBook, signedCoins: SignedCoins, bip39: Bip39, injectedParts: List<String>?) {
    var screen by remember { mutableStateOf<Screen>(if (store.isEmpty) Screen.Welcome else Screen.Tabs(Tab.WALLETS)) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    // Bumped after any change to stored data so screens re-read it.
    var revision by remember { mutableIntStateOf(0) }
    val scope = rememberCoroutineScope()

    // Bumped whenever the app leaves the foreground. A signature that started before and finishes after is
    // discarded: the user is no longer looking at what it was for.
    var stops by remember { mutableIntStateOf(0) }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_STOP) stops++ }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    fun run(block: suspend () -> Unit) {
        if (busy) return
        busy = true
        scope.launch {
            if (!operation.compareAndSet(false, true)) {
                busy = false
                error = "Another operation is in progress on this device. Finish or cancel it, then try again."
                return@launch
            }
            try { block() }
            catch (e: AuthCancelledException) { error = e.message?.takeIf { it.isNotBlank() }?.let { "Cancelled: $it" } ?: "Authentication cancelled" }
            catch (e: RejectedException) { error = e.message }
            catch (e: SeedStore.UnavailableException) { error = e.message }
            catch (e: Exception) { error = "${e.javaClass.simpleName}: ${e.message}" }
            finally { operation.set(false); busy = false; revision++ }
        }
    }

    val home = { screen = if (store.isEmpty) Screen.Welcome else Screen.Tabs(Tab.WALLETS) }

    /** Tells the user when the seed key could not be put into secure hardware on this device. */
    fun warnIfNoHardware(w: Wallet) {
        val p = w.seedStore.protection()
        if (!p.hardware) error = "Note: the system reports the seed protection of ${w.name} as “${p.label}”, with no confirmed StrongBox or TEE hardware protection. " +
            "An attacker with root access can reach the encryption key more easily. Keep only small amounts here, or use a device with a hardware-backed keystore."
    }

    /** A new key and its unlocked cipher; the key is removed again when the prompt is cancelled. */
    suspend fun newKey(seeds: SeedStore, pinOnly: Boolean, title: String, subtitle: String? = null): Pair<SeedStore.PendingKey, Cipher> {
        // Keystore (StrongBox) key generation can take a second: keep it off the main thread.
        val pending = withContext(Dispatchers.IO) { seeds.newEncryptCipher(pinOnly) }
        try { return pending to activity.authenticate(pending.cipher, title, subtitle, pinOnly) }
        catch (e: Throwable) { runCatching { seeds.discard(pending) }; throw e }
    }

    fun onScanned(ur: UR) = run {
        try {
            // Off the main thread: recognising own addresses derives a few hundred public keys the first time.
            screen = withContext(Dispatchers.Default) {
                if (ur.type != BtcUr.TYPE_PSBT) throw RejectedException("Unsupported QR code type: ${ur.type}")
                val psbt = SignLogic.parse(BtcUr.decodePsbt(ur.cborBytes))
                val wallets = store.wallets
                val own = wallets.map { OwnWallet(it.name, it.fingerprint, it.keys) }
                val signer = SignLogic.route(psbt, own)
                val wallet = wallets[own.indexOf(signer)]
                val review = SignLogic.review(psbt, signer, own, addressBook.history(), signedCoins.lost, signedCoins::amount)
                Screen.ReviewRequest(wallet.id, review)
            }
        } catch (e: RejectedException) {
            home(); throw e
        } catch (e: Exception) {
            home(); throw RejectedException("Cannot parse the signing request: ${e.message}")
        } catch (e: OutOfMemoryError) {
            // Last line of defence for hostile input: CborGuard should already have rejected it.
            home(); throw RejectedException("The signing request is abnormal (too large) and was refused")
        }
    }

    LaunchedEffect(injectedParts) {
        if (injectedParts == null || store.isEmpty) return@LaunchedEffect
        val session = UrSession(SCAN_TYPES, MAX_REQUEST_BYTES)
        val done = injectedParts.asSequence().map { session.receive(it) }.firstOrNull { it is UrSession.Step.Done } as UrSession.Step.Done?
        done?.ur?.let(::onScanned)
    }

    BackHandler(enabled = screen != Screen.Tabs(Tab.WALLETS) && screen != Screen.Welcome) {
        screen = when (val s = screen) {
            is Screen.Connect -> Screen.Wallet(s.id)
            is Screen.WalletSettings -> Screen.Wallet(s.id)
            is Screen.AccountDetail -> Screen.Wallet(s.id)
            else -> if (store.isEmpty) Screen.Welcome else Screen.Tabs(Tab.WALLETS)
        }
    }

    // Surface (not a plain Box) so Text picks up onBackground as its default content colour.
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background, contentColor = MaterialTheme.colorScheme.onBackground) {
        revision.let { } // read so stored-data changes recompose
        when (val s = screen) {
            Screen.Welcome -> WelcomeScreen(onImport = { screen = Screen.Import }, onGenerate = { screen = Screen.Generate })
            Screen.AddWallet -> WelcomeScreen(onImport = { screen = Screen.Import }, onGenerate = { screen = Screen.Generate }, onBack = home)
            Screen.Import -> ImportScreen(bip39, onBack = home) { screen = Screen.Configure(it) }
            Screen.Generate -> GenerateScreen(bip39, onBack = home) { screen = Screen.Configure(it) }
            is Screen.Configure -> ConfigureScreen(s.words, store.defaultName(), onBack = home) { passphrase, pinOnly, name ->
                run {
                    val keyguard = activity.getSystemService(KeyguardManager::class.java)
                    if (!keyguard.isDeviceSecure) throw RejectedException("Set a screen lock (PIN) in the system settings before saving a wallet.")
                    val seed = withContext(Dispatchers.Default) { Bip39.toSeed(s.words, passphrase) }
                    try {
                        val existing = store.duplicateOf(seed)
                        if (existing != null) {
                            // Same seed: only a wallet whose key is gone for good is written again, in place.
                            if (!withContext(Dispatchers.IO) { existing.seedStore.isLost() })
                                throw RejectedException("These recovery words (with this BIP39 passphrase) are already imported: ${existing.name}")
                            val (pending, cipher) = newKey(existing.seedStore, pinOnly, "Repair wallet", existing.name)
                            withContext(Dispatchers.Default) { store.rekey(existing, pending, cipher, seed, pinOnly) }
                            screen = Screen.Wallet(existing.id)
                            store.find(existing.id)?.let(::warnIfNoHardware)
                            error = listOfNotNull("The existing wallet “${existing.name}” was repaired. Its name is unchanged and it can sign again.", error).joinToString("\n\n")
                        } else {
                            val id = store.newId()
                            val (pending, cipher) = newKey(store.seedStore(id), pinOnly, "Encrypt and save wallet")
                            withContext(Dispatchers.Default) { store.create(id, name, pending, cipher, seed, pinOnly) }
                            screen = Screen.Wallet(id)
                            store.find(id)?.let(::warnIfNoHardware)
                        }
                    } finally {
                        seed.fill(0)
                    }
                }
            }
            is Screen.Tabs -> Column(Modifier.fillMaxSize()) {
                Box(Modifier.weight(1f)) {
                    when (s.tab) {
                        Tab.WALLETS -> WalletsTab(store.wallets, store.damaged, onOpen = { screen = Screen.Wallet(it.id) }, onAdd = { screen = Screen.AddWallet }, onDamaged = { screen = Screen.Damaged })
                        Tab.SCAN -> ScanTab(onScanned = ::onScanned, onError = { error = it; home() })
                        Tab.SETTINGS -> SettingsTab(store.wallets, addressBook.size, onClearAddressBook = { if (!addressBook.clear()) error = "The history was not cleared: the data could not be written to storage"; revision++ })
                    }
                }
                TabBar(s.tab) { screen = Screen.Tabs(it) }
            }
            is Screen.Wallet -> store.find(s.id)?.let { w ->
                WalletScreen(
                    w,
                    onBack = home,
                    onConnect = { screen = Screen.Connect(w.id) },
                    onAccount = { screen = Screen.AccountDetail(w.id, it.change, it.index) },
                    onSettings = { screen = Screen.WalletSettings(w.id) },
                )
            } ?: home()
            is Screen.AccountDetail -> store.find(s.id)?.let { w ->
                val account = remember(s) { w.keys.account(s.change, s.index) }
                AccountScreen(w, account, onBack = { screen = Screen.Wallet(w.id) })
            } ?: home()
            is Screen.Connect -> store.find(s.id)?.let { w -> ConnectScreen(w, onBack = { screen = Screen.Wallet(w.id) }) } ?: home()
            is Screen.WalletSettings -> store.find(s.id)?.let { w ->
                WalletSettingsScreen(
                    wallet = w,
                    onBack = { screen = Screen.Wallet(w.id) },
                    onRename = { name -> run { store.rename(w.id, name) } },
                    onChangeAuth = { pinOnly ->
                        run {
                            val decrypt = withContext(Dispatchers.IO) { w.seedStore.decryptCipher() }
                            val current = activity.authenticate(decrypt, "Verify your current identity", w.name, w.pinOnly)
                            val seed = store.loadSeed(w, current)
                            try {
                                val (pending, cipher) = newKey(w.seedStore, pinOnly, if (pinOnly) "Confirm with the screen lock" else "Confirm the new unlock method", w.name)
                                withContext(Dispatchers.Default) { store.rekey(w, pending, cipher, seed, pinOnly) }
                            } finally {
                                seed.fill(0)
                            }
                            screen = Screen.Wallet(w.id)
                            store.find(w.id)?.let(::warnIfNoHardware)
                        }
                    },
                    onDelete = {
                        run {
                            // Only a seed that can never be decrypted again (missing file or key, key invalidated by
                            // removing the screen lock) is deleted without a prompt; any other error stops the deletion.
                            val cipher = withContext(Dispatchers.IO) {
                                try { w.seedStore.decryptCipher() } catch (e: SeedStore.UnavailableException) { null }
                            }
                            if (cipher != null) activity.authenticate(cipher, "Delete wallet", w.name, w.pinOnly)
                            store.delete(w.id)
                            home()
                        }
                    },
                )
            } ?: home()
            is Screen.ReviewRequest -> {
                val w = store.find(s.walletId)
                // Keyed by request so a risk acknowledgement never carries over to another request.
                if (w == null) home() else key(s.review) { ReviewScreen(s.review, w.name, w.fingerprint.toHex(), onReject = home, onSign = {
                    run {
                        val started = stops
                        val decrypt = withContext(Dispatchers.IO) { w.seedStore.decryptCipher() }
                        val cipher = activity.authenticate(decrypt, "Sign · ${w.name}", s.review.summary.let { "Send ${formatBtc(it.sent)} · fee ${formatBtc(it.worstFee)}" }, w.pinOnly)
                        val signed = withContext(Dispatchers.Default) {
                            store.withSeed(w, cipher) { seed ->
                                // The review used cached public keys (own accounts, look-alike checks): refuse if they
                                // no longer match the seed. The cache is repaired; the request must be scanned again.
                                if (!store.verifyCache(w, seed)) throw RejectedException("The public keys stored on this device did not match the seed and were rebuilt from it. Scan the signing request again, and check the addresses in BlueWallet.")
                                SignLogic.sign(seed, s.review)
                            }
                        }
                        // Rejected, left or backgrounded meanwhile: the signature is discarded, never shown.
                        if (stops != started || screen !== s) throw RejectedException("The app went to the background or left the review page while signing, so this signature was discarded. Please scan again.")
                        // Before the signature is shown: without this record a later request could lie about these amounts.
                        signedCoins.release(s.review)
                        if (!addressBook.remember(s.review.summary.recipients)) error = "The recipient history could not be saved (this signature is not affected)"
                        screen = Screen.Signed(UR(BtcUr.TYPE_PSBT, BtcUr.encodePsbt(signed)))
                    }
                }) }
            }
            Screen.Damaged -> DamagedScreen(store.damaged, onBack = home) { record ->
                run {
                    val seeds = store.seedStore(record.id)
                    val cipher = withContext(Dispatchers.IO) {
                        try { seeds.decryptCipher() } catch (e: SeedStore.UnavailableException) { null }
                    }
                    // The stored setting may be part of the damage: ask the Keystore which prompt the key accepts.
                    if (cipher != null) activity.authenticate(cipher, "Remove damaged records", record.name, seeds.keyIsPinOnly() ?: true)
                    store.delete(record.id)
                    if (store.damaged.isEmpty()) home()
                }
            }
            is Screen.Signed -> SignatureScreen(s.ur, onDone = home)
        }
    }

    error?.let { msg ->
        AlertDialog(
            onDismissRequest = { error = null },
            confirmButton = { TextButton(onClick = { error = null }) { Text("OK") } },
            title = { Text("Notice") },
            text = { Text(msg) },
        )
    }
}
