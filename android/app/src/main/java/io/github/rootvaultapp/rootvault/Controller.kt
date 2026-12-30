package io.github.rootvaultapp.rootvault

import android.content.SharedPreferences
import android.print.PrintJob
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import io.github.rootvaultapp.rootvault.core.SshHostKey
import io.github.rootvaultapp.rootvault.core.StoreLogin
import io.github.rootvaultapp.rootvault.core.DeviceChange
import io.github.rootvaultapp.rootvault.core.DeviceRequest
import io.github.rootvaultapp.rootvault.core.Draft
import io.github.rootvaultapp.rootvault.core.DraftChanges
import io.github.rootvaultapp.rootvault.core.Member
import io.github.rootvaultapp.rootvault.core.NextcloudLogin
import io.github.rootvaultapp.rootvault.core.Engine
import io.github.rootvaultapp.rootvault.core.ItemFilterSpec
import io.github.rootvaultapp.rootvault.core.TypeFieldSpec
import io.github.rootvaultapp.rootvault.core.AlertView
import io.github.rootvaultapp.rootvault.core.ForkResolution
import io.github.rootvaultapp.rootvault.core.ForkView
import io.github.rootvaultapp.rootvault.core.ItemDetail
import io.github.rootvaultapp.rootvault.core.Opened
import io.github.rootvaultapp.rootvault.core.PairingCode
import io.github.rootvaultapp.rootvault.core.JoinRequest
import io.github.rootvaultapp.rootvault.core.Joined
import io.github.rootvaultapp.rootvault.core.KeyWarning
import io.github.rootvaultapp.rootvault.core.QrJoin
import io.github.rootvaultapp.rootvault.core.SigninFile
import io.github.rootvaultapp.rootvault.core.SecurityChange
import io.github.rootvaultapp.rootvault.core.UnlockInfo
import io.github.rootvaultapp.rootvault.core.RvException
import io.github.rootvaultapp.rootvault.core.TagView
import io.github.rootvaultapp.rootvault.core.LinkView
import io.github.rootvaultapp.rootvault.core.ExportKind
import io.github.rootvaultapp.rootvault.core.ExportResult
import io.github.rootvaultapp.rootvault.core.TemplateView
import io.github.rootvaultapp.rootvault.core.PaperDefaults
import io.github.rootvaultapp.rootvault.core.PaperForm
import io.github.rootvaultapp.rootvault.core.PaperMade
import io.github.rootvaultapp.rootvault.core.PaperNext
import io.github.rootvaultapp.rootvault.core.VaultStatus
import io.github.rootvaultapp.rootvault.core.VaultInfo
import io.github.rootvaultapp.rootvault.core.WifiLogin
import io.github.rootvaultapp.rootvault.core.WifiMark
import io.github.rootvaultapp.rootvault.core.WifiNetwork
import io.github.rootvaultapp.rootvault.core.WifiSaved
import io.github.rootvaultapp.rootvault.core.WifiView
import io.github.rootvaultapp.rootvault.ui.WIFI_TYPE
import io.github.rootvaultapp.rootvault.ui.networkCount
import io.github.rootvaultapp.rootvault.core.VaultView
import io.github.rootvaultapp.rootvault.security.FolderProblem
import io.github.rootvaultapp.rootvault.security.QuickUnlock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** What the app shows. */
sealed interface Screen {
    data object Loading : Screen
    /** First launch: nothing is set up on this phone. */
    data object Welcome : Screen
    /** Unlocked, but this phone holds no vault, for example in Travel Mode. */
    data object NoVault : Screen
    data class AddVault(val join: Boolean, val firstRun: Boolean) : Screen
    data object Unlock : Screen
    /** [file]: a join without a shared store, finished by a QR code or a sign-in file. */
    data class Joining(val code: PairingCode?, val file: Boolean = false) : Screen
    data object Vault : Screen
    data class Item(val id: String) : Screen
    /** [scan]: a new Wi-Fi network, with the QR scanner open. */
    data class Edit(val item: ItemDetail?, val template: TemplateView, val scan: Boolean = false) : Screen
    data object Vaults : Screen
    data object Devices : Screen
    /** Make a paper backup, or show the one just made ([Controller.paper]). */
    data object Paper : Screen
    /** [firstRun]: this phone holds no vault yet, and before the first step no keystore. */
    data class PaperRestore(val firstRun: Boolean) : Screen
    data object Settings : Screen
    data object Alerts : Screen
    data object Watchtower : Screen
    data object Export : Screen
    data object Links : Screen
    data object Travel : Screen
    data object Generator : Screen
    data object Trash : Screen
    data object Archive : Screen
    data object Tags : Screen
    data object Types : Screen
    data object Wifi : Screen
    /** [thenItem]: go on with a new item of the type once it is saved. */
    data class TypeEditor(val id: String?, val thenItem: Boolean = false) : Screen
    data class History(val id: String) : Screen
    data class Fork(val fork: ForkView) : Screen
}

/** The vault folder problem behind this error, when it is one (USB stick unplugged, …). */
fun Throwable.folderProblem(): FolderProblem? = when (this) {
    is RvException.Offline -> FolderProblem.inText(msg)
    is RvException.Auth -> FolderProblem.inText(msg)
    is RvException.Other -> FolderProblem.inText(msg)
    is RvException.Invalid -> FolderProblem.inText(msg)
    else -> null
}

/** A readable message for an error from the core. */
fun Throwable.userMessage(): String = folderProblem()?.message ?: when (this) {
    is RvException.WrongPassword -> "Wrong password."
    is RvException.Offline -> "Cannot reach the vault store: $msg"
    is RvException.Auth -> "The vault store rejected the login: $msg"
    is RvException.Invalid -> msg.replaceFirstChar { it.uppercase() }
    is RvException.ReadOnly -> "The vault is read-only until the security alert is handled."
    is RvException.Other -> msg.replaceFirstChar { it.uppercase() }
    else -> message ?: toString()
}

/** Active items of any type and tag: the vault screen's filter until the user changes it. */
val DEFAULT_FILTER = ItemFilterSpec(active = true, archived = false, trash = false, types = emptyList(), tags = emptyList(), allTags = true)

/**
 * App state and the calls into the core. Lives as long as the process; every core call
 * runs off the main thread (the core's worker serialises them).
 */
class Controller(
    val engine: Engine,
    val quick: QuickUnlock,
    val clipboard: Clipboard,
    val wifiNetworks: WifiNetworks,
    private val prefs: SharedPreferences,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)

    private val unlockGate = UnlockGate(scope)
    internal var lockGeneration = 0L
        private set

    var screen by mutableStateOf<Screen>(Screen.Loading)
        private set
    private val back = ArrayDeque<Screen>()

    private var viewState by mutableStateOf<VaultView?>(null)
    var view: VaultView?
        get() = viewState
        private set(v) {
            viewState = v
            wifiFollows(v)
        }
    var vaults by mutableStateOf<List<VaultInfo>>(emptyList())
        private set
    var busy by mutableStateOf<String?>(null)
        private set
    var error by mutableStateOf<String?>(null)
    var toast by mutableStateOf<String?>(null)
    /** After an unlock with the password: offer fingerprint unlock. */
    var offerQuickUnlock by mutableStateOf(false)
    /** The fingerprint prompt should open by itself on the unlock screen. */
    var autoBiometric by mutableStateOf(true)
    var syncing by mutableStateOf(false)
        private set
    /** The vault screen's search filter and the vault it belongs to (tag ids are per vault). */
    private var filterState by mutableStateOf<Pair<String, ItemFilterSpec>?>(null)
    /** A failed sync, as a message the user cannot miss (a dialog); null when there is none to show. */
    var syncFailure by mutableStateOf<String?>(null)
    /** How long the app may stay out of the screen before the vault locks (Settings). */
    var lockDelay by mutableStateOf(LockDelay.load(prefs))
        private set
    /** When copied secrets are cleared from the clipboard (Settings). */
    var clipboardClear by mutableStateOf(ClipboardClear.load(prefs).also { clipboard.clearAfter = it })
        private set
    /** Whether the vault locks as soon as the screen turns off, i.e. when the phone locks (Settings). */
    var lockOnScreenOff by mutableStateOf(prefs.getBoolean(LOCK_SCREEN_OFF_KEY, true))
        private set
    /** Bumped whenever quick unlock is turned on or off, so screens re-read it. */
    var quickVersion by mutableStateOf(0)
        private set

    /** The generator's last settings (for this run of the app). */
    var genMemory = io.github.rootvaultapp.rootvault.ui.GenMemory.defaults()

    private var foreground = true
    private var poller: Job? = null

    init {
        scope.launch {
            val setUp = io { engine.isSetUp() }
            screen = if (setUp) Screen.Unlock else Screen.Welcome
        }
    }

    private suspend fun <T> io(f: () -> T): T = withContext(Dispatchers.IO) { f() }

    fun navigate(s: Screen) {
        back.addLast(screen)
        screen = s
        error = null
    }

    /** Back navigation; false when there is nothing to go back to. */
    fun goBack(): Boolean {
        val prev = back.removeLastOrNull() ?: return false
        if (screen is Screen.PaperRestore) dropRestore()
        screen = prev
        error = null
        if (prev == Screen.Vault) refreshView()
        return true
    }

    private fun replace(s: Screen) {
        back.clear()
        screen = s
        error = null
    }

    /** Run a core call with a busy indicator; errors land in [error]. */
    private fun run(label: String, f: suspend () -> Unit) {
        val generation = lockGeneration
        scope.launch {
            if (generation != lockGeneration || unlockGate.locking) return@launch
            busy = label
            error = null
            try {
                f()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (generation == lockGeneration) error = e.userMessage()
            } finally {
                if (generation == lockGeneration) busy = null
            }
        }
    }

    fun foreground(fg: Boolean) {
        foreground = fg
    }

    // ---------------------------------------------------------------- lock / unlock

    fun lock() {
        if (screen == Screen.Welcome || screen is Screen.AddVault && (screen as Screen.AddVault).firstRun) return
        // Nothing of the vault is open yet, and locking would throw away the sheets read so far.
        if ((screen as? Screen.PaperRestore)?.firstRun == true && restore !is PaperNext.Found) return
        if (screen == Screen.Loading || unlockGate.locking) return
        lockGeneration++
        paper?.let { if (!it.keyChecked) paperReminder = it.made.reminder }
        paper = null
        restore = null
        clipboard.clearNow()
        poller?.cancel()
        view = null
        filterState = null
        offerQuickUnlock = false
        autoBiometric = !unlockGate.unlocking && (screen != Screen.Unlock || autoBiometric)
        replace(Screen.Unlock)
        busy = "Locking…"
        unlockGate.lock {
            try {
                io { engine.lock() }
            } finally {
                busy = null
            }
        }
    }

    val unlockLabel: String get() = if (engine.unlockIsMaster()) "Master password" else "Unlock passphrase"

    fun biometricReady(): Boolean {
        quickVersion // read for recomposition
        return quick.available() && quick.isEnrolled() && !quick.passwordDue()
    }

    fun quickEnrolled(): Boolean {
        quickVersion
        return quick.isEnrolled()
    }

    fun unlockWithPassword(secret: String) = attemptUnlock {
        busy = "Unlocking…"
        io { engine.unlock(secret) }
        quick.notePasswordUnlock()
        offerQuickUnlock = quick.available() && !quick.isEnrolled() && !quick.declined
        afterUnlock()
    }

    fun unlockWithBiometric(activity: FragmentActivity) = attemptUnlock {
        autoBiometric = false
        when (val r = quick.unlock(activity)) {
            is QuickUnlock.Result.Key -> {
                busy = "Unlocking…"
                try {
                    io { engine.unlockWithKey(r.key) }
                } catch (e: RvException.WrongPassword) {
                    if (unlockGate.locking) return@attemptUnlock
                    // The unlock secret changed since: the stored key is useless.
                    quick.disable()
                    quickVersion++
                    throw RvException.Invalid("Fingerprint unlock needs to be set up again. Enter your password.")
                } finally {
                    r.key.fill(0)
                }
                afterUnlock()
            }
            QuickUnlock.Result.Cancelled -> {}
            QuickUnlock.Result.Invalidated -> {
                quickVersion++
                error = "Fingerprint unlock was turned off because the phone's fingerprints changed. Enter your password."
            }
            is QuickUnlock.Result.Failed -> error = r.message
        }
    }

    private fun attemptUnlock(unlock: suspend () -> Unit) {
        if (screen != Screen.Unlock) return
        unlockGate.start {
            error = null
            try {
                unlock()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!unlockGate.locking) error = e.userMessage()
            } finally {
                if (!unlockGate.locking) busy = null
            }
        }
    }

    fun enrollQuickUnlock(activity: FragmentActivity) {
        offerQuickUnlock = false
        scope.launch {
            val key = io { engine.quickUnlockKey() } ?: return@launch
            val problem = quick.enroll(activity, key)
            quickVersion++
            toast = if (problem == null) "Fingerprint unlock is on." else if (problem == "cancelled") null else "Fingerprint unlock: $problem"
        }
    }

    fun declineQuickUnlock() {
        offerQuickUnlock = false
        quick.declined = true
    }

    private suspend fun afterUnlock() {
        vaults = io { engine.vaults() }
        val last = prefs.getString("last_vault", null)
        val pick = vaults.firstOrNull { it.localId == last } ?: vaults.firstOrNull()
        if (pick == null) {
            replace(Screen.NoVault)
            return
        }
        open(pick.localId)
    }

    private suspend fun open(localId: String) {
        prefs.edit().putString("last_vault", localId).apply()
        val generation = lockGeneration
        val o = io { engine.openVault(localId) }
        if (generation != lockGeneration) return
        when (o) {
            // The phone's copy is shown at once; the sync runs behind it (design.md §14).
            is Opened.Vault -> {
                showVault(o.view)
                startSync(SyncKind.Opening)
            }
            // Only creating or joining finds another copy.
            is Opened.Copy -> copyChoice = o
            is Opened.Joining -> {
                replace(Screen.Joining(o.code, o.file))
                if (!o.file) pollJoin()
            }
        }
    }

    private fun showVault(v: VaultView) {
        view = v
        scope.launch { masterOutdated = runCatching { io { engine.unlockInfo() }.outdated }.getOrDefault(false) }
        replace(Screen.Vault)
        startSyncTimer()
    }

    // ---------------------------------------------------------------- adding a vault

    /**
     * Create or join a vault. On the first run this also creates the keystore with the
     * master password as unlock secret (design.md §14).
     */
    // ---------------------------------------------------------------- Nextcloud login

    var ncLogin by mutableStateOf<NextcloudLogin?>(null)
        private set
    /** "alice on cloud.example.com" once the browser login was approved. */
    var ncAccount by mutableStateOf<String?>(null)
        private set
    private var ncPoller: Job? = null

    /** Start Nextcloud's browser login; [openUrl] shows the login page. */
    fun startNextcloudLogin(server: String, openUrl: (String) -> Unit) = run("Contacting Nextcloud…") {
        ncPoller?.cancel()
        ncAccount = null
        val login = io { NextcloudLogin.start(server) }
        ncLogin = login
        openUrl(login.loginUrl())
        ncPoller = scope.launch {
            // Login Flow v2 tokens are valid for 20 minutes.
            repeat(600) {
                delay(2_000)
                if (ncLogin !== login) return@launch
                try {
                    val acc = io { login.poll() }
                    if (acc != null) {
                        ncAccount = acc
                        return@launch
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    error = e.userMessage()
                    return@launch
                }
            }
        }
    }

    fun forgetNextcloudLogin() {
        ncPoller?.cancel()
        ncLogin = null
        ncAccount = null
    }

    /** An SFTP server key the user is asked to check before it is pinned (`HostKeyDialog`). */
    class HostKeyCheck(val location: String, val key: SshHostKey, val previous: String? = null, val then: () -> Unit)

    var hostKeyCheck by mutableStateOf<HostKeyCheck?>(null)

    /** Fetch the host key of an `sftp://` store and ask the user about it; [then] runs once trusted. */
    fun checkHostKey(location: String, then: () -> Unit) = run("Connecting to the server…") {
        val key = io { engine.sftpHostKey(location) }
        hostKeyCheck = HostKeyCheck(location, key, then = then)
    }

    /** The open vault's storage login, for Settings (`null` until loaded or without a vault). */
    var storeLogin by mutableStateOf<StoreLogin?>(null)

    fun loadStoreLogin() = scope.launch { storeLogin = runCatching { io { engine.storeLogin() } }.getOrNull() }

    /** Settings: compare the server's current key with the pinned one; a different one is shown for the user to check. */
    fun checkStoreKey() = run("Connecting to the server…") {
        val key = io { engine.currentHostKey() }
        val pinned = storeLogin?.hostKey
        if (key.fingerprint == pinned) {
            toast = "The server's key is unchanged."
        } else {
            hostKeyCheck = HostKeyCheck("", key, previous = pinned) { repinHostKey(key) }
        }
    }

    private fun repinHostKey(key: SshHostKey) = run("Connecting with the new key…") {
        view = io { engine.repinHostKey(key.key) }
        syncFailure = null
        loadStoreLogin()
        toast = "The new server key is pinned."
    }

    fun changeStoreSecret(secret: String) = run("Checking the new password…") {
        view = io { engine.changeStoreSecret(secret) }
        syncFailure = null
        toast = "The storage password is changed."
    }

    fun trustHostKey(ok: Boolean) {
        val check = hostKeyCheck ?: return
        hostKeyCheck = null
        if (!ok) return
        if (check.location.isNotEmpty()) try {
            engine.trustHostKey(check.location, check.key.key)
        } catch (e: Exception) {
            error = e.userMessage()
            return
        }
        check.then()
    }

    fun addVault(join: Boolean, location: String, user: String, secret: String, vaultName: String, device: String, master: String, ncFolder: String? = null) =
        run(if (join) "Asking to join…" else "Creating the vault…") {
            if (master.isEmpty() && (!join || !engine.isSetUp())) throw RvException.Invalid("Enter the master password.")
            if (!engine.isSetUp()) {
                io { engine.setup(true, master) }
                quick.notePasswordUnlock()
                offerQuickUnlock = quick.available() && !quick.isEnrolled()
            }
            val nc = if (ncFolder != null) ncLogin?.takeIf { ncAccount != null } ?: throw RvException.Invalid("Log in to Nextcloud first.") else null
            val opened = if (join) {
                if (nc != null) io { engine.joinVaultNextcloud(nc, ncFolder!!, device) } else io { engine.joinVault(location, user, secret, device) }
            } else {
                if (nc != null) {
                    io { engine.createVaultNextcloud(nc, ncFolder!!, vaultName, device, master) }
                } else {
                    io { engine.createVault(location, user, secret, vaultName, device, master) }
                }
            }
            handleOpened(opened)
            if (!join && opened is Opened.Vault && opened.notice.isEmpty()) paperOffer = opened.view.localId
            vaults = io { engine.vaults() }
            forgetNextcloudLogin()
        }

    /**
     * The picked store is another copy of a vault this phone already uses (for example
     * the folder was copied to a USB stick); a dialog asks which copy to use.
     */
    var copyChoice by mutableStateOf<Opened.Copy?>(null)
        private set
    /** A message too long for a toast (shown in a dialog with OK). */
    var notice by mutableStateOf<String?>(null)

    /** Show what creating, joining or choosing a copy led to. */
    private suspend fun handleOpened(o: Opened) {
        when (o) {
            is Opened.Vault -> {
                prefs.edit().putString("last_vault", o.view.localId).apply()
                showVault(o.view)
                if (o.notice.length > 90) notice = o.notice else if (o.notice.isNotEmpty()) toast = o.notice
            }
            is Opened.Joining -> {
                replace(Screen.Joining(o.code, o.file))
                if (!o.file) pollJoin()
            }
            is Opened.Copy -> copyChoice = o
        }
    }

    /** The answer to [copyChoice]: use the picked copy from now on, or keep the old location. */
    fun resolveCopy(usePicked: Boolean) = run(if (usePicked) "Bringing the picked copy up to date…" else "Opening…") {
        copyChoice = null
        handleOpened(io { engine.resolveCopy(usePicked) })
        vaults = io { engine.vaults() }
    }

    fun dismissCopy() {
        copyChoice = null
        scope.launch { io { engine.forgetCopy() } }
    }

    /**
     * Why the store cannot be reached while waiting for approval (shown calmly on the
     * waiting screen, which keeps trying), or null.
     */
    var joinHint by mutableStateOf<String?>(null)
        private set
    /** The folder problem behind [joinHint], when the store is a folder on the phone. */
    var joinProblem by mutableStateOf<FolderProblem?>(null)
        private set

    /** A check the user asked for (pull to refresh on the waiting screen) is running. */
    var checkingJoin by mutableStateOf(false)
        private set

    /** Pull to refresh on the waiting screen: look for the approval now, then keep polling. */
    fun checkJoinNow() {
        if (screen is Screen.Joining && !checkingJoin) pollJoin(immediate = true)
    }

    private fun pollJoin(immediate: Boolean = false) {
        poller?.cancel()
        joinHint = null
        joinProblem = null
        poller = scope.launch {
            var manual = immediate
            while (isActive && screen is Screen.Joining) {
                if (!manual) delay(3_000)
                if (!manual && !foreground) continue
                checkingJoin = manual
                manual = false
                try {
                    val j = try { io { engine.pollJoin() } } finally { checkingJoin = false }
                    joinHint = null
                    joinProblem = null
                    if (j == null) {
                        val waiting = screen as? Screen.Joining
                        if (waiting?.code != null) {
                            val status = io { engine.localView() }.status
                            if (screen == waiting && status == VaultStatus.ACTIVE) {
                                replace(Screen.Joining(null))
                            }
                        }
                        continue
                    }
                    // showVault starts the sync timer in place of this poller.
                    poller = null
                    joinedNow(j)
                    return@launch
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    val problem = e.folderProblem()
                    if (e is RvException.Offline || problem != null) {
                        // Not reachable for now (network, or the USB stick is out): keep waiting.
                        joinHint = e.userMessage()
                        joinProblem = problem
                    } else {
                        error = e.userMessage()
                        return@launch
                    }
                }
            }
        }
    }

    private suspend fun joinedNow(j: Joined) {
        val v = j.view
        prefs.edit().putString("last_vault", v.localId).apply()
        val wrongMaster = j.message.contains("not this vault's master password")
        if (!wrongMaster) toast = "Joined ${v.name}."
        vaults = io { engine.vaults() }
        showVault(v)
        if (wrongMaster) {
            error = "The password you typed is not this vault's master password. " +
                "This phone unlocks with the password you typed; the vault keeps its own master password."
        }
    }

    /** Join with QR codes or files: make the request this phone shows or shares. */
    fun joinWithoutStore(device: String, master: String) = run("Preparing…") {
        if (master.isEmpty() && !engine.isSetUp()) throw RvException.Invalid("Enter the master password.")
        if (!engine.isSetUp()) {
            io { engine.setup(true, master) }
            quick.notePasswordUnlock()
            offerQuickUnlock = quick.available() && !quick.isEnrolled()
        }
        val r = io { engine.joinWithoutStore(device) }
        prefs.edit().remove("last_vault").apply()
        vaults = io { engine.vaults() }
        replace(Screen.Joining(r.code, file = true))
    }

    suspend fun joinRequest(): JoinRequest = io { engine.joinRequest() }

    /**
     * The answer QR code from the other device. [needsFolder] is called with the vault's
     * folder on the other device when this phone has to pick its own copy of the folder.
     */
    fun finishQr(payload: ByteArray, folder: String?, needsFolder: (String) -> Unit) = run("Joining…") {
        when (val r = io { engine.finishQr(payload, folder) }) {
            is QrJoin.Joined -> joinedNow(r.joined)
            is QrJoin.NeedsFolder -> needsFolder(r.location)
        }
    }

    suspend fun signinFileStore(bytes: ByteArray): String = io { engine.signinFileStore(bytes) }

    /** Check a sign-in file against the vault's store; [then] gets the code to compare. */
    fun openSigninFile(bytes: ByteArray, location: String, user: String, secret: String, then: (PairingCode) -> Unit) = run("Checking the sign-in file…") {
        then(io { engine.openSigninFile(bytes, location, user, secret) })
    }

    fun confirmSignin() = run("Joining…") { joinedNow(io { engine.confirmSignin() }) }

    /** Approve a new device's request scanned from its screen; [then] gets the answer's QR frames. */
    fun approveRequestQr(bytes: ByteArray, master: String, then: (List<String>) -> Unit) =
        run("Signing with the master password, this can take a minute…") {
            val frames = io { engine.approveRequestQr(bytes, master) }
            view = io { engine.view() }
            then(frames)
        }

    /** Approve a request file; [then] gets `rootvault-signin.txt` and the second code. */
    fun approveRequestFile(bytes: ByteArray, master: String, then: (SigninFile) -> Unit) =
        run("Signing with the master password, this can take a minute…") {
            val f = io { engine.approveRequestFile(bytes, master) }
            view = io { engine.view() }
            then(f)
        }

    fun cancelJoin() = run("Cancelling…") {
        poller?.cancel()
        io { engine.cancelJoin() }
        vaults = io { engine.vaults() }
        afterUnlock()
    }

    // ---------------------------------------------------------------- vault

    /** Why the open vault's folder cannot be reached right now, or null. */
    val folderProblem: FolderProblem? get() = FolderProblem.inText(view?.syncError)

    private fun startSyncTimer() {
        poller?.cancel()
        poller = scope.launch {
            while (isActive && view != null) {
                // While the vault folder is away (USB stick out), look again soon, so the
                // vault syncs by itself shortly after it is plugged back in.
                delay(if (folderProblem != null) 5_000 else 30_000)
                if (foreground && screen == Screen.Vault) sync(quiet = true)
            }
        }
    }

    /**
     * The user chose the vault folder again (after Android dropped the permission, or the
     * folder was moved). The caller has taken the persistable permission for [uri].
     */
    fun folderChosenAgain(uri: String) = run("Opening the folder…") {
        val current = io { engine.storeLocation() }
        if (screen is Screen.Joining) {
            if (uri != current) {
                throw RvException.Invalid("That is not the folder this phone asked to join. Choose the same folder again, or cancel and join again.")
            }
            // The waiting screen's poller picks it up within a few seconds.
            joinHint = null
            joinProblem = null
            return@run
        }
        view = if (uri == current) io { engine.sync() } else io { engine.relocateFolder(uri) }
        // Still not reachable: the status line keeps saying why.
        if (folderProblem == null) toast = "The vault folder is back."
    }

    /** Where the open (or joining) vault is stored, for the folder picker's start. */
    suspend fun storeLocation(): String? = runCatching { io { engine.storeLocation() } }.getOrNull()

    /**
     * Sync the open vault. A sync that cannot reach the store is shown as a dialog when the
     * user asked for it; a background sync shows it once, when the store goes away, so the
     * dialog does not come back every 30 seconds.
     */
    fun sync(quiet: Boolean = false) = startSync(if (quiet) SyncKind.Background else SyncKind.Asked)

    /**
     * Who started a sync: the user ([Asked]: failures as a dialog), the 30-second timer
     * ([Background]: the dialog once, when the store goes away), or opening the vault
     * ([Opening]: the items are already on screen; offline only shows in the status line,
     * as it did when opening waited for the sync, other errors as usual), or an edit
     * ([Edit]: the change is already saved on the phone and shown; this uploads it, and the
     * banner says when that has to wait for the connection).
     */
    private enum class SyncKind { Asked, Background, Opening, Edit }

    /** A vault opened, or an edit was saved, while another sync was running; sync once that one is done. */
    private var syncAfterThis: SyncKind? = null

    /**
     * Keep a generated value in the generator history. It is uploaded with the next sync
     * (the item's save, or the vault screen's timer): a sync started here would make the
     * item's save wait for it.
     */
    fun recordGenerated(kind: String, value: String) {
        scope.launch {
            try {
                io { engine.recordGenerated(kind, value) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                toast = "Could not save the value in the history: ${e.userMessage()}"
            }
        }
    }

    /** Upload an edit the core kept on the phone (design.md §14 "Edits"), behind the screen. */
    fun uploadSoon() {
        if (view != null) startSync(SyncKind.Edit)
    }

    private fun startSync(kind: SyncKind) {
        if (syncing) {
            // The running sync may have read the phone's copy before this edit; an opening
            // sync also checks the master password, so it wins over an edit's.
            if (kind == SyncKind.Opening || kind == SyncKind.Edit && syncAfterThis == null) syncAfterThis = kind
            return
        }
        scope.launch {
            syncing = true
            try {
                val wasOnline = view?.syncError == null
                val v = io { engine.sync() }
                // Locked, or another vault opened meanwhile: this result is stale.
                if (view?.localId != v.localId) return@launch
                view = v
                val dialog = when (kind) {
                    SyncKind.Asked -> true
                    SyncKind.Background -> wasOnline
                    SyncKind.Opening, SyncKind.Edit -> false
                }
                if (v.syncError != null && dialog) syncFailure = syncFailureMessage(v)
                // The sync may have brought a master password change from another device.
                if (kind == SyncKind.Opening) {
                    masterOutdated = runCatching { io { engine.unlockInfo() }.outdated }.getOrDefault(masterOutdated)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (kind != SyncKind.Background) error = e.userMessage()
            } finally {
                syncing = false
                syncAfterThis?.let { next ->
                    syncAfterThis = null
                    startSync(next)
                }
            }
        }
    }

    /** The text of the sync dialog: what happened, that nothing is lost, and the folder hint if any. */
    private fun syncFailureMessage(v: VaultView): String {
        val reason = v.syncError.orEmpty()
        val folder = FolderProblem.inText(reason)
        val what = when {
            folder != null -> folder.message
            reason.contains("login failed") -> "The vault store rejected this phone's login. " +
                "If its password changed, enter the new one in Settings → Storage."
            else -> "Sync failed. $reason"
        }
        val keep = if (v.unsynced) {
            "Your changes are saved on this phone. Upload is pending."
        } else {
            "The vault copy is still on this phone."
        }
        return "$what\n\n$keep"
    }

    /** Remember how long the app may stay in the background before the vault locks. */
    fun pickLockDelay(d: LockDelay) {
        lockDelay = d
        LockDelay.save(prefs, d)
    }

    fun pickClipboardClear(c: ClipboardClear) {
        clipboardClear = c
        clipboard.clearAfter = c
        ClipboardClear.save(prefs, c)
    }

    fun pickLockOnScreenOff(on: Boolean) {
        lockOnScreenOff = on
        prefs.edit().putBoolean(LOCK_SCREEN_OFF_KEY, on).apply()
    }

    fun refreshView() {
        scope.launch { runCatching { view = localView() } }
    }

    /**
     * The view from the phone's copy, without waiting for the store: the join requests keep
     * the last sync's count (the next sync counts them again).
     */
    private suspend fun localView(): VaultView {
        val v = io { engine.localView() }
        return v.copy(pendingRequests = view?.takeIf { it.localId == v.localId }?.pendingRequests ?: v.pendingRequests)
    }

    fun switchVault(localId: String) = run("Opening…") { open(localId) }

    fun showVaults() = run("Loading…") {
        vaults = io { engine.vaults() }
        navigate(Screen.Vaults)
    }

    suspend fun item(id: String): ItemDetail = io { engine.item(id) }

    suspend fun fieldValue(id: String, key: String): String = io { engine.fieldValue(id, key) }

    suspend fun totp(id: String, key: String) = io { engine.totp(id, key) }

    fun copyField(id: String, key: String, label: String, sensitive: Boolean, hasFocus: () -> Boolean) {
        val generation = lockGeneration
        scope.launch {
            try {
                val v = io { engine.fieldValue(id, key) }
                if (generation != lockGeneration) return@launch
                if (!clipboard.copy(v, sensitive, hasFocus())) return@launch
                toast = "$label copied" + clipboard.note(sensitive)
            } catch (e: Exception) {
                if (generation == lockGeneration) error = e.userMessage()
            }
        }
    }

    fun copyTotp(id: String, key: String, hasFocus: () -> Boolean) {
        val generation = lockGeneration
        scope.launch {
            try {
                val c = io { engine.totp(id, key) }
                if (generation != lockGeneration) return@launch
                if (!clipboard.copy(c.code, true, hasFocus())) return@launch
                toast = "One-time code copied" + clipboard.note(true)
            } catch (e: Exception) {
                if (generation == lockGeneration) error = e.userMessage()
            }
        }
    }

    fun copyText(label: String, value: String) {
        if (!clipboard.copy(value, false)) return
        toast = "$label copied"
    }

    suspend fun templates(): List<TemplateView> = io { engine.templates() }

    suspend fun tags(): List<TagView> = io { engine.tags() }

    suspend fun audit() = io { engine.audit() }

    suspend fun links() = io { engine.links() }

    /**
     * Travel Mode for the open vault (design.md §6): afterwards the phone holds only its
     * other vaults; `forget` gets the store location to drop the folder grant of a phone folder.
     */
    fun enterTravel(master: String, new: String, repeat: String, forget: (String) -> Unit) =
        run("Taking the vault off this phone, this can take a minute…") {
            val location = storeLocation()
            val suggested = runCatching { io { engine.wifiSuggested() } }.getOrDefault(emptyList())
            val name = view?.name ?: "The vault"
            io { engine.enterTravel(master, new, repeat) }
            // The fingerprint key opened the old unlock secret; Travel Mode deletes it (§14).
            quick.disable()
            quickVersion++
            quick.notePasswordUnlock()
            poller?.cancel()
            view = null
            runCatching { io { wifiNetworks.withdraw(suggested) } }
            prefs.edit().remove("last_vault").apply()
            location?.let(forget)
            afterUnlock()
            notice = "Travel Mode: $name is off this phone and the unlock secret has changed. To come back: Join your vault → Coming back from Travel Mode."
        }

    fun returnFromTravel(location: String, user: String, secret: String, master: String, ncFolder: String?) =
        run("Reconnecting, this can take a minute…") {
            val nc = if (ncFolder != null) ncLogin?.takeIf { ncAccount != null } ?: throw RvException.Invalid("Log in to Nextcloud first.") else null
            val opened = if (nc != null) io { engine.returnFromTravelNextcloud(nc, ncFolder!!, master) } else io { engine.returnFromTravel(location, user, secret, master) }
            handleOpened(opened)
            vaults = io { engine.vaults() }
            forgetNextcloudLogin()
        }

    fun createLink(v: VaultInfo, master: String, then: () -> Unit) = run("Signing with the master password, this can take a minute…") {
        io { engine.createLink(v.localId, master) }
        toast = "Linked ${v.name}."
        then()
    }

    fun openLink(l: LinkView, then: () -> Unit) = run("Adding this phone to ${l.name}…") {
        val name = io { engine.openLink(l.id) }
        toast = "This phone is now a member of $name. Open it from Vaults."
        then()
    }

    fun removeLink(l: LinkView, then: () -> Unit) = run("Removing…") {
        io { engine.removeLink(l.id) }
        view = io { engine.view() }
        then()
    }

    fun export(master: String, query: String, tag: String?, kind: ExportKind, pass: String?, date: String, then: (ExportResult) -> Unit) =
        run("Checking the master password, this can take a minute…") {
            then(io { engine.export(master, query, tag, kind, pass, date) })
        }

    fun importFile(bytes: ByteArray, pass: String?) = run("Importing…") {
        try {
            notice = io { engine.importFile(bytes, pass) }
            view = localView()
            uploadSoon()
        } finally {
            bytes.fill(0)
        }
    }

    suspend fun breachCheck() = io { engine.breachCheck() }

    fun newItem(template: TemplateView) = navigate(Screen.Edit(null, template))

    /** The form for a new item of an item type that was just made. */
    fun newItemOf(type: String) = scope.launch {
        templates().firstOrNull { it.id == type }?.let(::newItem)
    }

    fun editItem(detail: ItemDetail) = run("Opening…") {
        val t = templates().firstOrNull { it.id == detail.template }
            ?: TemplateView(detail.template, detail.templateName, emptyList())
        navigate(Screen.Edit(detail, t))
    }

    /**
     * Save on the phone and show the item at once; the upload runs behind it. An SSH key and
     * a passphrase that do not fit together go to `ask` instead (null: save anyway).
     */
    fun save(draft: Draft, changes: DraftChanges, ask: ((KeyWarning) -> Unit)? = null) = run("Saving…") {
        if (ask != null) {
            io { engine.keyWarning(draft) }?.let { warning ->
                ask(warning)
                return@run
            }
        }
        val id = io { engine.saveItemChanges(draft, changes) }
        view = localView()
        // New item: the list stays below it. Edited item: back to its detail screen.
        screen = if (draft.item == null) {
            Screen.Item(id)
        } else {
            (back.removeLastOrNull() as? Screen.Item) ?: Screen.Item(id)
        }
        uploadSoon()
    }

    fun delete(id: String) = run("Deleting…") {
        io { engine.deleteItem(id) }
        view = localView()
        replace(Screen.Vault)
        toast = "Moved to the trash"
        uploadSoon()
    }

    suspend fun trash() = io { engine.trash() }

    /** The search filter for the open vault (active items of any type and tag until changed). */
    fun itemFilter(localId: String): ItemFilterSpec = filterState?.takeIf { it.first == localId }?.second ?: DEFAULT_FILTER

    fun setItemFilter(localId: String, f: ItemFilterSpec) {
        filterState = localId to f
    }

    suspend fun findItems(query: String, filter: ItemFilterSpec) = io { engine.findItems(query, filter) }

    suspend fun filterChoices() = io { engine.filterChoices() }

    suspend fun generateSshKey(comment: String, passphrase: String) = io { engine.generateSshKey(comment, passphrase) }

    suspend fun nextTagColor() = io { engine.nextTagColor() }

    fun addTag(name: String, color: String, after: () -> Unit = {}) =
        changeItem("Saving…", "Tag added", { engine.addTag(name, color) }, after)

    fun updateTag(id: String, name: String, color: String, after: () -> Unit = {}) =
        changeItem("Saving…", "Tag saved", { engine.updateTag(id, name, color) }, after)

    fun removeTag(id: String) = changeItem("Deleting…", "Tag deleted", { engine.removeTag(id) })

    fun saveItemType(id: String?, name: String, fields: List<TypeFieldSpec>, checkPasswords: Boolean, after: (String) -> Unit = {}) {
        var saved = ""
        changeItem("Saving…", "Item type saved", { saved = engine.saveItemType(id, name, fields, checkPasswords) }) { after(saved) }
    }

    fun removeItemType(id: String, after: () -> Unit = {}) =
        changeItem("Deleting…", "Item type deleted", { engine.removeItemType(id) }, after)

    suspend fun exportItemTypes(ids: List<String>) = io { engine.exportItemTypes(ids) }

    /** Add the item types of a shared file; the summary shows as a message. */
    fun importItemTypes(bytes: ByteArray) = run("Importing…") {
        val summary = io { engine.importItemTypes(bytes) }
        view = localView()
        notice = summary
        uploadSoon()
    }

    suspend fun itemHistory(id: String) = io { engine.itemHistory(id) }

    suspend fun historyValue(id: String, key: String, version: String) = io { engine.itemHistoryValue(id, key, version) }

    /** Change an item and stay on the screen (it reloads with the view). */
    private fun changeItem(label: String, done: String?, f: () -> Unit, after: () -> Unit = {}) = run(label) {
        io { f() }
        view = localView()
        done?.let { toast = it }
        after()
        uploadSoon()
    }

    fun restore(id: String, after: () -> Unit = {}) =
        changeItem("Restoring…", "Restored", { engine.restoreItem(id) }, after)

    fun setArchived(id: String, archived: Boolean) =
        changeItem("Saving…", if (archived) "Archived. Search still finds it." else "Moved out of the archive", { engine.setArchived(id, archived) })

    /** The note about edits made on two devices at once was read. */
    fun ackConflict(id: String) = changeItem("Saving…", null, { engine.ackConflict(id) })

    /** Make an earlier version of the title (`key` null) or of a field current again. */
    fun putBack(id: String, key: String?, version: String, after: () -> Unit = {}) =
        changeItem("Restoring…", "Earlier version restored", { engine.putBack(id, key, version) }, after)

    /** Copy one version of a field from the item's history. */
    fun copyHistoryValue(id: String, key: String, version: String, label: String, sensitive: Boolean, hasFocus: () -> Boolean) {
        val generation = lockGeneration
        scope.launch {
            try {
                val v = io { engine.itemHistoryValue(id, key, version) }
                if (generation != lockGeneration) return@launch
                if (!clipboard.copy(v, sensitive, hasFocus())) return@launch
                toast = "$label copied" + clipboard.note(sensitive)
            } catch (e: Exception) {
                if (generation == lockGeneration) error = e.userMessage()
            }
        }
    }

    // ---------------------------------------------------------------- Wi-Fi networks

    /** The open vault's Wi-Fi networks and what this phone did with them. */
    var wifi by mutableStateOf<WifiView?>(null)
        private set
    /** Why Android does not take the suggestions, or null. */
    var wifiProblem by mutableStateOf<String?>(null)
        private set

    /** The networks Android's dialog is asked to save; [shown] once it was opened. */
    class WifiBatch(val logins: List<WifiLogin>) {
        var shown = false
    }

    var wifiBatch by mutableStateOf<WifiBatch?>(null)
        private set
    private var wifiWaiting: List<WifiBatch> = emptyList()
    private var wifiSavedNow = 0
    private var wifiLeftNow = 0
    private var wifiFollowed: Pair<String, String>? = null
    private val wifiLock = Mutex()

    /** Called with every view: a changed Wi-Fi item brings the phone up to date. */
    private fun wifiFollows(v: VaultView?) {
        val now = v?.let { it.localId to it.wifiMark }
        if (now == wifiFollowed) return
        if (now?.first != wifiFollowed?.first) {
            wifi = null
            wifiProblem = null
            wifiBatch = null
            wifiWaiting = emptyList()
        }
        wifiFollowed = now
        if (now != null) scope.launch { updateWifi() }
    }

    /** Read the networks again and make Android's suggestions match them. */
    private suspend fun updateWifi() = wifiLock.withLock {
        val vault = wifiFollowed?.first ?: return@withLock
        try {
            val w = io { engine.wifi() }
            if (wifiFollowed?.first != vault) return@withLock
            wifi = w
            val problem = io {
                val wanted = if (w.suggest) engine.wifiLogins(w.networks.filter { usable(it) }.map { it.id }) else emptyList()
                wifiNetworks.suggest(wanted, engine.wifiSuggested()) { engine.wifiSetSuggested(it) }
            }
            if (wifiFollowed?.first == vault) wifiProblem = problem
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (wifiFollowed?.first == vault) wifiProblem = e.userMessage()
        }
    }

    private fun usable(n: WifiNetwork) = n.problem == null && wifiNetworks.unsupported(n.security) == null

    /** The networks that could be saved on the phone and are not, or not with these values. */
    fun wifiUnsaved(w: WifiView) = w.networks.filter { usable(it) && it.saved != WifiSaved.YES }

    private fun changeWifi(f: () -> Unit) {
        scope.launch {
            try {
                io(f)
                updateWifi()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.userMessage()
            }
        }
    }

    /** Try the suggestions again: the user may have allowed them in Android's settings. */
    fun retryWifi() {
        if (wifiProblem != null) scope.launch { updateWifi() }
    }

    fun suggestWifi(on: Boolean) = changeWifi { engine.wifiSetSuggest(on) }

    /** The user answered the question about these networks. */
    fun wifiAsked(ids: List<String>) {
        // At once, so the question does not flash up again behind the next screen.
        wifi = wifi?.let { w -> w.copy(networks = w.networks.map { if (it.id in ids) it.copy(ask = false) else it }) }
        changeWifi { engine.wifiAsked(ids) }
    }

    fun newWifi(scan: Boolean) = run("Opening…") {
        templates().firstOrNull { it.id == WIFI_TYPE }?.let { navigate(Screen.Edit(null, it, scan)) }
    }

    /** Hand networks to Android's dialog, a few at a time (`WifiHost` shows it). */
    fun saveWifi(ids: List<String>) = run("Opening…") {
        val logins = io { engine.wifiLogins(ids) }.filter { wifiNetworks.unsupported(it.security) == null }
        wifiWaiting = logins.chunked(WifiNetworks.DIALOG_MAX).map(::WifiBatch)
        wifiSavedNow = 0
        wifiLeftNow = 0
        nextWifiBatch()
    }

    private fun nextWifiBatch() {
        wifiBatch = wifiWaiting.firstOrNull()
        wifiWaiting = wifiWaiting.drop(1)
    }

    /**
     * Android's dialog closed: whether each network of the batch is saved now, empty when
     * the user cancelled (the remaining batches are dropped then), null when there is no
     * such dialog on this phone.
     */
    fun wifiBatchDone(saved: List<Boolean>?) {
        // Null after a lock while the dialog was open.
        val batch = wifiBatch ?: return
        if (saved.isNullOrEmpty()) {
            wifiBatch = null
            wifiWaiting = emptyList()
            if (saved == null) error = "This phone has no system dialog for saving Wi-Fi networks." else wifiToast()
            return
        }
        val done = batch.logins.zip(saved).filter { it.second }.map { WifiMark(it.first.id, it.first.mark, it.first.ssid) }
        wifiSavedNow += done.size
        wifiLeftNow += batch.logins.size - done.size
        changeWifi { engine.wifiSaved(done) }
        nextWifiBatch()
        if (wifiBatch == null) wifiToast()
    }

    private fun wifiToast() {
        if (wifiSavedNow == 0 && wifiLeftNow == 0) return
        toast = "${networkCount(wifiSavedNow)} saved on this phone" + if (wifiLeftNow > 0) ", $wifiLeftNow not saved." else "."
    }

    // ---------------------------------------------------------------- devices

    var requests by mutableStateOf<List<DeviceRequest>>(emptyList())
        private set
    var members by mutableStateOf<List<Member>>(emptyList())
        private set
    var deviceHistory by mutableStateOf<List<DeviceChange>>(emptyList())
        private set

    fun showDevices() = run("Loading…") {
        loadDevices()
        navigate(Screen.Devices)
    }

    private suspend fun loadDevices() {
        io { engine.sync() }.also { view = it }
        requests = io { engine.pendingRequests() }
        members = io { engine.members() }
        deviceHistory = io { engine.deviceHistory() }
    }

    fun approve(r: DeviceRequest, master: String) = run("Signing with the master password, this can take a minute…") {
        io { engine.approveRequest(r.id, master) }
        loadDevices()
        toast = "${r.name} was added."
    }

    fun reject(r: DeviceRequest) = run("Rejecting…") {
        io { engine.rejectRequest(r.id) }
        loadDevices()
    }

    fun revoke(m: Member, master: String) = run("Signing with the master password, this can take a minute…") {
        io { engine.revoke(m.id, master) }
        loadDevices()
        toast = "${m.name} was removed."
    }

    // ---------------------------------------------------------------- paper backups

    /** A finished paper backup, on the screen until the user is done with it. */
    class PaperSheet(val made: PaperMade) {
        /** Printed or saved. */
        var out by mutableStateOf(false)
        /** The user typed the key back from the paper. */
        var keyChecked by mutableStateOf(false)
    }

    var paper by mutableStateOf<PaperSheet?>(null)
        private set
    /** The vault just created on this phone: offer to print a paper backup of it. */
    var paperOffer by mutableStateOf<String?>(null)
    /**
     * Rootvault locked while a finished backup was on the screen: its key, shown once more
     * after the next unlock. Only this text outlives the lock.
     */
    var paperReminder by mutableStateOf<String?>(null)

    suspend fun paperDefaults(): PaperDefaults = io { engine.paperDefaults() }

    fun createPaper(form: PaperForm, master: String, failed: () -> Unit) = run("Signing with the master password, this can take a minute…") {
        val generation = lockGeneration
        try {
            val made = io { engine.createPaper(form, master) }
            if (generation == lockGeneration) paper = PaperSheet(made) else paperReminder = made.reminder
        } catch (e: RvException) {
            failed()
            throw e
        }
    }

    suspend fun paperPdf(letter: Boolean): ByteArray = io { engine.paperPdf(letter) }

    /** Follow a job of the print dialog until the user printed or cancelled it. */
    fun followPrint(sheet: PaperSheet, job: PrintJob) {
        scope.launch {
            while (isActive && paper === sheet) {
                if (job.isCancelled || job.isFailed) return@launch
                if (job.isQueued || job.isStarted || job.isBlocked || job.isCompleted) {
                    sheet.out = true
                    return@launch
                }
                delay(500)
            }
        }
    }

    /** Null when [typed] is the key of the backup on the screen, else what is wrong. */
    suspend fun checkPaperKey(typed: String): String? = try {
        io { engine.checkPaperKey(typed) }
        paper?.keyChecked = true
        null
    } catch (e: RvException) {
        e.userMessage()
    }

    /** Leave the finished backup; [discard]: take it out of the vault again. */
    fun leavePaper(discard: Boolean) = run(if (discard) "Removing the backup…" else "Loading…") {
        if (discard) {
            try {
                io { engine.discardPaper() }
            } catch (e: RvException) {
                throw RvException.Invalid("${e.userMessage()} The backup is still in the device list; remove it there later.")
            }
            toast = "The paper backup was removed again."
        } else {
            io { engine.forgetPaper() }
        }
        paper = null
        members = io { engine.members() }
        deviceHistory = io { engine.deviceHistory() }
        goBack()
    }

    /** What restoring from paper asks for; null before it was started. */
    var restore by mutableStateOf<PaperNext?>(null)
        private set

    private fun dropRestore() {
        restore = null
        forgetNextcloudLogin()
        scope.launch { runCatching { io { engine.paperStart() } } }
    }

    /** Start restoring. A phone that is not set up first gets its keystore, opened by [master]. */
    fun startRestore(master: String) = run("Preparing…") {
        if (!engine.isSetUp()) {
            if (master.isEmpty()) throw RvException.Invalid("Enter the master password.")
            io { engine.setup(true, master) }
            quick.notePasswordUnlock()
            offerQuickUnlock = quick.available() && !quick.isEnrolled()
            // Going back leads to a set-up phone without a vault now.
            back.clear()
            back.addLast(Screen.NoVault)
        }
        restore = io { engine.paperStart() }
    }

    /** One step of the restore. */
    fun restoreStep(label: String, step: () -> PaperNext) = run(label) {
        val generation = lockGeneration
        val next = io(step)
        if (generation != lockGeneration || screen !is Screen.PaperRestore) return@run
        restore = next
        if (next is PaperNext.Found) forgetNextcloudLogin()
        if (next is PaperNext.Store) error = next.error?.replaceFirstChar { it.uppercase() }
    }

    /** The restore step that reads a sheet from a file. */
    suspend fun restoreFile(read: suspend () -> PaperNext) {
        val generation = lockGeneration
        busy = "Reading…"
        error = null
        try {
            val next = withContext(Dispatchers.IO) { read() }
            if (generation == lockGeneration && screen is Screen.PaperRestore) restore = next
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (generation == lockGeneration) error = e.userMessage()
        } finally {
            if (generation == lockGeneration) busy = null
        }
    }

    fun restoreReach(location: String, user: String, secret: String, ncFolder: String?) = run("Opening the vault…") {
        val nc = nextcloudFor(ncFolder)
        val next = if (nc != null) io { engine.paperReachNextcloud(nc, ncFolder!!) } else io { engine.paperReach(location, user, secret) }
        if (screen !is Screen.PaperRestore) return@run
        restore = next
        forgetNextcloudLogin()
    }

    fun restoreJoin(device: String, master: String) = run("Signing with the master password, this can take a minute…") {
        restored(io { engine.paperJoin(device, master) })
    }

    fun restoreCopy(location: String, user: String, secret: String, ncFolder: String?, name: String, device: String, master: String) =
        run("Creating the vault and copying the entries…") {
            if (master.isEmpty()) throw RvException.Invalid("Enter the master password.")
            val nc = nextcloudFor(ncFolder)
            restored(
                if (nc != null) io { engine.paperCopyNextcloud(nc, ncFolder!!, name, device, master) }
                else io { engine.paperCopy(location, user, secret, name, device, master) },
            )
            forgetNextcloudLogin()
        }

    private suspend fun restored(j: Joined) {
        restore = null
        prefs.edit().putString("last_vault", j.view.localId).apply()
        vaults = io { engine.vaults() }
        showVault(j.view)
        notice = j.message
    }

    private fun nextcloudFor(ncFolder: String?): NextcloudLogin? =
        if (ncFolder == null) null else ncLogin?.takeIf { ncAccount != null } ?: throw RvException.Invalid("Log in to Nextcloud first.")

    // ---------------------------------------------------------------- settings

    var unlockInfo by mutableStateOf<UnlockInfo?>(null)
        private set

    fun showSettings() = run("Loading…") {
        unlockInfo = io { engine.unlockInfo() }
        navigate(Screen.Settings)
    }

    /** Change the unlock secret or the master password; fingerprint unlock is set up again. */
    fun changeSecurity(change: SecurityChange, current: String, new: String, repeat: String) =
        run(if (change == SecurityChange.NEW_UNLOCK) "Changing…" else "Signing with the master password, this can take a minute…") {
            val msg = io { engine.changeSecurity(change, current, new, repeat) }
            unlockInfo = io { engine.unlockInfo() }
            masterOutdated = unlockInfo?.outdated == true
            unlockSecretChanged()
            toast = msg
        }

    /** The stored fingerprint key belongs to the old unlock secret: drop it and offer it again. */
    private fun unlockSecretChanged() {
        quick.notePasswordUnlock()
        if (quick.isEnrolled()) {
            quick.disable()
            quickVersion++
            offerQuickUnlock = quick.available()
        }
    }

    // ---------------------------------------------------------------- security alerts

    fun showAlerts() = navigate(Screen.Alerts)

    fun dismissAlert(a: AlertView) = run("Dismissing…") {
        view = io { engine.dismissAlert(a.id) }
        if (view?.alerts.isNullOrEmpty()) {
            goBack()
            toast = "Alert dismissed."
        }
    }

    fun showFork() = run("Reading the fork…") {
        val f = io { engine.fork() }
        if (f == null) toast = "There is no fork to resolve." else navigate(Screen.Fork(f))
    }

    fun resolveFork(choice: ForkResolution, master: String, new: String, repeat: String) =
        run("Signing with the master password, this can take a minute…") {
            view = io { engine.resolveFork(choice, master, new, repeat) }
            if (choice == ForkResolution.Compromised) {
                unlockInfo = io { engine.unlockInfo() }
                masterOutdated = unlockInfo?.outdated == true
                if (unlockInfo?.linked == true) unlockSecretChanged()
            }
            back.clear()
            screen = Screen.Vault
            toast = "Fork resolved."
        }

    fun disableQuickUnlock() {
        quick.disable()
        quick.declined = true
        quickVersion++
    }

    /** The master password was changed on another device; this phone unlocks with the old one. */
    var masterOutdated by mutableStateOf(false)
        private set

    private companion object {
        const val LOCK_SCREEN_OFF_KEY = "lock_screen_off"
    }
}
