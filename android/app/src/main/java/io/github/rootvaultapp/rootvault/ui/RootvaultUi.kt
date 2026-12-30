package io.github.rootvaultapp.rootvault.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.security.QuickUnlock
import io.github.rootvaultapp.rootvault.Screen

@Composable
fun RootvaultUi(c: Controller, activity: FragmentActivity) {
    val s = c.screen
    BackHandler(enabled = s !is Screen.Vault && s != Screen.Unlock && s != Screen.Welcome && s != Screen.Loading) {
        if (!c.goBack()) activity.finish()
    }
    when (s) {
        Screen.Loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        Screen.Welcome -> WelcomeScreen(c, firstRun = true)
        Screen.NoVault -> WelcomeScreen(c, firstRun = false)
        is Screen.AddVault -> AddVaultScreen(c, s)
        Screen.Unlock -> UnlockScreen(c, activity)
        is Screen.Joining -> if (s.file) FileJoinScreen(c, s) else JoiningScreen(c, s)
        Screen.Vault -> VaultScreen(c)
        is Screen.Item -> ItemScreen(c, s.id)
        is Screen.Edit -> EditScreen(c, s)
        Screen.Vaults -> VaultsScreen(c)
        Screen.Devices -> DevicesScreen(c)
        Screen.Paper -> PaperScreen(c, activity)
        is Screen.PaperRestore -> PaperRestoreScreen(c, s)
        Screen.Settings -> SettingsScreen(c, activity)
        Screen.Alerts -> AlertsScreen(c)
        Screen.Watchtower -> WatchtowerScreen(c)
        Screen.Export -> ExportScreen(c)
        Screen.Links -> LinksScreen(c)
        Screen.Travel -> TravelScreen(c)
        Screen.Generator -> GeneratorScreen(c)
        Screen.Trash -> TrashScreen(c)
        Screen.Archive -> ArchiveScreen(c)
        Screen.Tags -> TagsScreen(c)
        Screen.Types -> TypesScreen(c)
        Screen.Wifi -> WifiScreen(c)
        is Screen.TypeEditor -> TypeEditorScreen(c, s.id, s.thenItem)
        is Screen.History -> HistoryScreen(c, s.id)
        is Screen.Fork -> ForkScreen(c, s.fork)
    }
    c.copyChoice?.let { copy ->
        AlertDialog(
            onDismissRequest = { c.dismissCopy() },
            title = { Text("Which copy should this phone use?") },
            text = { androidx.compose.foundation.text.selection.SelectionContainer { Text(copy.message) } },
            confirmButton = { TextButton(enabled = c.busy == null, onClick = { c.resolveCopy(true) }) { Text("Use this one from now on") } },
            dismissButton = { TextButton(enabled = c.busy == null, onClick = { c.resolveCopy(false) }) { Text("Keep the old location") } },
        )
    }
    c.notice?.let { text ->
        AlertDialog(
            onDismissRequest = { c.notice = null },
            text = { androidx.compose.foundation.text.selection.SelectionContainer { Text(text) } },
            confirmButton = { TextButton(onClick = { c.notice = null }) { Text("OK") } },
        )
    }
    c.syncFailure?.let { text ->
        AlertDialog(
            onDismissRequest = { c.syncFailure = null },
            title = { Text("Sync failed") },
            text = { androidx.compose.foundation.text.selection.SelectionContainer { Text(text) } },
            confirmButton = { TextButton(onClick = { c.syncFailure = null; c.sync() }) { Text("Try again") } },
            dismissButton = { TextButton(onClick = { c.syncFailure = null }) { Text("OK") } },
        )
    }
    c.paperReminder?.takeIf { s != Screen.Unlock && s != Screen.Loading }?.let { text ->
        AlertDialog(
            // Only the button: a stray tap must not lose the key.
            onDismissRequest = {},
            title = { Text("Finish your paper backup") },
            text = { androidx.compose.foundation.text.selection.SelectionContainer { Text(text) } },
            confirmButton = { TextButton(onClick = { c.paperReminder = null }) { Text("I wrote it down") } },
        )
    }
    val offerPaper = c.paperOffer != null && c.paperOffer == c.view?.localId
    if (offerPaper && s == Screen.Vault && !c.offerQuickUnlock && c.notice == null) {
        AlertDialog(
            onDismissRequest = { c.paperOffer = null },
            title = { Text("Print a paper backup?") },
            text = {
                Text(
                    "If you lose all devices of this vault, only a paper backup gets you back in. " +
                        "It takes a printer and a pen. You can also do it later under Devices.",
                )
            },
            confirmButton = { TextButton(onClick = { c.paperOffer = null; c.navigate(Screen.Paper) }) { Text("Make a paper backup") } },
            dismissButton = { TextButton(onClick = { c.paperOffer = null }) { Text("Not now") } },
        )
    }
    WifiHost(
        c,
        mayAsk = (s == Screen.Vault || s is Screen.Item) && !c.offerQuickUnlock && c.notice == null && c.syncFailure == null && c.copyChoice == null && !offerPaper && c.paperReminder == null,
    )
    if (c.offerQuickUnlock && c.notice == null && (s == Screen.Vault || s == Screen.Settings)) {
        AlertDialog(
            onDismissRequest = { c.declineQuickUnlock() },
            title = { Text("Unlock with your fingerprint?") },
            text = {
                Text(
                    "Rootvault can open with your fingerprint instead of the password. " +
                        "Your password is still needed for security changes and to add a new device." +
                            if (c.quick.passwordDays == QuickUnlock.NEVER) "" else
                                " So you don't forget it, Rootvault asks for it instead of the fingerprint every ${c.quick.passwordDays} days (you can change this in Settings).",
                )
            },
            confirmButton = { TextButton(onClick = { c.enrollQuickUnlock(activity) }) { Text("Turn on") } },
            dismissButton = { TextButton(onClick = { c.declineQuickUnlock() }) { Text("Not now") } },
        )
    }
}
