package io.github.rootvaultapp.rootvault.autofill

import android.app.assist.AssistStructure
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.IntentCompat
import androidx.fragment.app.FragmentActivity
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.R
import io.github.rootvaultapp.rootvault.RootvaultApp
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.AutofillMatch
import io.github.rootvaultapp.rootvault.core.ItemSummary
import io.github.rootvaultapp.rootvault.ui.AutofillGenerator
import io.github.rootvaultapp.rootvault.ui.Page
import io.github.rootvaultapp.rootvault.ui.RootvaultTheme
import io.github.rootvaultapp.rootvault.ui.UnlockScreen
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Unlock, pick an item, and hand its username and password back to the form. */
class AutofillActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if ((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        val c = (application as RootvaultApp).controller
        val userId = IntentCompat.getParcelableExtra(intent, EXTRA_USERNAME_ID, AutofillId::class.java)
        val passId = IntentCompat.getParcelableExtra(intent, EXTRA_PASSWORD_ID, AutofillId::class.java)
        val structure = IntentCompat.getParcelableExtra(
            intent, AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java,
        ) ?: return finish()
        val form = FormParser.parse(structure) ?: return finish()
        val fresh = IntentCompat.getParcelableArrayListExtra(intent, EXTRA_FRESH, AutofillId::class.java).orEmpty()
        if (form != LoginForm(userId, passId, intent.getStringExtra(EXTRA_DOMAIN),
                intent.getBooleanExtra(EXTRA_WEB, false), intent.getStringExtra(EXTRA_PACKAGE).orEmpty(),
                intent.getStringExtra(EXTRA_BOUNDARY).orEmpty(), fresh)) {
            return finish()
        }
        val generate = intent.getBooleanExtra(EXTRA_GENERATE, false) && fresh.isNotEmpty()
        val origin = verifiedOrigin(form)
        val pkg = form.packageName
        setContent {
            RootvaultTheme {
                when {
                    c.screen == Screen.Welcome -> Page(c, "Rootvault") {
                        Text("Open Rootvault and set it up first.", Modifier.padding(16.dp))
                    }
                    c.view == null -> UnlockScreen(c, this)
                    generate -> AutofillGenerator(c, site = origin?.substringAfter("://")) { value -> fillGenerated(value, fresh) }
                    else -> Picker(c, origin, pkg, form.webContent) { item, remember -> fill(c, item, remember, pkg, userId, passId) }
                }
            }
        }
    }

    private suspend fun fill(c: Controller, item: ItemSummary, remember: Boolean, pkg: String, userId: AutofillId?, passId: AutofillId?) {
        val generation = c.lockGeneration
        val vaultId = c.view?.localId ?: return
        val cred = withContext(Dispatchers.IO) {
            // Remembering is a convenience: a failure (read-only vault, offline) must not stop the fill.
            if (remember) runCatching { c.engine.linkApp(item.id, pkg) }
            c.engine.credentials(item.id)
        }
        if (generation != c.lockGeneration || c.view?.localId != vaultId) return
        if (remember) c.uploadSoon()
        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply { setTextViewText(R.id.text, item.title) }
        val ds = Dataset.Builder(presentation).apply {
            if (userId != null && cred.username.isNotEmpty()) setValue(userId, AutofillValue.forText(cred.username))
            if (passId != null && cred.password.isNotEmpty()) setValue(passId, AutofillValue.forText(cred.password))
        }.build()
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, ds))
        finish()
    }

    /**
     * Fill a generated password into the new-password fields. The generator already put it in
     * its history; Android then offers to save the login once the form is sent.
     */
    private fun fillGenerated(value: String, ids: List<AutofillId>) {
        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply { setTextViewText(R.id.text, "Generated password") }
        val ds = Dataset.Builder(presentation).apply { ids.forEach { setValue(it, AutofillValue.forText(value)) } }.build()
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, ds))
        finish()
    }

    companion object {
        const val EXTRA_USERNAME_ID = "username_id"
        const val EXTRA_PASSWORD_ID = "password_id"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_BOUNDARY = "boundary"
        const val EXTRA_WEB = "web"
        const val EXTRA_PACKAGE = "package"
        const val EXTRA_FRESH = "fresh"
        const val EXTRA_GENERATE = "generate"
    }
}

@Composable
private fun Picker(c: Controller, domain: String?, pkg: String, web: Boolean, onPick: suspend (ItemSummary, Boolean) -> Unit) {
    val v = c.view ?: return
    var found by remember { mutableStateOf<List<AutofillMatch>>(emptyList()) }
    var ask by remember { mutableStateOf<ItemSummary?>(null) }
    val matches = found.map { it.id }
    var query by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    fun pick(item: ItemSummary, remember: Boolean) {
        scope.launch {
            try {
                onPick(item, remember)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    ask?.let { item ->
        AlertDialog(
            onDismissRequest = { ask = null },
            title = { Text("Remember for this app?") },
            text = { Text("Offer \"${item.title}\" first whenever you log in to this app. You can change this in the item's autofill settings.") },
            confirmButton = { TextButton(onClick = { ask = null; pick(item, true) }) { Text("Fill and remember") } },
            dismissButton = { TextButton(onClick = { ask = null; pick(item, false) }) { Text("Fill only now") } },
        )
    }
    val ctx = androidx.compose.ui.platform.LocalContext.current
    LaunchedEffect(v.localId) {
        if (web && domain == null) return@LaunchedEffect
        found = runCatching {
            withContext(Dispatchers.IO) { c.engine.autofillMatches(domain, if (web) "" else pkg) }
        }.getOrDefault(emptyList())
        // In an app: guessed items whose website names this app (Digital Asset Links,
        // fetched directly from the site) move up as verified.
        if (!web && pkg.isNotEmpty() && found.any { !it.website }) {
            val certs = ctx.signingCerts(pkg)
            if (certs.isNotEmpty()) {
                runCatching { withContext(Dispatchers.IO) { c.engine.autofillMatchesForApp(pkg, certs) } }.onSuccess { found = it }
            }
        }
    }
    val target = domain ?: pkg
    val logins = v.items.filter { it.hasPassword || it.usernameKey != null }
    val shown = if (query.isBlank()) {
        matches.mapNotNull { id -> logins.firstOrNull { it.id == id } } + logins.filter { it.id !in matches }
    } else {
        val q = query.lowercase()
        logins.filter { "${it.title} ${it.subtitle} ${it.url}".lowercase().contains(q) }
    }
    Page(c, "Fill into $target", scroll = false) {
        OutlinedTextField(
            value = query, onValueChange = { query = it }, placeholder = { Text("Search") },
            leadingIcon = { Icon(Icons.Default.Search, null) }, singleLine = true,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
        )
        if (found.none { it.website && (!web || !it.app) } && query.isBlank()) {
            Text(
                when {
                    domain != null -> "No item has this website yet. Check carefully before you fill in a password for another site."
                    web -> "Rootvault could not verify this website. Check the address before choosing a login."
                    else -> "Check that you fill in the password of the right account: apps cannot prove which website they belong to."
                },
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = 16.dp),
            )
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(shown, key = { it.id }) { item ->
                val m = found.firstOrNull { it.id == item.id }
                val hint = when {
                    m == null -> ""
                    m.app -> "linked to this app"
                    m.verified -> "its website names this app"
                    m.website -> "matches this website"
                    else -> "maybe this app"
                }
                ListItem(
                    headlineContent = { Text(item.title) },
                    supportingContent = { Text(listOf(item.subtitle, hint).filter { it.isNotEmpty() }.joinToString(" · ")) },
                    modifier = Modifier.clickable {
                        // In an app, offer to link it, so the item comes first next time.
                        if (!web && pkg.isNotEmpty() && m?.app != true && !v.readOnly) ask = item else pick(item, false)
                    },
                )
                HorizontalDivider()
            }
        }
    }
}

/** SHA-256 of the signing certificates of [pkg] (hex), or empty when the app is not visible. */
private fun android.content.Context.signingCerts(pkg: String): List<String> = runCatching {
    val info = packageManager.getPackageInfo(pkg, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES)
    val signing = info.signingInfo ?: return emptyList()
    val sigs = if (signing.hasMultipleSigners()) signing.apkContentsSigners else signing.signingCertificateHistory
    sigs.orEmpty().map { sig ->
        java.security.MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02X".format(it) }
    }
}.getOrDefault(emptyList())
