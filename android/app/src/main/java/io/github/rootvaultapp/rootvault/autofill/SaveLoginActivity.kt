package io.github.rootvaultapp.rootvault.autofill

import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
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
import androidx.fragment.app.FragmentActivity
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.RootvaultApp
import io.github.rootvaultapp.rootvault.Screen
import io.github.rootvaultapp.rootvault.core.Draft
import io.github.rootvaultapp.rootvault.core.DraftField
import io.github.rootvaultapp.rootvault.ui.Field
import io.github.rootvaultapp.rootvault.ui.Page
import io.github.rootvaultapp.rootvault.ui.RootvaultTheme
import io.github.rootvaultapp.rootvault.ui.UnlockScreen
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

/** What a login form held when the user submitted it. Never written to disk. */
data class PendingSave(
    val username: String,
    val password: String,
    val domain: String?,
    val packageName: String,
    val webContent: Boolean,
    val token: String = UUID.randomUUID().toString(),
)

/** A readable name from a package name when the app's label is not visible to us. */
private fun appName(pkg: String): String {
    val skip = setOf("com", "org", "net", "io", "de", "github", "android", "app", "apps", "mobile", "client")
    val part = pkg.split('.').lastOrNull { it.length > 2 && it.lowercase() !in skip } ?: pkg
    return part.replaceFirstChar { it.uppercase() }
}

/** An existing login of the same site and user name. */
private data class Existing(val id: String, val title: String, val samePassword: Boolean)

internal const val EXTRA_SAVE_TOKEN = "save_token"

/** Unlock, then save a login typed into another app, or update the password of the matching item. */
class SaveLoginActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if ((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        val app = application as RootvaultApp
        val p = app.pendingSave ?: return finish()
        if (intent.getStringExtra(EXTRA_SAVE_TOKEN) != p.token) return finish()
        app.pendingSave = null
        val c = app.controller
        val label = p.domain?.substringAfter("://")?.removePrefix("www.") ?: runCatching {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(p.packageName, 0)).toString()
        }.getOrNull()?.takeIf { it != p.packageName } ?: appName(p.packageName)
        setContent {
            RootvaultTheme {
                when {
                    c.screen == Screen.Welcome -> Page(c, "Rootvault") {
                        Text("Open Rootvault and set it up first.", Modifier.padding(16.dp))
                    }
                    c.view == null -> UnlockScreen(c, this)
                    else -> SaveScreen(c, p, label) { finish() }
                }
            }
        }
    }
}

@Composable
private fun SaveScreen(c: Controller, p: PendingSave, label: String, done: () -> Unit) {
    val v = c.view ?: return
    val unverifiedWeb = p.webContent && p.domain == null
    var title by remember { mutableStateOf(label) }
    var username by remember { mutableStateOf(p.username) }
    var existing by remember { mutableStateOf<Existing?>(null) }
    var checked by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(v.localId) {
        existing = runCatching {
            withContext(Dispatchers.IO) {
                val matches = if (unverifiedWeb) emptyList() else c.engine.autofillMatches(
                    p.domain, if (p.webContent) "" else p.packageName,
                )
                matches.filter { if (p.webContent) it.website && !it.app else it.app }.firstNotNullOfOrNull { m ->
                    val cred = c.engine.credentials(m.id)
                    if (!cred.username.equals(p.username, ignoreCase = true)) return@firstNotNullOfOrNull null
                    val t = v.items.firstOrNull { it.id == m.id }?.title ?: return@firstNotNullOfOrNull null
                    Existing(m.id, t, cred.password == p.password)
                }
            }
        }.getOrNull()
        checked = true
    }
    fun act(f: suspend () -> Unit) {
        scope.launch {
            try {
                withContext(Dispatchers.IO) { f() }
                c.refreshView()
                c.uploadSoon()
                c.toast = "Saved in ${v.name}."
                done()
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }
    Page(c, "Save login") {
        if (!checked) return@Page
        val e = existing
        when {
            v.readOnly -> Text("${v.name} is read-only because of a security alert. Open Rootvault to handle it first.", Modifier.padding(16.dp))
            e != null && e.samePassword -> Text("\"${e.title}\" already has this user name and password.", Modifier.padding(16.dp))
            else -> {
                Text(
                    if (e != null) "\"${e.title}\" has this user name with another password." else "Save this login in ${v.name}?",
                    Modifier.padding(16.dp),
                )
                if (unverifiedWeb) {
                    Text("Website verification is unavailable. This login will be linked to ${p.packageName} without a website.", Modifier.padding(horizontal = 16.dp))
                }
                if (e == null) {
                    Field(title, { title = it }, "Title")
                    Field(username, { username = it }, "User name")
                }
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (e != null) {
                        Button(enabled = c.busy == null, onClick = {
                            act {
                                c.engine.setField(e.id, "password", p.password)
                                if (p.domain == null) c.engine.linkApp(e.id, p.packageName)
                            }
                        }, modifier = Modifier.fillMaxWidth()) {
                            Text("Update the password")
                        }
                    }
                    val saveNew = {
                        act {
                            val id = c.engine.saveItem(
                                Draft(
                                    item = null, template = "login", title = title.trim(),
                                    fields = listOf(
                                        DraftField("url", p.domain.orEmpty()),
                                        DraftField("username", username.trim()),
                                        DraftField("password", p.password),
                                    ),
                                    tags = emptyList(),
                                ),
                            )
                            // A login typed into an app has no website: link the app, so the
                            // item is offered (and found for a later password change) there.
                            if (p.domain == null) c.engine.linkApp(id, p.packageName)
                        }
                    }
                    if (e == null) {
                        Button(enabled = title.isNotBlank(), onClick = saveNew, modifier = Modifier.fillMaxWidth()) { Text("Save") }
                    } else {
                        OutlinedButton(onClick = saveNew, modifier = Modifier.fillMaxWidth()) { Text("Save as a new login") }
                    }
                }
            }
        }
        TextButton(onClick = done, modifier = Modifier.padding(horizontal = 8.dp)) { Text(if (e != null && e.samePassword) "Close" else "Not now") }
    }
}
