package io.github.rootvaultapp.rootvault.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Remove
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.rootvaultapp.rootvault.Controller
import io.github.rootvaultapp.rootvault.core.EmailPrefs
import io.github.rootvaultapp.rootvault.core.GenSettings
import io.github.rootvaultapp.rootvault.core.GeneratedValue
import io.github.rootvaultapp.rootvault.core.HistoryEntry
import io.github.rootvaultapp.rootvault.core.PassphraseOpts
import io.github.rootvaultapp.rootvault.core.PasswordOpts
import io.github.rootvaultapp.rootvault.core.PresetView
import io.github.rootvaultapp.rootvault.core.StrengthView
import io.github.rootvaultapp.rootvault.core.UsernameOpts
import io.github.rootvaultapp.rootvault.core.catchAllAddress
import io.github.rootvaultapp.rootvault.core.crackColumns
import io.github.rootvaultapp.rootvault.core.generatePassphrase
import io.github.rootvaultapp.rootvault.core.generatePassword
import io.github.rootvaultapp.rootvault.core.generateUsername
import io.github.rootvaultapp.rootvault.core.generatorDefaults
import io.github.rootvaultapp.rootvault.core.passwordStrength
import io.github.rootvaultapp.rootvault.core.plusAddress
import io.github.rootvaultapp.rootvault.userMessage
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/** What the generator makes; [history] is the kind name in the vault's history. */
enum class GenKind(val label: String, val history: String) {
    PASSWORD("Password", "password"),
    PASSPHRASE("Passphrase", "passphrase"),
    USERNAME("Username", "username"),
    EMAIL("Email address", "email");

    val secret get() = this == PASSWORD || this == PASSPHRASE
}

/** The generator's settings, kept by the controller so the generator opens as it was left. */
data class GenMemory(
    val pw: PasswordOpts,
    val pp: PassphraseOpts,
    val un: UsernameOpts,
    /** Email: random address at the catch-all domain instead of a plus address. */
    val catchAll: Boolean = false,
    /** Email: the address a plus address is made from. */
    val base: String? = null,
) {
    companion object {
        fun defaults(): GenMemory = generatorDefaults().let { GenMemory(it.password, it.passphrase, it.username) }
    }
}

/** The generator as its own screen, opened from the vault menu: values are copied. */
@Composable
fun GeneratorScreen(c: Controller) {
    GeneratorPage(c, GenKind.PASSWORD, site = null, onUse = null, onClose = { c.goBack() })
}

/**
 * The generator over the item form: "Use" hands the value to the form, with the generator's
 * output it came from and its entropy (for the strength note; null for usernames and
 * addresses). Shown as a full-screen dialog, so the form keeps what was typed.
 */
@Composable
fun GeneratorDialog(c: Controller, kind: GenKind, site: String?, onUse: (String, Pair<String, Double>?) -> Unit, onDismiss: () -> Unit) {
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        GeneratorPage(c, kind, site, onUse = { v, origin -> onUse(v, origin); onDismiss() }, onClose = onDismiss)
    }
}

/**
 * The generator for a sign-up or change form in another app (autofill): "Use" fills the
 * value into the form's new-password fields.
 */
@Composable
fun AutofillGenerator(c: Controller, site: String?, onUse: (String) -> Unit) {
    val activity = LocalContext.current as? android.app.Activity
    GeneratorPage(c, GenKind.PASSWORD, site, onUse = { v, _ -> onUse(v) }, onClose = { activity?.finish() })
}

/** A password character set in the options: its name, and reading and changing its rule. */
private class SetUi(
    val label: String,
    val on: (PasswordOpts) -> Boolean,
    val exact: (PasswordOpts) -> UInt?,
    val set: (PasswordOpts, Boolean, UInt?) -> PasswordOpts,
)

private val SETS = listOf(
    SetUi("Lowercase letters (a–z)", { it.lower }, { it.exact.lower }, { o, on, n -> o.copy(lower = on, exact = o.exact.copy(lower = n)) }),
    SetUi("Uppercase letters (A–Z)", { it.upper }, { it.exact.upper }, { o, on, n -> o.copy(upper = on, exact = o.exact.copy(upper = n)) }),
    SetUi("Digits (0–9)", { it.digits }, { it.exact.digits }, { o, on, n -> o.copy(digits = on, exact = o.exact.copy(digits = n)) }),
    SetUi("Symbols", { it.symbols }, { it.exact.symbols }, { o, on, n -> o.copy(symbols = on, exact = o.exact.copy(symbols = n)) }),
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun GeneratorPage(c: Controller, start: GenKind, site: String?, onUse: ((String, Pair<String, Double>?) -> Unit)?, onClose: () -> Unit) {
    val scope = rememberCoroutineScope()
    var history by remember { mutableStateOf(false) }
    if (history) {
        BackHandler { history = false }
        HistoryPage(c, onBack = { history = false })
        return
    }
    val writable = c.view?.readOnly == false
    var kind by remember { mutableStateOf(start) }
    val mem = c.genMemory
    var pw by remember { mutableStateOf(mem.pw) }
    var pp by remember { mutableStateOf(mem.pp) }
    var un by remember { mutableStateOf(mem.un) }
    var catchAll by remember { mutableStateOf(mem.catchAll) }
    var base by remember { mutableStateOf(mem.base) }
    var siteName by remember { mutableStateOf(site ?: "") }
    // Number fields hold the text as typed; a value that is not a number shows as an error.
    var pwLen by remember { mutableStateOf(pw.length.toString()) }
    var ppWords by remember { mutableStateOf(pp.words.toString()) }
    var unLen by remember { mutableStateOf(un.length.toString()) }
    var unDigits by remember { mutableStateOf(un.digits.toString()) }
    var prefs by remember { mutableStateOf<EmailPrefs?>(null) }
    var presets by remember { mutableStateOf<List<PresetView>>(emptyList()) }
    var again by remember { mutableIntStateOf(0) }
    var result by remember { mutableStateOf<GeneratedValue?>(null) }
    // The value shown: the generator's output, or what the user typed over it.
    var text by remember { mutableStateOf("") }
    var strength by remember { mutableStateOf<StrengthView?>(null) }
    var problem by remember { mutableStateOf<String?>(null) }
    var recorded by remember { mutableStateOf(false) }
    var presetName by remember { mutableStateOf("") }
    var deletePreset by remember { mutableStateOf<PresetView?>(null) }

    suspend fun reloadVaultData() {
        prefs = runCatching { withContext(Dispatchers.IO) { c.engine.emailPrefs() } }.getOrNull()
        presets = runCatching { withContext(Dispatchers.IO) { c.engine.generatorPresets() } }.getOrDefault(emptyList())
    }
    fun apply(s: GenSettings) {
        when (s) {
            is GenSettings.Password -> { pw = s.opts; pwLen = s.opts.length.toString(); kind = GenKind.PASSWORD }
            is GenSettings.Passphrase -> { pp = s.opts; ppWords = s.opts.words.toString(); kind = GenKind.PASSPHRASE }
        }
    }
    LaunchedEffect(Unit) {
        reloadVaultData()
        // Passwords start with the default preset, if the vault has one.
        if (start == GenKind.PASSWORD) {
            runCatching { withContext(Dispatchers.IO) { c.engine.defaultPreset() } }.getOrNull()?.let { apply(it) }
        }
    }
    SideEffect { c.genMemory = GenMemory(pw, pp, un, catchAll, base) }

    val emails = prefs?.emails ?: emptyList()
    val chosenBase = base?.takeIf { it in emails } ?: emails.firstOrNull()
    LaunchedEffect(kind, pw, pp, un, catchAll, chosenBase, siteName, prefs, again) {
        recorded = false
        val r = runCatching {
            withContext(Dispatchers.Default) {
                when (kind) {
                    GenKind.PASSWORD -> generatePassword(pw)
                    GenKind.PASSPHRASE -> generatePassphrase(pp)
                    GenKind.USERNAME -> generateUsername(un)
                    GenKind.EMAIL -> {
                        val p = prefs ?: throw IllegalStateException("Loading your addresses…")
                        val v = if (catchAll) {
                            if (p.catchAll.isBlank()) throw IllegalStateException("Enter your catch-all domain below first.")
                            catchAllAddress(p.catchAll)
                        } else {
                            plusAddress(chosenBase ?: throw IllegalStateException("Add one of your email addresses below first."), siteName)
                        }
                        GeneratedValue(v, 0.0, StrengthView(0.0, 0u, "", null, emptyList()))
                    }
                }
            }
        }
        result = r.getOrNull()
        text = result?.value ?: ""
        problem = r.exceptionOrNull()?.let { (it as? IllegalStateException)?.message ?: it.userMessage() }
    }
    // The strength of what is shown: the generator's figure while unchanged, an estimate
    // from it and the edit once the user types.
    LaunchedEffect(text, result) {
        val r = result
        strength = when {
            !kind.secret || text.isEmpty() -> null
            r != null && text == r.value -> r.strength
            else -> {
                delay(150) // rate once typing pauses
                withContext(Dispatchers.Default) { passwordStrength(text, r?.value, r?.bits?.takeIf { it > 0.0 }, emptyList()) }
            }
        }
    }

    fun record(v: String) {
        if (recorded) return
        recorded = true
        // In the controller's scope: "Use" closes this dialog, which would cancel its own.
        c.recordGenerated(kind.history, v)
    }

    fun vaultEdit(f: suspend () -> Unit) {
        scope.launch {
            try {
                f()
                c.uploadSoon()
                reloadVaultData()
            } catch (e: Exception) {
                c.error = e.userMessage()
            }
        }
    }

    val use: () -> Unit = {
        if (text.isNotEmpty()) {
            record(text)
            val origin = result?.takeIf { kind.secret && it.bits > 0.0 }?.let { it.value to it.bits }
            onUse?.invoke(text, origin)
        }
    }
    Page(
        c, "Generator", onBack = onClose,
        actions = { IconButton(onClick = { history = true }) { Icon(Icons.Default.History, "Generated values (history)") } },
        // Picking a value for an item: one big button at the bottom, always in reach.
        bottomBar = {
            if (onUse != null) {
                Surface(tonalElevation = 3.dp, modifier = Modifier.fillMaxWidth()) {
                    Button(
                        enabled = text.isNotEmpty(),
                        onClick = use,
                        modifier = Modifier.fillMaxWidth().navigationBarsPadding().padding(16.dp).heightIn(min = 56.dp),
                    ) {
                        Icon(Icons.Default.Check, null)
                        Text("Use this ${kind.label.lowercase()}", Modifier.padding(start = 8.dp), style = MaterialTheme.typography.titleMedium)
                    }
                }
            }
        },
    ) {
        // The value, its strength and the buttons.
        Column(Modifier.fillMaxWidth().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            // Editable: type your own value to see its strength and keep it in the history.
            OutlinedTextField(
                value = text,
                onValueChange = { text = it.replace("\n", ""); recorded = false },
                textStyle = MaterialTheme.typography.titleLarge.merge(TextStyle(fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center)),
                maxLines = 4,
                isError = result == null && problem != null && text.isEmpty(),
                supportingText = if (result == null && problem != null && text.isEmpty()) ({ Text(problem ?: "") }) else null,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = { again++ }) { Icon(Icons.Default.Refresh, "Generate another") }
                OutlinedButton(enabled = text.isNotEmpty(), onClick = {
                    if (c.clipboard.copy(text, kind.secret)) {
                        c.toast = "${kind.label} copied" + c.clipboard.note(kind.secret)
                        record(text)
                    }
                }) {
                    Icon(Icons.Default.ContentCopy, null)
                    Text("Copy", Modifier.padding(start = 8.dp))
                }
            }
            strength?.let { StrengthBlock(it) }
        }
        HorizontalDivider()

        FlowRow(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            GenKind.entries.forEach { k -> FilterChip(selected = kind == k, onClick = { kind = k }, label = { Text(k.label) }) }
        }

        when (kind) {
            GenKind.PASSWORD -> {
                NumberField("Length", pwLen, onChange = { t ->
                    pwLen = t
                    t.toUIntOrNull()?.let { pw = pw.copy(length = it) }
                })
                Text(
                    "On: in the mix and at least once. Exactly: a fixed number, for a site that asks for, say, exactly one special character.",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                )
                SETS.forEach { u -> SetRuleRow(u.label, u.on(pw), u.exact(pw)) { on, n -> pw = u.set(pw, on, n) } }
                Toggle("Avoid look-alike characters (l, 1, O, 0 …)", pw.avoidAmbiguous) { pw = pw.copy(avoidAmbiguous = it) }
            }
            GenKind.PASSPHRASE -> {
                NumberField("Words", ppWords, onChange = { t ->
                    ppWords = t
                    t.toUIntOrNull()?.let { pp = pp.copy(words = it) }
                })
                Field(pp.separator, { pp = pp.copy(separator = it) }, "Separator")
                Toggle("Capitalize the words", pp.capitalize) { pp = pp.copy(capitalize = it) }
                Toggle("Add a number", pp.number) { pp = pp.copy(number = it) }
                Toggle("Short words", pp.shortWords) { pp = pp.copy(shortWords = it) }
            }
            GenKind.USERNAME -> {
                Row(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = un.memorable, onClick = { un = un.copy(memorable = true) }, label = { Text("Two words") })
                    FilterChip(selected = !un.memorable, onClick = { un = un.copy(memorable = false) }, label = { Text("Random letters and digits") })
                }
                if (un.memorable) {
                    NumberField("Digits at the end", unDigits, onChange = { t ->
                        unDigits = t
                        t.toUIntOrNull()?.let { un = un.copy(digits = it) }
                    })
                    Toggle("Capitalize", un.capitalize) { un = un.copy(capitalize = it) }
                } else {
                    NumberField("Length", unLen, onChange = { t ->
                        unLen = t
                        t.toUIntOrNull()?.let { un = un.copy(length = it) }
                    })
                }
            }
            GenKind.EMAIL -> {
                Row(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = !catchAll, onClick = { catchAll = false }, label = { Text("Plus address") })
                    FilterChip(selected = catchAll, onClick = { catchAll = true }, label = { Text("Catch-all domain") })
                }
                if (!catchAll) {
                    if (emails.size > 1) {
                        Text("Your address", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(start = 16.dp, top = 8.dp))
                        FlowRow(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            emails.forEach { m -> FilterChip(selected = m == chosenBase, onClick = { base = m }, label = { Text(m) }) }
                        }
                    }
                    Field(siteName, { siteName = it }, "Site name", supporting = "name+site@… — mail still reaches you, and you see which site passed the address on")
                } else {
                    Text(
                        "A random address at your own domain, for a mailbox that accepts mail to any address there.",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                    )
                }
                prefs?.let { p -> AddressSettings(p, writable) { new -> vaultEdit { prefs = withContext(Dispatchers.IO) { c.engine.setEmailPrefs(new) } } } }
            }
        }

        if (kind.secret) {
            HorizontalDivider(Modifier.padding(top = 8.dp))
            Text("Presets", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 12.dp))
            presets.forEach { p ->
                ListItem(
                    headlineContent = { Text(p.name) },
                    supportingContent = { Text(p.description + if (p.isDefault) " · default" else "") },
                    trailingContent = if (writable) {
                        {
                            Row {
                                IconButton(onClick = {
                                    vaultEdit {
                                        withContext(Dispatchers.IO) { c.engine.setDefaultPreset(if (p.isDefault) null else p.name) }
                                        c.toast = if (p.isDefault) "No default preset" else "The generator starts with “${p.name}” now"
                                    }
                                }) {
                                    Icon(
                                        if (p.isDefault) Icons.Default.Star else Icons.Default.StarBorder,
                                        if (p.isDefault) "Default preset (tap: no default)" else "Start the generator with ${p.name}",
                                    )
                                }
                                IconButton(onClick = { deletePreset = p }) { Icon(Icons.Default.Delete, "Delete preset ${p.name}") }
                            }
                        }
                    } else null,
                    modifier = Modifier.clickable { apply(p.settings) },
                )
            }
            if (presets.isEmpty()) {
                Text("No presets yet. Presets sync to every device of this vault.", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
            } else {
                Text("The starred preset is the default: the generator opens with it on every device.", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp))
            }
            if (writable) {
                Field(
                    presetName, { presetName = it }, "Save these settings as…",
                    trailing = {
                        IconButton(enabled = presetName.isNotBlank(), onClick = {
                            val name = presetName
                            val s = if (kind == GenKind.PASSWORD) GenSettings.Password(pw) else GenSettings.Passphrase(pp)
                            vaultEdit {
                                withContext(Dispatchers.IO) { c.engine.savePreset(name, s) }
                                presetName = ""
                                c.toast = "Preset “${name.trim()}” saved"
                            }
                        }) { Icon(Icons.Default.Add, "Save preset") }
                    },
                )
            }
        }
    }
    deletePreset?.let { p ->
        AlertDialog(
            onDismissRequest = { deletePreset = null },
            title = { Text("Delete the preset “${p.name}”?") },
            text = { Text("It is deleted on every device of this vault.") },
            confirmButton = {
                TextButton(onClick = {
                    deletePreset = null
                    vaultEdit { withContext(Dispatchers.IO) { c.engine.removePreset(p.name) } }
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { deletePreset = null }) { Text("Cancel") } },
        )
    }
}

/** The user's addresses for the email generator (synced in the vault). */
@Composable
private fun AddressSettings(p: EmailPrefs, writable: Boolean, save: (EmailPrefs) -> Unit) {
    var emails by remember(p) { mutableStateOf(p.emails.joinToString(", ")) }
    var domain by remember(p) { mutableStateOf(p.catchAll) }
    HorizontalDivider(Modifier.padding(top = 8.dp))
    Text("Your addresses", style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(start = 16.dp, top = 12.dp))
    Text("Saved in the vault, so every device offers them.", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(horizontal = 16.dp))
    Field(emails, { emails = it }, "Email addresses (separate with commas)", keyboard = KeyboardType.Email)
    Field(domain, { domain = it }, "Catch-all domain (e.g. example.com)", keyboard = KeyboardType.Uri)
    if (writable) {
        val changed = emails != p.emails.joinToString(", ") || domain != p.catchAll
        OutlinedButton(
            enabled = changed,
            onClick = { save(EmailPrefs(emails.split(',').map { it.trim() }.filter { it.isNotEmpty() }, domain.trim())) },
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
        ) { Text("Save addresses") }
    }
}

/** The strength bar, its label and the average cracking times. */
@Composable
fun StrengthBlock(s: StrengthView) {
    val colors = MaterialTheme.colorScheme
    val color = when (s.score.toInt()) {
        0, 1 -> colors.error
        2 -> colors.tertiary
        else -> colors.primary
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        LinearProgressIndicator(progress = { (s.score.toInt() + 1) / 5f }, color = color, modifier = Modifier.fillMaxWidth())
        Text("${s.label.replaceFirstChar { it.uppercase() }} · ${"%.0f".format(s.bits)} bits", style = MaterialTheme.typography.bodySmall, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
        if (s.crack.isNotEmpty()) {
            val cols = remember { crackColumns() }
            val small = MaterialTheme.typography.bodySmall
            val dim = colors.onSurfaceVariant
            Row(Modifier.fillMaxWidth()) {
                Text("Average time to crack", style = small, color = dim, modifier = Modifier.weight(1.2f))
                cols.forEach { Text(it, style = small, color = dim, modifier = Modifier.weight(1f)) }
            }
            s.crack.forEach { r ->
                Row(Modifier.fillMaxWidth()) {
                    Text(r.hash, style = small, color = dim, modifier = Modifier.weight(1.2f))
                    Text(r.consumer, style = small, modifier = Modifier.weight(1f))
                    Text(r.datacenter, style = small, modifier = Modifier.weight(1f))
                }
            }
        }
    }
}

@Composable
private fun Toggle(label: String, on: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable { onChange(!on) }.padding(horizontal = 16.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, Modifier.weight(1f))
        Switch(checked = on, onCheckedChange = onChange)
    }
}

/** A character set: off, on (at least once) or exactly so many times. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SetRuleRow(label: String, on: Boolean, exact: UInt?, onChange: (Boolean, UInt?) -> Unit) {
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
        Text(label)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.Center) {
            FilterChip(selected = !on, onClick = { onChange(false, null) }, label = { Text("Off") })
            FilterChip(selected = on && exact == null, onClick = { onChange(true, null) }, label = { Text("On") })
            FilterChip(selected = on && exact != null, onClick = { onChange(true, exact ?: 1u) }, label = { Text("Exactly") })
            if (on && exact != null) {
                // Text as typed; an empty field keeps the last number until a new one is typed.
                var t by remember(exact) { mutableStateOf(exact.toString()) }
                OutlinedTextField(
                    value = t,
                    onValueChange = { v -> t = v.filter { it.isDigit() }; t.toUIntOrNull()?.let { onChange(true, it) } },
                    singleLine = true,
                    isError = t.toUIntOrNull() == null,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.width(96.dp),
                )
            }
        }
    }
}

/** A whole number with − and + buttons; no upper bound here (the core names its own). */
@Composable
private fun NumberField(label: String, text: String, onChange: (String) -> Unit) {
    val n = text.toUIntOrNull()
    OutlinedTextField(
        value = text,
        onValueChange = { t -> onChange(t.filter { it.isDigit() }) },
        label = { Text(label) },
        singleLine = true,
        isError = n == null,
        supportingText = if (n == null) ({ Text("Enter a whole number") }) else null,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        leadingIcon = {
            IconButton(enabled = n != null && n > 0u, onClick = { n?.let { onChange((it - 1u).toString()) } }) { Icon(Icons.Default.Remove, "Less") }
        },
        trailingIcon = {
            IconButton(enabled = n != null && n < UInt.MAX_VALUE, onClick = { n?.let { onChange((it + 1u).toString()) } }) { Icon(Icons.Default.Add, "More") }
        },
        modifier = Modifier.fillMaxWidth().padding(FormPadding),
    )
}

/** The values generated lately on any device of the vault. */
@Composable
private fun HistoryPage(c: Controller, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var entries by remember { mutableStateOf<List<HistoryEntry>?>(null) }
    var confirmClear by remember { mutableStateOf(false) }
    val writable = c.view?.readOnly == false
    LaunchedEffect(Unit) {
        entries = try {
            withContext(Dispatchers.IO) { c.engine.generatorHistory() }
        } catch (e: Exception) {
            c.error = e.userMessage()
            emptyList()
        }
    }
    Page(
        c, "Generated values", onBack = onBack,
        actions = {
            if (writable && !entries.isNullOrEmpty()) TextButton(onClick = { confirmClear = true }) { Text("Clear") }
        },
    ) {
        Text(
            "Values you copied or used from the generator on any device of this vault, newest first. They are kept so a password that was generated but not saved is not lost.",
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(16.dp),
        )
        val list = entries ?: return@Page
        if (list.isEmpty()) Text("Nothing generated yet.", modifier = Modifier.padding(horizontal = 16.dp))
        list.forEach { e -> HistoryRow(c, e) }
    }
    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear the generator history?") },
            text = { Text("The list is cleared on every device of this vault.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmClear = false
                    scope.launch {
                        try {
                            withContext(Dispatchers.IO) { c.engine.clearGeneratorHistory() }
                            c.uploadSoon()
                            entries = emptyList()
                            c.toast = "Generator history cleared"
                        } catch (e: Exception) {
                            c.error = e.userMessage()
                        }
                    }
                }) { Text("Clear") }
            },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun HistoryRow(c: Controller, e: HistoryEntry) {
    val sourceView = LocalView.current
    val scope = rememberCoroutineScope()
    var revealed by remember(e.id) { mutableStateOf<String?>(null) }
    val secret = e.value == null
    val time = remember(e.millis) { DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(e.millis.toLong())) }
    ListItem(
        headlineContent = { Text(e.value ?: revealed ?: "••••••••••", fontFamily = FontFamily.Monospace, maxLines = 3) },
        supportingContent = { Text("${e.kind} · $time") },
        trailingContent = {
            Row {
                if (secret) {
                    IconButton(onClick = {
                        if (revealed != null) revealed = null
                        else scope.launch { revealed = runCatching { withContext(Dispatchers.IO) { c.engine.historyValue(e.id) } }.getOrNull() }
                    }) { Icon(if (revealed != null) Icons.Default.VisibilityOff else Icons.Default.Visibility, "Show") }
                }
                IconButton(onClick = {
                    scope.launch {
                        try {
                            val generation = c.lockGeneration
                            val v = e.value ?: withContext(Dispatchers.IO) { c.engine.historyValue(e.id) }
                            if (generation != c.lockGeneration) return@launch
                            if (!c.clipboard.copy(v, secret, sourceView.hasWindowFocus())) return@launch
                            c.toast = "Copied" + c.clipboard.note(secret)
                        } catch (ex: Exception) {
                            c.error = ex.userMessage()
                        }
                    }
                }) { Icon(Icons.Default.ContentCopy, "Copy") }
            }
        },
    )
    HorizontalDivider()
}
