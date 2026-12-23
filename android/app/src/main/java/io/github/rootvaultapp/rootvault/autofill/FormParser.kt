package io.github.rootvaultapp.rootvault.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import java.net.URI
import java.util.Locale
import android.view.View
import android.view.autofill.AutofillId

/** The login fields of a screen, found in the autofill structure. */
data class LoginForm(
    val username: AutofillId?,
    val password: AutofillId?,
    val webOrigin: String?,
    val webContent: Boolean,
    val packageName: String,
    val boundary: String,
    /** The password fields to fill with a generated password (sign-up and change forms); else empty. */
    val fresh: List<AutofillId> = emptyList(),
) {
    val ids: List<AutofillId> get() = listOfNotNull(username, password)
}

object FormParser {
    private val userWords = listOf("user", "login", "email", "e-mail", "mail", "account", "benutzer", "konto", "anmelde")

    private class Snapshot(structure: AssistStructure) {
        private val component = structure.activityComponent
        val nodes = mutableMapOf<AutofillId, AssistStructure.ViewNode>()
        val boundaries = FormBoundaries(List(structure.windowNodeCount) {
            collect(structure.getWindowNodeAt(it).rootViewNode)
        })

        private fun collect(node: AssistStructure.ViewNode): FormNode<AutofillId> {
            val id = node.autofillId?.takeIf { node.autofillType == View.AUTOFILL_TYPE_TEXT }
            if (id != null) nodes[id] = node
            val tag = node.htmlInfo?.tag?.lowercase(Locale.ROOT)
            return FormNode(
                id = id,
                kind = when {
                    id == null -> FieldKind.OTHER
                    isPassword(node) -> FieldKind.PASSWORD
                    isUsername(node) -> FieldKind.USERNAME
                    else -> FieldKind.OTHER
                },
                fresh = id != null && isNewPassword(node),
                focused = node.isFocused,
                visible = node.visibility == View.VISIBLE,
                tag = tag,
                webView = node.className == "android.webkit.WebView",
                explicitFormOwner = node.htmlInfo?.attributes?.any { it.first.equals("form", ignoreCase = true) } == true,
                declaresOrigin = node.webDomain != null || node.webScheme != null,
                origin = webOrigin(node.webScheme, node.webDomain),
                nativeWrapper = node.className in nativeWrappers,
                children = List(node.childCount) { collect(node.getChildAt(it)) },
            )
        }

        fun form(target: AutofillId? = null): LoginForm? = boundaries.select(target)?.let {
            LoginForm(it.username, it.password, it.origin, it.web, component.packageName, "${component.className}:${it.boundary}", it.fresh)
        }
    }

    private val nativeWrappers = setOf(
        "android.widget.FrameLayout",
        "android.widget.LinearLayout",
        "androidx.appcompat.widget.LinearLayoutCompat",
        "com.google.android.material.textfield.TextInputLayout",
    )

    fun parse(structure: AssistStructure): LoginForm? = Snapshot(structure).form()

    private fun webOrigin(scheme: String?, domain: String?): String? {
        if (domain.isNullOrBlank()) return null
        val protocol = scheme?.lowercase(Locale.ROOT) ?: return null
        if (protocol != "https" && protocol != "http") return null
        val authority = if (':' in domain && !domain.startsWith("[")) "[$domain]" else domain
        val uri = runCatching { URI("$protocol://$authority") }.getOrNull() ?: return null
        val host = uri.host ?: return null
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null || uri.rawPath.isNotEmpty()) return null
        if (!uri.rawAuthority.equals(host, ignoreCase = true)) return null
        return "$protocol://${host.lowercase(Locale.ROOT)}"
    }

    /** Read both values from one snapshot of the form originally offered for saving. */
    fun credentials(structures: List<AssistStructure>, expected: LoginForm): Pair<String, String>? {
        val passwordId = expected.password ?: return null
        for (structure in structures.asReversed()) {
            val snapshot = Snapshot(structure)
            if (expected.ids.none(snapshot.boundaries::contains)) continue
            // The save request does not carry the new-password fields; the form must match otherwise.
            if (snapshot.form(passwordId)?.copy(fresh = expected.fresh) != expected) return null
            val password = snapshot.nodes[passwordId].textValue()?.takeIf(String::isNotEmpty) ?: return null
            val username = expected.username?.let { snapshot.nodes[it].textValue() }.orEmpty()
            return username to password
        }
        return null
    }

    private fun AssistStructure.ViewNode?.textValue(): String? =
        this?.autofillValue?.takeIf { it.isText }?.textValue?.toString()

    private fun hints(n: AssistStructure.ViewNode): String {
        val html = n.htmlInfo?.attributes?.joinToString(" ") { "${it.first}=${it.second}" } ?: ""
        return listOfNotNull(n.autofillHints?.joinToString(" "), n.idEntry, n.hint, html).joinToString(" ").lowercase()
    }

    private fun isPassword(n: AssistStructure.ViewNode): Boolean {
        val h = n.autofillHints?.map { it.lowercase() } ?: emptyList()
        if (h.any { it.contains("password") }) return true
        val variation = n.inputType and InputType.TYPE_MASK_VARIATION
        val cls = n.inputType and InputType.TYPE_MASK_CLASS
        if (cls == InputType.TYPE_CLASS_TEXT && (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)) return true
        if (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return true
        return n.htmlInfo?.attributes?.any { it.first == "type" && it.second == "password" } == true
    }

    /** Android's "newPassword" hint, or HTML autocomplete="new-password". */
    private fun isNewPassword(n: AssistStructure.ViewNode): Boolean {
        if (n.autofillHints?.any { it.lowercase().let { h -> "password" in h && "new" in h } } == true) return true
        return n.htmlInfo?.attributes?.any { it.first.equals("autocomplete", true) && "new-password" in it.second.lowercase() } == true
    }

    private fun isUsername(n: AssistStructure.ViewNode): Boolean {
        val h = n.autofillHints?.map { it.lowercase() } ?: emptyList()
        if (h.any { it == View.AUTOFILL_HINT_USERNAME.lowercase() || it == View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase() || it.contains("username") || it.contains("email") }) return true
        val variation = n.inputType and InputType.TYPE_MASK_VARIATION
        if (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS) return true
        val text = hints(n)
        return userWords.any { text.contains(it) }
    }
}
