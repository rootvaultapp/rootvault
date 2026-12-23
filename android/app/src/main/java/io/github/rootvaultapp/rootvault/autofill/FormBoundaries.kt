package io.github.rootvaultapp.rootvault.autofill

internal enum class FieldKind { USERNAME, PASSWORD, OTHER }

internal data class FormNode<T : Any>(
    val id: T? = null,
    val kind: FieldKind = FieldKind.OTHER,
    /** A password field the page or app marks as one for a new password (sign-up, change). */
    val fresh: Boolean = false,
    val focused: Boolean = false,
    val visible: Boolean = true,
    val tag: String? = null,
    val webView: Boolean = false,
    val explicitFormOwner: Boolean = false,
    val declaresOrigin: Boolean = false,
    val origin: String? = null,
    val nativeWrapper: Boolean = false,
    val children: List<FormNode<T>> = emptyList(),
)

internal data class FormSelection<T : Any>(
    val username: T?,
    val password: T?,
    val web: Boolean,
    val origin: String?,
    val boundary: String,
    /** The password fields to fill with a newly generated password; empty when this is no sign-up or change form. */
    val fresh: List<T> = emptyList(),
)

internal class FormBoundaries<T : Any>(roots: List<FormNode<T>>) {
    private data class Scope(val document: String?, val form: String?, val origin: String?)
    private data class Field<T : Any>(
        val node: FormNode<T>,
        val scope: Scope,
        val group: String?,
        val path: String,
        val visible: Boolean,
    )

    private val fields = mutableListOf<Field<T>>()
    private val documentTags = setOf("iframe", "frame", "html", "#document")
    private val counts = mutableMapOf<T, Int>()

    init {
        roots.forEachIndexed { index, root -> collect(root, "$index", null, Scope(null, null, null), true) }
    }

    private fun collect(node: FormNode<T>, path: String, nativeGroup: String?, outer: Scope, visible: Boolean) {
        node.id?.let { counts[it] = (counts[it] ?: 0) + 1 }
        val shown = visible && node.visible
        val originChanged = node.declaresOrigin && node.origin != outer.origin
        val document = node.webView || node.tag in documentTags ||
            (node.declaresOrigin && (node.id == null || originChanged)) ||
            (outer.document == null && node.tag != null)
        val scope = if (document) Scope(path, null, node.origin) else outer
        val local = when {
            node.tag == "form" -> scope.copy(form = path)
            // An HTML form attribute overrides ancestry. Without a trusted owner
            // reference from Android, treat the field as ungrouped.
            node.explicitFormOwner -> scope.copy(form = null)
            else -> scope
        }
        if (node.id != null) {
            val group = if (local.document != null) local.form else nativeGroup
            fields.add(Field(node, local, group, path, shown))
        }

        // Only flatten known native wrappers with one structural child. Extra editable
        // fields, branches, and opaque containers must retain their own boundaries.
        val childGroup = if (node.nativeWrapper && node.id == null && node.children.size == 1) nativeGroup else path
        node.children.forEachIndexed { index, child ->
            collect(child, "$path/$index", childGroup, local, shown)
        }
    }

    fun contains(id: T): Boolean = id in counts

    fun select(target: T? = null): FormSelection<T>? {
        // Save snapshots can mark the original views invisible after submission.
        val eligible = if (target == null) fields.filter { it.visible } else fields
        val focused = eligible.singleOrNull { if (target == null) it.node.focused else it.node.id == target } ?: return null
        val id = focused.node.id ?: return null
        if (counts[id] != 1) return null
        val peers = eligible.filter {
            it !== focused && focused.group != null && it.group == focused.group && it.scope == focused.scope
        }
        val opposite = when (focused.node.kind) {
            FieldKind.USERNAME -> FieldKind.PASSWORD
            FieldKind.PASSWORD -> FieldKind.USERNAME
            FieldKind.OTHER -> return null
        }
        val fresh = freshPasswords(focused, peers)
        // The repeat of a new password the form marks as such does not make the form ambiguous.
        val others = peers.filter { !(it.node.fresh && it.node.id in fresh) }
        val peer = others.takeIf { group -> group.none { it.node.kind == focused.node.kind } }
            ?.singleOrNull { it.node.kind == opposite }?.node?.id
        if (peer != null && counts[peer] != 1) return null
        return FormSelection(
            fresh = fresh,
            username = if (focused.node.kind == FieldKind.USERNAME) id else peer,
            password = if (focused.node.kind == FieldKind.PASSWORD) id else peer,
            web = focused.scope.document != null,
            origin = focused.scope.origin,
            boundary = "${focused.scope.document.orEmpty()}:${focused.group ?: focused.path}",
        )
    }

    /**
     * Where a generated password goes when the user picks the focused field: the fields the
     * form marks as new passwords, or both fields of a form with exactly two password fields
     * (new + repeat). Empty when the focused field is not one of them (a current password).
     */
    private fun freshPasswords(focused: Field<T>, peers: List<Field<T>>): List<T> {
        if (focused.node.kind != FieldKind.PASSWORD) return emptyList()
        val passwords = (peers + focused).filter { it.node.kind == FieldKind.PASSWORD }.sortedBy { p -> fields.indexOfFirst { it === p } }
        val marked = passwords.filter { it.node.fresh }
        val targets = when {
            marked.isNotEmpty() -> marked
            passwords.size == 2 -> passwords
            else -> return emptyList()
        }
        if (focused !in targets) return emptyList()
        val ids = targets.mapNotNull { it.node.id }
        return ids.takeIf { all -> all.size == targets.size && all.all { counts[it] == 1 } } ?: emptyList()
    }
}
