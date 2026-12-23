package io.github.rootvaultapp.rootvault

import io.github.rootvaultapp.rootvault.autofill.FieldKind
import io.github.rootvaultapp.rootvault.autofill.FormBoundaries
import io.github.rootvaultapp.rootvault.autofill.FormNode
import org.junit.Assert.*
import org.junit.Test

class FormBoundariesTest {
    private val user = FormNode(id = "user", kind = FieldKind.USERNAME)
    private val pass = FormNode(id = "pass", kind = FieldKind.PASSWORD, focused = true)
    private val origin = "https://example.test"

    private fun group(vararg fields: FormNode<String>) = FormNode(children = fields.toList())
    private fun wrapper(field: FormNode<String>) = FormNode(nativeWrapper = true, children = listOf(field))
    private fun form(vararg fields: FormNode<String>) = FormNode(tag = "form", children = fields.toList())
    private fun document(vararg nodes: FormNode<String>) =
        FormNode(tag = "html", declaresOrigin = true, origin = origin, children = nodes.toList())

    @Test
    fun pairsThroughUnaryNativeWrappersWithOneUnambiguousLogin() {
        val root = group(wrapper(wrapper(user)), wrapper(pass))
        assertEquals("user", FormBoundaries(listOf(root)).select()?.username)
    }

    @Test
    fun neverPairsAcrossOpaqueContainersWindowsOrAmbiguousGroups() {
        for (roots in listOf(
            listOf(group(group(user), group(pass))),
            listOf(group(user), group(pass)),
            listOf(group(user, pass, pass.copy(id = "other", focused = false))),
            listOf(group(user, user.copy(id = "other"), pass)),
            listOf(group(wrapper(user), wrapper(pass).copy(children = listOf(pass, FormNode())))),
        )) {
            val selection = FormBoundaries(roots).select()
            assertEquals("pass", selection?.password)
            assertNull(selection?.username)
        }
    }

    @Test
    fun withinWebFormRepeatedOriginOnFieldsKeepsTheDocument() {
        val repeated = pass.copy(tag = "input", declaresOrigin = true, origin = origin)
        val selection = FormBoundaries(listOf(document(form(user, repeated)))).select()
        assertEquals("user", selection?.username)
        assertEquals(origin, selection?.origin)
    }

    @Test
    fun distinctFormsAndSameOriginNestedDocumentsNeverShareFields() {
        val frames = listOf(
            FormNode(tag = "iframe", declaresOrigin = true, origin = origin, children = listOf(pass)),
            FormNode(tag = "iframe", children = listOf(pass)),
            document(pass),
            FormNode(declaresOrigin = true, origin = origin, children = listOf(pass)),
        )
        for (frame in frames) {
            val selection = FormBoundaries(listOf(document(form(user, frame)))).select()
            assertTrue(selection?.web == true)
            assertNull(selection?.username)
        }
        assertNull(FormBoundaries(listOf(document(form(user), form(pass)))).select()?.username)
        assertNull(FormBoundaries(listOf(document(user, pass))).select()?.username)
        assertNull(FormBoundaries(listOf(document(form(user, frames[1])))).select()?.origin)
    }

    @Test
    fun explicitHtmlFormOwnerDoesNotUseAncestorForm() {
        val root = document(form(user, pass.copy(tag = "input", explicitFormOwner = true)))
        assertNull(FormBoundaries(listOf(root)).select()?.username)
    }

    @Test
    fun rejectsDuplicateIdsEvenWhenHiddenAndTracksMovedForms() {
        assertNull(FormBoundaries(listOf(group(user, pass, pass.copy(visible = false)))).select())
        val original = FormBoundaries(listOf(document(form(user, pass)))).select()
        val moved = FormBoundaries(listOf(document(form(), form(user, pass)))).select("pass")
        assertNotEquals(original?.boundary, moved?.boundary)
    }

    @Test
    fun saveCanReadFieldsThatBecameInvisibleAfterSubmission() {
        val original = FormBoundaries(listOf(document(form(user, pass)))).select()
        val hidden = FormBoundaries(listOf(document(form(user, pass).copy(visible = false))))
        assertNull(hidden.select())
        assertEquals(original, hidden.select("pass"))
    }

    @Test
    fun newPasswordFieldsGetTheGeneratedPassword() {
        val fresh = pass.copy(fresh = true)
        val repeat = FormNode(id = "repeat", kind = FieldKind.PASSWORD, fresh = true)
        val current = FormNode(id = "current", kind = FieldKind.PASSWORD)
        // Marked by the form: the marked fields, also beside a current password.
        assertEquals(listOf("pass", "repeat"), FormBoundaries(listOf(document(form(user, fresh, repeat)))).select()?.fresh)
        assertEquals(listOf("pass", "repeat"), FormBoundaries(listOf(document(form(current, fresh, repeat)))).select()?.fresh)
        assertEquals(listOf("pass"), FormBoundaries(listOf(document(form(user, fresh)))).select()?.fresh)
        // The username pairs with marked new passwords (for saving the new login).
        assertEquals("user", FormBoundaries(listOf(document(form(user, fresh, repeat)))).select()?.username)
        // Not marked: exactly two password fields are a new one and its repeat.
        assertEquals(listOf("pass", "repeat"), FormBoundaries(listOf(group(user, pass, repeat.copy(fresh = false)))).select()?.fresh)
        assertNull(FormBoundaries(listOf(group(user, pass, repeat.copy(fresh = false)))).select()?.username)
        // A plain login, three unmarked fields, or a focused current password: nothing to generate.
        assertEquals(emptyList<String>(), FormBoundaries(listOf(group(user, pass))).select()?.fresh)
        assertEquals(emptyList<String>(), FormBoundaries(listOf(group(pass, current, repeat.copy(fresh = false)))).select()?.fresh)
        val focusedCurrent = current.copy(focused = true)
        assertEquals(emptyList<String>(), FormBoundaries(listOf(document(form(focusedCurrent, fresh.copy(focused = false), repeat)))).select()?.fresh)
        // A username field focused: not offered.
        assertEquals(emptyList<String>(), FormBoundaries(listOf(group(user.copy(focused = true), fresh.copy(focused = false)))).select()?.fresh)
    }
}
