package io.github.rootvaultapp.testform

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

/** A sign-up form: a username and a new password with its repeat, marked as new passwords. */
class SignupActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        fun password(label: String) = EditText(this).apply {
            hint = label
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setAutofillHints("newPassword")
            contentDescription = label
        }
        val user = EditText(this).apply {
            hint = "New username"
            setAutofillHints("newUsername")
            contentDescription = "new username field"
        }
        val pass = password("New password")
        val repeat = password("Repeat the password")
        val done = TextView(this).apply { visibility = View.GONE }
        val signup = Button(this).apply { text = "Sign up" }
        signup.setOnClickListener {
            done.text = if (pass.text.toString() == repeat.text.toString() && pass.text.isNotEmpty()) "Signed up (passwords match, ${pass.text.length} chars)" else "Passwords differ"
            listOf<View>(user, pass, repeat, signup).forEach { it.visibility = View.GONE }
            done.visibility = View.VISIBLE
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 200, 48, 48)
            listOf(user, pass, repeat, signup, done).forEach(::addView)
        })
    }
}
