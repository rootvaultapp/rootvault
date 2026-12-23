package io.github.rootvaultapp.testform

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

class LoginActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val user = EditText(this).apply {
            hint = "Username"
            setAutofillHints("username")
            contentDescription = "username field"
        }
        val pass = EditText(this).apply {
            hint = "Password"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            setAutofillHints("password")
            contentDescription = "password field"
        }
        val done = TextView(this).apply {
            text = "Logged in"
            visibility = View.GONE
        }
        // Like a real app: after logging in the form goes away while the app stays open,
        // which is when Android offers to save (the app itself starts the save screen).
        val login = Button(this).apply { text = "Log in" }
        login.setOnClickListener {
            user.visibility = View.GONE
            pass.visibility = View.GONE
            login.visibility = View.GONE
            done.visibility = View.VISIBLE
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 200, 48, 48)
            addView(user)
            addView(pass)
            addView(login)
            addView(done)
        })
    }
}
