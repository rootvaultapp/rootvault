package io.github.rootvaultapp.rootvault.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Bundle
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import androidx.core.os.BundleCompat
import io.github.rootvaultapp.rootvault.R
import io.github.rootvaultapp.rootvault.RootvaultApp

/**
 * Offers "Fill with Rootvault" on login forms. Choosing it opens [AutofillActivity],
 * where the user unlocks and picks the item; nothing is filled without that choice.
 */
class RootvaultAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancel: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return callback.onSuccess(null)
        val form = FormParser.parse(structure)
        if (form == null || form.packageName == packageName) return callback.onSuccess(null)

        fun pick(generate: Boolean): android.content.IntentSender {
            val intent = Intent(this, AutofillActivity::class.java).apply {
                putExtra(AutofillActivity.EXTRA_USERNAME_ID, form.username)
                putExtra(AutofillActivity.EXTRA_PASSWORD_ID, form.password)
                putExtra(AutofillActivity.EXTRA_DOMAIN, form.webOrigin)
                putExtra(AutofillActivity.EXTRA_PACKAGE, form.packageName)
                putExtra(AutofillActivity.EXTRA_WEB, form.webContent)
                putExtra(AutofillActivity.EXTRA_BOUNDARY, form.boundary)
                putParcelableArrayListExtra(AutofillActivity.EXTRA_FRESH, ArrayList(form.fresh))
                putExtra(AutofillActivity.EXTRA_GENERATE, generate)
            }
            // Two pending intents differ only in their extras: a request code each.
            return PendingIntent.getActivity(
                this, 2 * form.hashCode() + if (generate) 1 else 0, intent,
                PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE,
            ).intentSender
        }
        fun entry(text: String, ids: List<AutofillId>, generate: Boolean): Dataset {
            val presentation = RemoteViews(packageName, R.layout.autofill_item).apply { setTextViewText(R.id.text, text) }
            return Dataset.Builder(presentation).apply {
                ids.forEach { id -> setValue(id, null) }
                setAuthentication(pick(generate))
            }.build()
        }
        val response = FillResponse.Builder().addDataset(entry("Fill with Rootvault", form.ids, generate = false))
        // A sign-up or change form: offer a new password for its new-password fields.
        if (form.fresh.isNotEmpty()) response.addDataset(entry("Generate a password with Rootvault", form.fresh, generate = true))
        if (form.password != null) {
            // Offer to save what the user typed in by hand (a new account, a changed password).
            val types = SaveInfo.SAVE_DATA_TYPE_PASSWORD or (if (form.username != null) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0)
            response.setSaveInfo(
                SaveInfo.Builder(types, arrayOf(form.password)).apply {
                    form.username?.let { setOptionalIds(arrayOf(it)) }
                    setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
                }.build(),
            )
            response.setClientState(
                Bundle().apply {
                    putParcelable(STATE_USERNAME, form.username)
                    putParcelable(STATE_PASSWORD, form.password)
                    putString(STATE_DOMAIN, form.webOrigin)
                    putBoolean(STATE_WEB, form.webContent)
                    putString(STATE_PACKAGE, form.packageName)
                    putString(STATE_BOUNDARY, form.boundary)
                },
            )
        }
        callback.onSuccess(response.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val state = request.clientState ?: return callback.onSuccess()
        val structures = request.fillContexts.map { it.structure }
        val form = LoginForm(
            BundleCompat.getParcelable(state, STATE_USERNAME, AutofillId::class.java),
            BundleCompat.getParcelable(state, STATE_PASSWORD, AutofillId::class.java),
            state.getString(STATE_DOMAIN), state.getBoolean(STATE_WEB),
            state.getString(STATE_PACKAGE) ?: return callback.onSuccess(),
            state.getString(STATE_BOUNDARY) ?: return callback.onSuccess(),
        )
        val origin = verifiedOrigin(form)
        val (username, password) = FormParser.credentials(structures, form) ?: return callback.onSuccess()
        // Kept in memory only; the activity takes it after the user unlocked.
        val pending = PendingSave(username.trim(), password, origin, form.packageName, form.webContent)
        (application as RootvaultApp).pendingSave = pending
        val intent = Intent(this, SaveLoginActivity::class.java).putExtra(EXTRA_SAVE_TOKEN, pending.token)
        val pi = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        callback.onSuccess(pi.intentSender)
    }

    companion object {
        private const val STATE_USERNAME = "username"
        private const val STATE_PASSWORD = "password"
        private const val STATE_DOMAIN = "domain"
        private const val STATE_WEB = "web"
        private const val STATE_BOUNDARY = "boundary"
        private const val STATE_PACKAGE = "package"
    }
}
