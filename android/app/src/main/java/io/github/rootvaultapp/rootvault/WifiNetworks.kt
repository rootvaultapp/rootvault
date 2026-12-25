package io.github.rootvaultapp.rootvault

import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSuggestion
import android.provider.Settings
import io.github.rootvaultapp.rootvault.core.WifiKey
import io.github.rootvaultapp.rootvault.core.WifiLogin
import io.github.rootvaultapp.rootvault.core.WifiSecurity

/**
 * The two ways Android takes a Wi-Fi network from an app (design.md §14):
 * suggestions, which the app can change and take back, and the system dialog that saves
 * networks for good. Android never tells an app which networks are saved.
 */
class WifiNetworks(context: Context) {
    private val wm: WifiManager? = context.applicationContext.getSystemService(WifiManager::class.java)

    /** Why this phone cannot use such a network, or null. */
    fun unsupported(s: WifiSecurity): String? = when {
        wm == null -> "this phone has no Wi-Fi"
        s == WifiSecurity.WPA3 && !wm.isWpa3SaeSupported -> "this phone does not support WPA3"
        s == WifiSecurity.ENHANCED_OPEN && !wm.isEnhancedOpenSupported -> "this phone does not support Enhanced Open"
        else -> null
    }

    /**
     * Make [wanted] the suggestions of one vault; [before] are the ones made for it earlier.
     * Suggestions of other vaults stay. [record] gets what has to be remembered for the next
     * time, before anything new is suggested. Returns a problem to show, or null.
     */
    fun suggest(wanted: List<WifiLogin>, before: List<WifiKey>, record: (List<WifiKey>) -> Unit): String? {
        val wm = wm ?: return null
        // Equal suggestions have the same SSID and security; the password does not count.
        val current = wm.networkSuggestions
        val new = wanted.map { it.suggestion() }
        // An empty list would take back every suggestion of the app.
        val gone = before.map { it.suggestion() }.filter { it in current && it !in new }
        if (gone.isNotEmpty()) {
            val r = wm.removeNetworkSuggestions(gone)
            if (r != WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS) return problem(r)
        }
        record(wanted.map { WifiKey(it.ssid, it.security) })
        val put = new.filter { n -> current.none { it == n && it.passphrase == n.passphrase && it.isHiddenSsid == n.isHiddenSsid } }
        if (put.isEmpty()) return null
        val all = wm.addNetworkSuggestions(put)
        if (all == WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS || all == WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED) return problem(all)
        // One network Android does not like must not keep the others out.
        return put.map { wm.addNetworkSuggestions(listOf(it)) }.firstOrNull { it != WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS }?.let(::problem)
    }

    /** Take back the suggestions [keys]. */
    fun withdraw(keys: List<WifiKey>) {
        suggest(emptyList(), keys) {}
    }

    private fun problem(status: Int): String? = when (status) {
        WifiManager.STATUS_NETWORK_SUGGESTIONS_SUCCESS -> null
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_APP_DISALLOWED -> DISALLOWED
        WifiManager.STATUS_NETWORK_SUGGESTIONS_ERROR_ADD_EXCEEDS_MAX_PER_APP -> "Android does not take that many suggestions from one app. Save the networks on this phone instead."
        else -> "Android did not take every suggestion (code $status)."
    }

    companion object {
        /** Android's dialog takes at most this many networks at once. */
        const val DIALOG_MAX = 5
        const val DISALLOWED = "Android does not let Rootvault suggest networks. Allow it in Android's settings under Apps → Special app access → Wi-Fi control."

        /** The system dialog that saves [logins] in Android's own list. */
        fun saveIntent(logins: List<WifiLogin>): Intent =
            Intent(Settings.ACTION_WIFI_ADD_NETWORKS).putParcelableArrayListExtra(Settings.EXTRA_WIFI_NETWORK_LIST, ArrayList(logins.map { it.suggestion() }))

        /** For each network of [saveIntent]: whether it is in Android's list now. */
        fun savedOf(result: Intent?): List<Boolean> =
            result?.getIntegerArrayListExtra(Settings.EXTRA_WIFI_NETWORK_RESULT_LIST).orEmpty()
                .map { it == Settings.ADD_WIFI_RESULT_SUCCESS || it == Settings.ADD_WIFI_RESULT_ALREADY_EXISTS }
    }
}

private fun suggestion(ssid: String, security: WifiSecurity, password: String, hidden: Boolean): WifiNetworkSuggestion =
    WifiNetworkSuggestion.Builder().setSsid(ssid).setIsHiddenSsid(hidden).apply {
        when (security) {
            WifiSecurity.WPA -> setWpa2Passphrase(password)
            WifiSecurity.WPA3 -> setWpa3Passphrase(password)
            WifiSecurity.ENHANCED_OPEN -> setIsEnhancedOpen(true)
            WifiSecurity.OPEN, WifiSecurity.WEP -> {}
        }
    }.build()

private fun WifiLogin.suggestion() = suggestion(ssid, security, password, hidden)

/** Only for finding a suggestion again: the password does not count for that. */
private fun WifiKey.suggestion() = suggestion(ssid, security, "00000000", false)
