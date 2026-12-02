package com.zipzapper.app

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import java.util.Locale

class CertManager(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("zz_certs_v1", Context.MODE_PRIVATE)

    private fun keyFor(host: String): String = "fp::${host.lowercase(Locale.ROOT)}"

    private fun spkiKeyFor(host: String): String = "spki::${host.lowercase(Locale.ROOT)}"

    fun getStoredFingerprint(host: String): String? =
        prefs.getString(keyFor(host), null)

    fun storeFingerprint(host: String, fingerprint: String) {
        prefs.edit { putString(keyFor(host), fingerprint) }
    }

    fun getStoredSpki(host: String): String? =
        prefs.getString(spkiKeyFor(host), null)

    fun storeSpki(host: String, spki: String) {
        prefs.edit { putString(spkiKeyFor(host), spki) }
    }

    fun getLastServer(): String? =
        prefs.getString("last_server", null)

    fun setLastServer(url: String) {
        prefs.edit { putString("last_server", url) }
    }

    fun clearFingerprint(host: String) {
        prefs.edit { remove(keyFor(host)) }
    }
}
