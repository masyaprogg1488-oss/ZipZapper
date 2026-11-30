package com.zipzapper.app

import android.content.Context
import android.content.SharedPreferences


class CertManager(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("zz_certs_v1", Context.MODE_PRIVATE)


    fun getStoredFingerprint(host: String): String? =
        prefs.getString("fp::$host", null)


    fun storeFingerprint(host: String, fingerprint: String) {
        prefs.edit().putString("fp::$host", fingerprint).commit()
    }


    fun getLastServer(): String? =
        prefs.getString("last_server", null)


    fun setLastServer(url: String) {
        prefs.edit().putString("last_server", url).apply()
    }


    fun clearFingerprint(host: String) {
        prefs.edit().remove("fp::$host").apply()
    }
}
