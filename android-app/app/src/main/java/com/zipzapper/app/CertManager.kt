package com.zipzapper.app

import android.content.Context
import android.content.SharedPreferences

/**
 * Trust-On-First-Use (TOFU) certificate manager.
 *
 * The first time we connect to a host, its SHA-256 fingerprint is stored.
 * On subsequent connections the fingerprint is compared silently.
 * If it changed (e.g. the server regenerated its self-signed cert),
 * the caller receives both the old and new fingerprint and can
 * prompt the user to confirm the update.
 */
class CertManager(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("zz_certs_v1", Context.MODE_PRIVATE)

    /** Returns the stored SHA-256 fingerprint for [host], or null if never seen. */
    fun getStoredFingerprint(host: String): String? =
        prefs.getString("fp::$host", null)

    /** Persist a new fingerprint for [host] (overwrites any existing one). */
    fun storeFingerprint(host: String, fingerprint: String) {
        prefs.edit().putString("fp::$host", fingerprint).commit()
    }

    /** Returns the URL of the last successfully-connected server, or null. */
    fun getLastServer(): String? =
        prefs.getString("last_server", null)

    /** Persist the last-connected server URL. */
    fun setLastServer(url: String) {
        prefs.edit().putString("last_server", url).apply()
    }

    /** Remove stored fingerprint for a host (e.g. after user explicitly resets). */
    fun clearFingerprint(host: String) {
        prefs.edit().remove("fp::$host").apply()
    }
}
