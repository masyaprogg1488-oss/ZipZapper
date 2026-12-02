package com.zipzapper.app

import android.annotation.SuppressLint
import android.net.http.SslCertificate
import android.net.http.SslError
import android.os.Build
import android.os.Bundle
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class ZZWebViewClient(
    private val certManager: CertManager,
    private val getAllowedHost: () -> String?,
    private val isPrivateLanHost: (String) -> Boolean,
    private val onLoadFinished: ((url: String?) -> Unit)? = null,
    private val onMainFrameError: ((message: String) -> Unit)? = null,
    private val onSslRejected: ((host: String) -> Unit)? = null,
    private val onInterceptDownload: ((String) -> Unit)? = null,
    private val onFirstFingerprint: (
        host: String,
        newFp: String,
        proceed: () -> Unit,
        cancel: () -> Unit,
    ) -> Unit,
    private val onFingerprintMismatch: (
        host: String,
        storedFp: String,
        newFp: String,
        proceed: () -> Unit,
        cancel: () -> Unit,
    ) -> Unit,
) : WebViewClient() {

    private val sslLock = Any()
    private var sslDialogHost: String? = null
    private var sslDialogShowing = false
    private val sslPendingHandlers = mutableListOf<SslErrorHandler>()
    private var sslPendingNewFp: String? = null
    private var sslPendingNewSpki: String? = null

    fun cancelPendingSsl() {
        val pending = synchronized(sslLock) {
            val copy = sslPendingHandlers.toList()
            sslPendingHandlers.clear()
            sslDialogHost = null
            sslDialogShowing = false
            sslPendingNewFp = null
            copy
        }
        pending.forEach { it.cancel() }
    }

    @SuppressLint("WebViewClientOnReceivedSslError")
    override fun onReceivedSslError(
        view: WebView,
        handler: SslErrorHandler,
        error: SslError,
    ) {
        val allowedHost = getAllowedHost()
        val host = extractHost(error.url)
        if (host == null || allowedHost == null ||
            !host.equals(allowedHost, ignoreCase = true) ||
            !isPrivateLanHost(host)
        ) {
            handler.cancel()
            return
        }

        val cert = error.certificate ?: run {
            handler.cancel()
            onSslRejected?.invoke(host)
            return
        }

        val newFp = computeFingerprint(cert)
        val newSpki = computeSpkiFingerprint(cert)
        val storedSpki = certManager.getStoredSpki(host)
        when (val storedFp = certManager.getStoredFingerprint(host)) {
            null -> promptSslOnce(host, handler, null, newFp, newSpki)
            newFp -> {
                if (storedSpki == null && newSpki != null) {
                    certManager.storeSpki(host, newSpki)
                }
                handler.proceed()
            }
            else -> {
                if (storedSpki != null && newSpki != null && storedSpki == newSpki && isPrivateLanHost(host)) {
                    certManager.storeFingerprint(host, newFp)
                    handler.proceed()
                } else {
                    promptSslOnce(host, handler, storedFp, newFp, newSpki)
                }
            }
        }
    }

    @SuppressLint("WebViewClientOnReceivedSslError")
    private fun promptSslOnce(
        host: String,
        handler: SslErrorHandler,
        storedFp: String?,
        newFp: String,
        newSpki: String?,
    ) {
        var rejectImmediately = false
        val showDialog = synchronized(sslLock) {
            if (sslDialogShowing) {
                if (sslDialogHost.equals(host, ignoreCase = true) && sslPendingNewFp == newFp) {
                    sslPendingHandlers.add(handler)
                } else {
                    rejectImmediately = true
                }
                false
            } else {
                sslDialogHost = host
                sslDialogShowing = true
                sslPendingNewFp = newFp
                sslPendingNewSpki = newSpki
                sslPendingHandlers.add(handler)
                true
            }
        }
        if (rejectImmediately) {
            handler.cancel()
            return
        }
        if (!showDialog) return

        fun proceedAll() {
            val (fp, spki, handlers) = synchronized(sslLock) {
                val p = sslPendingNewFp ?: newFp
                val s = sslPendingNewSpki ?: newSpki
                val copy = sslPendingHandlers.toList()
                sslPendingHandlers.clear()
                sslDialogHost = null
                sslDialogShowing = false
                sslPendingNewFp = null
                sslPendingNewSpki = null
                Triple(p, s, copy)
            }
            certManager.storeFingerprint(host, fp)
            spki?.let { certManager.storeSpki(host, it) }
            handlers.forEach { it.proceed() }
        }

        fun rejectAll() {
            val handlers = synchronized(sslLock) {
                val copy = sslPendingHandlers.toList()
                sslPendingHandlers.clear()
                sslDialogHost = null
                sslDialogShowing = false
                sslPendingNewFp = null
                sslPendingNewSpki = null
                copy
            }
            handlers.forEach { it.cancel() }
            onSslRejected?.invoke(host)
        }

        if (storedFp == null) {
            onFirstFingerprint(host, newFp, ::proceedAll, ::rejectAll)
        } else {
            onFingerprintMismatch(host, storedFp, newFp, ::proceedAll, ::rejectAll)
        }
    }

    override fun onReceivedError(
        view: WebView?,
        request: WebResourceRequest?,
        error: WebResourceError?,
    ) {
        if (request?.isForMainFrame != true) return
        val desc = error?.description?.toString()
        if (desc == "net::ERR_ABORTED") return
        onMainFrameError?.invoke(desc?.takeIf { it.isNotBlank() } ?: "Network error")
    }

    override fun onPageFinished(view: WebView?, url: String?) {
        onLoadFinished?.invoke(url)
    }

    override fun shouldOverrideUrlLoading(
        view: WebView,
        request: WebResourceRequest,
    ): Boolean {
        val uri = request.url ?: return true
        val allowedHost = getAllowedHost()
        if (allowedHost == null) {
            return uri.toString() != "file:///android_asset/loading.html"
        }
        if (uri.scheme != "https") return true
        if (!uri.host.equals(allowedHost, ignoreCase = true)) return true
        val port = if (uri.port == -1) 443 else uri.port
        if (!HubPorts.isAllowed(port)) return true
        val dl = uri.getQueryParameter("dl")
        if (dl == "1" || dl == "true" || dl == "yes") {
            onInterceptDownload?.invoke(uri.toString())
            return true
        }
        return false
    }

    private fun extractX509(cert: SslCertificate): X509Certificate? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                cert.x509Certificate?.let { return it }
            }
            val bundle: Bundle = SslCertificate.saveState(cert)
            val der: ByteArray? = bundle.getByteArray("x509-certificate")
            if (der != null) {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(der.inputStream()) as? X509Certificate
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun computeSpkiFingerprint(cert: SslCertificate): String? {
        return try {
            extractX509(cert)?.publicKey?.encoded?.let { sha256Hex(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun computeFingerprint(cert: SslCertificate): String {
        return try {
            val x509 = extractX509(cert)
            if (x509 != null) {
                sha256Hex(x509.encoded)
            } else {
                sha256Hex(cert.toString().toByteArray())
            }
        } catch (_: Exception) {
            sha256Hex(
                "${cert.issuedTo?.dName}|${cert.issuedBy?.dName}|${cert.validNotAfterDate}"
                    .toByteArray(),
            )
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun extractHost(url: String?): String? {
        return try {
            URL(url ?: return null).host.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }
}
