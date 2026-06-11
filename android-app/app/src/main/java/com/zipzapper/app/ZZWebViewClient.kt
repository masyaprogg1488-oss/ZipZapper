package com.zipzapper.app

import android.net.http.SslCertificate
import android.net.http.SslError
import android.os.Build
import android.os.Bundle
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * WebViewClient that implements TOFU (Trust-On-First-Use) for self-signed
 * SSL certificates.
 */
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
        cancel: () -> Unit
    ) -> Unit,
    private val onFingerprintMismatch: (
        host: String,
        storedFp: String,
        newFp: String,
        proceed: () -> Unit,
        cancel: () -> Unit
    ) -> Unit
) : WebViewClient() {

    private val sslLock = Any()
    private var sslDialogHost: String? = null
    private var sslDialogShowing = false
    private val sslPendingHandlers = mutableListOf<SslErrorHandler>()
    private var sslPendingNewFp: String? = null
    private var sslPendingStoredFp: String? = null

    override fun onReceivedSslError(
        view: WebView,
        handler: SslErrorHandler,
        error: SslError
    ) {
        val cert = error.certificate ?: run {
            handler.cancel()
            onSslRejected?.invoke(extractHost(error.url) ?: "server")
            return
        }
        val host = extractHost(error.url) ?: run {
            handler.cancel()
            onSslRejected?.invoke("server")
            return
        }

        val newFp = computeFingerprint(cert)
        val storedFp = certManager.getStoredFingerprint(host)

        when {
            storedFp == null -> promptSslOnce(host, handler, null, newFp)
            storedFp == newFp -> handler.proceed()
            else -> promptSslOnce(host, handler, storedFp, newFp)
        }
    }

    private fun promptSslOnce(
        host: String,
        handler: SslErrorHandler,
        storedFp: String?,
        newFp: String
    ) {
        val showDialog = synchronized(sslLock) {
            sslPendingHandlers.add(handler)
            sslPendingNewFp = newFp
            if (sslDialogShowing && sslDialogHost == host) {
                false
            } else {
                sslDialogHost = host
                sslDialogShowing = true
                sslPendingStoredFp = storedFp
                true
            }
        }
        if (!showDialog) return

        fun proceedAll() {
            val fp = synchronized(sslLock) { sslPendingNewFp } ?: newFp
            certManager.storeFingerprint(host, fp)
            synchronized(sslLock) {
                sslPendingHandlers.forEach { it.proceed() }
                sslPendingHandlers.clear()
                sslDialogHost = null
                sslDialogShowing = false
                sslPendingNewFp = null
                sslPendingStoredFp = null
            }
        }

        fun rejectAll() {
            synchronized(sslLock) {
                sslPendingHandlers.forEach { it.cancel() }
                sslPendingHandlers.clear()
                sslDialogHost = null
                sslDialogShowing = false
                sslPendingNewFp = null
                sslPendingStoredFp = null
            }
            onSslRejected?.invoke(host)
        }

        if (storedFp == null) {
            onFirstFingerprint(host, newFp, { proceedAll() }, { rejectAll() })
        } else {
            onFingerprintMismatch(host, storedFp, newFp, { proceedAll() }, { rejectAll() })
        }
    }

    override fun onReceivedError(
        view: WebView?,
        request: WebResourceRequest?,
        error: WebResourceError?
    ) {
        if (request?.isForMainFrame != true) return
        val msg = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            error?.description?.toString()
        } else {
            error?.toString()
        }
        onMainFrameError?.invoke(msg?.takeIf { it.isNotBlank() } ?: "Network error")
    }

    @Deprecated("Deprecated in Java")
    override fun onReceivedError(
        view: WebView?,
        errorCode: Int,
        description: String?,
        failingUrl: String?
    ) {
        onMainFrameError?.invoke(description?.takeIf { it.isNotBlank() } ?: "Network error ($errorCode)")
    }

    override fun onPageFinished(view: WebView?, url: String?) {
        onLoadFinished?.invoke(url)
    }

    override fun shouldOverrideUrlLoading(
        view: WebView,
        request: WebResourceRequest
    ): Boolean {
        val allowedHost = getAllowedHost() ?: return false
        val uri = request.url ?: return true
        if (uri.scheme != "https") return true
        if (uri.host != allowedHost) return true
        val port = if (uri.port == -1) 443 else uri.port
        if (!HubPorts.isAllowed(port)) return true
        val dl = uri.getQueryParameter("dl")
        if (dl == "1" || dl == "true" || dl == "yes") {
            onInterceptDownload?.invoke(uri.toString())
            return true
        }
        return false
    }

    private fun computeFingerprint(cert: SslCertificate): String {
        return try {
            val bundle: Bundle = SslCertificate.saveState(cert)
            val der: ByteArray? = bundle.getByteArray("x509-certificate")
            if (der != null) {
                val x509 = CertificateFactory.getInstance("X.509")
                    .generateCertificate(der.inputStream()) as X509Certificate
                sha256Hex(x509.encoded)
            } else {
                sha256Hex(cert.toString().toByteArray())
            }
        } catch (_: Exception) {
            sha256Hex(
                "${cert.issuedTo?.dName}|${cert.issuedBy?.dName}|${cert.validNotAfterDate}"
                    .toByteArray()
            )
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun extractHost(url: String?): String? {
        return try {
            java.net.URL(url ?: return null).host.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }
}
