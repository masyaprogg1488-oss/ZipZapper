@file:Suppress("SpellCheckingInspection")



package com.zipzapper.app



import android.Manifest

import android.annotation.SuppressLint


import android.content.Intent

import android.content.pm.PackageManager

import android.net.Uri

import android.os.Build

import android.os.Bundle

import android.os.Looper

import android.provider.Settings

import android.webkit.*

import android.widget.Toast

import androidx.activity.result.contract.ActivityResultContracts

import androidx.appcompat.app.AlertDialog

import androidx.appcompat.app.AppCompatActivity

import androidx.core.content.ContextCompat

import androidx.core.net.toUri

import kotlinx.coroutines.*

import android.util.Base64

import org.json.JSONObject

import java.net.URL

import java.util.concurrent.CountDownLatch

import java.util.concurrent.TimeUnit

import kotlin.time.Duration.Companion.milliseconds

import kotlin.time.Duration.Companion.seconds



class MainActivity : AppCompatActivity() {



    private lateinit var webView: WebView

    private lateinit var certManager: CertManager

    private lateinit var voiceRecordHelper: VoiceRecordHelper

    private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())



    private var showingLoadingPage = true

    private var allowedServerHost: String? = null
    private var allowedServerPort: Int? = null

    private var bridgeInstalled = false

    private var serverPageLoaded = false

    private var connectFailureHandled = false



    private var scanJob: Job? = null

    private var connectTimeoutJob: Job? = null



    private var fileChooserCallback: ValueCallback<Array<Uri>>? = null

    private var pendingWebPermissionRequest: PermissionRequest? = null

    private var pendingMicRequestTimeout: Job? = null



    private val bootPermLauncher = registerForActivityResult(

        ActivityResultContracts.RequestMultiplePermissions()

    ) { /* optional startup batch */ }



    private val webPermLauncher = registerForActivityResult(

        ActivityResultContracts.RequestMultiplePermissions()

    ) { grants ->

        val req = pendingWebPermissionRequest

        pendingWebPermissionRequest = null

        if (req == null) return@registerForActivityResult

        if (grants.values.all { it }) {

            grantWebPermissionRequest(req)

        } else {

            req.deny()

            notifyWebMicPermission(false)

            showMediaPermissionRationale(grants)

        }

    }



    private val micPrepLauncher = registerForActivityResult(

        ActivityResultContracts.RequestPermission()

    ) { granted ->

        pendingMicRequestTimeout?.cancel()

        pendingMicRequestTimeout = null

        notifyWebMicPermission(granted)

        pendingWebPermissionRequest?.let { req ->

            pendingWebPermissionRequest = null

            if (granted) grantWebPermissionRequest(req) else req.deny()

        }

        if (!granted) {

            showMediaPermissionRationale(mapOf(Manifest.permission.RECORD_AUDIO to false))

        }

    }



    private val filePickerLauncher = registerForActivityResult(

        ActivityResultContracts.GetMultipleContents()

    ) { uris ->

        fileChooserCallback?.onReceiveValue(uris.toTypedArray())

        fileChooserCallback = null

    }



    @SuppressLint("SetJavaScriptEnabled")

    override fun onCreate(savedInstanceState: Bundle?) {

        super.onCreate(savedInstanceState)

        setContentView(R.layout.activity_main)



        certManager = CertManager(this)

        voiceRecordHelper = VoiceRecordHelper(this)

        webView = findViewById(R.id.webview)



        setupWebView()

        requestRuntimePermissions()

        enterDiscoveryMode()

    }



    @SuppressLint("SetJavaScriptEnabled")

    private fun setupWebView() {

        webView.settings.apply {

            javaScriptEnabled = true

            domStorageEnabled = true

            databaseEnabled = true

            allowFileAccess = true

            mediaPlaybackRequiresUserGesture = false

            mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW

            cacheMode = WebSettings.LOAD_DEFAULT

            userAgentString = "ZipZapper-Android/1.1 $userAgentString"

        }



        webView.addJavascriptInterface(NativeBridge(), "ZZNative")



        webView.webViewClient = ZZWebViewClient(

            certManager = certManager,

            getAllowedHost = { allowedServerHost },

            isPrivateLanHost = { isAllowedLocalHost(it) },

            onLoadFinished = { url -> handlePageFinished(url) },

            onMainFrameError = { msg -> handleConnectFailure(msg) },

            onSslRejected = { host -> handleConnectFailure("Certificate not trusted for $host") },

            onInterceptDownload = { absoluteUrl ->

                runOnUiThread { handleWebDownload(absoluteUrl, null, null) }

            },

            onFirstFingerprint = { host, new, proceed, cancel ->

                val fpPreview = new.chunked(4).joinToString(" ").take(95)

                runOnUiThread {

                    AlertDialog.Builder(this)

                        .setTitle("Trust ZipZapper server?")

                        .setMessage(

                            "First connection to \"$host\".\n\n" +

                            "Fingerprint: $fpPreview...\n\n" +

                            "Only trust this if it matches the server shown on your PC."

                        )

                        .setPositiveButton("Trust") { _, _ -> proceed() }

                        .setNegativeButton("Cancel") { _, _ -> cancel() }

                        .setCancelable(false)

                        .show()

                }

            },

            onFingerprintMismatch = { host, stored, new, proceed, cancel ->

                runOnUiThread {

                    AlertDialog.Builder(this)

                        .setTitle("Certificate fingerprint changed")

                        .setMessage(

                            "The TLS certificate for \"$host\" has changed.\n\n" +

                            "Stored:  ${stored.take(24)}…\n" +

                            "New:     ${new.take(24)}…\n\n" +

                            "Trust the new certificate?"

                        )

                        .setPositiveButton("Trust & update") { _, _ -> proceed() }

                        .setNegativeButton("Cancel") { _, _ -> cancel() }

                        .setCancelable(false)

                        .show()

                }

            }

        )



        webView.webChromeClient = object : WebChromeClient() {

            override fun onPermissionRequest(request: PermissionRequest) {

                runOnUiThread { handleWebPermissionRequest(request) }

            }



            override fun onPermissionRequestCanceled(request: PermissionRequest) {

                if (pendingWebPermissionRequest === request) {

                    pendingWebPermissionRequest = null

                    pendingMicRequestTimeout?.cancel()

                    pendingMicRequestTimeout = null

                }

                request.deny()

                notifyWebMicPermission(false)

            }



            override fun onShowFileChooser(

                webView: WebView,

                callback: ValueCallback<Array<Uri>>,

                params: FileChooserParams

            ): Boolean {

                fileChooserCallback?.onReceiveValue(null)

                fileChooserCallback = callback

                val mime = params.acceptTypes?.firstOrNull()?.takeIf { it.isNotBlank() } ?: "*/*"

                filePickerLauncher.launch(mime)

                return true

            }

        }



        webView.setDownloadListener { url, _, contentDisposition, mimeType, _ ->

            handleWebDownload(url, contentDisposition, mimeType)

        }

    }



    private fun enterDiscoveryMode() {

        connectTimeoutJob?.cancel()

        connectTimeoutJob = null

        serverPageLoaded = false

        connectFailureHandled = false

        webView.stopLoading()

        showingLoadingPage = true

        allowedServerHost = null
        allowedServerPort = null

        webView.settings.allowFileAccess = true

        webView.settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW

        installBridgeForLoadingPage()

        webView.loadUrl("file:///android_asset/loading.html")

    }



    fun returnToDiscovery() {

        runOnUiThread { enterDiscoveryMode() }

    }



    private fun onPageReady() {

        if (!showingLoadingPage) return

        val last = certManager.getLastServer()

        if (last != null) {

            val ip = last.removePrefix("https://").removePrefix("http://")

                .substringBefore(":").substringBefore("/")

            sendJs("zzShowLastServer(${JSONObject.quote(last)},${JSONObject.quote(ip)})")

        } else {

            sendJs("zzSetState('home')")

        }

    }



    private fun startScan() {

        scanJob?.cancel()

        scanJob = scope.launch {

            sendJs("zzSetState('scanning')")

            sendJs("zzSetProgress(0)")

            val found = try {

                withContext(Dispatchers.IO) {

                    ServerDiscovery.scan(applicationContext, certManager) { pct ->

                        sendJs("zzSetProgress($pct)")

                    }

                }

            } catch (_: CancellationException) {

                return@launch

            } catch (e: Exception) {

                sendJs("zzSetScanError(${JSONObject.quote(e.message ?: "Scan failed")})")

                return@launch

            }

            when {

                found.isEmpty() -> sendJs("zzSetState('notfound')")

                else -> {

                    val arr = org.json.JSONArray()

                    found.forEach { hub -> arr.put(hub.toJson()) }

                    sendJs("zzShowServers($arr)")

                }

            }

        }

    }



    fun connectTo(url: String) {

        val safeUrl = normalizeAllowedServerUrl(url) ?: run {

            Toast.makeText(this, "Only HTTPS local servers on ports 47821 or 5000 are allowed", Toast.LENGTH_SHORT).show()

            return

        }

        val parsed = URL(safeUrl)
        val host = parsed.host
        allowedServerPort = if (parsed.port == -1) 443 else parsed.port

        certManager.setLastServer(safeUrl)

        sendJs("zzSetConnectTarget(${JSONObject.quote(host)})")

        sendJs("zzSetState('connecting')")

        scope.launch {

            delay(120.milliseconds)

            beginServerLoad(safeUrl, host)

        }

    }



    private fun beginServerLoad(safeUrl: String, host: String) {

        connectTimeoutJob?.cancel()

        serverPageLoaded = false

        connectFailureHandled = false

        webView.stopLoading()

        allowedServerHost = host

        showingLoadingPage = false

        webView.settings.allowFileAccess = false

        webView.settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW

        connectTimeoutJob = scope.launch {

            delay(25.seconds)

            if (!serverPageLoaded) {

                handleConnectFailure("Connection timed out. Is app.py running on the same Wi‑Fi?")

            }

        }

        webView.loadUrl(safeUrl)

    }



    private fun handlePageFinished(url: String?) {

        if (url?.contains("loading.html") == true) {

            if (!showingLoadingPage) {

                showingLoadingPage = true

                allowedServerHost = null
        allowedServerPort = null

                serverPageLoaded = false

                connectFailureHandled = false

                connectTimeoutJob?.cancel()

                connectTimeoutJob = null

                webView.settings.allowFileAccess = true

                webView.settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW

                installBridgeForLoadingPage()

            }

            onPageReady()

            return

        }

        val host = allowedServerHost ?: return

        if (serverPageLoaded || showingLoadingPage) return

        val pageHost = try {

            url?.let { URL(it).host }

        } catch (_: Exception) {

            null

        }

        if (pageHost.equals(host, ignoreCase = true)) {

            serverPageLoaded = true

            connectTimeoutJob?.cancel()

            connectTimeoutJob = null

            promptMicPermissionAfterConnect()

        }

    }



    private fun handleConnectFailure(message: String) {

        if (showingLoadingPage || connectFailureHandled) return

        connectFailureHandled = true

        connectTimeoutJob?.cancel()

        connectTimeoutJob = null

        serverPageLoaded = false

        val safeMsg = message.take(240)

        Toast.makeText(this, safeMsg, Toast.LENGTH_LONG).show()

        showingLoadingPage = true

        allowedServerHost = null
        allowedServerPort = null

        webView.settings.allowFileAccess = true

        webView.settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW

        installBridgeForLoadingPage()

        webView.loadUrl("file:///android_asset/loading.html")

        scope.launch {

            delay(400.milliseconds)

            sendJs("zzConnectFailed(${JSONObject.quote(safeMsg)})")

        }

    }



    private fun promptMicPermissionAfterConnect() {

        if (ContextCompat.checkSelfPermission(

                this, Manifest.permission.RECORD_AUDIO

            ) == PackageManager.PERMISSION_GRANTED

        ) {

            return

        }

        micPrepLauncher.launch(Manifest.permission.RECORD_AUDIO)

    }



    private fun sendJs(code: String) {

        webView.evaluateJavascript("try{$code}catch(e){console.warn(e)}", null)

    }



    private fun notifyWebMicPermission(granted: Boolean) {

        sendJs("window.__zzOnMicPermResult&&window.__zzOnMicPermResult(${if (granted) "true" else "false"})")

    }



    private fun openAppSettings() {

        startActivity(

            Intent(

                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,

                "package:$packageName".toUri()

            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

        )

    }



    private fun showMediaPermissionRationale(grants: Map<String, Boolean>) {

        val micDenied = grants[Manifest.permission.RECORD_AUDIO] == false

        val camDenied = grants[Manifest.permission.CAMERA] == false

        if (!micDenied && !camDenied) return

        val msg = when {

            micDenied && camDenied -> "Allow microphone and camera for calls and voice messages."

            micDenied -> "Allow microphone for calls and voice messages."

            else -> "Allow camera if you use video."

        }

        AlertDialog.Builder(this)

            .setTitle("Permission required")

            .setMessage("$msg\n\nOpen app settings and enable the microphone (Android 14+ may have a separate mic toggle).")

            .setPositiveButton("Settings") { _, _ -> openAppSettings() }

            .setNegativeButton("Cancel", null)

            .show()

    }



    private fun siteSessionCookie(): String? {

        val host = allowedServerHost ?: return null

        val port = allowedServerPort ?: HubPorts.DEFAULT
        return CookieManager.getInstance().getCookie("https://$host:$port/")

            ?: CookieManager.getInstance().getCookie("https://$host:$port")

    }



    private fun handleWebDownload(url: String?, contentDisposition: String?, mimeType: String?) {

        if (url.isNullOrBlank()) return

        val uri = try { url.toUri() } catch (_: Exception) { return }

        if (uri.scheme != "https") return

        val host = allowedServerHost

        val port = if (uri.port == -1) 443 else uri.port

        if (host == null || !uri.host.equals(host, ignoreCase = true) || !HubPorts.isAllowed(port)) {

            Toast.makeText(this, "Download blocked", Toast.LENGTH_SHORT).show()

            return

        }

        val filename = guessDownloadFilename(contentDisposition, uri, mimeType)

        val cookie = siteSessionCookie() ?: CookieManager.getInstance().getCookie(url)

        Toast.makeText(this, "Сохраняю в «Загрузки»…", Toast.LENGTH_SHORT).show()

        scope.launch(Dispatchers.IO) {

            val result = TrustedDownloader.download(

                context = this@MainActivity,

                certManager = certManager,

                host = host,

                isPrivateLanHost = { isAllowedLocalHost(it) },

                url = url,

                cookie = cookie,

                filename = filename,

                mimeType = mimeType

            )

            withContext(Dispatchers.Main) {

                Toast.makeText(

                    this@MainActivity,

                    result.message,

                    if (result.ok) Toast.LENGTH_LONG else Toast.LENGTH_LONG

                ).show()

            }

        }

    }



    private fun guessDownloadFilename(

        contentDisposition: String?,

        uri: Uri,

        mimeType: String?

    ): String {

        contentDisposition?.let { cd ->

            val m = Regex("filename\\*?=(?:UTF-8''|\"?)([^\";]+)", RegexOption.IGNORE_CASE).find(cd)

            if (m != null) return m.groupValues[1].trim().replace(Regex("[\\\\/]"), "_")

        }

        val path = uri.lastPathSegment?.takeIf { it.isNotBlank() }

        if (path != null && path.contains('.')) return path

        val ext = when {

            mimeType?.contains("image/jpeg") == true -> "jpg"

            mimeType?.contains("image/png") == true -> "png"

            mimeType?.contains("video/") == true -> "mp4"

            mimeType?.contains("audio/") == true -> "mp3"

            else -> "bin"

        }

        return "zipzapper_${System.currentTimeMillis()}.$ext"

    }



    /** Called from loading.html via ZZBridge (JavascriptInterface — invisible to static analysis). */

    @Suppress("unused")

    inner class JsBridge {

        @JavascriptInterface fun pageReady() {

            scope.launch(Dispatchers.Main) {

                if (showingLoadingPage) onPageReady()

            }

        }



        @JavascriptInterface fun scan() {

            if (!showingLoadingPage) return

            scope.launch(Dispatchers.Main) { startScan() }

        }



        @JavascriptInterface fun connect(url: String) {

            if (!showingLoadingPage) return

            scope.launch(Dispatchers.Main) { connectTo(url) }

        }



        @JavascriptInterface fun connectManual(ip: String) {

            if (!showingLoadingPage) return

            scope.launch(Dispatchers.Main) { connectTo("https://${ip.trim()}:${HubPorts.DEFAULT}") }

        }



        @JavascriptInterface fun retry() {

            if (!showingLoadingPage) return

            scope.launch(Dispatchers.Main) { startScan() }

        }

    }



    private fun isHubBridgeActive(): Boolean = !showingLoadingPage

    private fun isTrustedWebOrigin(originHost: String?): Boolean {
        if (showingLoadingPage || originHost.isNullOrBlank()) return false
        val allowed = allowedServerHost
        if (allowed != null && originHost.equals(allowed, ignoreCase = true)) return true
        return isAllowedLocalHost(originHost)
    }



    /** Called from server pages via ZZNative (JavascriptInterface — invisible to static analysis). */

    @Suppress("unused")

    inner class NativeBridge {

        @JavascriptInterface fun returnToDiscovery() {

            if (!isHubBridgeActive()) return

            scope.launch(Dispatchers.Main) { this@MainActivity.returnToDiscovery() }

        }



        @JavascriptInterface fun openAppSettings() {

            if (!isHubBridgeActive()) return

            scope.launch(Dispatchers.Main) { openAppSettings() }

        }



        @JavascriptInterface fun requestMicPermission() {

            if (!isHubBridgeActive()) return

            runOnUiThread {

                if (ContextCompat.checkSelfPermission(

                        this@MainActivity, Manifest.permission.RECORD_AUDIO

                    ) == PackageManager.PERMISSION_GRANTED

                ) {

                    notifyWebMicPermission(true)

                } else {

                    micPrepLauncher.launch(Manifest.permission.RECORD_AUDIO)

                }

            }

        }



        @JavascriptInterface fun isMicGranted(): Boolean {

            if (!isHubBridgeActive()) return false

            return ContextCompat.checkSelfPermission(

                this@MainActivity, Manifest.permission.RECORD_AUDIO

            ) == PackageManager.PERMISSION_GRANTED

        }



        @JavascriptInterface fun downloadUrl(url: String, fileName: String?) {

            if (!isHubBridgeActive()) return

            scope.launch(Dispatchers.Main) {

                handleWebDownload(url, fileName?.let { "attachment; filename=\"$it\"" }, null)

            }

        }



        @JavascriptInterface fun showToast(message: String) {

            if (!isHubBridgeActive()) return

            scope.launch(Dispatchers.Main) {

                Toast.makeText(this@MainActivity, message, Toast.LENGTH_SHORT).show()

            }

        }



        @JavascriptInterface fun androidStartVoiceRecord(): String {

            if (!isHubBridgeActive()) return "denied"

            if (!isMicGranted()) return "denied"

            return runOnUiSync {

                try {

                    if (voiceRecordHelper.isRecording()) voiceRecordHelper.cancel()

                    voiceRecordHelper.start()

                    "ok"

                } catch (e: Exception) {

                    "error:${e.message ?: "record start failed"}"

                }

            }

        }



        @JavascriptInterface fun androidStopVoiceRecord(): String {

            if (!isHubBridgeActive()) return JSONObject().put("ok", false).put("error", "denied").toString()

            return runOnUiSync {

                try {

                    val file = voiceRecordHelper.stop()

                    if (file == null || !file.exists() || file.length() < 64L) {

                        file?.delete()

                        return@runOnUiSync JSONObject()

                            .put("ok", false)

                            .put("error", "empty")

                            .toString()

                    }

                    val bytes = file.readBytes()

                    file.delete()

                    val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)

                    val mime = "audio/mp4"

                    runOnUiThread {

                        val js = "window.__zzOnNativeVoiceReady&&window.__zzOnNativeVoiceReady(" +

                            JSONObject.quote(b64) + "," + JSONObject.quote(mime) + ")"

                        webView.evaluateJavascript(js, null)

                    }

                    JSONObject()

                        .put("ok", true)

                        .put("async", true)

                        .put("mime", mime)

                        .put("size", bytes.size)

                        .toString()

                } catch (e: Exception) {

                    JSONObject()

                        .put("ok", false)

                        .put("error", e.message ?: "record stop failed")

                        .toString()

                }

            }

        }



        @JavascriptInterface fun androidCancelVoiceRecord(): String {

            if (!isHubBridgeActive()) return "denied"

            return runOnUiSync {

                voiceRecordHelper.cancel()

                "ok"

            }

        }

    }



    private fun installBridgeForLoadingPage() {

        if (!bridgeInstalled) {

            webView.addJavascriptInterface(JsBridge(), "ZZBridge")

            bridgeInstalled = true

        }

    }



    private fun normalizeAllowedServerUrl(raw: String): String? {

        val url = try { URL(raw.trim()) } catch (_: Exception) { return null }

        if (url.protocol != "https") return null

        val port = if (url.port == -1) 443 else url.port

        if (!HubPorts.isAllowed(port)) return null

        val host = url.host ?: return null

        if (!isAllowedLocalHost(host)) return null

        return "https://$host:$port/"

    }



    private fun isAllowedLocalHost(host: String): Boolean {

        if (host == "localhost" || host == "127.0.0.1") return true

        val parts = host.split(".").mapNotNull { it.toIntOrNull() }

        if (parts.size != 4) return false

        val a = parts[0]

        val b = parts[1]

        return a == 10 ||

            (a == 172 && b in 16..31) ||

            (a == 192 && b == 168) ||

            (a == 100 && b in 64..127) ||

            a == 26

    }



    private fun runOnUiSync(block: () -> String): String {

        if (Looper.myLooper() == Looper.getMainLooper()) return block()

        val latch = CountDownLatch(1)

        var out = "error:timeout"

        runOnUiThread {

            out = try {

                block()

            } catch (e: Exception) {

                "error:${e.message ?: "ui error"}"

            }

            latch.countDown()

        }

        latch.await(4, TimeUnit.SECONDS)

        return out

    }



    private fun grantWebPermissionRequest(request: PermissionRequest) {

        val allowed = request.resources.filter {

            it == PermissionRequest.RESOURCE_AUDIO_CAPTURE ||

                it == PermissionRequest.RESOURCE_VIDEO_CAPTURE

        }.toTypedArray()

        if (allowed.isNotEmpty()) {

            request.grant(allowed)

            if (allowed.contains(PermissionRequest.RESOURCE_AUDIO_CAPTURE)) {

                notifyWebMicPermission(true)

            }

        } else {

            request.deny()

        }

    }



    private fun handleWebPermissionRequest(request: PermissionRequest) {

        if (showingLoadingPage) {

            request.deny()

            notifyWebMicPermission(false)

            return

        }



        val needsAudio = request.resources.contains(PermissionRequest.RESOURCE_AUDIO_CAPTURE)

        val needsVideo = request.resources.contains(PermissionRequest.RESOURCE_VIDEO_CAPTURE)



        val needed = mutableListOf<String>()

        if (needsAudio &&

            ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED

        ) {

            needed.add(Manifest.permission.RECORD_AUDIO)

        }

        if (needsVideo &&

            ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED

        ) {

            needed.add(Manifest.permission.CAMERA)

        }



        if (needed.isNotEmpty()) {

            notifyWebMicPermission(false)

            if (needed.size == 1 && needed[0] == Manifest.permission.RECORD_AUDIO) {

                pendingWebPermissionRequest = request

                pendingMicRequestTimeout?.cancel()

                pendingMicRequestTimeout = scope.launch {

                    delay(4.seconds)

                    pendingWebPermissionRequest?.let { req ->

                        pendingWebPermissionRequest = null

                        req.deny()

                        notifyWebMicPermission(false)

                    }

                }

                micPrepLauncher.launch(Manifest.permission.RECORD_AUDIO)

            } else {

                request.deny()

                pendingWebPermissionRequest = request

                webPermLauncher.launch(needed.toTypedArray())

            }

            return

        }



        grantWebPermissionRequest(request)

    }



    private fun requestRuntimePermissions() {

        val wanted = buildList {

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {

                add(Manifest.permission.POST_NOTIFICATIONS)

                add(Manifest.permission.READ_MEDIA_IMAGES)

                add(Manifest.permission.READ_MEDIA_VIDEO)

                add(Manifest.permission.READ_MEDIA_AUDIO)

            } else {

                add(Manifest.permission.READ_EXTERNAL_STORAGE)

            }

        }

        val missing = wanted.filter {

            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED

        }

        if (missing.isNotEmpty()) bootPermLauncher.launch(missing.toTypedArray())

    }



    @Deprecated("Deprecated in Java")

    override fun onBackPressed() {

        val url = webView.url.orEmpty()

        when {

            showingLoadingPage && url.contains("loading.html") -> super.onBackPressed()

            !showingLoadingPage -> returnToDiscovery()

            else -> super.onBackPressed()

        }

    }



    override fun onDestroy() {

        super.onDestroy()

        scope.cancel()

        webView.destroy()

    }

}

