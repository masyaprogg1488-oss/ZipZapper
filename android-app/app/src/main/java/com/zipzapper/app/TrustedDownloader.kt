package com.zipzapper.app

import android.annotation.SuppressLint
import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import java.io.BufferedInputStream
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Downloads files over HTTPS using the same TOFU trust model as [ZZWebViewClient].
 * DownloadManager cannot use WebView-trusted self-signed certs, so we fetch manually.
 */
object TrustedDownloader {

    private const val MAX_REDIRECTS = 5
    /** 0 = no byte cap (stream to disk). Set e.g. [8L shl 30] for an 8 GiB safety ceiling. */
    private const val MAX_DOWNLOAD_BYTES = 0L

    data class Result(val ok: Boolean, val message: String)

    fun download(
        context: Context,
        certManager: CertManager,
        host: String,
        @Suppress("UNUSED_PARAMETER") isPrivateLanHost: (String) -> Boolean,
        url: String,
        cookie: String?,
        filename: String,
        mimeType: String?
    ): Result {
        var connection: HttpURLConnection? = null
        return try {
            connection = obtainSuccessConnection(URL(url), host, certManager, cookie)
            val resolvedName = sanitizeFilename(
                parseContentDisposition(connection.getHeaderField("Content-Disposition")) ?: filename
            )
            val resolvedMime = connection.contentType?.substringBefore(';')?.trim()
                ?: mimeType
                ?: guessMime(resolvedName)

            val input = BufferedInputStream(
                connection.inputStream ?: return Result(false, "Пустой ответ сервера")
            )
            saveToDownloads(context, resolvedName, resolvedMime, input)
            Result(true, "Сохранено в «Загрузки»: $resolvedName")
        } catch (_: CertificateException) {
            Result(false, "Сертификат не доверен")
        } catch (e: IllegalStateException) {
            Result(false, e.message ?: "Ошибка загрузки")
        } catch (e: Exception) {
            Result(false, "Ошибка загрузки: ${e.message ?: "unknown"}")
        } finally {
            connection?.disconnect()
        }
    }

    private fun obtainSuccessConnection(
        startUrl: URL,
        expectedHost: String,
        certManager: CertManager,
        cookie: String?
    ): HttpURLConnection {
        var current = startUrl
        if (!validateHubUrl(current, expectedHost)) {
            throw IllegalStateException("Download blocked")
        }

        var redirects = 0
        var conn = openConnection(current, certManager, expectedHost)
        configureConnection(conn, cookie)

        while (true) {
            when (val code = conn.responseCode) {
                in 300..399 -> {
                    val location = conn.getHeaderField("Location")
                    conn.disconnect()
                    if (location.isNullOrBlank() || redirects >= MAX_REDIRECTS) {
                        throw IllegalStateException("Ошибка загрузки (redirect)")
                    }
                    current = URL(current, location)
                    if (!validateHubUrl(current, expectedHost)) {
                        throw IllegalStateException("Download blocked")
                    }
                    redirects++
                    conn = openConnection(current, certManager, expectedHost)
                    configureConnection(conn, cookie)
                }
                in 200..299 -> {
                    val cap = downloadByteCap()
                    if (cap > 0L) {
                        val contentLen = conn.contentLengthLong
                        if (contentLen > cap) {
                            conn.disconnect()
                            throw IllegalStateException("Файл слишком большой")
                        }
                    }
                    return conn
                }
                else -> {
                    conn.disconnect()
                    throw IllegalStateException("Ошибка загрузки ($code)")
                }
            }
        }
    }

    private fun configureConnection(conn: HttpURLConnection, cookie: String?) {
        conn.instanceFollowRedirects = false
        conn.connectTimeout = 30_000
        conn.readTimeout = 120_000
        if (cookie != null) {
            conn.setRequestProperty("Cookie", cookie)
        }
    }

    /** Non-const accessor so a future runtime cap does not require rewiring call sites. */
    private fun downloadByteCap(): Long = MAX_DOWNLOAD_BYTES

    private fun hubPort(url: URL): Int = if (url.port == -1) 443 else url.port

    private fun validateHubUrl(url: URL, expectedHost: String): Boolean {
        return url.protocol == "https"
            && url.host.equals(expectedHost, ignoreCase = true)
            && HubPorts.isAllowed(hubPort(url))
    }

    private fun openConnection(
        url: URL,
        certManager: CertManager,
        host: String
    ): HttpURLConnection {
        val connection = url.openConnection() as HttpURLConnection
        if (connection is HttpsURLConnection) {
            val ssl = buildSslContext(certManager, host)
            connection.sslSocketFactory = ssl.socketFactory
            connection.hostnameVerifier = javax.net.ssl.HostnameVerifier { h, _ -> h == host }
        }
        return connection
    }

    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    private fun buildSslContext(certManager: CertManager, host: String): SSLContext {
        val trustManager = object : X509TrustManager {
            @SuppressLint("TrustAllX509TrustManager")
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                // Client certs are not used for hub downloads.
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) throw CertificateException("No certificate")
                val fp = sha256Hex(chain[0].encoded)
                val stored = certManager.getStoredFingerprint(host)
                when (stored) {
                    null -> certManager.storeFingerprint(host, fp)
                    fp -> Unit
                    else -> throw CertificateException("Fingerprint mismatch")
                }
            }
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(trustManager), java.security.SecureRandom())
        return ctx
    }

    private fun saveToDownloads(
        context: Context,
        filename: String,
        mimeType: String,
        input: BufferedInputStream
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, filename)
                put(MediaStore.Downloads.MIME_TYPE, mimeType)
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val resolver = context.contentResolver
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IllegalStateException("MediaStore insert failed")
            resolver.openOutputStream(uri)?.use { out ->
                copyLimited(input, out)
            } ?: throw IllegalStateException("Cannot open output stream")
            values.clear()
            values.put(MediaStore.Downloads.IS_PENDING, 0)
            resolver.update(uri, values, null, null)
        } else {
            saveToDownloadsLegacy(filename, input)
        }
    }

    @Suppress("DEPRECATION")
    private fun saveToDownloadsLegacy(filename: String, input: BufferedInputStream) {
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (!dir.exists()) dir.mkdirs()
        var target = File(dir, filename)
        if (target.exists()) {
            val dot = filename.lastIndexOf('.')
            val base = if (dot > 0) filename.substring(0, dot) else filename
            val ext = if (dot > 0) filename.substring(dot) else ""
            target = File(dir, "${base}_${System.currentTimeMillis()}$ext")
        }
        FileOutputStream(target).use { out -> copyLimited(input, out) }
    }

    private fun copyLimited(input: BufferedInputStream, out: java.io.OutputStream) {
        val cap = downloadByteCap()
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            if (cap > 0L) {
                total += read
                if (total > cap) throw IllegalStateException("File too large")
            }
            out.write(buffer, 0, read)
        }
    }

    private fun parseContentDisposition(header: String?): String? {
        if (header.isNullOrBlank()) return null
        val m = Regex("filename\\*?=(?:UTF-8''|\"?)([^\";]+)", RegexOption.IGNORE_CASE).find(header)
        return m?.groupValues?.getOrNull(1)?.trim()?.replace(Regex("[\\\\/]"), "_")
    }

    private fun sanitizeFilename(name: String): String {
        val trimmed = name.trim().ifBlank { "zipzapper_${System.currentTimeMillis()}.bin" }
        return trimmed.replace(Regex("[\\\\/:*?\"<>|]"), "_")
    }

    private fun guessMime(filename: String): String {
        val ext = filename.substringAfterLast('.', "").lowercase()
        return when (ext) {
            "jpg", "jpeg" -> "image/jpeg"
            "png" -> "image/png"
            "gif" -> "image/gif"
            "webp" -> "image/webp"
            "mp4" -> "video/mp4"
            "webm" -> "video/webm"
            "mp3" -> "audio/mpeg"
            "wav" -> "audio/wav"
            "zip" -> "application/zip"
            "pdf" -> "application/pdf"
            else -> "application/octet-stream"
        }
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}
