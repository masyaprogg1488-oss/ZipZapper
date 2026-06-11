package com.zipzapper.app

import android.content.Context
import android.net.ConnectivityManager
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Scans the local network for ZipZapper servers (ports 47821 and legacy 5000).
 *
 * Strategy:
 *  1. Detect the device's LAN subnet (ConnectivityManager, then NetworkInterface).
 *  2. Probe host IPs with limited parallelism (avoids socket exhaustion on Android).
 *  3. Verify hub identity via /api/hub/identity (engine must be zipzapper-vault).
 *  4. Report progress via [onProgress] (0–100).
 */
object ServerDiscovery {

    private val SCAN_PORTS = HubPorts.SCAN_PORTS
    private const val SCAN_TIMEOUT_MS = 350
    private const val PING_TIMEOUT_MS = 3_000
    private const val IDENTITY_TIMEOUT_MS = 3_000
    private const val MAX_PARALLEL = 32
    private const val HUB_ENGINE = "zipzapper-vault"

    data class HubServer(
        val url: String,
        val engine: String,
        val os: String,
        val usersOnline: Int,
        val usersTotal: Int
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("url", url)
            put("engine", engine)
            put("os", os)
            put("users_online", usersOnline)
            put("users_total", usersTotal)
        }
    }

    private val lanProbeSsl: SSLContext by lazy {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        SSLContext.getInstance("TLS").apply { init(null, trustAll, SecureRandom()) }
    }

    suspend fun scan(
        context: Context,
        certManager: CertManager? = null,
        onProgress: (Int) -> Unit
    ): List<HubServer> = coroutineScope {
        val subnet = detectSubnet(context)
        if (subnet == null) {
            withContext(Dispatchers.Main) { onProgress(100) }
            return@coroutineScope emptyList()
        }

        val foundUrls = mutableListOf<String>()
        val foundLock = Any()
        val completed = AtomicInteger(0)
        val semaphore = Semaphore(MAX_PARALLEL)

        val jobs = (1..254).map { i ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    val ip = "$subnet.$i"
                    val openPort = firstOpenPort(ip, SCAN_TIMEOUT_MS)
                    if (openPort != null) {
                        synchronized(foundLock) { foundUrls.add("https://$ip:$openPort") }
                    }
                    val c = completed.incrementAndGet()
                    val pct = ((c * 100.0) / 254.0).toInt().coerceIn(0, 100)
                    withContext(Dispatchers.Main) { onProgress(pct) }
                }
            }
        }
        jobs.awaitAll()

        foundUrls.distinct().sorted().mapNotNull { probeHub(it, certManager) }
    }

    fun probeHub(serverUrl: String, certManager: CertManager? = null): HubServer? {
        val ip = extractIp(serverUrl) ?: return null
        if (!isPrivateIp(ip)) return null
        return try {
            val conn = (URL("$serverUrl/api/hub/identity").openConnection() as HttpsURLConnection).apply {
                connectTimeout = IDENTITY_TIMEOUT_MS
                readTimeout = IDENTITY_TIMEOUT_MS
                requestMethod = "GET"
                instanceFollowRedirects = false
                sslSocketFactory = lanProbeSsl.socketFactory
                hostnameVerifier = HostnameVerifier { _, _ -> true }
            }
            if (conn.responseCode != 200) {
                conn.disconnect()
                return null
            }
            maybeStoreProbeFingerprint(certManager, ip, conn)
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            val j = JSONObject(body)
            val engine = j.optString("engine", "")
            if (engine != HUB_ENGINE) return null
            HubServer(
                url = serverUrl,
                engine = engine,
                os = j.optString("os", "?"),
                usersOnline = j.optInt("users_online", 0),
                usersTotal = j.optInt("users_total", 0)
            )
        } catch (_: Exception) {
            null
        }
    }

    fun ping(serverUrl: String): Boolean {
        val ip = serverUrl
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore(":")
            .substringBefore("/")
        for (port in SCAN_PORTS) {
            if (isPortOpen(ip, port, PING_TIMEOUT_MS)) return true
        }
        return false
    }

    private fun maybeStoreProbeFingerprint(certManager: CertManager?, host: String, conn: HttpsURLConnection) {
        if (certManager == null) return
        try {
            if (certManager.getStoredFingerprint(host) != null) return
            val chain = conn.serverCertificates
            if (chain.isEmpty()) return
            val digest = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
            val fp = digest.joinToString("") { "%02x".format(it) }
            certManager.storeFingerprint(host, fp)
        } catch (_: Exception) {
        }
    }

    private fun extractIp(serverUrl: String): String? {
        return serverUrl
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore(":")
            .substringBefore("/")
            .takeIf { it.isNotBlank() }
    }

    private fun isPrivateIp(ip: String): Boolean {
        return try {
            val parts = ip.split(".").map { it.toInt() }
            if (parts.size != 4) return false
            val a = parts[0]
            val b = parts[1]
            when (a) {
                10 -> true
                172 -> b in 16..31
                192 -> b == 168
                else -> false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun firstOpenPort(ip: String, timeoutMs: Int): Int? {
        for (port in SCAN_PORTS) {
            if (isPortOpen(ip, port, timeoutMs)) return port
        }
        return null
    }

    private fun isPortOpen(ip: String, port: Int, timeoutMs: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(ip, port), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun detectSubnet(context: Context): String? {
        subnetFromConnectivity(context)?.let { return it }
        return subnetFromNetworkInterfaces()
    }

    private fun subnetFromConnectivity(context: Context): String? {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val network = cm.activeNetwork ?: return null
            val props = cm.getLinkProperties(network) ?: return null
            for (addr in props.linkAddresses) {
                val ip = addr.address
                if (ip is Inet4Address && !ip.isLoopbackAddress) {
                    val parts = ip.hostAddress?.split(".") ?: continue
                    if (parts.size == 4) return "${parts[0]}.${parts[1]}.${parts[2]}"
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    private fun subnetFromNetworkInterfaces(): String? {
        return try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
            for (iface in interfaces.asSequence()) {
                if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                for (addr in iface.interfaceAddresses) {
                    val inet = addr.address
                    if (inet is Inet4Address && !inet.isLoopbackAddress) {
                        val parts = inet.hostAddress?.split(".") ?: continue
                        if (parts.size == 4) return "${parts[0]}.${parts[1]}.${parts[2]}"
                    }
                }
            }
            null
        } catch (_: Exception) {
            null
        }
    }
}
