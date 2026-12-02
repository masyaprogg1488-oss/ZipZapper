package com.zipzapper.app

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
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

object ServerDiscovery {

    private val SCAN_PORTS = HubPorts.SCAN_PORTS
    private const val SCAN_TIMEOUT_MS = 350
    private const val IDENTITY_TIMEOUT_MS = 3_000
    private const val MAX_PARALLEL = 32
    private const val MAX_SUBNETS = 3
    private const val HUB_ENGINE = "zipzapper-vault"

    data class HubServer(
        val url: String,
        val engine: String,
        val os: String,
        val usersOnline: Int,
        val usersTotal: Int,
        val fingerprint: String = "",
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("url", url)
            put("engine", engine)
            put("os", os)
            put("users_online", usersOnline)
            put("users_total", usersTotal)
            if (fingerprint.isNotBlank()) put("fingerprint", fingerprint)
        }
    }

    private val lanProbeSsl: SSLContext by lazy { createLanProbeSsl() }

    // Used exclusively for unauthenticated LAN/VPN discovery probes to /api/hub/identity.
    // Certificates discovered here are NEVER pinned or trusted for sessions; full TOFU
    // verification happens in ZZWebViewClient after explicit user confirmation.
    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    private fun createLanProbeSsl(): SSLContext {
        val trustAll = arrayOf<TrustManager>(
            object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            },
        )
        return SSLContext.getInstance("TLS").apply { init(null, trustAll, SecureRandom()) }
    }

    suspend fun scan(
        context: Context,
        onProgress: (Int) -> Unit,
    ): List<HubServer> = coroutineScope {
        val subnets = detectSubnets(context)
        if (subnets.isEmpty()) {
            withContext(Dispatchers.Main) { onProgress(100) }
            return@coroutineScope emptyList()
        }

        val targets = subnets.flatMap { subnet -> (1..254).map { "$subnet.$it" } }
        val total = targets.size
        val foundUrls = mutableListOf<String>()
        val foundLock = Any()
        val completed = AtomicInteger(0)
        val lastReportedPct = AtomicInteger(-1)
        val semaphore = Semaphore(MAX_PARALLEL)

        val jobs = targets.map { ip ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    val openPort = firstOpenPort(ip)
                    if (openPort != null) {
                        synchronized(foundLock) { foundUrls.add("https://$ip:$openPort") }
                    }
                    val c = completed.incrementAndGet()
                    val pct = ((c * 100.0) / total).toInt().coerceIn(0, 100)
                    if (lastReportedPct.getAndSet(pct) != pct) {
                        withContext(Dispatchers.Main) { onProgress(pct) }
                    }
                }
            }
        }
        jobs.awaitAll()

        val candidates = synchronized(foundLock) { foundUrls.distinct().sorted() }
        val rawHubs = candidates.map { url ->
            async(Dispatchers.IO) { probeHub(url) }
        }.awaitAll().filterNotNull()
        deduplicateHubs(rawHubs)
    }

    private fun rankHost(host: String): Int {
        val h = host.lowercase()
        if (h == "127.0.0.1" || h == "localhost") return 0
        if (h.startsWith("192.168.")) return 1
        if (h.startsWith("10.")) return 2
        if (h.startsWith("172.")) return 3
        if (h.startsWith("100.") || h.startsWith("26.")) return 4
        return 5
    }

    private fun deduplicateHubs(hubs: List<HubServer>): List<HubServer> {
        val map = LinkedHashMap<String, HubServer>()
        for (hub in hubs) {
            val parsed = try { URL(hub.url) } catch (_: Exception) { null }
            val host = parsed?.host ?: ""
            val port = if (parsed != null && parsed.port != -1) parsed.port else 47821
            val fp = hub.fingerprint.trim().lowercase()
            val key = if (fp.isNotEmpty()) "$fp:$port" else hub.url
            val prev = map[key]
            if (prev == null) {
                map[key] = hub
            } else {
                val prevHost = try { URL(prev.url).host ?: "" } catch (_: Exception) { "" }
                if (rankHost(host) < rankHost(prevHost)) {
                    map[key] = hub
                }
            }
        }
        return map.values.toList()
    }

    fun probeHub(serverUrl: String): HubServer? {
        val ip = extractIp(serverUrl) ?: return null
        if (!HubPorts.isAllowedLocalHost(ip)) return null
        var conn: HttpsURLConnection? = null
        return try {
            conn = (URL("$serverUrl/api/hub/identity").openConnection() as HttpsURLConnection).apply {
                connectTimeout = IDENTITY_TIMEOUT_MS
                readTimeout = IDENTITY_TIMEOUT_MS
                requestMethod = "GET"
                instanceFollowRedirects = false
                sslSocketFactory = lanProbeSsl.socketFactory
                hostnameVerifier = HostnameVerifier { _, _ -> true }
            }
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            val j = JSONObject(body)
            val engine = j.optString("engine", "")
            if (engine != HUB_ENGINE) return null
            val bodyFp = j.optString("fingerprint", "").trim().lowercase()
            val certFp = bodyFp.ifEmpty {
                try {
                    val cert = conn.serverCertificates.firstOrNull()
                    if (cert != null) {
                        MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                            .joinToString("") { "%02x".format(it) }
                    } else ""
                } catch (_: Exception) {
                    ""
                }
            }
            HubServer(
                url = serverUrl,
                engine = engine,
                os = j.optString("os", "?"),
                usersOnline = j.optInt("users_online", 0),
                usersTotal = j.optInt("users_total", 0),
                fingerprint = certFp,
            )
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    private fun extractIp(serverUrl: String): String? {
        return try {
            URL(serverUrl).host.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }

    private fun firstOpenPort(ip: String): Int? {
        for (port in SCAN_PORTS) {
            if (isPortOpen(ip, port)) return port
        }
        return null
    }

    private fun isPortOpen(ip: String, port: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(ip, port), SCAN_TIMEOUT_MS)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun detectSubnets(context: Context): List<String> {
        val result = LinkedHashSet<String>()
        collectSubnetsFromConnectivity(context, result)
        collectSubnetsFromNetworkInterfaces(result)
        return result.take(MAX_SUBNETS)
    }

    private fun toScannableSubnet(addr: Inet4Address): String? {
        if (addr.isLoopbackAddress) return null
        val host = addr.hostAddress ?: return null
        if (!HubPorts.isAllowedLocalHost(host)) return null
        val parts = host.split(".")
        if (parts.size != 4) return null
        return "${parts[0]}.${parts[1]}.${parts[2]}"
    }

    private fun collectSubnetsFromConnectivity(context: Context, out: MutableSet<String>) {
        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val networks = buildList {
                cm.activeNetwork?.let { add(it) }
                @Suppress("DEPRECATION")
                cm.allNetworks.forEach { if (!contains(it)) add(it) }
            }
            for (network in networks) {
                val props = cm.getLinkProperties(network) ?: continue
                for (linkAddr in props.linkAddresses) {
                    val inet = linkAddr.address
                    if (inet is Inet4Address) {
                        toScannableSubnet(inet)?.let { out.add(it) }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun collectSubnetsFromNetworkInterfaces(out: MutableSet<String>) {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return
            for (iface in interfaces.asSequence()) {
                if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                for (addr in iface.interfaceAddresses) {
                    val inet = addr.address
                    if (inet is Inet4Address) {
                        toScannableSubnet(inet)?.let { out.add(it) }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }
}
