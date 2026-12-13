package com.cessilya.tunneling

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Base64
import com.trilead.ssh2.*
import hev.htproxy.TProxyService
import libv2ray.*
import java.io.File
import java.net.*
import java.security.SecureRandom
import javax.net.ssl.*
import kotlin.concurrent.thread

object Log {
    val lines = StringBuilder()
    @Volatile var running = false
    var listener: (() -> Unit)? = null
    @Synchronized fun add(s: String) { lines.appendLine("[${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())}] $s"); listener?.invoke() }
}

class TunnelService : VpnService() {
    private var ssh: Connection? = null
    private var tun: ParcelFileDescriptor? = null
    private var native = false
    private var socks: Socks? = null
    private var xray: CoreController? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val json = intent?.getStringExtra("config")
        if (json == null) { shutdown(); return START_NOT_STICKY }
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW))
        startForeground(1, Notification.Builder(this, "vpn")
            .setSmallIcon(R.drawable.logo).setContentTitle("Cessilya Tunneling aktif").build())
        Log.running = true
        thread {
            try { connect(Config.parse(json)) }
            catch (e: Exception) { Log.add("Gagal: ${e.message}"); shutdown() }
        }
        return START_NOT_STICKY
    }

    @Synchronized private fun connect(c: Config) {
        check(tun == null && ssh == null) { "Sudah berjalan" }
        check(!c.expired) { "Config kedaluwarsa" }
        check(!c.blockRoot || !isRooted()) { "Config ini menolak perangkat root" }
        val prefs = getSharedPreferences("app", MODE_PRIVATE)
        val share = prefs.getBoolean("share", false)
        Log.add("Menghubungkan (${c.mode})…")
        if (c.mode == "XRAY") {
            go.Seq.setContext(applicationContext)
            Libv2ray.initCoreEnv(filesDir.path, "")
            xray = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun startup() = 0L
                override fun shutdown() = 0L
                override fun onEmitStatus(p0: Long, p1: String?) = 0L
            }).also { it.startLoop(xrayConfig(c.xray.trim(), share), 0) }
            startTun("udp", prefs.getStringSet("bypass", emptySet())!!)
            return
        }
        val conn = Connection(c.host, c.port)
        ssh = conn
        if (c.mode != "SSH") conn.setProxyData(object : ProxyData {
            override fun openConnection(hostname: String, port: Int, connectTimeout: Int) = transport(c, connectTimeout)
        })
        Log.add("Server SSH ${c.host}:${c.port}")
        // Trust-on-first-use: kunci server disimpan, perubahan ditolak
        val info = conn.connect(object : ServerHostKeyVerifier {
            override fun verifyServerHostKey(hostname: String, port: Int, algo: String, key: ByteArray): Boolean {
                val prefs = getSharedPreferences("hosts", MODE_PRIVATE)
                val id = "$hostname:$port:$algo"
                Log.add("Finger Print: " + java.security.MessageDigest.getInstance("MD5").digest(key).joinToString(":") { "%02x".format(it) })
                val now = Base64.encodeToString(key, Base64.NO_WRAP)
                val old = prefs.getString(id, null) ?: now.also { prefs.edit().putString(id, it).apply() }
                return old == now
            }
        }, 15000, 20000)
        Log.add("Key exchange algorithm: ${info.keyExchangeAlgorithm}")
        Log.add("Using algorithm: ${info.clientToServerCryptoAlgorithm} ${info.clientToServerMACAlgorithm}")
        Log.add("Autentikasi ${c.user}")
        check(conn.authenticateWithPassword(c.user, c.pass)) { "Username/password salah" }
        Log.add("Autentikasi berhasil")
        socks = Socks(conn, c.udpgw, share)
        conn.addConnectionMonitor { Log.add("SSH terputus"); shutdown() }

        startTun("tcp", prefs.getStringSet("bypass", emptySet())!!)
    }

    private fun startTun(udp: String, bypass: Set<String>) {
        Log.add("Setup VPN (DNS lewat tunnel)")
        val builder = Builder().setSession("Cessilya").setMtu(1500)
            .addAddress("198.18.0.1", 30).addRoute("0.0.0.0", 0).addDnsServer("198.18.0.2")
            .addDisallowedApplication(packageName) // cegah loop routing
        bypass.forEach { runCatching { builder.addDisallowedApplication(it) } }
        val fd = builder.establish() ?: error("Izin VPN belum diberikan")
        tun = fd
        // mapdns: DNS diteruskan lewat TCP karena SSH tidak membawa UDP
        val cfg = File(filesDir, "tun.yml").apply { writeText("""
tunnel:
  mtu: 1500
socks5:
  address: 127.0.0.1
  port: 1080
  udp: '$udp'
mapdns:
  address: 198.18.0.2
  port: 53
  network: 100.64.0.0
  netmask: 255.192.0.0
  cache-size: 10000
""") }
        TProxyService.TProxyStartService(cfg.path, fd.fd)
        native = true
        Log.add("Terhubung")
    }

    private fun transport(c: Config, timeout: Int): Socket {
        var s = Socket()
        s.connect(InetSocketAddress(c.host, c.port), timeout)
        s.soTimeout = timeout
        Log.add("Terhubung ke socket ${s.inetAddress.hostAddress}:${c.port}")
        val name = c.sni.ifBlank { c.host }
        if (c.mode == "SSH_SSL" || (c.mode == "SSH_WS" && c.port == 443)) {
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(s, name, c.port, true) as SSLSocket
            tls.sslParameters = tls.sslParameters.apply { serverNames = listOf(SNIHostName(name)) }
            Log.add("SSL handshake dengan $name")
            tls.startHandshake()
            Log.add("Handshake selesai")
            Log.add("Protocol: ${tls.session.protocol}")
            Log.add("CipherSuite: ${tls.session.cipherSuite}")
            Log.add("PeerPrincipal: ${tls.session.peerPrincipal.name}")
            s = tls
        }
        if (c.mode == "SSH_WS") {
            val key = Base64.encodeToString(ByteArray(16).also { SecureRandom().nextBytes(it) }, Base64.NO_WRAP)
            Log.add("Mengirim permintaan WebSocket: GET ${c.path.ifBlank { "/" }} (Host: $name)")
            s.getOutputStream().write(("GET ${c.path.ifBlank { "/" }} HTTP/1.1\r\nHost: $name\r\n" +
                "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: $key\r\n" +
                "Sec-WebSocket-Version: 13\r\n\r\n").toByteArray())
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) {
                val b = s.getInputStream().read()
                check(b >= 0 && head.length < 8192) { "Handshake WebSocket gagal" }
                head.append(b.toChar())
            }
            Log.add(head.lineSequence().first())
            check(head.lineSequence().first().contains(" 101")) { "Server menolak upgrade" }
        }
        s.soTimeout = 0
        return s
    }

    @Synchronized private fun shutdown() {
        if (native) { TProxyService.TProxyStopService(); native = false }
        tun?.close(); tun = null
        socks?.close(); socks = null
        xray?.let { it.stopLoop(); Log.add("Xray berhenti") }; xray = null
        ssh?.let { ssh = null; thread { it.close() }; Log.add("Berhenti") }
        Log.running = false
        Log.listener?.invoke()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() = shutdown()
    override fun onDestroy() { shutdown(); super.onDestroy() }
}
