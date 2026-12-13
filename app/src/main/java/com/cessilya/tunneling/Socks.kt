package com.cessilya.tunneling

import com.trilead.ssh2.Connection
import java.io.*
import java.net.*
import kotlin.concurrent.thread

/** SOCKS5 di atas SSH: CONNECT, dan UDP-dalam-TCP milik hev (cmd 5) ke badvpn-udpgw */
class Socks(private val ssh: Connection, private val udpgw: Int, share: Boolean) : Closeable {
    private val server = ServerSocket(1080, 50, InetAddress.getByName(if (share) "0.0.0.0" else "127.0.0.1"))
    init {
        thread { while (!server.isClosed) runCatching {
            val s = server.accept()
            val a = s.inetAddress
            if (a.isLoopbackAddress || a.isSiteLocalAddress) thread { s.use { runCatching { serve(it) } } } else s.close()
        } }
    }
    override fun close() = server.close()

    private fun addr(i: DataInputStream): Pair<String, Int> {
        val host = when (i.readUnsignedByte()) {
            1 -> InetAddress.getByAddress(ByteArray(4).also { i.readFully(it) }).hostAddress!!
            3 -> String(ByteArray(i.readUnsignedByte()).also { i.readFully(it) })
            4 -> InetAddress.getByAddress(ByteArray(16).also { i.readFully(it) }).hostAddress!!
            else -> error("atyp")
        }
        return host to i.readUnsignedShort()
    }

    private fun serve(s: Socket) {
        val i = DataInputStream(s.getInputStream()); val o = s.getOutputStream()
        check(i.readByte().toInt() == 5)
        i.readFully(ByteArray(i.readUnsignedByte())); o.write(byteArrayOf(5, 0))
        i.readByte(); val cmd = i.readUnsignedByte(); i.readByte()
        val (host, port) = addr(i)
        val ok = byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        if (cmd == 1) {
            val f = ssh.createLocalStreamForwarder(host, port)
            o.write(ok)
            thread { runCatching { f.inputStream.copyTo(o) }; runCatching { s.close() } }
            try { i.copyTo(f.outputStream) } finally { f.close() }
        } else if (cmd == 5 && udpgw > 0) {
            o.write(ok); udp(i, o)
        }
    }

    private fun udp(i: DataInputStream, o: OutputStream) {
        val f = ssh.createLocalStreamForwarder("127.0.0.1", udpgw)
        val ids = HashMap<String, Int>()
        val heads = java.util.concurrent.ConcurrentHashMap<Int, ByteArray>()
        thread { runCatching {
            val r = DataInputStream(f.inputStream)
            while (true) {
                val p = ByteArray(r.readUnsignedByte() or (r.readUnsignedByte() shl 8)).also { r.readFully(it) }
                if (p.size < 9) continue // keepalive
                val head = heads[(p[1].toInt() and 255) or ((p[2].toInt() and 255) shl 8)] ?: continue
                val n = p.size - 9
                o.write(byteArrayOf((n shr 8).toByte(), n.toByte(), (head.size + 3).toByte()) + head + p.copyOfRange(9, p.size))
            }
        } }
        try {
            while (true) {
                val len = i.readUnsignedShort(); i.readUnsignedByte()
                val (host, port) = addr(i)
                val data = ByteArray(len).also { i.readFully(it) }
                val ip = InetAddress.getByName(host).address
                if (ip.size != 4) continue // IPv4 saja
                val id = ids.getOrPut("$host:$port") { ids.size + 1 }
                val pt = byteArrayOf((port shr 8).toByte(), port.toByte())
                heads[id] = byteArrayOf(1) + ip + pt
                val p = byteArrayOf(0, id.toByte(), (id shr 8).toByte()) + ip + pt + data
                f.outputStream.write(byteArrayOf(p.size.toByte(), (p.size shr 8).toByte()) + p)
                f.outputStream.flush()
            }
        } finally { f.close() }
    }
}
