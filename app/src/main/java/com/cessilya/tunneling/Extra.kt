package com.cessilya.tunneling

import android.net.Uri
import android.os.Build
import android.util.Base64
import org.json.*
import java.io.File

fun isRooted() = Build.TAGS?.contains("test-keys") == true ||
    listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/data/adb/magisk").any { File(it).exists() }

/** Terima JSON Xray penuh, atau link vless:// trojan:// vmess:// */
fun xrayConfig(input: String, share: Boolean): String {
    val listen = if (share) "0.0.0.0" else "127.0.0.1"
    val inbounds = JSONArray()
        .put(JSONObject().put("listen", listen).put("port", 1080).put("protocol", "socks")
            .put("settings", JSONObject().put("udp", true)))
    if (share) inbounds.put(JSONObject().put("listen", listen).put("port", 8080).put("protocol", "http"))
    if (input.startsWith("{")) return JSONObject(input).put("inbounds", inbounds).toString()

    val q: (String) -> String
    val proto = input.substringBefore("://")
    val host: String; val port: Int; val id: String
    if (proto == "vmess") {
        val v = JSONObject(String(Base64.decode(input.substringAfter("://"), Base64.DEFAULT)))
        host = v.getString("add"); port = v.getString("port").toInt(); id = v.getString("id")
        q = { k -> v.optString(mapOf("type" to "net", "security" to "tls").getOrDefault(k, k)) }
    } else {
        require(proto == "vless" || proto == "trojan") { "Link tidak didukung" }
        val u = Uri.parse(input)
        host = u.host!!; port = u.port; id = u.userInfo!!
        q = { k -> u.getQueryParameter(k) ?: "" }
    }
    val user = JSONObject().put("id", id)
    if (proto == "vless") user.put("encryption", "none").put("flow", q("flow")) else user.put("security", "auto")
    val settings = if (proto == "trojan")
        JSONObject().put("servers", JSONArray().put(JSONObject().put("address", host).put("port", port).put("password", id)))
    else JSONObject().put("vnext", JSONArray().put(JSONObject().put("address", host).put("port", port)
        .put("users", JSONArray().put(user))))
    val net = q("type").ifBlank { "tcp" }
    val sec = q("security").ifBlank { if (proto == "trojan") "tls" else "none" }
    val stream = JSONObject().put("network", net).put("security", sec)
    val name = q("sni").ifBlank { host }
    if (sec == "tls") stream.put("tlsSettings", JSONObject().put("serverName", name))
    if (sec == "reality") stream.put("realitySettings", JSONObject().put("serverName", name)
        .put("publicKey", q("pbk")).put("shortId", q("sid")).put("fingerprint", q("fp").ifBlank { "chrome" }))
    if (net == "ws") stream.put("wsSettings", JSONObject().put("path", q("path")).put("host", q("host")))
    if (net == "grpc") stream.put("grpcSettings", JSONObject().put("serviceName", q("serviceName").ifBlank { q("path") }))
    return JSONObject().put("inbounds", inbounds).put("outbounds", JSONArray().put(
        JSONObject().put("protocol", proto).put("settings", settings).put("streamSettings", stream))).toString()
}
