package com.cessilya.tunneling

import org.json.JSONObject
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.*

data class Config(
    val mode: String, val host: String, val port: Int, val user: String, val pass: String,
    val sni: String, val path: String, val locked: Boolean = false, val expiresAt: Long = 0,
    val udpgw: Int = 0, val xray: String = "", val blockRoot: Boolean = false
) {
    val expired get() = expiresAt > 0 && System.currentTimeMillis() / 1000 > expiresAt
    fun json() = JSONObject().put("mode", mode).put("host", host).put("port", port)
        .put("user", user).put("pass", pass).put("sni", sni).put("path", path)
        .put("udpgw", udpgw).put("xray", xray).put("blockRoot", blockRoot).put("locked", locked).put("expiresAt", expiresAt).toString()

    companion object {
        fun parse(s: String) = JSONObject(s).run {
            Config(getString("mode"), getString("host"), getInt("port"), getString("user"),
                getString("pass"), optString("sni"), optString("path", "/"),
                optBoolean("locked"), optLong("expiresAt"),
                optInt("udpgw"), optString("xray"), optBoolean("blockRoot"))
        }
    }
}

/** Format: "CZL1" | salt(16) | iv(12) | AES-256-GCM (sudah termasuk tag autentikasi) */
object Czl {
    private val MAGIC = "CZL1".toByteArray()
    private fun cipher(mode: Int, password: String, salt: ByteArray, iv: ByteArray): Cipher {
        val key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(PBEKeySpec(password.toCharArray(), salt, 120_000, 256)).encoded
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            updateAAD(MAGIC)
        }
    }
    fun seal(c: Config, password: String): ByteArray {
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        return MAGIC + salt + iv + cipher(Cipher.ENCRYPT_MODE, password, salt, iv).doFinal(c.json().toByteArray())
    }
    fun open(data: ByteArray, password: String): Config {
        require(data.size > 48 && data.copyOfRange(0, 4).contentEquals(MAGIC)) { "Bukan file .czl" }
        val plain = cipher(Cipher.DECRYPT_MODE, password, data.copyOfRange(4, 20), data.copyOfRange(20, 32))
            .doFinal(data.copyOfRange(32, data.size))
        return Config.parse(String(plain))
    }
}
