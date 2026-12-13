package com.cessilya.tunneling

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.*
import android.text.InputType
import android.widget.*

class MainActivity : Activity() {
    private val modes = arrayOf("SSH", "SSH_SSL", "SSH_WS", "XRAY")
    private lateinit var mode: Spinner
    private lateinit var fields: List<EditText>
    private lateinit var key: EditText
    private lateinit var days: EditText
    private lateinit var lock: CheckBox
    private lateinit var root: CheckBox
    private var imported: Config? = null

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(40, 40, 40, 40) }
        box.addView(ImageView(this).apply { setImageResource(R.drawable.logo); adjustViewBounds = true; maxHeight = 420 })
        mode = Spinner(this).also { it.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, modes); box.addView(it) }
        fun input(h: String, secret: Boolean = false) = EditText(this).also {
            it.hint = h; it.setSingleLine()
            if (secret) it.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            box.addView(it)
        }
        fields = listOf(input("Host"), input("Port"), input("Username"), input("Password", true),
            input("SNI (opsional)"), input("Path WebSocket (/)"),
            input("Port UDPGW (mis. 7300, kosong = mati)"), input("Xray: link vless/vmess/trojan atau JSON", true))
        key = input("Kata sandi file .czl (min. 8)", true)
        days = input("Masa berlaku ekspor (hari, 0 = tanpa batas)")
        lock = CheckBox(this).also { it.text = "Kunci config"; box.addView(it) }
        root = CheckBox(this).also { it.text = "Config menolak perangkat root"; box.addView(it) }
        val prefs = getSharedPreferences("app", MODE_PRIVATE)
        box.addView(CheckBox(this).apply {
            text = "Share Net: SOCKS5 :1080 (XRAY juga HTTP :8080), tanpa password"
            isChecked = prefs.getBoolean("share", false)
            setOnCheckedChangeListener { _, on -> prefs.edit().putBoolean("share", on).apply() }
        })
        fun button(t: String, f: () -> Unit) = box.addView(Button(this).apply {
            text = t; setOnClickListener { runCatching(f).onFailure { Log.add("Error: ${it.message}") } }
        })
        button("START") { VpnService.prepare(this)?.let { startActivityForResult(it, 1) } ?: start() }
        button("STOP") { startService(Intent(this, TunnelService::class.java)) }
        button("Filter aplikasi (lewati VPN)") { pickApps() }
        button("Impor .czl") { startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*"), 2) }
        button("Ekspor .czl") {
            require(key.text.length >= 8) { "Kata sandi minimal 8 karakter" }
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT)
                .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, "config.czl"), 3)
        }
        val log = TextView(this).also { box.addView(it) }
        Log.listener = { runOnUiThread { log.text = Log.lines.toString() } }
        Log.listener?.invoke()
        setContentView(ScrollView(this).apply { fitsSystemWindows = true; addView(box) })
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf("android.permission.POST_NOTIFICATIONS"), 0)
        if (b == null) openIntent(intent)
    }

    private fun current(): Config {
        imported?.takeIf { it.locked }?.let { return it }
        val v = fields.map { it.text.toString() }
        val d = days.text.toString().toLongOrNull() ?: 0
        return Config(modes[mode.selectedItemPosition], v[0].trim(), v[1].toIntOrNull() ?: 22, v[2], v[3], v[4].trim(), v[5],
            lock.isChecked, if (d > 0) System.currentTimeMillis() / 1000 + d * 86400 else 0,
            v[6].toIntOrNull() ?: 0, v[7].trim(), root.isChecked)
    }

    private fun start() {
        startForegroundService(Intent(this, TunnelService::class.java).putExtra("config", current().json()))
    }

    private fun show(c: Config) {
        imported = c
        mode.setSelection(modes.indexOf(c.mode).coerceAtLeast(0))
        val v = listOf(c.host, c.port.toString(), c.user, c.pass, c.sni, c.path, c.udpgw.toString(), c.xray)
        fields.zip(v).forEach { (f, s) -> f.setText(if (c.locked) "" else s); f.isEnabled = !c.locked }
        mode.isEnabled = !c.locked
        root.isChecked = c.blockRoot; root.isEnabled = !c.locked
        lock.isChecked = c.locked; lock.isEnabled = !c.locked
        Log.add("Config dimuat" + if (c.locked) " (terkunci)" else "")
    }

    override fun onNewIntent(i: Intent) { super.onNewIntent(i); openIntent(i) }

    private fun openIntent(i: Intent) {
        if (i.action == Intent.ACTION_VIEW) i.data?.let { load(it) }
    }

    private fun load(uri: android.net.Uri) {
        runCatching {
            val bytes = contentResolver.openInputStream(uri)!!.use { s ->
                val buf = ByteArray(65536); var n = 0
                while (n < buf.size) { val r = s.read(buf, n, buf.size - n); if (r < 0) break; n += r }
                buf.copyOf(n)
            }
            val input = EditText(this).apply { inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD }
            android.app.AlertDialog.Builder(this).setTitle("Kata sandi file .czl").setView(input)
                .setPositiveButton("Buka") { _, _ ->
                    runCatching { show(Czl.open(bytes, input.text.toString())); key.setText(input.text) }
                        .onFailure { Log.add("Error: kata sandi/file salah") }
                }.show()
        }.onFailure { Log.add("Error: ${it.message}") }
    }

    private fun pickApps() {
        val prefs = getSharedPreferences("app", MODE_PRIVATE)
        val apps = packageManager.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .map { it.loadLabel(packageManager).toString() to it.activityInfo.packageName }
            .filter { it.second != packageName }.distinctBy { it.second }.sortedBy { it.first.lowercase() }
        val sel = prefs.getStringSet("bypass", emptySet())!!.toMutableSet()
        android.app.AlertDialog.Builder(this).setTitle("Lewati VPN (berlaku saat START)")
            .setMultiChoiceItems(apps.map { it.first }.toTypedArray(), BooleanArray(apps.size) { apps[it].second in sel }) { _, i, on ->
                if (on) sel.add(apps[i].second) else sel.remove(apps[i].second)
            }
            .setPositiveButton("Simpan") { _, _ -> prefs.edit().putStringSet("bypass", sel).apply() }.show()
    }

    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        if (res != RESULT_OK) return
        runCatching {
            val pw = key.text.toString()
            when (req) {
                1 -> start()
                2 -> load(data!!.data!!)
                3 -> {
                    check(imported?.locked != true) { "Config terkunci tidak bisa diekspor" }
                    contentResolver.openOutputStream(data!!.data!!)!!.use { it.write(Czl.seal(current(), pw)) }
                    Log.add("Config diekspor")
                }
            }
        }.onFailure { Log.add("Error: ${it.message ?: "kata sandi/file salah"}") }
    }
}
