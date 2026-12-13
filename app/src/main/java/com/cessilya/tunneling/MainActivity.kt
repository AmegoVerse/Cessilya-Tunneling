package com.cessilya.tunneling

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.*
import android.text.InputType
import android.widget.*
import android.graphics.*
import android.graphics.drawable.GradientDrawable
import android.view.*

class MainActivity : Activity() {
    private val modes = arrayOf("SSH", "SSH_SSL", "SSH_WS", "XRAY")
    private val green = 0xFF1DA851.toInt()
    private val dark = 0xFF121317.toInt()
    private val card = 0xFF1D1F23.toInt()
    private lateinit var mode: Spinner
    private lateinit var fields: List<EditText>
    private lateinit var key: EditText
    private lateinit var days: EditText
    private lateinit var lock: CheckBox
    private lateinit var root: CheckBox
    private var imported: Config? = null

    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()
    private fun shape(color: Int, stroke: Int = 0) = GradientDrawable().apply {
        setColor(color); cornerRadius = dp(14).toFloat(); if (stroke != 0) setStroke(dp(1), stroke)
    }
    private fun column() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    private fun wide(top: Int = 8) = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(top) }
    private fun label(t: String, size: Float = 13f) = TextView(this).apply { text = t; textSize = size; setTextColor(0xFFAAB0BA.toInt()) }
    private fun section(parent: LinearLayout, title: String) = column().also {
        it.background = shape(card, 0xFF3A3D44.toInt()); it.setPadding(dp(14), dp(14), dp(14), dp(14))
        it.addView(label(title)); parent.addView(it, wide(12))
    }
    private fun button(parent: LinearLayout, t: String, color: Int = 0xFF2A2D33.toInt(), f: () -> Unit) = Button(this).also {
        it.text = t; it.isAllCaps = false; it.setTextColor(Color.WHITE); it.background = shape(color); it.stateListAnimator = null
        it.setOnClickListener { runCatching(f).onFailure { e -> Log.add("Error: ${e.message}") } }
        parent.addView(it, wide())
    }
    private fun input(parent: LinearLayout, h: String, secret: Boolean = false) = EditText(this).also {
        it.hint = h; it.setSingleLine(); it.textSize = 15f; it.background = shape(dark, 0xFF3A3D44.toInt())
        it.setTextColor(Color.WHITE); it.setHintTextColor(0xFF777D88.toInt()); it.setPadding(dp(12), dp(12), dp(12), dp(12))
        if (secret) it.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        parent.addView(it, wide())
    }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        window.statusBarColor = dark; window.navigationBarColor = dark
        val screen = column().apply { setBackgroundColor(dark); fitsSystemWindows = true }
        screen.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL; setPadding(dp(16), dp(10), dp(16), dp(10))
            addView(ImageView(context).apply { setImageResource(R.drawable.logo); setBackgroundColor(Color.WHITE) }, LinearLayout.LayoutParams(dp(44), dp(44)))
            addView(label("  Cessilya Tunneling", 20f).apply { setTextColor(Color.WHITE) })
        })
        val tabs = LinearLayout(this); screen.addView(tabs)
        val pages = FrameLayout(this); screen.addView(pages, LinearLayout.LayoutParams(-1, 0, 1f))
        fun page(): Pair<ScrollView, LinearLayout> {
            // lebar dibatasi agar rapi di tablet / landscape
            val c = column().apply { setPadding(dp(14), 0, dp(14), dp(16)) }
            val w = minOf(resources.displayMetrics.widthPixels, dp(600))
            val sv = ScrollView(this).apply { addView(c, FrameLayout.LayoutParams(w, -2, Gravity.CENTER_HORIZONTAL)) }
            pages.addView(sv); return sv to c
        }
        val (setup, form) = page()
        val (logs, logBox) = page()
        val tabViews = listOf("SSH", "LOG").map { n ->
            TextView(this).apply { text = n; gravity = Gravity.CENTER; textSize = 16f; setPadding(0, dp(12), 0, dp(12)) }
                .also { tabs.addView(it, LinearLayout.LayoutParams(0, -2, 1f)) }
        }
        fun select(i: Int) {
            setup.visibility = if (i == 0) View.VISIBLE else View.GONE
            logs.visibility = if (i == 1) View.VISIBLE else View.GONE
            tabViews.forEachIndexed { n, t -> t.setTextColor(if (n == i) green else Color.GRAY) }
        }
        tabViews.forEachIndexed { i, t -> t.setOnClickListener { select(i) } }
        select(0)

        val method = section(form, "METODE KONEKSI")
        mode = Spinner(this).also {
            it.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item,
                arrayOf("SSH langsung", "SSH + SSL/SNI", "SSH + WebSocket", "Xray / V2Ray"))
            method.addView(it, wide())
        }
        val sni = input(method, "SNI (kosong = host)")
        val path = input(method, "Path WebSocket (/)")
        val xray = input(method, "Link vless/vmess/trojan atau JSON", true)
        val server = section(form, "DETAIL SERVER")
        val host = input(server, "Host / IP server SSH")
        val port = input(server, "Port").apply { inputType = InputType.TYPE_CLASS_NUMBER }
        val user = input(server, "Username")
        val pass = input(server, "Password", true)
        val udp = input(server, "Port UDPGW (mis. 7300, opsional)")
        val quick = input(server, "host:port@user:pass")
        fields = listOf(host, port, user, pass, sni, path, udp, xray)
        button(server, "Terapkan tempel cepat") {
            val m = Regex("^([^:@\\s]+):(\\d+)@([^:]+):(.*)$").find(quick.text.toString().trim())
            require(m != null && imported?.locked != true) { "Format salah atau config terkunci" }
            m.groupValues.drop(1).forEachIndexed { n, v -> fields[n].setText(v) }
        }
        mode.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(p: AdapterView<*>?, v: View?, i: Int, id: Long) {
                fun show(view: View, on: Boolean) { view.visibility = if (on) View.VISIBLE else View.GONE }
                show(sni, i == 1 || i == 2); show(path, i == 2); show(xray, i == 3); show(server, i != 3)
            }
            override fun onNothingSelected(p: AdapterView<*>?) {}
        }

        val prefs = getSharedPreferences("app", MODE_PRIVATE)
        val tools = section(form, "ALAT")
        tools.addView(Switch(this).apply {
            text = "Share Net (tanpa password)"; setTextColor(Color.WHITE)
            isChecked = prefs.getBoolean("share", false)
            setOnCheckedChangeListener { _, on -> prefs.edit().putBoolean("share", on).apply() }
        }, wide())
        button(tools, "Filter aplikasi") { pickApps() }
        val file = section(form, "CONFIG .CZL")
        key = input(file, "Kata sandi file (min. 8)", true)
        days = input(file, "Masa berlaku (hari, 0 = selamanya)")
        lock = CheckBox(this).also { it.text = "Kunci config"; it.setTextColor(Color.WHITE); file.addView(it) }
        root = CheckBox(this).also { it.text = "Tolak perangkat root"; it.setTextColor(Color.WHITE); file.addView(it) }
        button(file, "Impor .czl") { startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*"), 2) }
        button(file, "Ekspor .czl") {
            require(key.text.length >= 8) { "Kata sandi minimal 8 karakter" }
            startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT)
                .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, "config.czl"), 3)
        }

        button(logBox, "Hapus log") { Log.lines.clear(); Log.listener?.invoke() }
        val log = label("", 12f).apply { setTextColor(Color.WHITE); typeface = Typeface.MONOSPACE; setTextIsSelectable(true) }
        logBox.addView(log, wide())

        val bar = column().apply { setPadding(dp(14), 0, dp(14), dp(10)) }
        screen.addView(bar)
        val connect = button(bar, "HUBUNGKAN", green) {
            if (Log.running) startService(Intent(this, TunnelService::class.java))
            else { select(1); VpnService.prepare(this)?.let { startActivityForResult(it, 1) } ?: start() }
        }
        Log.listener = { runOnUiThread {
            log.text = Log.lines.toString()
            connect.text = if (Log.running) "PUTUSKAN" else "HUBUNGKAN"
            connect.background = shape(if (Log.running) 0xFFC0392B.toInt() else green)
            if (logs.visibility == View.VISIBLE) logs.post { logs.fullScroll(View.FOCUS_DOWN) }
        } }
        Log.listener?.invoke()
        setContentView(screen)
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
