/*
 * Copyright 2026 The NetShooter Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.netshooter.rf

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.content.res.AppCompatResources
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.progressindicator.LinearProgressIndicator
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.textfield.TextInputEditText
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var rootView: View
    private lateinit var tvNodeName: TextView
    private lateinit var tvSsidBssid: TextView
    private lateinit var tvRssiBadge: TextView
    private lateinit var rssiProgress: LinearProgressIndicator
    private lateinit var tvBandCh: TextView
    private lateinit var tvLinkSpeed: TextView
    private lateinit var tvStandard: TextView

    private lateinit var roomChips: ChipGroup
    private lateinit var etRoom: TextInputEditText
    private lateinit var btnRunSurvey: MaterialButton
    private lateinit var btnMarkIssue: MaterialButton
    private lateinit var surveyProgress: LinearProgressIndicator
    private lateinit var tvSurveyStatus: TextView
    private lateinit var lastMetricsRow: View
    private lateinit var tvMDown: TextView
    private lateinit var tvMUp: TextView
    private lateinit var tvMRtt: TextView
    private lateinit var tvMJitter: TextView

    private lateinit var bandChips: ChipGroup
    private lateinit var nearbyContainer: LinearLayout
    private lateinit var switchAutoRoam: MaterialSwitch
    private lateinit var tvRoamLog: TextView
    private lateinit var etServerUrl: TextInputEditText
    private lateinit var etNodeLabel: TextInputEditText

    private val bssidLabels = mutableMapOf<String, String>()
    private var latestAps: List<NearbyAp> = emptyList()
    private var bandFilter: String = "All"

    private var lastBssid: String = ""
    private var lastFreq: Int = 0
    private var lastRssi: Int = -100
    private val roamLog = ArrayDeque<String>()
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

    private val permLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        WifiRfScanner.startWifiCallback(this)
        refreshNearby(true)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        bssidLabels.putAll(WifiRfScanner.defaultBssidLabels)
        val prefs = getSharedPreferences("netshooter", MODE_PRIVATE)
        prefs.all.forEach { (k, v) ->
            if (k.startsWith("bssid_") && v is String && v.isNotBlank() && k != "bssid_02:00:00:00:00:00") {
                bssidLabels[k.removePrefix("bssid_").lowercase()] = v
            }
        }

        bindViews()
        etServerUrl.setText(prefs.getString("server_url", "http://192.168.1.19:8765"))
        setupRoomChips()
        setupListeners()
        ensurePermissions()
        syncLabelsFromServer()
        startLivePollLoop()
    }

    override fun onDestroy() {
        WifiRfScanner.stopWifiCallback(this)
        super.onDestroy()
    }

    private fun bindViews() {
        rootView = findViewById(R.id.root_coordinator)
        tvNodeName = findViewById(R.id.tv_node_name)
        tvSsidBssid = findViewById(R.id.tv_ssid_bssid)
        tvRssiBadge = findViewById(R.id.tv_rssi_badge)
        rssiProgress = findViewById(R.id.rssi_progress)
        tvBandCh = findViewById(R.id.tv_band_ch)
        tvLinkSpeed = findViewById(R.id.tv_link_speed)
        tvStandard = findViewById(R.id.tv_standard)

        roomChips = findViewById(R.id.room_chips)
        etRoom = findViewById(R.id.et_room)
        btnRunSurvey = findViewById(R.id.btn_run_survey)
        btnMarkIssue = findViewById(R.id.btn_mark_issue)
        surveyProgress = findViewById(R.id.survey_progress)
        tvSurveyStatus = findViewById(R.id.tv_survey_status)
        lastMetricsRow = findViewById(R.id.last_metrics_row)
        tvMDown = findViewById(R.id.tv_m_down)
        tvMUp = findViewById(R.id.tv_m_up)
        tvMRtt = findViewById(R.id.tv_m_rtt)
        tvMJitter = findViewById(R.id.tv_m_jitter)

        bandChips = findViewById(R.id.band_chips)
        nearbyContainer = findViewById(R.id.nearby_ap_container)
        switchAutoRoam = findViewById(R.id.switch_auto_roam)
        tvRoamLog = findViewById(R.id.tv_roam_log)
        etServerUrl = findViewById(R.id.et_server_url)
        etNodeLabel = findViewById(R.id.et_node_label)
    }

    private fun setupRoomChips() {
        val rooms = listOf(
            "Entrée", "Bureau", "Salon", "Cuisine",
            "Chambre parents", "Salle de bains", "2ème étage", "Chambre Aleka", "Cuisine d'été"
        )
        val dp = resources.displayMetrics.density
        rooms.forEach { name ->
            val chip = Chip(this).apply {
                text = name
                isCheckable = true
                chipBackgroundColor = AppCompatResources.getColorStateList(context, R.color.ns_chip_bg)
                chipStrokeColor = AppCompatResources.getColorStateList(context, R.color.ns_chip_stroke)
                chipStrokeWidth = 1f * dp
                setTextColor(AppCompatResources.getColorStateList(context, R.color.ns_chip_text))
                checkedIconTint = AppCompatResources.getColorStateList(context, R.color.ns_on_accent_container)
                setOnClickListener { etRoom.setText(name) }
            }
            roomChips.addView(chip)
        }
    }

    private fun setupListeners() {
        btnRunSurvey.setOnClickListener { runFullSurvey() }

        btnMarkIssue.setOnClickListener {
            val srv = serverUrl()
            val room = etRoom.text?.toString()?.trim().orEmpty().ifBlank { "Unknown" }
            val snap = WifiRfScanner.readCurrentWifi(this)
            val node = resolveNodeName(snap?.bssid)
            val note = "Mobile Wi-Fi issue in $room ($node · ${snap?.band} Ch ${snap?.channel}, ${snap?.rssiDbm} dBm)"
            lifecycleScope.launch {
                runCatching { NetShooterClient.markIssue(srv, "slow_wifi", note) }
                    .onSuccess { showSnack("Issue bookmarked on Mac timeline!") }
                    .onFailure { showSnack("Failed to reach server: ${it.message}") }
            }
        }

        findViewById<MaterialButton>(R.id.btn_scan_channels).setOnClickListener {
            refreshNearby(true)
            showSnack("Scanned ${latestAps.size} nearby APs")
        }

        bandChips.setOnCheckedStateChangeListener { _, checkedIds ->
            bandFilter = when (checkedIds.firstOrNull()) {
                R.id.chip_24 -> "2.4GHz"
                R.id.chip_5 -> "5GHz"
                R.id.chip_6 -> "6GHz"
                else -> "All"
            }
            renderNearbyAps()
        }

        findViewById<MaterialButton>(R.id.btn_save_label).setOnClickListener {
            val snap = WifiRfScanner.readCurrentWifi(this)
            val lbl = etNodeLabel.text?.toString()?.trim().orEmpty()
            val bssid = snap?.bssid.orEmpty()
            if (bssid.isBlank() || bssid == "02:00:00:00:00:00") {
                showSnack("Connect to Wi-Fi with Location enabled to label a real BSSID.")
                return@setOnClickListener
            }
            if (lbl.isBlank()) return@setOnClickListener
            bssidLabels[bssid] = lbl
            getSharedPreferences("netshooter", MODE_PRIVATE).edit()
                .putString("server_url", serverUrl())
                .putString("bssid_$bssid", lbl)
                .apply()
            lifecycleScope.launch {
                runCatching { NetShooterClient.saveBssidLabel(serverUrl(), bssid, lbl) }
                    .onSuccess { showSnack("Named $bssid → $lbl") }
                    .onFailure { showSnack("Saved locally (server error: ${it.message})") }
            }
        }
    }

    private fun serverUrl(): String =
        etServerUrl.text?.toString()?.trim().orEmpty().ifBlank { "http://192.168.1.19:8765" }

    private fun resolveNodeName(bssid: String?): String {
        if (bssid.isNullOrBlank() || bssid == "02:00:00:00:00:00") return "Unknown AP"
        return bssidLabels[bssid.lowercase()] ?: bssid.lowercase()
    }

    private fun syncLabelsFromServer() {
        lifecycleScope.launch {
            runCatching { NetShooterClient.fetchBssidLabels(serverUrl()) }
                .onSuccess { serverMap ->
                    bssidLabels.putAll(serverMap)
                    renderNearbyAps()
                }
        }
    }

    private fun ensurePermissions() {
        val needed = mutableListOf(Manifest.permission.ACCESS_FINE_LOCATION)
        if (Build.VERSION.SDK_INT >= 33) {
            needed.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }
        val missing = needed.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            permLauncher.launch(missing.toTypedArray())
        } else {
            WifiRfScanner.startWifiCallback(this)
            refreshNearby(true)
        }
    }

    private fun rssiColor(rssi: Int): Int = when {
        rssi >= -55 -> ContextCompat.getColor(this, R.color.ns_ok)
        rssi >= -67 -> ContextCompat.getColor(this, R.color.ns_teal)
        rssi >= -75 -> ContextCompat.getColor(this, R.color.ns_warn)
        else -> ContextCompat.getColor(this, R.color.ns_danger)
    }

    private fun rssiQualityLabel(rssi: Int): String = when {
        rssi >= -55 -> "GREAT"
        rssi >= -67 -> "GOOD"
        rssi >= -75 -> "FAIR"
        else -> "POOR"
    }

    private fun startLivePollLoop() {
        lifecycleScope.launch {
            while (isActive) {
                val snap = WifiRfScanner.readCurrentWifi(this@MainActivity)
                if (snap == null) {
                    tvNodeName.text = "Wi-Fi Disconnected"
                    tvSsidBssid.text = "Enable Wi-Fi & Location permission"
                    tvRssiBadge.text = "-- dBm"
                    rssiProgress.progress = 0
                } else {
                    val node = resolveNodeName(snap.bssid)
                    val color = rssiColor(snap.rssiDbm)
                    tvNodeName.text = if (node != snap.bssid) node else snap.ssid
                    tvSsidBssid.text = "${snap.ssid} · ${snap.bssid}"

                    tvRssiBadge.text = "${snap.rssiDbm} dBm · ${rssiQualityLabel(snap.rssiDbm)}"
                    tvRssiBadge.setTextColor(ContextCompat.getColor(this@MainActivity, R.color.ns_on_accent))
                    tvRssiBadge.background = GradientDrawable().apply {
                        cornerRadius = 999f
                        setColor(color)
                    }

                    val pct = (((snap.rssiDbm + 95).coerceIn(0, 55)) * 100) / 55
                    rssiProgress.setIndicatorColor(color)
                    rssiProgress.setProgressCompat(pct, true)

                    tvBandCh.text = "${snap.band} · Ch ${snap.channel} (${snap.widthMhz}M)"
                    tvLinkSpeed.text = "${snap.linkSpeedMbps} / ${snap.rxLinkSpeedMbps} Mbps"
                    tvStandard.text = snap.wifiStandard

                    val validBssid = snap.bssid.isNotBlank() && snap.bssid != "02:00:00:00:00:00"
                    if (validBssid && lastBssid.isNotBlank() && (snap.bssid != lastBssid || snap.frequencyMhz != lastFreq)) {
                        val now = timeFmt.format(Date())
                        val fromName = resolveNodeName(lastBssid)
                        val toName = resolveNodeName(snap.bssid)
                        val entry = "[$now] $fromName (${lastRssi}dBm) → $toName (${snap.band} Ch${snap.channel}, ${snap.rssiDbm}dBm)"
                        roamLog.addFirst(entry)
                        while (roamLog.size > 15) roamLog.removeLast()
                        tvRoamLog.text = roamLog.joinToString("\n")

                        if (switchAutoRoam.isChecked) {
                            val srv = serverUrl()
                            lifecycleScope.launch {
                                runCatching {
                                    NetShooterClient.markIssue(srv, "manual", "Pixel Wi-Fi Roam: $entry")
                                }
                            }
                        }
                    }
                    if (validBssid) {
                        lastBssid = snap.bssid
                        lastFreq = snap.frequencyMhz
                        lastRssi = snap.rssiDbm
                    }
                }
                delay(1000)
            }
        }
    }

    private fun refreshNearby(triggerFresh: Boolean): List<NearbyAp> {
        latestAps = WifiRfScanner.scanNearbyAps(this, triggerFresh)
        renderNearbyAps()
        return latestAps
    }

    private fun renderNearbyAps() {
        nearbyContainer.removeAllViews()
        val filtered = latestAps.filter { bandFilter == "All" || it.band == bandFilter }
        if (filtered.isEmpty()) {
            nearbyContainer.addView(TextView(this).apply {
                text = "No APs in this band yet (tap Scan)."
                alpha = 0.7f
            })
            return
        }

        // Detect 2.4 GHz channel collisions (different SSIDs within +/- 4 channels)
        val aps24 = latestAps.filter { it.band == "2.4GHz" }
        fun is24Overlap(ap: NearbyAp): Boolean {
            if (ap.band != "2.4GHz") return false
            return aps24.any { other ->
                other.bssid != ap.bssid &&
                    other.ssid != ap.ssid &&
                    kotlin.math.abs(other.channel - ap.channel) < 5
            }
        }

        val dp = resources.displayMetrics.density
        filtered.take(20).forEach { ap ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, (7 * dp).toInt(), 0, (7 * dp).toInt())
            }

            val left = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val friendly = bssidLabels[ap.bssid]
            val title = if (friendly != null) "$friendly (${ap.ssid})" else ap.ssid
            val overlapTag = if (is24Overlap(ap)) "  ⚠ CH OVERLAP" else ""
            left.addView(TextView(this).apply {
                text = "$title$overlapTag"
                textSize = 13.5f
                setTypeface(null, Typeface.BOLD)
                if (overlapTag.isNotEmpty()) setTextColor(ContextCompat.getColor(this@MainActivity, R.color.ns_warn))
            })
            left.addView(TextView(this).apply {
                text = "${ap.band} · Ch ${ap.channel} (${ap.widthMhz}MHz) · ${ap.bssid}"
                textSize = 11.5f
                typeface = Typeface.MONOSPACE
                alpha = 0.72f
            })

            val rssiPill = TextView(this).apply {
                text = "${ap.rssiDbm} dBm"
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.ns_on_accent))
                setPadding((8 * dp).toInt(), (3 * dp).toInt(), (8 * dp).toInt(), (3 * dp).toInt())
                background = GradientDrawable().apply {
                    cornerRadius = 999f
                    setColor(rssiColor(ap.rssiDbm))
                }
            }

            row.addView(left)
            row.addView(rssiPill)
            nearbyContainer.addView(row)
        }
    }

    private fun runFullSurvey() {
        val srv = serverUrl()
        val room = etRoom.text?.toString()?.trim().orEmpty().ifBlank { "Unknown Room" }
        getSharedPreferences("netshooter", MODE_PRIVATE).edit().putString("server_url", srv).apply()

        btnRunSurvey.isEnabled = false
        surveyProgress.visibility = View.VISIBLE
        tvSurveyStatus.text = "Scanning Wi-Fi spectrum & running LAN throughput/jitter test…"

        lifecycleScope.launch {
            try {
                val snap = WifiRfScanner.readCurrentWifi(this@MainActivity)
                val nearby = refreshNearby(true)
                val node = resolveNodeName(snap?.bssid)
                val metrics = NetShooterClient.runLanWalkTest(srv)
                NetShooterClient.uploadSurvey(srv, room, node, snap, nearby, metrics)

                lastMetricsRow.visibility = View.VISIBLE
                tvMDown.text = "${metrics.downMbps} Mbps"
                tvMUp.text = "${metrics.upMbps} Mbps"
                tvMRtt.text = "${metrics.avgRttMs} ms"
                tvMJitter.text = "${metrics.jitterMs} ms"
                tvSurveyStatus.text = "Uploaded '$room' ($node · ${snap?.band} Ch${snap?.channel} ${snap?.rssiDbm}dBm) to Mac dashboard!"
            } catch (e: Exception) {
                tvSurveyStatus.text = "Survey failed: ${e.message}"
            } finally {
                surveyProgress.visibility = View.GONE
                btnRunSurvey.isEnabled = true
            }
        }
    }

    private fun showSnack(msg: String) {
        Snackbar.make(rootView, msg, Snackbar.LENGTH_SHORT).show()
    }
}
