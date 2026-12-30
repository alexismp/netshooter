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

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.net.HttpURLConnection
import java.net.URL
import kotlin.math.abs

data class WalkTestMetrics(
    val downMbps: Double,
    val upMbps: Double,
    val avgRttMs: Double,
    val jitterMs: Double,
    val lossPct: Double
)

object NetShooterClient {

    suspend fun fetchBssidLabels(serverBaseUrl: String): Map<String, String> = withContext(Dispatchers.IO) {
        val base = serverBaseUrl.trimEnd('/')
        val conn = (URL("$base/api/rf-surveys").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 3000
            readTimeout = 4000
        }
        val text = conn.inputStream.bufferedReader().use { it.readText() }
        conn.disconnect()
        val labelsObj = JSONObject(text).optJSONObject("bssid_labels") ?: return@withContext emptyMap()
        val result = mutableMapOf<String, String>()
        val keys = labelsObj.keys()
        while (keys.hasNext()) {
            val bssid = keys.next().lowercase()
            val entry = labelsObj.optJSONObject(bssid)
            val lbl = entry?.optString("label", "") ?: ""
            if (lbl.isNotBlank()) result[bssid] = lbl
        }
        result
    }

    suspend fun runLanWalkTest(serverBaseUrl: String): WalkTestMetrics = withContext(Dispatchers.IO) {
        val base = serverBaseUrl.trimEnd('/')

        val rtts = mutableListOf<Double>()
        var lost = 0
        for (i in 0 until 20) {
            val t0 = System.nanoTime()
            try {
                val conn = (URL("$base/api/config-changes").openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 1200
                    readTimeout = 1200
                    useCaches = false
                }
                val code = conn.responseCode
                conn.inputStream.use { it.readBytes() }
                conn.disconnect()
                if (code in 200..299) {
                    rtts.add((System.nanoTime() - t0) / 1_000_000.0)
                } else {
                    lost++
                }
            } catch (_: Exception) {
                lost++
            }
        }
        val avgRtt = if (rtts.isNotEmpty()) rtts.average() else 0.0
        var jitter = 0.0
        if (rtts.size > 1) {
            for (i in 1 until rtts.size) {
                jitter += abs(rtts[i] - rtts[i - 1])
            }
            jitter /= (rtts.size - 1)
        }
        val lossPct = (lost / 20.0) * 100.0

        val tDl0 = System.nanoTime()
        var dlBytes = 0L
        val dlConn = (URL("$base/api/walktest/download?mb=8").openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 3000
            readTimeout = 15000
            useCaches = false
        }
        dlConn.inputStream.use { stream ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                dlBytes += n
            }
        }
        dlConn.disconnect()
        val dlSec = maxOf(0.01, (System.nanoTime() - tDl0) / 1_000_000_000.0)
        val downMbps = (dlBytes * 8.0) / (dlSec * 1_000_000.0)

        val payloadBytes = 6 * 1024 * 1024
        val chunk = ByteArray(64 * 1024) { 0x4E }
        val ulConn = (URL("$base/api/walktest/upload").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 3000
            readTimeout = 15000
            setFixedLengthStreamingMode(payloadBytes)
            setRequestProperty("Content-Type", "application/octet-stream")
        }
        val tUl0 = System.nanoTime()
        BufferedOutputStream(ulConn.outputStream).use { out ->
            var remaining = payloadBytes
            while (remaining > 0) {
                val toWrite = minOf(remaining, chunk.size)
                out.write(chunk, 0, toWrite)
                remaining -= toWrite
            }
            out.flush()
        }
        val ulResp = ulConn.inputStream.bufferedReader().use { it.readText() }
        ulConn.disconnect()
        val ulSec = maxOf(0.01, (System.nanoTime() - tUl0) / 1_000_000_000.0)
        val upMbps = runCatching { JSONObject(ulResp).getDouble("mbps") }
            .getOrDefault((payloadBytes * 8.0) / (ulSec * 1_000_000.0))

        WalkTestMetrics(
            downMbps = (downMbps * 100).toInt() / 100.0,
            upMbps = (upMbps * 100).toInt() / 100.0,
            avgRttMs = (avgRtt * 100).toInt() / 100.0,
            jitterMs = (jitter * 100).toInt() / 100.0,
            lossPct = (lossPct * 100).toInt() / 100.0
        )
    }

    suspend fun uploadSurvey(
        serverBaseUrl: String,
        room: String,
        nodeLabel: String,
        wifi: WifiSnapshot?,
        nearby: List<NearbyAp>,
        metrics: WalkTestMetrics?
    ): String = withContext(Dispatchers.IO) {
        val base = serverBaseUrl.trimEnd('/')
        val apsJson = JSONArray()
        for (ap in nearby) {
            apsJson.put(
                JSONObject().apply {
                    put("ssid", ap.ssid)
                    put("bssid", ap.bssid)
                    put("rssi_dbm", ap.rssiDbm)
                    put("band", ap.band)
                    put("channel", ap.channel)
                    put("width_mhz", ap.widthMhz)
                    put("security", ap.security)
                }
            )
        }

        val body = JSONObject().apply {
            put("source", "android")
            put("room", room)
            put("device_name", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("connected_ssid", wifi?.ssid ?: "")
            put("connected_bssid", wifi?.bssid ?: "")
            put("node_label", nodeLabel)
            put("band", wifi?.band ?: "")
            if (wifi != null && wifi.channel > 0) put("channel", wifi.channel)
            if (wifi != null) put("width_mhz", wifi.widthMhz)
            if (wifi != null) put("rssi_dbm", wifi.rssiDbm)
            if (wifi != null) put("link_mbps", wifi.linkSpeedMbps)
            put("wifi_standard", wifi?.wifiStandard ?: "")
            if (metrics != null) {
                put("lan_down_mbps", metrics.downMbps)
                put("lan_up_mbps", metrics.upMbps)
                put("lan_rtt_ms", metrics.avgRttMs)
                put("lan_jitter_ms", metrics.jitterMs)
                put("lan_loss_pct", metrics.lossPct)
            }
            put("nearby_aps", apsJson)
        }

        postJson("$base/api/rf-surveys", body)
    }

    suspend fun saveBssidLabel(serverBaseUrl: String, bssid: String, label: String): String =
        withContext(Dispatchers.IO) {
            val base = serverBaseUrl.trimEnd('/')
            val body = JSONObject().apply {
                put("bssid", bssid)
                put("label", label)
                put("node_type", if (label.contains("livebox", ignoreCase = true)) "livebox" else "nest")
            }
            putJson("$base/api/bssid-labels", body)
        }

    suspend fun markIssue(serverBaseUrl: String, category: String, note: String): String =
        withContext(Dispatchers.IO) {
            val base = serverBaseUrl.trimEnd('/')
            val body = JSONObject().apply {
                put("category", category)
                put("note", note)
            }
            postJson("$base/api/incidents", body)
        }

    private fun postJson(urlStr: String, body: JSONObject): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 4000
            readTimeout = 8000
            setRequestProperty("Content-Type", "application/json")
        }
        conn.outputStream.bufferedWriter().use { it.write(body.toString()) }
        val resp = conn.inputStream.bufferedReader().use { it.readText() }
        conn.disconnect()
        return resp
    }

    private fun putJson(urlStr: String, body: JSONObject): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "PUT"
            doOutput = true
            connectTimeout = 4000
            readTimeout = 8000
            setRequestProperty("Content-Type", "application/json")
        }
        conn.outputStream.bufferedWriter().use { it.write(body.toString()) }
        val resp = conn.inputStream.bufferedReader().use { it.readText() }
        conn.disconnect()
        return resp
    }
}
