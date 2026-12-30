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

import android.annotation.SuppressLint
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build

data class WifiSnapshot(
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val band: String,
    val channel: Int,
    val widthMhz: Int,
    val linkSpeedMbps: Int,
    val rxLinkSpeedMbps: Int,
    val wifiStandard: String
)

data class NearbyAp(
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val band: String,
    val channel: Int,
    val widthMhz: Int,
    val security: String
)

object WifiRfScanner {

    /** Known BSSIDs discovered in your home setup (merged with server labels at runtime). */
    val defaultBssidLabels: Map<String, String> = mapOf(
        "dc:e5:5b:4a:06:a7" to "Entryway Wifi",
        "dc:e5:5b:68:f3:46" to "Entryway Wifi",
        "dc:e5:5b:7d:c4:90" to "Entryway Wifi",
        "dc:e5:5b:43:e0:46" to "Salon / Family Room",
        "dc:e5:5b:5b:da:8f" to "Salon / Family Room",
        "dc:e5:5b:62:69:db" to "Salon / Family Room",
        "bc:df:58:c9:48:f2" to "Attic / 2e etage",
        "bc:df:58:c9:48:f6" to "Attic / 2e etage",
        "bc:df:58:c9:48:fa" to "Attic / 2e etage",
        "bc:df:58:c9:4f:0a" to "Cuisine d'ete",
        "bc:df:58:c9:4f:0e" to "Cuisine d'ete",
        "bc:df:58:c9:4f:12" to "Cuisine d'ete",
        "30:93:bc:2c:fd:b0" to "Orange Livebox-FDB0",
        "30:93:bc:2c:fd:b5" to "Orange Livebox-FDB0",
        "48:e1:e9:35:26:e1" to "Meross_SW_26E1 (Rogue Ch1)"
    )

    @Volatile
    private var latestCallbackWifiInfo: WifiInfo? = null
    private var registeredCallback: ConnectivityManager.NetworkCallback? = null

    /**
     * Register a ConnectivityManager.NetworkCallback with FLAG_INCLUDE_LOCATION_INFO (Android 12+)
     * so WifiInfo contains the real unredacted SSID and BSSID instead of 02:00:00:00:00:00.
     */
    @SuppressLint("MissingPermission")
    fun startWifiCallback(context: Context) {
        if (registeredCallback != null) return
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()

        val cb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            object : ConnectivityManager.NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    val info = caps.transportInfo as? WifiInfo
                    if (info != null) latestCallbackWifiInfo = info
                }

                override fun onLost(network: Network) {
                    latestCallbackWifiInfo = null
                }
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    val info = caps.transportInfo as? WifiInfo
                    if (info != null) latestCallbackWifiInfo = info
                }

                override fun onLost(network: Network) {
                    latestCallbackWifiInfo = null
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(request, cb)
            registeredCallback = cb
        }
    }

    fun stopWifiCallback(context: Context) {
        val cb = registeredCallback ?: return
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        runCatching { cm.unregisterNetworkCallback(cb) }
        registeredCallback = null
    }

    fun freqToBandAndChannel(freqMhz: Int): Pair<String, Int> = when {
        freqMhz == 2484 -> "2.4GHz" to 14
        freqMhz in 2412..2472 -> "2.4GHz" to ((freqMhz - 2407) / 5)
        freqMhz in 5170..5885 -> "5GHz" to ((freqMhz - 5000) / 5)
        freqMhz == 5935 -> "6GHz" to 2
        freqMhz in 5955..7115 -> "6GHz" to ((freqMhz - 5950) / 5)
        else -> "Unknown" to 0
    }

    fun widthCodeToMhz(code: Int): Int = when (code) {
        ScanResult.CHANNEL_WIDTH_20MHZ -> 20
        ScanResult.CHANNEL_WIDTH_40MHZ -> 40
        ScanResult.CHANNEL_WIDTH_80MHZ -> 80
        ScanResult.CHANNEL_WIDTH_160MHZ, ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ -> 160
        else -> if (Build.VERSION.SDK_INT >= 33 && code == ScanResult.CHANNEL_WIDTH_320MHZ) 320 else 20
    }

    fun standardToString(std: Int): String = when (std) {
        ScanResult.WIFI_STANDARD_LEGACY -> "802.11a/b/g"
        ScanResult.WIFI_STANDARD_11N -> "Wi-Fi 4"
        ScanResult.WIFI_STANDARD_11AC -> "Wi-Fi 5"
        ScanResult.WIFI_STANDARD_11AX -> "Wi-Fi 6 / 6E"
        else -> if (Build.VERSION.SDK_INT >= 33 && std == ScanResult.WIFI_STANDARD_11BE) "Wi-Fi 7" else "Wi-Fi"
    }

    @SuppressLint("MissingPermission")
    fun readCurrentWifi(context: Context): WifiSnapshot? {
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        // Prefer unredacted NetworkCallback(FLAG_INCLUDE_LOCATION_INFO) WifiInfo on Android 12+
        var info: WifiInfo? = latestCallbackWifiInfo
        if (info == null || info.bssid.isNullOrBlank() || info.bssid == "02:00:00:00:00:00") {
            @Suppress("DEPRECATION")
            val legacy = wm.connectionInfo
            if (legacy != null && !legacy.bssid.isNullOrBlank() && legacy.bssid != "02:00:00:00:00:00") {
                info = legacy
            } else if (info == null) {
                val activeNet = cm.activeNetwork
                if (activeNet != null) {
                    val caps = cm.getNetworkCapabilities(activeNet)
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        info = caps.transportInfo as? WifiInfo
                    }
                }
                if (info == null) info = legacy
            }
        }
        if (info == null || (info.networkId == -1 && info.rssi <= -120)) return null

        var ssid = (info.ssid ?: "").removePrefix("\"").removeSuffix("\"")
        var bssid = (info.bssid ?: "").lowercase()
        val freq = info.frequency
        val (band, ch) = freqToBandAndChannel(freq)
        val rxSpeed = if (Build.VERSION.SDK_INT >= 29) info.rxLinkSpeedMbps else info.linkSpeed
        val std = if (Build.VERSION.SDK_INT >= 30) standardToString(info.wifiStandard) else "Wi-Fi"

        var widthMhz = when (band) {
            "6GHz" -> 160
            "5GHz" -> 80
            else -> 20
        }

        val scanList = runCatching { wm.scanResults }.getOrDefault(emptyList())
        // If Android still redacted BSSID (e.g. OS Location toggle off), infer closest matching ScanResult on same freq
        if ((bssid.isBlank() || bssid == "02:00:00:00:00:00") && scanList.isNotEmpty()) {
            val sameFreq = scanList
                .filter { it.frequency == freq }
                .minByOrNull { kotlin.math.abs(it.level - info.rssi) }
            if (sameFreq != null) {
                bssid = (sameFreq.BSSID ?: "").lowercase()
                if (ssid.isBlank() || ssid == "<unknown ssid>") {
                    @Suppress("DEPRECATION")
                    val inferred = if (Build.VERSION.SDK_INT >= 33) {
                        sameFreq.wifiSsid?.toString()?.removePrefix("\"")?.removeSuffix("\"") ?: ""
                    } else {
                        sameFreq.SSID ?: ""
                    }
                    if (inferred.isNotBlank()) ssid = "$inferred (inferred)"
                }
                widthMhz = widthCodeToMhz(sameFreq.channelWidth)
            }
        } else {
            val match = scanList.firstOrNull { it.BSSID.equals(bssid, ignoreCase = true) }
            if (match != null) {
                widthMhz = widthCodeToMhz(match.channelWidth)
            }
        }

        return WifiSnapshot(
            ssid = ssid.ifBlank { "<unknown ssid>" },
            bssid = bssid,
            rssiDbm = info.rssi,
            frequencyMhz = freq,
            band = band,
            channel = ch,
            widthMhz = widthMhz,
            linkSpeedMbps = info.linkSpeed,
            rxLinkSpeedMbps = rxSpeed,
            wifiStandard = std
        )
    }

    @SuppressLint("MissingPermission")
    fun scanNearbyAps(context: Context, triggerFreshScan: Boolean = true): List<NearbyAp> {
        val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        if (triggerFreshScan) {
            @Suppress("DEPRECATION")
            runCatching { wm.startScan() }
        }
        val results = runCatching { wm.scanResults }.getOrDefault(emptyList())
        return results
            .sortedByDescending { it.level }
            .map { sr ->
                val (band, ch) = freqToBandAndChannel(sr.frequency)
                @Suppress("DEPRECATION")
                val ssid = if (Build.VERSION.SDK_INT >= 33) {
                    sr.wifiSsid?.toString()?.removePrefix("\"")?.removeSuffix("\"") ?: ""
                } else {
                    sr.SSID ?: ""
                }
                NearbyAp(
                    ssid = ssid.ifBlank { "<hidden>" },
                    bssid = (sr.BSSID ?: "").lowercase(),
                    rssiDbm = sr.level,
                    frequencyMhz = sr.frequency,
                    band = band,
                    channel = ch,
                    widthMhz = widthCodeToMhz(sr.channelWidth),
                    security = sr.capabilities ?: ""
                )
            }
    }
}
