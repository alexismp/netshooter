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
/* NetShooter Interactive Web Dashboard */

const SERIES_COLORS = {
  entryway_lan: { color: "#14b8a6", name: "Wired Entryway (192.168.86.1)" },
  livebox_lan: { color: "#10b981", name: "Livebox 5 (192.168.1.1)" },
  meet_stun_udp: { color: "#ef4444", name: "Google Meet STUN UDP" },
  orange_isp_hop: { color: "#f59e0b", name: "Orange Fiber Hop 1" },
  internet_ipv4: { color: "#3b82f6", name: "Internet IPv4 (8.8.8.8)" },
  internet_ipv6: { color: "#a855f7", name: "Internet IPv6" },
  nest_wifi: { color: "#06b6d4", name: "Nest Wifi Pro (192.168.86.1)" },
  dns_livebox: { color: "#ec4899", name: "DNS Livebox" },
  dns_local_v6: { color: "#84cc16", name: "DNS Local (::1)" },
};

const state = {
  overview: null,
  timeline: null,
  viewSpanS: 7200,     // Visible window on screen in seconds (0 = fit entire history)
  viewEndTs: null,     // Right edge of currently visible window
  chartMeta: null,     // { viewStart, viewEnd, maxRtt, pad, plotW, plotH, keys }
  devices: [],
  rf: null,
  ws: null,
};

function fmtTime(ts) {
  if (!ts) return "--";
  return new Date(ts * 1000).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

function fmtShortTime(ts) {
  return new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/* --- Accessible Tabs --- */
function initTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const panels = [...document.querySelectorAll('[role="tabpanel"]')];

  function selectTab(tab, focusTab = false) {
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute("aria-selected", String(selected));
      t.tabIndex = selected ? 0 : -1;
    }
    for (const p of panels) {
      const active = p.id === tab.dataset.panel;
      if (active) {
        p.removeAttribute("hidden");
        p.tabIndex = 0;
      } else {
        p.setAttribute("hidden", "until-found");
        p.removeAttribute("tabindex");
      }
    }
    tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    if (focusTab) tab.focus();
    if (tab.dataset.panel === "panel-timeline" && state.timeline) drawTimelineChart();
    if (tab.dataset.panel === "panel-rf" && state.rf) drawRfChart();
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", (e) => {
      const idx = tabs.indexOf(tab);
      if (e.key === "ArrowRight") { e.preventDefault(); selectTab(tabs[(idx + 1) % tabs.length], true); }
      if (e.key === "ArrowLeft") { e.preventDefault(); selectTab(tabs[(idx - 1 + tabs.length) % tabs.length], true); }
      if (e.key === "Home") { e.preventDefault(); selectTab(tabs[0], true); }
      if (e.key === "End") { e.preventDefault(); selectTab(tabs[tabs.length - 1], true); }
    });
  }

  for (const panel of panels) {
    panel.addEventListener("beforematch", () => {
      const owner = tabs.find((t) => t.dataset.panel === panel.id);
      if (owner) selectTab(owner);
    });
  }
}

/* --- Light-dismiss fallback for browsers without <dialog closedby="any"> --- */
function initDialogFallbacks() {
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e, dialog); });
      dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e, dialog)) dialog.close(); });
    }
  }
}

/* --- Data Fetchers --- */
async function fetchJson(url, opts) {
  const resp = await fetch(url, opts);
  if (!resp.ok) throw new Error(`${resp.status} ${resp.statusText}`);
  return resp.json();
}

async function refreshOverview() {
  const data = await fetchJson("/api/overview");
  state.overview = data;
  renderOverview(data);
  renderAudit(data.audit, data.routers);
  renderEvents(data.incidents_recent, data.config_changes);
}

async function refreshTimeline(jumpToEnd = true) {
  const hours = Number(document.getElementById("timeline-range").value) || 24;
  // Choose a crisp bucket size so even 24h-72h history has good detail when scrolled in
  const bucket = hours <= 6 ? 10 : (hours <= 24 ? 20 : (hours <= 72 ? 60 : 180));
  const data = await fetchJson(`/api/timeline?hours=${encodeURIComponent(hours)}&bucket_s=${bucket}`);
  state.timeline = data;

  const viewHours = Number(document.getElementById("timeline-view").value);
  state.viewSpanS = viewHours > 0 ? Math.min(viewHours * 3600, data.until - data.since) : (data.until - data.since);

  if (jumpToEnd || state.viewEndTs == null) {
    state.viewEndTs = data.until;
  } else {
    clampViewWindow();
  }
  updateWindowLabel();
  drawTimelineChart();
}

function clampViewWindow() {
  if (!state.timeline) return;
  const totalSpan = Math.max(1, state.timeline.until - state.timeline.since);
  const span = Math.min(state.viewSpanS || totalSpan, totalSpan);
  state.viewSpanS = span;
  const minEnd = state.timeline.since + span;
  const maxEnd = state.timeline.until;
  state.viewEndTs = Math.max(minEnd, Math.min(maxEnd, state.viewEndTs ?? maxEnd));
}

function updateWindowLabel() {
  if (!state.timeline) return;
  clampViewWindow();
  const scrollable = (state.timeline.until - state.timeline.since) - state.viewSpanS > 5;
  const lbl = document.getElementById("timeline-window-label");
  if (lbl) {
    const vStart = state.viewEndTs - state.viewSpanS;
    lbl.textContent = `Showing ${fmtTime(vStart)} → ${fmtTime(state.viewEndTs)}` +
      (scrollable ? " · scroll with mouse/trackpad or drag horizontally" : "");
  }
}

async function refreshDevices() {
  const data = await fetchJson("/api/devices");
  state.devices = data.devices || [];
  document.getElementById("device-summary").textContent =
    `Found ${data.total} active/recent LAN devices (${data.randomized_count} Randomized/Private MACs, ${data.unnamed_count} without hostname or label).`;
  renderDevices();
}

async function refreshRf() {
  const data = await fetchJson("/api/rf-surveys");
  state.rf = data;
  renderRf(data);
  drawRfChart();
}

/* --- Renderers --- */
function renderOverview(data) {
  const score = data.audit?.score ?? "--";
  const scoreEl = document.getElementById("kpi-score");
  scoreEl.textContent = `${score}/100`;
  scoreEl.className = "kpi-value " + (score >= 80 ? "status-ok" : score >= 60 ? "status-warn" : "status-crit");
  const c = data.audit?.counts || {};
  document.getElementById("kpi-score-meta").textContent =
    `${c.critical || 0} critical · ${c.warning || 0} warning`;

  const byLabel = Object.fromEntries((data.probes_2m || []).map((p) => [p.label, p]));

  const lb = byLabel.livebox_lan;
  const lbEl = document.getElementById("kpi-livebox");
  lbEl.textContent = lb?.avg_rtt != null ? `${lb.avg_rtt} ms` : "--";
  lbEl.className = "kpi-value " + ((lb?.loss_pct > 0 || lb?.max_rtt > 10) ? "status-warn" : "status-ok");
  document.getElementById("kpi-livebox-meta").textContent = lb
    ? `max ${lb.max_rtt ?? "--"} ms · loss ${lb.loss_pct}%`
    : "192.168.1.1";

  const stun = byLabel.meet_stun_udp;
  const stunEl = document.getElementById("kpi-stun");
  stunEl.textContent = stun?.avg_rtt != null ? `${stun.avg_rtt} ms` : "--";
  stunEl.className = "kpi-value " + (stun?.loss_pct > 0.5 ? "status-crit" : (stun?.avg_jitter > 10 ? "status-warn" : "status-ok"));
  document.getElementById("kpi-stun-meta").textContent = stun
    ? `jitter ${stun.avg_jitter ?? "--"} ms · loss ${stun.loss_pct}%`
    : "stun.l.google.com:19302";

  const v4 = byLabel.internet_ipv4;
  const v6 = byLabel.internet_ipv6;
  document.getElementById("kpi-internet").textContent = v4?.avg_rtt != null ? `${v4.avg_rtt} ms` : "--";
  document.getElementById("kpi-internet-meta").textContent =
    `IPv4 loss ${v4?.loss_pct ?? 0}% · IPv6 ${v6?.avg_rtt ?? "--"} ms (${v6?.loss_pct ?? 0}% loss)`;

  const ifaces = data.interfaces || [];
  const activeEth = ifaces.find((i) => i.role === "ethernet" && i.link_up && i.ipv4);
  const activeWifi = ifaces.find((i) => i.role === "wifi" && i.link_up && i.ipv4);
  const crossSubnetDual = Boolean(
    activeEth && activeWifi &&
    activeEth.ipv4.split(".").slice(0, 3).join(".") !== activeWifi.ipv4.split(".").slice(0, 3).join(".")
  );
  const sameSubnetBoth = Boolean(activeEth && activeWifi && !crossSubnetDual);
  const macEl = document.getElementById("kpi-mac");
  macEl.textContent = crossSubnetDual ? "DUAL-SUBNET" : (sameSubnetBoth ? "Unified LAN" : "Single-Homed");
  macEl.className = "kpi-value " + (crossSubnetDual ? "status-crit" : "status-ok");
  document.getElementById("kpi-mac-meta").textContent = [activeEth, activeWifi]
    .filter(Boolean)
    .map((i) => `${i.iface}: ${i.ipv4}`)
    .join(" + ") || "No active links";

  const nest = data.routers?.nest;
  const nestEl = document.getElementById("kpi-nest");
  nestEl.textContent = nest?.online ? "Online" : "Unreachable";
  nestEl.className = "kpi-value " + (nest?.online ? "status-ok" : "status-crit");
  const upHrs = nest?.uptime_s ? `${Math.floor(nest.uptime_s / 3600)}h up` : "";
  document.getElementById("kpi-nest-meta").textContent = nest
    ? `Ch ${nest.mesh_channel || "?"} · ${nest.firmware || ""} ${upHrs}`
    : "Entryway Wifi";

  // LAN URL hint for Android app & phones
  const urls = (data.lan_urls || []).map((u) => `${u.url} (${u.role})`).join("  |  ");
  document.getElementById("lan-url-hint").textContent =
    `Server URL for Android RF Scanner / Phones: ${urls || window.location.origin}`;

  // Probe table
  const tbody = document.getElementById("probe-tbody");
  tbody.innerHTML = (data.probes_2m || []).map((p) => `
    <tr>
      <th>${esc(SERIES_COLORS[p.label]?.name || p.label)}</th>
      <td><code>${esc(p.target)}</code></td>
      <td>${p.avg_rtt != null ? `${p.avg_rtt} ms` : "--"}</td>
      <td>${p.max_rtt != null ? `${p.max_rtt} ms` : "--"}</td>
      <td>${p.avg_jitter != null ? `${p.avg_jitter} ms` : "--"}</td>
      <td class="${p.loss_pct > 0 ? "status-crit" : "status-ok"}">${p.loss_pct}%</td>
    </tr>
  `).join("");

  // Bufferbloat table
  const bbBody = document.getElementById("bb-tbody");
  const runs = data.bufferbloat_runs || [];
  bbBody.innerHTML = runs.length
    ? runs.map((r) => `
        <tr>
          <th>${fmtTime(r.ts)}</th>
          <td><code>${esc(r.iface)}</code></td>
          <td>${r.down_mbps ?? "--"}↓ / ${r.up_mbps ?? "--"}↑ Mbps</td>
          <td>${r.idle_ms ?? "--"} ms</td>
          <td>${r.loaded_ms ?? "--"} ms (<strong>${r.rpm ?? "--"} RPM</strong> · ${esc(r.rating)})</td>
        </tr>
      `).join("")
    : `<tr><td colspan="5" class="hint">No bufferbloat runs yet; click "Test Bufferbloat" above when not on a call.</td></tr>`;
}

function renderAudit(audit, routers) {
  const container = document.getElementById("audit-findings");
  container.innerHTML = (audit?.findings || []).map((f) => `
    <article class="finding sev-${esc(f.severity)}">
      <div class="finding-head">
        <span class="badge badge-${esc(f.severity)}">${esc(f.severity)}</span>
        <span class="badge badge-info">${esc(f.scope)}</span>
        <strong>${esc(f.title)}</strong>
      </div>
      <p><strong>Evidence:</strong> ${esc(f.evidence)}</p>
      <p class="rec"><strong>Recommended Action:</strong> ${esc(f.recommendation)}</p>
    </article>
  `).join("");

  const lb = routers?.livebox || {};
  document.getElementById("livebox-details").innerHTML = [
    ["GPON State", lb.gpon_state || "--"],
    ["Firmware", lb.firmware || "--"],
    ["Optical RX / TX", lb.gpon_rx_dbm != null ? `${lb.gpon_rx_dbm} / ${lb.gpon_tx_dbm} dBm` : "Auth required"],
    ["Livebox 2.4 / 5 GHz", `${lb.wifi_24_channel || "--"} / ${lb.wifi_5_channel || "--"}`],
    ["DMZ Target", lb.dmz_ip || "Unverified / Off"],
  ].map(([k, v]) => `<div class="kv-item"><strong>${esc(k)}</strong>${esc(v)}</div>`).join("");

  const nest = routers?.nest || {};
  document.getElementById("nest-details").innerHTML = [
    ["WAN IP", nest.wan_ip || "--"],
    ["Firmware", `${nest.firmware || "--"} (${nest.update_channel || "--"})`],
    ["Backhaul", nest.lan_link ? "Wired Ethernet" : `Wireless 6 GHz Ch ${nest.mesh_channel || "37"}`],
    ["Uptime", nest.uptime_s ? `${(nest.uptime_s / 3600).toFixed(1)} hours` : "--"],
  ].map(([k, v]) => `<div class="kv-item"><strong>${esc(k)}</strong>${esc(v)}</div>`).join("");
}

function renderDevices() {
  const q = document.getElementById("device-search").value.trim().toLowerCase();
  const mode = document.getElementById("device-filter").value;
  const filtered = state.devices.filter((d) => {
    if (mode === "unnamed" && (d.hostname || d.user_label)) return false;
    if (mode === "randomized" && !d.is_randomized_mac) return false;
    if (mode === "iot" && !`${d.vendor} ${d.hostname}`.toLowerCase().includes("espressif")) return false;
    if (!q) return true;
    return `${d.mac} ${d.ip} ${d.hostname} ${d.vendor} ${d.user_label} ${(d.mdns_services || []).join(" ")}`.toLowerCase().includes(q);
  });

  const tbody = document.getElementById("devices-tbody");
  tbody.innerHTML = filtered.map((d) => `
    <tr>
      <th><code>${esc(d.mac)}</code></th>
      <td><code>${esc(d.ip)}</code><br><span class="hint">${esc(d.subnet)}</span></td>
      <td><strong>${esc(d.user_label || d.hostname || "Unnamed device")}</strong></td>
      <td>${esc(d.vendor)}</td>
      <td>${d.is_randomized_mac
        ? '<span class="badge badge-warning">Randomized MAC</span>'
        : '<span class="badge badge-ok">Hardware MAC</span>'}</td>
      <td>${esc((d.mdns_services || []).join(", ") || "--")}</td>
      <td>
        <form class="inline-label-form" data-mac="${esc(d.mac)}">
          <input type="text" value="${esc(d.user_label)}" placeholder="Name it…" aria-label="Custom label for ${esc(d.mac)}">
          <button type="submit" class="btn btn-secondary">Save</button>
        </form>
      </td>
    </tr>
  `).join("");

  for (const form of tbody.querySelectorAll(".inline-label-form")) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const mac = form.dataset.mac;
      const val = form.querySelector("input").value;
      await fetchJson(`/api/devices/${encodeURIComponent(mac)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_label: val }),
      });
      await refreshDevices();
    });
  }
}

function renderRf(data) {
  const analysis = data.overlap_analysis || { overlaps: [], overlap_count: 0 };
  const badge = document.getElementById("overlap-badge");
  const c24 = analysis.overlaps.filter((o) => o.band === "2.4GHz").length;
  badge.textContent = c24 > 0
    ? `${c24} 2.4 GHz conflict(s) · ${analysis.overlap_count} total shared channels`
    : `${analysis.overlap_count} shared mesh channels · 0 2.4 GHz conflicts`;
  badge.className = "badge " + (c24 > 0 ? "badge-warning" : "badge-ok");

  document.getElementById("overlap-list").innerHTML = (analysis.overlaps || []).map((o) => `
    <div>
      <span class="badge ${o.band === "2.4GHz" ? "badge-warning" : "badge-info"}">${esc(o.band)}</span>
      <strong>${esc(o.ap_a)}</strong> (Ch ${o.ch_a}, ${o.width_a} MHz${o.rssi_a ? `, ${o.rssi_a} dBm` : ""})
      overlaps <strong>${esc(o.ap_b)}</strong> (Ch ${o.ch_b}, ${o.width_b} MHz${o.rssi_b ? `, ${o.rssi_b} dBm` : ""})
    </div>
  `).join("") || '<span class="hint">No overlapping APs detected in latest scan.</span>';

  const tbody = document.getElementById("rf-tbody");
  const roomRows = (data.room_surveys && data.room_surveys.length)
    ? data.room_surveys
    : (data.surveys || []).filter((s) => s.source !== "mac");
  const rowsToShow = roomRows.length ? roomRows : (data.surveys || []).slice(0, 20);
  const rowsHtml = rowsToShow.slice(0, 100).map((s) => `
    <tr>
      <th>${esc(s.room)}<br><span class="hint">${fmtTime(s.ts)}</span></th>
      <td><span class="badge badge-info">${esc(s.source)}</span> ${esc(s.device_name)}</td>
      <td>${esc(s.node_label || s.connected_ssid || "--")}<br><code>${esc(s.connected_bssid)}</code></td>
      <td>${esc(s.band || "--")} ${s.channel ? `Ch ${s.channel}` : ""} ${s.width_mhz ? `(${s.width_mhz} MHz)` : ""}</td>
      <td>${s.rssi_dbm != null ? `<strong>${s.rssi_dbm} dBm</strong>` : "--"} ${s.link_mbps ? `/ ${s.link_mbps} Mbps` : ""}</td>
      <td>${s.lan_down_mbps != null ? `${s.lan_down_mbps}↓ / ${s.lan_up_mbps ?? "--"}↑ Mbps` : "--"}</td>
      <td>${s.lan_rtt_ms != null ? `${s.lan_rtt_ms} ms (±${s.lan_jitter_ms ?? "--"} ms)` : "--"}</td>
    </tr>
  `).join("");
  tbody.innerHTML = rowsHtml;
  const wtHist = document.getElementById("wt-history-tbody");
  if (wtHist) wtHist.innerHTML = rowsHtml || '<tr><td colspan="7" class="hint">No room walk-tests yet.</td></tr>';
}

function renderEvents(incidents, changes) {
  document.getElementById("incidents-list").innerHTML = (incidents || []).map((inc) => `
    <article class="finding sev-${esc(inc.severity || "warning")}">
      <div class="finding-head">
        <span class="badge badge-${esc(inc.severity === "critical" ? "critical" : "warning")}">${esc(inc.category)}</span>
        <span class="hint">${fmtTime(inc.ts)} (${esc(inc.source)})</span>
      </div>
      <p><strong>${esc(inc.note)}</strong></p>
      <p class="hint">${esc(inc.auto_diagnosis)}</p>
    </article>
  `).join("") || '<p class="hint">No incidents logged yet. Click "Mark Issue (Meet Glitch)" whenever you notice a hiccup.</p>';

  document.getElementById("changes-list").innerHTML = (changes || []).map((ch) => `
    <article class="finding sev-info">
      <div class="finding-head">
        <span class="badge badge-info">${esc(ch.scope)}</span>
        <span class="hint">${fmtTime(ch.ts)}</span>
      </div>
      <p><strong>${esc(ch.title)}</strong></p>
      ${ch.details ? `<p class="hint">${esc(ch.details)}</p>` : ""}
    </article>
  `).join("") || '<p class="hint">No config changes logged yet.</p>';
}

/* --- Fixed-Width Virtual-Viewport Scrollable Canvas 2D Chart --- */
function fmtAxisTime(ts, spanHours) {
  const d = new Date(ts * 1000);
  if (spanHours >= 12) {
    return d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  }
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function drawTimelineChart() {
  const stage = document.getElementById("latency-stage");
  const canvas = document.getElementById("latency-chart");
  if (!stage || !canvas || !state.timeline) return;

  const width = Math.floor(stage.getBoundingClientRect().width);
  if (width < 100) return; // Hidden tab; will redraw cleanly when shown or resized
  const height = 320;
  const dpr = window.devicePixelRatio || 1;

  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  clampViewWindow();
  const viewEnd = state.viewEndTs;
  const viewStart = viewEnd - state.viewSpanS;
  const spanHours = state.viewSpanS / 3600;

  const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const gridColor = dark ? "#2a3340" : "#e2e8f0";
  const textColor = dark ? "#93a1b5" : "#475569";

  ctx.clearRect(0, 0, width, height);
  const pad = { top: 20, right: 20, bottom: 32, left: 54 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const series = state.timeline.series || {};
  const keys = Object.keys(series).filter((k) => SERIES_COLORS[k]);

  // Auto-scale Y axis to the currently visible slice (capped at 400 ms)
  let maxRtt = 25;
  for (const k of keys) {
    for (const pt of series[k]) {
      if (pt.ts >= viewStart && pt.ts <= viewEnd && pt.avg_rtt != null) {
        maxRtt = Math.max(maxRtt, pt.avg_rtt);
      }
    }
  }
  maxRtt = Math.min(400, Math.ceil(maxRtt * 1.18));

  const xOf = (ts) => pad.left + ((ts - viewStart) / Math.max(1, viewEnd - viewStart)) * plotW;
  const yOf = (val) => pad.top + plotH - (Math.min(val, maxRtt) / maxRtt) * plotH;

  state.chartMeta = { viewStart, viewEnd, maxRtt, pad, plotW, plotH, keys, width, height };

  // Horizontal grid + Y-axis labels
  ctx.font = "11px system-ui, sans-serif";
  for (let i = 0; i <= 4; i++) {
    const val = (maxRtt / 4) * i;
    const y = yOf(val);
    ctx.strokeStyle = gridColor;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillStyle = textColor;
    ctx.textAlign = "right";
    ctx.fillText(`${Math.round(val)} ms`, pad.left - 8, y + 4);
  }
  ctx.textAlign = "left";

  // X-axis vertical ticks & time labels
  const tickCount = Math.max(4, Math.min(8, Math.floor(plotW / 130)));
  for (let i = 0; i <= tickCount; i++) {
    const ts = viewStart + ((viewEnd - viewStart) / tickCount) * i;
    const x = xOf(ts);
    ctx.strokeStyle = dark ? "rgba(42,51,64,0.45)" : "rgba(226,232,240,0.65)";
    ctx.beginPath();
    ctx.moveTo(x, pad.top);
    ctx.lineTo(x, pad.top + plotH);
    ctx.stroke();
    ctx.fillStyle = textColor;
    const label = fmtAxisTime(ts, spanHours);
    ctx.textAlign = i === 0 ? "left" : (i === tickCount ? "right" : "center");
    ctx.fillText(label, x, height - 10);
  }
  ctx.textAlign = "left";

  // Clip plot area so lines/markers stay neatly inside axes
  ctx.save();
  ctx.beginPath();
  ctx.rect(pad.left, pad.top, plotW, plotH);
  ctx.clip();

  // Config Change vertical markers
  for (const ch of state.timeline.config_changes || []) {
    if (ch.ts < viewStart || ch.ts > viewEnd) continue;
    const x = xOf(ch.ts);
    ctx.save();
    ctx.strokeStyle = "#3b82f6";
    ctx.lineWidth = 1.6;
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    ctx.moveTo(x, pad.top);
    ctx.lineTo(x, pad.top + plotH);
    ctx.stroke();
    ctx.restore();
  }

  // Incident & Roaming vertical markers
  for (const inc of state.timeline.incidents || []) {
    if (inc.ts < viewStart || inc.ts > viewEnd) continue;
    const x = xOf(inc.ts);
    const isRoam = String(inc.note || "").startsWith("Pixel Wi-Fi Roam:");
    ctx.save();
    if (isRoam) {
      ctx.strokeStyle = "rgba(168, 85, 247, 0.55)";
      ctx.lineWidth = 1.4;
      ctx.setLineDash([3, 4]);
    } else {
      ctx.strokeStyle = "#ef4444";
      ctx.lineWidth = 2;
    }
    ctx.beginPath();
    ctx.moveTo(x, pad.top);
    ctx.lineTo(x, pad.top + plotH);
    ctx.stroke();
    ctx.restore();
  }

  // Plot lines (only points within visible window + 1 neighbor on each side)
  const legendEl = document.getElementById("chart-legend");
  legendEl.innerHTML = "";
  const marginS = Math.max(60, (state.timeline.bucket_s || 15) * 2);
  for (const k of keys) {
    const meta = SERIES_COLORS[k];
    legendEl.innerHTML += `<span class="legend-item"><span class="legend-swatch" style="background:${meta.color}"></span>${esc(meta.name)}</span>`;
    ctx.strokeStyle = meta.color;
    ctx.lineWidth = k === "meet_stun_udp" ? 2.2 : 1.6;
    ctx.beginPath();
    let started = false;
    for (const pt of series[k]) {
      if (pt.ts < viewStart - marginS) continue;
      if (pt.ts > viewEnd + marginS) break;
      if (pt.avg_rtt == null) { started = false; continue; }
      const x = xOf(pt.ts);
      const y = yOf(pt.avg_rtt);
      if (!started) { ctx.moveTo(x, y); started = true; }
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }
  ctx.restore();
}

function panTimelineBySeconds(deltaS) {
  if (!state.timeline) return;
  state.viewEndTs = (state.viewEndTs ?? state.timeline.until) + deltaS;
  updateWindowLabel();
  drawTimelineChart();
}

function initTimelineInteractions() {
  const stage = document.getElementById("latency-stage");
  const canvas = document.getElementById("latency-chart");
  const tooltip = document.getElementById("chart-tooltip");
  if (!stage || !canvas || !tooltip) return;

  // Responsive redraw on any container resize (fixes blank canvas on window resize!)
  if ("ResizeObserver" in window) {
    new ResizeObserver(() => {
      if (state.timeline) drawTimelineChart();
    }).observe(stage);
  }

  // Native mouse-wheel / trackpad horizontal scrolling right over the chart
  stage.addEventListener("wheel", (e) => {
    if (!state.timeline || !state.chartMeta) return;
    const totalSpan = state.timeline.until - state.timeline.since;
    if (state.viewSpanS >= totalSpan - 5) return;

    // Support trackpad horizontal swipe (deltaX) AND regular mouse scroll wheel (deltaY) over the chart
    const deltaPx = Math.abs(e.deltaX) >= Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
    if (deltaPx === 0) return;
    e.preventDefault();
    const secPerPx = state.viewSpanS / Math.max(1, state.chartMeta.plotW);
    panTimelineBySeconds(deltaPx * secPerPx);
  }, { passive: false });

  // Click-and-drag horizontal panning
  let dragging = false;
  let lastX = 0;
  stage.addEventListener("pointerdown", (e) => {
    if (!state.timeline || !state.chartMeta) return;
    dragging = true;
    lastX = e.clientX;
    stage.classList.add("is-dragging");
    stage.setPointerCapture(e.pointerId);
    tooltip.hidden = true;
  });
  stage.addEventListener("pointermove", (e) => {
    if (dragging && state.chartMeta) {
      const dx = e.clientX - lastX;
      lastX = e.clientX;
      const secPerPx = state.viewSpanS / Math.max(1, state.chartMeta.plotW);
      panTimelineBySeconds(-dx * secPerPx);
      return;
    }
    if (!state.chartMeta || !state.timeline) return;
    const rect = canvas.getBoundingClientRect();
    const cx = e.clientX - rect.left;
    const { viewStart, viewEnd, pad, plotW, keys } = state.chartMeta;
    if (cx < pad.left || cx > pad.left + plotW) {
      tooltip.hidden = true;
      return;
    }
    const hoverTs = viewStart + ((cx - pad.left) / Math.max(1, plotW)) * (viewEnd - viewStart);
    const series = state.timeline.series || {};
    const rows = [];
    for (const k of keys) {
      const pts = series[k] || [];
      if (!pts.length) continue;
      let lo = 0, hi = pts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (pts[mid].ts < hoverTs) lo = mid + 1;
        else hi = mid;
      }
      const best = pts[lo];
      if (best && Math.abs(best.ts - hoverTs) <= Math.max(120, state.timeline.bucket_s * 3)) {
        const meta = SERIES_COLORS[k];
        const val = best.avg_rtt != null ? `${best.avg_rtt} ms` : "LOST";
        rows.push(`<div class="tt-row"><span style="color:${meta.color}">${esc(meta.name)}</span><span>${val}</span></div>`);
      }
    }
    if (!rows.length) {
      tooltip.hidden = true;
      return;
    }
    tooltip.innerHTML = `<strong>${fmtTime(hoverTs)}</strong>${rows.join("")}`;
    tooltip.hidden = false;
    const leftPos = cx + 16 + 220 > rect.width ? Math.max(pad.left, cx - 225) : cx + 16;
    tooltip.style.left = `${leftPos}px`;
    tooltip.style.top = `${Math.max(8, Math.min(180, e.clientY - rect.top - 10))}px`;
  });
  stage.addEventListener("pointerup", () => {
    dragging = false;
    stage.classList.remove("is-dragging");
  });
  stage.addEventListener("pointercancel", () => {
    dragging = false;
    stage.classList.remove("is-dragging");
  });
  stage.addEventListener("pointerleave", () => {
    tooltip.hidden = true;
  });
}

/* --- Canvas 2D RF Spectrum Chart --- */
function drawRfChart() {
  const canvas = document.getElementById("rf-chart");
  if (!canvas || !state.rf) return;
  const dpr = window.devicePixelRatio || 1;
  const width = canvas.clientWidth || 900;
  const height = 240;
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);

  const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  const textColor = dark ? "#e6edf3" : "#131a24";
  const muted = dark ? "#93a1b5" : "#475569";

  ctx.clearRect(0, 0, width, height);
  const byBand = state.rf.overlap_analysis?.by_band || { "2.4GHz": [], "5GHz": [], "6GHz": [] };
  const bands = [
    { key: "2.4GHz", label: "2.4 GHz (Ch 1–13)", min: 1, max: 13, color: "#f59e0b" },
    { key: "5GHz", label: "5 GHz (Ch 36–165)", min: 32, max: 168, color: "#3b82f6" },
    { key: "6GHz", label: "6 GHz (Ch 1–93)", min: 1, max: 97, color: "#10b981" },
  ];

  const rowH = height / 3;
  bands.forEach((b, idx) => {
    const yTop = idx * rowH + 18;
    const barH = rowH - 30;
    ctx.fillStyle = textColor;
    ctx.font = "bold 12px system-ui, sans-serif";
    ctx.fillText(b.label, 10, yTop - 4);

    ctx.strokeStyle = dark ? "#2d3643" : "#cbd5e1";
    ctx.strokeRect(10, yTop, width - 20, barH);

    const aps = byBand[b.key] || [];
    aps.forEach((ap, i) => {
      const lo = Math.max(b.min, ap.range_lo ?? ap.channel);
      const hi = Math.min(b.max, ap.range_hi ?? ap.channel);
      const x1 = 10 + ((lo - b.min) / (b.max - b.min)) * (width - 20);
      const x2 = Math.max(x1 + 26, 10 + ((hi - b.min) / (b.max - b.min)) * (width - 20));
      const rssi = ap.rssi_dbm ?? -65;
      const strength = Math.max(0.25, Math.min(1, (rssi + 95) / 55));
      const h = barH * strength;
      ctx.fillStyle = b.color + "44";
      ctx.strokeStyle = b.color;
      ctx.lineWidth = 1.6;
      ctx.fillRect(x1, yTop + barH - h, x2 - x1, h);
      ctx.strokeRect(x1, yTop + barH - h, x2 - x1, h);
      ctx.fillStyle = textColor;
      ctx.font = "11px system-ui, sans-serif";
      const lbl = `Ch ${ap.channel} (${ap.width_mhz || 20}MHz)${ap.rssi_dbm ? ` ${ap.rssi_dbm}dBm` : ""}`;
      ctx.fillText(lbl, x1 + 4, yTop + barH - h + 13 + (i % 2) * 12);
    });
    if (!aps.length) {
      ctx.fillStyle = muted;
      ctx.font = "11px system-ui, sans-serif";
      ctx.fillText("No APs detected in this band yet", 20, yTop + barH / 2 + 4);
    }
  });
}

/* --- Browser Room Walk-Test --- */
async function runWalkTest() {
  const room = document.getElementById("wt-room").value.trim() || "Unknown Room";
  const device = document.getElementById("wt-device").value.trim() || navigator.userAgent.slice(0, 32);
  const btn = document.getElementById("btn-start-walktest");
  const status = document.getElementById("wt-status");
  btn.disabled = true;

  try {
    // 1. WebSocket Jitter burst (40 pings @ 40ms)
    status.textContent = "1/3 Testing Wi-Fi WebSocket RTT & jitter…";
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/walktest`);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    const rtts = [];
    let lost = 0;
    for (let i = 0; i < 40; i++) {
      const t0 = performance.now();
      const got = await new Promise((resolve) => {
        const timer = setTimeout(() => resolve(false), 500);
        ws.onmessage = () => { clearTimeout(timer); resolve(true); };
        ws.send(String(i));
      });
      if (got) rtts.push(performance.now() - t0);
      else lost++;
      await new Promise((r) => setTimeout(r, 35));
    }
    ws.close();
    const avgRtt = rtts.length ? rtts.reduce((a, b) => a + b, 0) / rtts.length : null;
    let jitter = 0;
    for (let i = 1; i < rtts.length; i++) jitter += Math.abs(rtts[i] - rtts[i - 1]);
    jitter = rtts.length > 1 ? jitter / (rtts.length - 1) : 0;
    const lossPct = (lost / 40) * 100;

    // 2. LAN Download (12 MB)
    status.textContent = "2/3 Measuring local LAN download speed…";
    const tDown0 = performance.now();
    const dlResp = await fetch("/api/walktest/download?mb=12", { cache: "no-store" });
    const dlBuf = await dlResp.arrayBuffer();
    const dlSec = Math.max(0.01, (performance.now() - tDown0) / 1000);
    const downMbps = (dlBuf.byteLength * 8) / (dlSec * 1_000_000);

    // 3. LAN Upload (8 MB)
    status.textContent = "3/3 Measuring local LAN upload speed…";
    const payload = new Uint8Array(8 * 1024 * 1024);
    const ulRes = await fetchJson("/api/walktest/upload", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: payload,
    });
    const upMbps = ulRes.mbps;

    document.getElementById("wt-down").textContent = `${downMbps.toFixed(1)} Mbps`;
    document.getElementById("wt-up").textContent = `${upMbps.toFixed(1)} Mbps`;
    document.getElementById("wt-rtt").textContent = avgRtt != null ? `${avgRtt.toFixed(1)} ms` : "--";
    document.getElementById("wt-jitter").textContent = `${jitter.toFixed(1)} ms (${lossPct.toFixed(0)}% loss)`;

    await fetchJson("/api/rf-surveys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        source: "browser",
        room,
        device_name: device,
        lan_down_mbps: Number(downMbps.toFixed(2)),
        lan_up_mbps: Number(upMbps.toFixed(2)),
        lan_rtt_ms: avgRtt != null ? Number(avgRtt.toFixed(2)) : null,
        lan_jitter_ms: Number(jitter.toFixed(2)),
        lan_loss_pct: Number(lossPct.toFixed(2)),
      }),
    });
    status.textContent = `Saved walk-test for "${room}"!`;
    await refreshRf();
  } catch (err) {
    status.textContent = `Walk-test error: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
}

/* --- Live WebSocket Stream --- */
function connectLiveWs() {
  const pill = document.getElementById("live-pill");
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws/live`);
  ws.onopen = () => { pill.textContent = "Live · 2s probes"; };
  ws.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.type === "probes") {
      const byL = Object.fromEntries((msg.samples || []).map((s) => [s.label, s]));
      if (byL.livebox_lan?.rtt_ms != null) {
        document.getElementById("kpi-livebox").textContent = `${byL.livebox_lan.rtt_ms} ms`;
      }
      if (byL.meet_stun_udp?.rtt_ms != null) {
        document.getElementById("kpi-stun").textContent = `${byL.meet_stun_udp.rtt_ms} ms`;
      }
    } else if (msg.type === "incident") {
      refreshOverview();
      refreshTimeline();
    }
  };
  ws.onclose = () => {
    pill.textContent = "Reconnecting…";
    setTimeout(connectLiveWs, 3000);
  };
}

/* --- Wire up modals & buttons --- */
function initModalsAndActions() {
  const dlgInc = document.getElementById("dialog-incident");
  document.getElementById("btn-open-incident").addEventListener("click", () => dlgInc.showModal());
  dlgInc.addEventListener("close", async () => {
    const val = dlgInc.returnValue;
    dlgInc.returnValue = "";
    if (val === "save") {
      await fetchJson("/api/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          category: document.getElementById("inc-category").value,
          note: document.getElementById("inc-note").value,
        }),
      });
      await Promise.all([refreshOverview(), refreshTimeline()]);
    }
  });

  const dlgChg = document.getElementById("dialog-change");
  document.getElementById("btn-open-change").addEventListener("click", () => dlgChg.showModal());
  dlgChg.addEventListener("close", async () => {
    const val = dlgChg.returnValue;
    dlgChg.returnValue = "";
    if (val === "save") {
      await fetchJson("/api/config-changes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scope: document.getElementById("chg-scope").value,
          title: document.getElementById("chg-title").value,
          details: document.getElementById("chg-details").value,
        }),
      });
      document.getElementById("chg-title").value = "";
      document.getElementById("chg-details").value = "";
      await Promise.all([refreshOverview(), refreshTimeline()]);
    }
  });

  const dlgSet = document.getElementById("dialog-settings");
  document.getElementById("btn-open-settings").addEventListener("click", () => dlgSet.showModal());
  dlgSet.addEventListener("close", async () => {
    const val = dlgSet.returnValue;
    dlgSet.returnValue = "";
    if (val === "save") {
      const pw = document.getElementById("lb-password").value;
      const res = await fetchJson("/api/settings/livebox", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: pw }),
      });
      document.getElementById("lb-test-result").textContent = res.authenticated
        ? `Authenticated! GPON RX: ${res.gpon_rx_dbm ?? "--"} dBm, Wi-Fi 2.4/5: ${res.wifi_24_channel}/${res.wifi_5_channel}, DMZ: ${res.dmz_ip || "Off"}`
        : `Auth failed: ${res.auth_error || "Check password"}`;
      await refreshOverview();
    }
  });

  document.getElementById("timeline-range").addEventListener("change", () => refreshTimeline(true));
  document.getElementById("timeline-view").addEventListener("change", (e) => {
    if (!state.timeline) return;
    const vh = Number(e.target.value);
    const totalSpan = state.timeline.until - state.timeline.since;
    state.viewSpanS = vh > 0 ? Math.min(vh * 3600, totalSpan) : totalSpan;
    updateWindowLabel();
    drawTimelineChart();
  });
  document.getElementById("btn-refresh-timeline").addEventListener("click", () => refreshTimeline(true));
  document.getElementById("btn-refresh-audit").addEventListener("click", refreshOverview);
  document.getElementById("btn-refresh-rf").addEventListener("click", refreshRf);
  document.getElementById("btn-mac-rf-scan").addEventListener("click", async () => {
    await fetchJson("/api/rf-surveys/mac-scan", { method: "POST" });
    await Promise.all([refreshRf(), refreshOverview()]);
  });
  document.getElementById("btn-scan-devices").addEventListener("click", async () => {
    await fetchJson("/api/devices/scan", { method: "POST" });
    await refreshDevices();
  });
  document.getElementById("device-search").addEventListener("input", renderDevices);
  document.getElementById("device-filter").addEventListener("change", renderDevices);
  document.getElementById("btn-start-walktest").addEventListener("click", runWalkTest);

  async function runBb(role) {
    const iface = (state.overview?.interfaces || []).find((i) => i.role === role)?.iface || "";
    const el = document.getElementById("bb-status");
    el.textContent = `Running macOS networkQuality on ${iface || role} (~20s)…`;
    try {
      const r = await fetchJson(`/api/bufferbloat?iface=${encodeURIComponent(iface)}`, { method: "POST" });
      el.textContent = `Done (${r.iface}): ${r.down_mbps}↓ / ${r.up_mbps}↑ Mbps · ${r.rpm} RPM (${r.rating})`;
      await refreshOverview();
    } catch (err) {
      el.textContent = `Bufferbloat test failed: ${err.message}`;
    }
  }
  document.getElementById("btn-run-bb-eth").addEventListener("click", () => runBb("ethernet"));
  document.getElementById("btn-run-bb-wifi").addEventListener("click", () => runBb("wifi"));

  // React to OS theme changes for Canvas redraws
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
    drawTimelineChart();
    drawRfChart();
  });
  window.addEventListener("resize", () => {
    drawTimelineChart();
    drawRfChart();
  });
}

/* --- Boot --- */
document.addEventListener("DOMContentLoaded", async () => {
  initTabs();
  initDialogFallbacks();
  initModalsAndActions();
  initTimelineInteractions();
  await Promise.all([refreshOverview(), refreshTimeline(true), refreshDevices(), refreshRf()]);
  connectLiveWs();
  setInterval(refreshOverview, 15000);
});
