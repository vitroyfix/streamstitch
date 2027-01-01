import { initLive, linkFromPlaylist, startLive } from "/live.js";
import { loadStreamstitchWasm } from "/wasm-bridge.js";

const state = {
  wasm: null,
  sourceName: "",
  originalBytes: null,
  inputBytes: null,
  inputAudit: null,
  inputTimeline: null,
  inputMp4Url: null,
  healedBytes: null,
  healedAudit: null,
  healedTimeline: null,
  healedAutopsy: null,
  healedMp4Bytes: null,
  healedMp4Url: null,
  vaultSourceBytes: null,
  vaultRgb: null,
  vaultWidth: 0,
  vaultHeight: 0,
  vaultPngBytes: null,
  vaultScribbledPixels: 0,
  vaultDrawing: false,
  vaultClipUrl: null,
  stegoCoverPng: null,
  stegoCoverUrl: null,
  stegoOutPng: null,
  stegoOutUrl: null,
  stegoDiffUrl: null,
  zoomStart: 0, // normalized [0, 1]
  zoomEnd: 1,
  isPanning: false,
  panOriginX: 0,
  panStartSnapshot: 0,
  panEndSnapshot: 1,
  hoverFrac: null, // [0, 1] across the plot; shared so both graphs inspect the same packet
  clocks: { before: null, after: null }, // playback time -> packet, per side
  totalPackets: 1,
  theme: "dark",
  panMoved: false,
  rafId: null,
};

const $ = (id) => document.getElementById(id);
const TABS = ["repair", "live", "vault", "stego"];
const SIDES = ["before", "after"];
const SCOPE_PAD = { top: 24, right: 24, bottom: 30, left: 66 };
const FAULT_LEAD_IN_SEC = 3;

const TS_PACKET_BYTES = 188;
const VAULT_CLIP_BYTES = 1.5 * 1024 * 1024; // a few seconds of HD video
const VAULT_MIN_WIDTH = 220;
const VAULT_RS_EXPANSION = 255 / 223;
const VAULT_DAMAGE_FRACTION = 0.02; // Reed-Solomon corrects up to 16 of every 255 bytes
const FRAME_MAX_WIDTH = 1280;
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

const REAL_SAMPLE = "real.ts";
const SAMPLE_LABELS = {
  [REAL_SAMPLE]: "Real Recording",
  "jump_0p6s.ts": "0.6 s Splice Sample",
  "jump_64s.ts": "64 s Freeze Sample",
  "clean.ts": "Clean Reference Sample",
};

function applyTheme(theme, persist = true) {
  const next = theme === "light" ? "light" : "dark";
  state.theme = next;
  document.documentElement.dataset.theme = next;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute("content", next);
  const btn = $("btn-theme-toggle");
  const icon = $("theme-icon");
  const label = $("theme-label");
  if (btn && icon && label) {
    const isLight = next === "light";
    btn.setAttribute("aria-pressed", String(isLight));
    icon.textContent = isLight ? "☾" : "☀";
    label.textContent = isLight ? "Dark Mode" : "Light Mode";
  }
  if (persist) {
    try {
      localStorage.setItem("streamstitch-theme", next);
    } catch {
      // ignore storage errors in restricted contexts
    }
  }
  drawScope();
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

const escapeHtml = (text) =>
  String(text).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtTimecode(sec) {
  if (!Number.isFinite(sec) || sec < 0) return "00:00.00";
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  const cs = Math.floor((sec - Math.floor(sec)) * 100);
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${String(cs).padStart(2, "0")}`;
}

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("visible");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.remove("visible"), 2600);
}

function selectTab(name) {
  for (const t of TABS) {
    const selected = t === name;
    $(`tab-${t}`).setAttribute("aria-selected", String(selected));
    $(`tab-${t}`).tabIndex = selected ? 0 : -1;
    $(`panel-${t}`).hidden = !selected;
  }
  $("command-bar").hidden = name === "live"; // its buttons act on an opened file
  if (name === "repair") {
    requestAnimationFrame(drawScope);
  }
}

function setBadge(el, audit) {
  el.className = "verdict-badge";
  if (!audit) {
    el.textContent = "";
    return;
  }
  if (audit.verdict === "clean") {
    el.classList.add("clean");
    el.textContent = "CLEAN";
  } else if (audit.verdict === "invalid_stream") {
    el.classList.add("anomalies");
    el.textContent = "INVALID STREAM";
  } else {
    el.classList.add("anomalies");
    const parts = [];
    if (audit.jump_count > 0) parts.push(plural(audit.jump_count, "jump"));
    if (audit.pcr_jump_count > 0) parts.push(plural(audit.pcr_jump_count, "PCR jump"));
    if (audit.continuity_error_count > 0) parts.push(plural(audit.continuity_error_count, "CC gap"));
    if (audit.av_desync_count > 0) parts.push("A/V out of sync");
    el.textContent = parts.length ? parts.join(" · ") : "ANOMALIES";
  }
}

function revokeUrl(url) {
  if (url) URL.revokeObjectURL(url);
}

function setVideo(videoEl, placeholderEl, mp4Bytes, prevUrl) {
  revokeUrl(prevUrl);
  if (!mp4Bytes) {
    videoEl.hidden = true;
    videoEl.removeAttribute("src");
    placeholderEl.hidden = false;
    return null;
  }
  const url = URL.createObjectURL(new Blob([mp4Bytes], { type: "video/mp4" }));
  videoEl.src = url;
  videoEl.hidden = false;
  placeholderEl.hidden = true;
  return url;
}

// ---------------------------------------------------------------------------
// Oscilloscope Zoom / Pan / Focus
// ---------------------------------------------------------------------------

function clampZoom(start, end) {
  const minSpan = 0.03;
  let span = Math.max(minSpan, Math.min(1, end - start));
  let s = Math.max(0, Math.min(1 - span, start));
  return [s, s + span];
}

function resetZoom() {
  state.zoomStart = 0;
  state.zoomEnd = 1;
  updateZoomBadge();
  drawScope();
}

function zoomAt(factor, anchorFrac = 0.5) {
  const span = state.zoomEnd - state.zoomStart;
  const center = state.zoomStart + span * anchorFrac;
  const newSpan = Math.max(0.03, Math.min(1, span * factor));
  const [s, e] = clampZoom(center - newSpan * anchorFrac, center + newSpan * (1 - anchorFrac));
  state.zoomStart = s;
  state.zoomEnd = e;
  updateZoomBadge();
  drawScope();
}

function focusOnPacket(packetIdx, minHalfSpan = 0) {
  const total = Math.max(1, state.totalPackets);
  const frac = Math.max(0, Math.min(1, packetIdx / total));
  const halfSpan = Math.max(minHalfSpan, Math.min(0.14, Math.max(0.04, 60 / total)));
  const [s, e] = clampZoom(frac - halfSpan, frac + halfSpan);
  state.zoomStart = s;
  state.zoomEnd = e;
  updateZoomBadge();
  drawScope();
}

/** Zoom both graphs on a fault and park both videos just before it. */
function inspectFault(packetIdx) {
  const clock = state.clocks.before;
  let leadIn = 0;
  if (clock) {
    const beforeFault = clockEntry(clock, "idx", packetIdx - 1);
    const start = clockEntry(clock, "sec", beforeFault.sec - FAULT_LEAD_IN_SEC);
    leadIn = Math.max(0, packetIdx - start.idx) / Math.max(1, state.totalPackets);
  }
  focusOnPacket(packetIdx, leadIn * 1.15); // wide enough to show the videos' starting point
  seekToPacket(packetIdx, FAULT_LEAD_IN_SEC);
  $("compare-deck").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function updateZoomBadge() {
  const span = state.zoomEnd - state.zoomStart;
  const zoomLevel = (1 / Math.max(0.001, span)).toFixed(1);
  $("btn-zoom-reset").textContent = span >= 0.995 ? "1×" : `${zoomLevel}×`;
  const p0 = Math.round(state.zoomStart * state.totalPackets);
  const p1 = Math.round(state.zoomEnd * state.totalPackets);
  $("scope-window-badge").textContent =
    span >= 0.995
      ? `90 kHz · ${state.totalPackets.toLocaleString()} pkts`
      : `90 kHz · pkt ${p0.toLocaleString()}–${p1.toLocaleString()} (${zoomLevel}×)`;
}

// ---------------------------------------------------------------------------
// Audit, Fault Chips & Autopsy Proof Rendering
// ---------------------------------------------------------------------------

function renderFaultCount(audit) {
  const count = audit?.findings.length ?? 0;
  $("tab-fault-count").textContent = String(count);
  $("tab-fault-count").hidden = count === 0;
}

/** One button per fault in the original; they stay after repair so both sides can be compared. */
function renderFaultChips(audit) {
  const bar = $("fault-chips-bar");
  if (!audit || !audit.findings.length) {
    bar.hidden = true;
    bar.innerHTML = "";
    return;
  }
  bar.hidden = false;
  const shown = audit.findings.slice(0, 10);
  bar.innerHTML = shown
    .map((f, i) => {
      const pidHex = `0x${f.pid.toString(16).padStart(4, "0")}`;
      if (f.kind === "continuity_gap") {
        return `<button type="button" class="fault-chip gap" data-pkt="${f.packet_index}">CC Gap · pkt ${f.packet_index} · ${pidHex} (~${f.estimated_dropped} drop)</button>`;
      }
      if (f.kind === "invalid_sync") {
        return `<button type="button" class="fault-chip" data-pkt="${f.packet_index}">Invalid TS Sync · pkt ${f.packet_index}</button>`;
      }
      const sec = f.missing_sec != null ? `${Number(f.missing_sec) >= 0 ? "+" : ""}${Number(f.missing_sec).toFixed(2)} s` : `${f.delta_ticks} t`;
      return `<button type="button" class="fault-chip" data-pkt="${f.packet_index}">#${i + 1} ${f.kind} · pkt ${f.packet_index} · ${sec}</button>`;
    })
    .join("");

  bar.querySelectorAll(".fault-chip").forEach((btn) => {
    btn.addEventListener("click", () => inspectFault(Number(btn.dataset.pkt)));
  });
}

function renderAutopsyProof(proof) {
  const card = $("autopsy-card");
  if (!proof) {
    card.hidden = true;
    return;
  }
  card.hidden = false;
  const ok = Boolean(proof.all_payloads_identical && proof.only_timestamps_modified);
  const badge = $("autopsy-badge");
  badge.textContent = ok ? "SHA-256 VERIFIED" : "NON-TIMESTAMP DIFF DETECTED";
  badge.style.borderColor = ok ? "var(--ok)" : "var(--fault)";
  badge.style.color = ok ? "var(--ok-ink)" : "var(--fault-ink)";

  $("autopsy-headline").textContent = ok
    ? `${proof.video_frames_identical}/${proof.video_frames_total} video & ${proof.audio_frames_identical}/${proof.audio_frames_total} audio frame payloads 100% bit-identical · Only PTS/DTS/PCR bytes rewritten`
    : `Modified bytes outside timestamp fields or frame payload mismatch (${proof.video_frames_identical}/${proof.video_frames_total} video matched)`;

  const pct = proof.bytes_total > 0 ? ((proof.bytes_changed / proof.bytes_total) * 100).toFixed(3) : "0.000";
  $("autopsy-grid").innerHTML = `
    <div class="autopsy-stat">
      <div class="autopsy-stat-k">Video Frames Verified</div>
      <div class="autopsy-stat-v ${ok ? "ok" : ""}">${proof.video_frames_identical} / ${proof.video_frames_total} bit-exact</div>
    </div>
    <div class="autopsy-stat">
      <div class="autopsy-stat-k">Audio Frames Verified</div>
      <div class="autopsy-stat-v ${ok ? "ok" : ""}">${proof.audio_frames_identical} / ${proof.audio_frames_total} bit-exact</div>
    </div>
    <div class="autopsy-stat">
      <div class="autopsy-stat-k">Timestamp Bytes Rewritten</div>
      <div class="autopsy-stat-v">${proof.bytes_changed.toLocaleString()} B / ${fmtBytes(proof.bytes_total)} (${pct}%)</div>
    </div>
    <div class="autopsy-stat">
      <div class="autopsy-stat-k">Video Payload Digest (SHA-256)</div>
      <div class="autopsy-stat-v ok">${proof.video_digest_after.slice(0, 24)}…</div>
    </div>
  `;
}

function renderAudit(audit) {
  setBadge($("audit-verdict"), audit);
  renderFaultCount(audit);
  renderFaultChips(state.inputAudit);

  const metrics = [
    ["Packets", audit.packets.toLocaleString(), ""],
    ["PES Jumps", String(audit.jump_count), audit.jump_count > 0 ? "warn" : "ok"],
    ["PCR Jumps", String(audit.pcr_jump_count), audit.pcr_jump_count > 0 ? "warn" : "ok"],
    [
      "Continuity Gaps",
      `${audit.continuity_error_count} (~${audit.estimated_dropped_packets} drop)`,
      audit.continuity_error_count > 0 ? "warn" : "ok",
    ],
    [
      "A/V Skew Drift",
      audit.av_skew_drift_ms === null ? "n/a" : `${audit.av_skew_drift_ms.toFixed(1)} ms`,
      audit.av_skew_drift_ms !== null && audit.av_skew_drift_ms > 80 ? "warn" : "",
    ],
  ];
  $("metrics-row").innerHTML = metrics
    .map(
      ([k, v, cls]) =>
        `<div class="metric-cell"><div class="metric-k">${k}</div><div class="metric-v ${cls}">${v}</div></div>`,
    )
    .join("");

  if (!audit.pids.length) {
    $("pid-table-body").innerHTML = `<tr><td colspan="7" class="empty-cell">No valid MPEG-TS PIDs found</td></tr>`;
  } else {
    $("pid-table-body").innerHTML = audit.pids
      .map((p) => {
        const roleClass = p.role === "video" ? "video" : p.role.startsWith("audio") ? "audio" : "";
        const cadence =
          p.typical_step_ticks != null
            ? `${p.typical_step_ticks} (${(p.typical_step_ticks / 90).toFixed(1)} ms)`
            : "—";
        return `<tr>
          <td class="mono">0x${p.pid.toString(16).padStart(4, "0")}</td>
          <td><span class="role-pill ${roleClass}">${escapeHtml(p.role)}</span></td>
          <td class="num">${p.packets.toLocaleString()}</td>
          <td class="num">${p.pes_samples.toLocaleString()}</td>
          <td class="num">${cadence}</td>
          <td class="num" style="color:${p.jumps > 0 ? "var(--fault-ink)" : "inherit"}">${p.jumps}</td>
          <td class="num" style="color:${p.continuity_errors > 0 ? "var(--warn-ink)" : "inherit"}">${p.continuity_errors}</td>
        </tr>`;
      })
      .join("");
  }

  const list = $("findings-list");
  if (!audit.findings.length) {
    list.innerHTML = `<li class="ok">Clean stream — zero timestamp discontinuities and zero continuity counter gaps.</li>`;
  } else {
    list.innerHTML = audit.findings
      .map((f) => {
        const pidHex = `0x${f.pid.toString(16).padStart(4, "0")}`;
        if (f.kind === "continuity_gap") {
          return `<li class="clickable gap" data-pkt="${f.packet_index}">pkt ${f.packet_index} · PID ${pidHex} · continuity_gap (exp ${f.expected_cc}, got ${f.actual_cc}, ~${f.estimated_dropped} dropped)</li>`;
        }
        if (f.kind === "invalid_sync") {
          return `<li class="clickable" data-pkt="${f.packet_index}">pkt ${f.packet_index} · invalid MPEG-TS sync byte (expected 0x47)</li>`;
        }
        return `<li class="clickable" data-pkt="${f.packet_index}">pkt ${f.packet_index} · PID ${pidHex} · ${f.kind} (delta ${f.delta_ticks} ticks · ${Number(f.missing_sec).toFixed(3)} s)</li>`;
      })
      .join("");

    list.querySelectorAll("li.clickable").forEach((item) => {
      item.addEventListener("click", () => inspectFault(Number(item.dataset.pkt)));
    });
  }
}

function classifyPidRoles(audit) {
  const map = new Map();
  if (!audit) return map;
  for (const p of audit.pids) map.set(p.pid, p.role);
  return map;
}

// ---------------------------------------------------------------------------
// Modern Broadcast Oscilloscope Renderer
// ---------------------------------------------------------------------------

function sideData(side) {
  return side === "before"
    ? { label: "original", timeline: state.inputTimeline, audit: state.inputAudit }
    : { label: "repaired", timeline: state.healedTimeline, audit: state.healedAudit };
}

/**
 * Map playback time to packets for one side. Each entry is a video frame: when it
 * appears, which packet it starts in, and how long it stays on screen.
 */
function buildClock({ timeline, audit }) {
  if (!timeline || !audit) return null;
  const roles = classifyPidRoles(audit);
  const jumps = jumpKeys(audit);
  const videoPid = audit.pids.find((p) => p.role === "video")?.pid;
  const media = timeline.events.filter((ev) => ev.kind === "pes" && /video|audio/.test(roles.get(ev.pid)));
  const frames = media.filter((ev) => ev.pid === videoPid);
  if (!frames.length) return null;
  // The MP4 starts at the earliest track, so later tracks begin with a small delay.
  const firstAudio = media.find((ev) => ev.pid !== videoPid);
  const delay = firstAudio ? Math.max(0, frames[0].tl - firstAudio.tl) : 0;
  let ticks = delay < 90_000 ? delay : 0;
  const clock = [];
  for (const [i, ev] of frames.entries()) {
    if (i > 0) {
      const hold = Math.max(0, ev.step);
      clock[i - 1].holdSec = hold / 90_000;
      clock[i - 1].frozen = hold > 0 && jumps.has(`pes:${ev.pid}:${ev.idx}`);
      ticks += hold;
    }
    clock.push({ sec: ticks / 90_000, idx: ev.idx, holdSec: 0, frozen: false });
  }
  return clock;
}

/** Last entry whose `field` is at or below `value`. */
function clockEntry(clock, field, value) {
  let lo = 0;
  let hi = clock.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (clock[mid][field] <= value) lo = mid;
    else hi = mid - 1;
  }
  return clock[lo];
}

/** Move both videos to the frame at a packet, optionally a few seconds earlier. */
function seekToPacket(packetIdx, leadInSec = 0) {
  for (const side of SIDES) {
    const vid = $(`video-${side}`);
    const clock = state.clocks[side];
    if (!clock || vid.hidden) continue;
    // A fault's own packet comes after the freeze, so step back from the frame before it.
    const entry = clockEntry(clock, "idx", leadInSec ? packetIdx - 1 : packetIdx);
    vid.currentTime = Math.max(0, entry.sec - leadInSec);
  }
}

function updatePlayhead(side) {
  const ph = $(`playhead-${side}`);
  const live = $(`live-${side}`);
  const clock = state.clocks[side];
  const vid = $(`video-${side}`);
  if (!clock || vid.hidden) {
    ph.hidden = true;
    live.textContent = "";
    live.classList.remove("frozen");
    return;
  }
  const entry = clockEntry(clock, "sec", vid.currentTime);
  live.classList.toggle("frozen", entry.frozen);
  if (entry.frozen) {
    const held = Math.min(entry.holdSec, Math.max(0, vid.currentTime - entry.sec));
    live.textContent = `FROZEN · one frame held for ${entry.holdSec.toFixed(1)} s (${held.toFixed(1)} s so far) · pkt ${entry.idx.toLocaleString()}`;
  } else {
    live.textContent = `Normal · frame lasts ${Math.round(entry.holdSec * 1000)} ms · pkt ${entry.idx.toLocaleString()}`;
  }

  const width = $(`scope-${side}`).getBoundingClientRect().width;
  const frac = entry.idx / Math.max(1, state.totalPackets - 1);
  if (!width || frac < state.zoomStart || frac > state.zoomEnd) {
    ph.hidden = true;
    return;
  }
  const rel = (frac - state.zoomStart) / Math.max(1e-6, state.zoomEnd - state.zoomStart);
  const x = SCOPE_PAD.left + rel * (width - SCOPE_PAD.left - SCOPE_PAD.right);
  ph.hidden = false;
  ph.style.transform = `translateX(${x.toFixed(1)}px)`;
}

function updatePlayheads() {
  for (const side of SIDES) updatePlayhead(side);
}

const BASE_THRESHOLD_MS = 500;

/** Keys of the points the auditor judged to be jumps; long steps alone are not faults. */
function jumpKeys(audit) {
  const keys = new Set();
  for (const f of audit?.findings ?? []) {
    if (f.kind === "pcr_jump") keys.add(`pcr:${f.pid}:${f.packet_index}`);
    else if (f.kind === "forward_jump" || f.kind === "backward_jump") {
      keys.add(`pes:${f.pid}:${f.packet_index}`);
    }
  }
  return keys;
}

/** Longest normal step of any track, in ms (some encoders send 0.7 s audio blocks). */
function longestTypicalMs(audit) {
  return Math.max(0, ...(audit?.pids ?? []).map((p) => (p.typical_step_ticks ?? 0) / 90));
}

/** Largest visible step on one side, so both graphs can share one vertical scale. */
function visiblePeakMs({ timeline, audit }) {
  if (!timeline) return 0;
  const roles = classifyPidRoles(audit);
  const maxIdx = Math.max(1, state.totalPackets - 1);
  let peak = 0;
  for (const ev of timeline.events) {
    if (ev.step === null || !channelVisible(ev, roles)) continue;
    if (ev.idx < state.zoomStart * maxIdx || ev.idx > state.zoomEnd * maxIdx) continue;
    peak = Math.max(peak, Math.abs(ev.step) / 90);
  }
  return peak;
}

function channelVisible(ev, roles) {
  if (ev.kind === "pcr") return $("toggle-pcr").checked;
  const role = roles.get(ev.pid);
  if (role === "video") return $("toggle-video").checked;
  if (role === "audio" || role === "audio_ac3") return $("toggle-audio").checked;
  return true;
}

function drawScope() {
  const shown = SIDES.filter((side) => $(`toggle-${side}`).checked);
  const peakMs = Math.max(0, ...shown.map((side) => visiblePeakMs(sideData(side))));
  for (const side of shown) drawSide(side, peakMs);
  updatePlayheads();
}

function drawSide(side, maxObservedMs) {
  const canvas = $(`scope-${side}`);
  const tooltip = $(`tooltip-${side}`);
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  if (!rect.width) return;

  const targetW = Math.max(1, Math.floor(rect.width * dpr));
  const targetH = Math.max(1, Math.floor(rect.height * dpr));
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  const W = rect.width;
  const H = rect.height;
  const pad = SCOPE_PAD;
  const plotW = Math.max(10, W - pad.left - pad.right);
  const plotH = Math.max(10, H - pad.top - pad.bottom);

  // Theme-aware oscilloscope palette
  const isLight = state.theme === "light";
  const pal = isLight
    ? {
        bgTop: "#ffffff",
        bgBot: "#f4f7fb",
        grid: "rgba(148, 163, 184, 0.35)",
        zeroLine: "rgba(100, 116, 139, 0.55)",
        axisInk: "#475569",
        emptyInk: "#64748b",
        video: "#2563eb",
        audio: "#059669",
        pcr: "#d97706",
        other: "#64748b",
        fault: "#dc2626",
        faultLabel: "#b91c1c",
        playhead: "#0f172a",
        crosshair: "rgba(15, 23, 42, 0.35)",
        dotFill: "#ffffff",
        pillBg: "rgba(220, 38, 38, 0.12)",
      }
    : {
        bgTop: "#0b1019",
        bgBot: "#080b12",
        grid: "rgba(30, 41, 59, 0.85)",
        zeroLine: "rgba(148, 163, 184, 0.25)",
        axisInk: "#7e8ea5",
        emptyInk: "#64748b",
        video: "#3b82f6",
        audio: "#10b981",
        pcr: "#f59e0b",
        other: "#94a3b8",
        fault: "#ef4444",
        faultLabel: "#f87171",
        playhead: "rgba(248, 250, 252, 0.88)",
        crosshair: "rgba(226, 232, 240, 0.38)",
        dotFill: "#080a0f",
        pillBg: "rgba(239, 68, 68, 0.18)",
      };

  ctx.clearRect(0, 0, W, H);
  const bgGrad = ctx.createLinearGradient(0, 0, 0, H);
  bgGrad.addColorStop(0, pal.bgTop);
  bgGrad.addColorStop(1, pal.bgBot);
  ctx.fillStyle = bgGrad;
  ctx.fillRect(0, 0, W, H);

  const { label, timeline, audit } = sideData(side);
  if (!timeline) {
    ctx.fillStyle = pal.emptyInk;
    ctx.font = '500 13px "Inter", sans-serif';
    ctx.textAlign = "center";
    ctx.fillText(
      side === "before" ? "Open a video to see its timing" : "Press Repair & Remux to see the corrected timing",
      W / 2,
      H / 2,
    );
    $(`scale-${side}`).textContent = "";
    tooltip.hidden = true;
    return;
  }
  const roles = classifyPidRoles(audit);
  const jumps = jumpKeys(audit);

  // Visible zoom packet window (repair keeps the packet count, so both sides line up)
  const maxIdx = Math.max(1, state.totalPackets - 1);
  const winMin = state.zoomStart * maxIdx;
  const winMax = Math.max(winMin + 1, state.zoomEnd * maxIdx);

  let peakClampedMs = 0;
  const series = [];

  const byKey = new Map();
  for (const ev of timeline.events) {
    if (ev.step === null || !channelVisible(ev, roles)) continue;
    const role = roles.get(ev.pid) || "other";
    const stepMs = ev.step / 90.0;
    if (ev.idx >= winMin && ev.idx <= winMax && Math.abs(stepMs) > 2600) {
      peakClampedMs = Math.max(peakClampedMs, Math.abs(stepMs));
    }
    const key = `${ev.kind}:${ev.pid}`;
    if (!byKey.has(key)) {
      const color =
        ev.kind === "pcr"
          ? pal.pcr
          : role === "video"
            ? pal.video
            : role === "audio" || role === "audio_ac3"
              ? pal.audio
              : pal.other;
      byKey.set(key, { label, kind: ev.kind, pid: ev.pid, role, color, points: [] });
    }
    byKey.get(key).points.push({
      idx: ev.idx,
      stepTicks: ev.step,
      stepMs,
      tl: ev.tl,
      isJump: jumps.has(`${key}:${ev.idx}`),
    });
  }
  series.push(...byKey.values());

  // Adaptive vertical range: zoom in cleanly on healthy/repaired streams (<= 120 ms),
  // expand cleanly up to 2600 ms (with explicit callout badges for >2.6 s spikes).
  const isCleanZoomedY = maxObservedMs <= 120;
  const yMax = isCleanZoomedY
    ? Math.max(80, Math.ceil((maxObservedMs * 1.45) / 20) * 20)
    : Math.max(600, Math.min(maxObservedMs * 1.18, 2600));

  // Raise the line when a track's normal block is itself longer than 500 ms.
  const typicalMs = longestTypicalMs(audit);
  const longBlocks = typicalMs > BASE_THRESHOLD_MS;
  const thresholdMs = longBlocks
    ? Math.round(BASE_THRESHOLD_MS + typicalMs)
    : BASE_THRESHOLD_MS;
  const thresholdText = longBlocks
    ? `Threshold: +${thresholdMs} ms (normal blocks are ${Math.round(typicalMs)} ms)`
    : `Threshold: +${BASE_THRESHOLD_MS} ms`;

  $(`scale-${side}`).textContent = isCleanZoomedY
    ? `Auto-scaled Y (0–${Math.round(yMax)} ms) · all deltas healthy (< 500 ms threshold)`
    : peakClampedMs > 0
      ? `${thresholdText} · peak spike ${(peakClampedMs / 1000).toFixed(2)} s (clamped at 2.6 s)`
      : longBlocks
        ? thresholdText
        : `${thresholdText} (45,000 ticks @ 90 kHz)`;

  const zeroY = pad.top + plotH * 0.84;
  const yToPx = (ms) => {
    const clamped = Math.max(-yMax, Math.min(yMax, ms));
    if (clamped >= 0) {
      return zeroY - (clamped / yMax) * (plotH * 0.78);
    }
    return zeroY + (Math.abs(clamped) / yMax) * (plotH * 0.14);
  };
  const xToPx = (idx) => pad.left + ((idx - winMin) / (winMax - winMin)) * plotW;

  // Clip plot region for clean pan/zoom rendering
  ctx.save();
  ctx.beginPath();
  ctx.rect(pad.left, pad.top, plotW, plotH);
  ctx.clip();

  // Danger zone subtle crimson tint above the jump threshold
  if (thresholdMs <= yMax) {
    const thrY = yToPx(thresholdMs);
    const dangerGrad = ctx.createLinearGradient(0, pad.top, 0, thrY);
    dangerGrad.addColorStop(0, isLight ? "rgba(220, 38, 38, 0.10)" : "rgba(239, 68, 68, 0.12)");
    dangerGrad.addColorStop(1, isLight ? "rgba(220, 38, 38, 0.01)" : "rgba(239, 68, 68, 0.02)");
    ctx.fillStyle = dangerGrad;
    ctx.fillRect(pad.left, pad.top, plotW, Math.max(0, thrY - pad.top));
  }

  // Horizontal graticule lines
  const yTicks = isCleanZoomedY
    ? [0, 20, 40, Math.round(yMax * 0.65), Math.round(yMax)]
    : [0, 40, 250, 500, thresholdMs, Math.round(yMax)];
  const seenY = new Set();
  for (const ms of yTicks) {
    if (ms > yMax || seenY.has(ms)) continue;
    seenY.add(ms);
    const y = yToPx(ms);
    ctx.strokeStyle = ms === 0 ? pal.zeroLine : pal.grid;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(pad.left + plotW, y);
    ctx.stroke();
  }

  // Vertical graticule lines (adapt tick density to viewport width so 390px never crowds)
  const xSteps = plotW < 360 ? 3 : plotW < 640 ? 4 : 6;
  ctx.strokeStyle = pal.grid;
  ctx.lineWidth = 1;
  for (let i = 1; i < xSteps; i++) {
    const x = pad.left + (plotW * i) / xSteps;
    ctx.beginPath();
    ctx.moveTo(x, pad.top);
    ctx.lineTo(x, pad.top + plotH);
    ctx.stroke();
  }

  // Jump threshold dashed line — place label on left so it avoids mid/right spike badges
  if (thresholdMs <= yMax) {
    const thrY = yToPx(thresholdMs);
    ctx.save();
    ctx.strokeStyle = isLight ? "rgba(220, 38, 38, 0.68)" : "rgba(239, 68, 68, 0.72)";
    ctx.lineWidth = 1.25;
    ctx.setLineDash([6, 4]);
    ctx.beginPath();
    ctx.moveTo(pad.left, thrY);
    ctx.lineTo(pad.left + plotW, thrY);
    ctx.stroke();
    ctx.fillStyle = pal.faultLabel;
    ctx.font = '600 10px "JetBrains Mono", monospace';
    ctx.textAlign = "left";
    ctx.fillText(plotW < 380 ? `+${thresholdMs} ms` : `JUMP THRESHOLD +${thresholdMs} ms`, pad.left + 8, thrY - 5);
    ctx.restore();
  }

  // Fault vertical guides
  if (audit) {
    for (const f of audit.findings) {
      if (f.packet_index < winMin || f.packet_index > winMax) continue;
      const x = xToPx(f.packet_index);
      ctx.save();
      ctx.strokeStyle =
        f.kind === "continuity_gap" ? "rgba(245, 158, 11, 0.55)" : "rgba(239, 68, 68, 0.65)";
      ctx.lineWidth = f.kind === "continuity_gap" ? 1 : 1.5;
      ctx.beginPath();
      ctx.moveTo(x, pad.top);
      ctx.lineTo(x, pad.top + plotH);
      ctx.stroke();
      ctx.restore();
    }
  }

  // Draw signal traces with soft gradient area fill & crisp glow
  const flatPoints = [];
  const spikeBadges = [];
  for (const s of series) {
    if (!s.points.length) continue;

    // Area gradient fill for primary traces
    if (s.points.length > 1) {
      ctx.save();
      const fillGrad = ctx.createLinearGradient(0, pad.top, 0, zeroY);
      const rgb =
        s.color === pal.video
          ? "59, 130, 246"
          : s.color === pal.audio
            ? "16, 185, 129"
            : s.color === pal.pcr
              ? "245, 158, 11"
              : "148, 163, 184";
      fillGrad.addColorStop(0, `rgba(${rgb}, ${isLight ? 0.14 : 0.16})`);
      fillGrad.addColorStop(1, `rgba(${rgb}, 0.0)`);
      ctx.fillStyle = fillGrad;
      ctx.beginPath();
      let started = false;
      let firstX = pad.left;
      let lastX = pad.left;
      for (const pt of s.points) {
        const x = xToPx(pt.idx);
        const y = yToPx(pt.stepMs);
        if (!started) {
          ctx.moveTo(x, zeroY);
          ctx.lineTo(x, y);
          firstX = x;
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
        lastX = x;
      }
      ctx.lineTo(lastX, zeroY);
      ctx.lineTo(firstX, zeroY);
      ctx.closePath();
      ctx.fill();
      ctx.restore();
    }

    // Main trace stroke
    ctx.save();
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 1.9;
    ctx.lineJoin = "round";
    if (!isLight) {
      ctx.shadowColor = s.color;
      ctx.shadowBlur = 5;
    }
    ctx.beginPath();
    s.points.forEach((pt, i) => {
      const x = xToPx(pt.idx);
      const y = yToPx(pt.stepMs);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
      if (pt.idx >= winMin && pt.idx <= winMax) {
        flatPoints.push({
          x,
          y,
          ...pt,
          kind: s.kind,
          pid: s.pid,
          role: s.role,
          label: s.label,
          color: s.color,
        });
      }
    });
    ctx.stroke();

    // Callout rings on the points the auditor flagged
    ctx.shadowBlur = 0;
    for (const pt of s.points) {
      if (pt.isJump && pt.idx >= winMin && pt.idx <= winMax) {
        const x = xToPx(pt.idx);
        const y = yToPx(pt.stepMs);
        ctx.fillStyle = "rgba(239, 68, 68, 0.25)";
        ctx.beginPath();
        ctx.arc(x, y, 8, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = pal.fault;
        ctx.beginPath();
        ctx.arc(x, y, 3.8, 0, Math.PI * 2);
        ctx.fill();
        if (spikeBadges.length < 4 && !spikeBadges.some((b) => Math.abs(b.x - x) < 76)) {
          spikeBadges.push({ x, y, stepMs: pt.stepMs });
        }
      }
    }
    ctx.restore();
  }

  // Draw concise spike magnitude badges offset cleanly from spike dots
  for (const sb of spikeBadges) {
    const label =
      Math.abs(sb.stepMs) >= 1000
        ? `${sb.stepMs >= 0 ? "+" : ""}${(sb.stepMs / 1000).toFixed(2)} s`
        : `${sb.stepMs >= 0 ? "+" : ""}${Math.round(sb.stepMs)} ms`;
    ctx.save();
    ctx.font = '700 10px "JetBrains Mono", monospace';
    const tw = ctx.measureText(label).width + 10;
    const placeRight = sb.x + 12 + tw <= pad.left + plotW - 4;
    const bx = placeRight
      ? sb.x + 12
      : Math.max(pad.left + 4, sb.x - tw - 12);
    const by = Math.max(pad.top + 4, Math.min(pad.top + plotH - 22, sb.y - 8));
    ctx.fillStyle = isLight ? "rgba(255, 255, 255, 0.94)" : "rgba(15, 19, 26, 0.92)";
    ctx.strokeStyle = pal.fault;
    ctx.lineWidth = 1;
    ctx.beginPath();
    if (typeof ctx.roundRect === "function") {
      ctx.roundRect(bx, by, tw, 16, 4);
    } else {
      ctx.rect(bx, by, tw, 16);
    }
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = pal.faultLabel;
    ctx.textAlign = "center";
    ctx.fillText(label, bx + tw / 2, by + 11.5);
    ctx.restore();
  }

  // Hover crosshair & active dot inside clipped region
  let best = null;
  if (state.hoverFrac !== null && flatPoints.length) {
    const hoverX = pad.left + state.hoverFrac * plotW;
    let bestDist = Infinity;
    for (const pt of flatPoints) {
      const d = Math.abs(pt.x - hoverX);
      if (d < bestDist) {
        bestDist = d;
        best = pt;
      }
    }
    if (best && bestDist < 42) {
      ctx.save();
      ctx.strokeStyle = pal.crosshair;
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(best.x, pad.top);
      ctx.lineTo(best.x, pad.top + plotH);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = pal.dotFill;
      ctx.strokeStyle = best.color;
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.arc(best.x, best.y, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.restore();
    } else {
      best = null;
    }
  }

  ctx.restore(); // end clip

  // Y-axis labels (suppress overlapping labels when ticks sit within 14 px)
  ctx.font = '11px "JetBrains Mono", monospace';
  ctx.fillStyle = pal.axisInk;
  ctx.textAlign = "right";
  const drawnLabelYs = [];
  const drawnYLabels = new Set();
  for (const ms of yTicks) {
    if (ms > yMax || drawnYLabels.has(ms)) continue;
    const py = yToPx(ms);
    if (drawnLabelYs.some((prevY) => Math.abs(prevY - py) < 14)) continue;
    drawnYLabels.add(ms);
    drawnLabelYs.push(py);
    ctx.fillText(`${ms} ms`, pad.left - 10, py + 3.5);
  }

  // X-axis packet labels
  ctx.textAlign = "center";
  for (let i = 0; i <= xSteps; i++) {
    const idx = Math.round(winMin + ((winMax - winMin) * i) / xSteps);
    if (i === xSteps) ctx.textAlign = "right"; // keep the last label inside the canvas
    ctx.fillText(`pkt ${idx.toLocaleString()}`, pad.left + (plotW * i) / xSteps, H - 9);
  }

  // Floating glassmorphic tooltip
  if (best) {
    const isJump = best.isJump;
    const pidHex = `0x${best.pid.toString(16).padStart(4, "0")}`;
    tooltip.innerHTML = `
      <div class="tt-head">
        <span style="color:${best.color}">${best.label.toUpperCase()} · ${best.kind.toUpperCase()}</span>
        <span>pkt ${best.idx.toLocaleString()}</span>
      </div>
      <div class="tt-row"><span>PID / Role</span><strong>${pidHex} (${best.role})</strong></div>
      <div class="tt-row"><span>Step Delta</span><strong class="${isJump ? "tt-alert" : ""}">${best.stepMs >= 0 ? "+" : ""}${best.stepMs.toFixed(2)} ms (${best.stepTicks} t)</strong></div>
      <div class="tt-row"><span>90 kHz PTS/DTS</span><strong>${best.tl.toLocaleString()}</strong></div>
    `;
    tooltip.hidden = false;
    const ttW = 235;
    const left = best.x + 16 + ttW > W ? Math.max(10, best.x - ttW - 14) : best.x + 16;
    const top = Math.max(12, Math.min(H - 115, best.y - 44));
    tooltip.style.left = `${left}px`;
    tooltip.style.top = `${top}px`;
  } else {
    tooltip.hidden = true;
  }
}

// ---------------------------------------------------------------------------
// Controls & Button State
// ---------------------------------------------------------------------------

function firstJumpPacket() {
  const jump = state.inputAudit?.findings.find((f) => f.kind === "forward_jump");
  return jump ? jump.packet_index : null;
}

function playBoth() {
  for (const side of SIDES) {
    if ($(`toggle-${side}`).checked) $(`video-${side}`).play().catch(() => {});
  }
}

function updateButtons() {
  const hasInput = Boolean(state.wasm && state.inputBytes);
  const hasHealed = Boolean(state.healedBytes);
  const hasVault = Boolean(state.vaultRgb);
  const bothVideos = Boolean(state.inputMp4Url && state.healedMp4Url);

  $("btn-heal").disabled = !hasInput;
  $("btn-chaos-0p6s").disabled = !hasInput;
  $("btn-chaos-64s").disabled = !hasInput;
  $("btn-chaos-drop").disabled = !hasInput;
  $("btn-reset-input").disabled = !hasInput;
  $("btn-export-json").disabled = !hasInput;
  $("btn-vault-pack").disabled = !hasInput;
  $("btn-play-fault").disabled = !(state.inputMp4Url && firstJumpPacket() !== null);
  $("btn-download-ts").disabled = !hasHealed;
  $("btn-download-mp4").disabled = !state.healedMp4Bytes;
  $("btn-sync-play").disabled = !bothVideos;
  $("btn-sync-pause").disabled = !bothVideos;
  $("btn-sync-restart").disabled = !bothVideos;

  $("btn-vault-burst").disabled = !hasVault;
  $("btn-vault-obliterate-hdr").disabled = !hasVault;
  $("btn-vault-recover").disabled = !hasVault;
  $("btn-vault-download").disabled = !hasVault;

  $("btn-stego-hide").disabled = !(state.wasm && state.stegoCoverPng);
  $("btn-stego-extract").disabled = !(state.wasm && state.stegoOutPng);
  $("btn-stego-download").disabled = !(state.wasm && state.stegoOutPng);
}

/** Show or hide one side of the comparison; at least one always stays on. */
function toggleSide(side) {
  const other = side === "before" ? "after" : "before";
  if (!$(`toggle-${side}`).checked && !$(`toggle-${other}`).checked) {
    $(`toggle-${other}`).checked = true;
  }
  for (const s of SIDES) {
    const on = $(`toggle-${s}`).checked;
    $(`side-${s}`).hidden = !on;
    if (!on) $(`video-${s}`).pause();
  }
  $("compare-deck").classList.toggle("single", SIDES.some((s) => !$(`toggle-${s}`).checked));
  drawScope();
}

function triggerDownload(bytes, filename, mime) {
  const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------------------------------------------------------------------------
// Core Stream Load & Repair Flows
// ---------------------------------------------------------------------------

function loadBytesIntoStudio(bytes, name, { keepOriginal = false } = {}) {
  if (!state.wasm) return;
  const t0 = performance.now();
  if (!keepOriginal) {
    state.originalBytes = bytes;
    state.sourceName = name;
  }
  state.inputBytes = bytes;
  state.totalPackets = Math.max(1, Math.floor(bytes.length / 188));
  state.healedBytes = null;
  state.healedAudit = null;
  state.healedTimeline = null;
  state.healedAutopsy = null;
  state.healedMp4Bytes = null;

  state.healedMp4Url = setVideo(
    $("video-after"),
    $("placeholder-after"),
    null,
    state.healedMp4Url,
  );
  setBadge($("after-badge"), null);
  $("after-meta").textContent = "Not repaired yet";
  $("after-tc").textContent = "00:00.00";
  renderAutopsyProof(null);

  state.inputAudit = state.wasm.tsAudit(bytes);
  state.inputTimeline = state.wasm.tsTimeline(bytes);
  state.clocks = { before: buildClock(sideData("before")), after: null };

  let remuxNote = "No H.264 / AAC tracks";
  try {
    const rawMp4 = state.wasm.tsRemuxMp4(bytes);
    state.inputMp4Url = setVideo(
      $("video-before"),
      $("placeholder-before"),
      rawMp4,
      state.inputMp4Url,
    );
    remuxNote = `MP4 preview · ${fmtBytes(rawMp4.length)}`;
  } catch (err) {
    state.inputMp4Url = setVideo(
      $("video-before"),
      $("placeholder-before"),
      null,
      state.inputMp4Url,
    );
    remuxNote = `Preview unavailable (${err.message})`;
  }

  const elapsed = (performance.now() - t0).toFixed(1);
  $("source-name").textContent = name;
  $("source-detail").textContent =
    `${fmtBytes(bytes.length)} · ${Math.floor(bytes.length / 188).toLocaleString()} packets · audited in ${elapsed} ms`;
  $("before-meta").textContent = remuxNote;
  $("before-tc").textContent = "00:00.00";
  setBadge($("before-badge"), state.inputAudit);
  setBadge($("command-verdict"), state.inputAudit);
  renderAudit(state.inputAudit);

  $("perf-readout").innerHTML = `<span>${
    state.inputAudit.verdict === "clean"
      ? "Verdict: CLEAN · zero timing jumps"
      : state.inputAudit.verdict === "invalid_stream"
        ? "Verdict: INVALID STREAM · non-MPEG-TS payload"
        : `Detected ${plural(state.inputAudit.jump_count, "PES jump")}, ${plural(state.inputAudit.pcr_jump_count, "PCR jump")}, ${plural(state.inputAudit.continuity_error_count, "CC gap")}`
  }</span>`;

  resetVaultLab();
  resetStegoLab();
  resetZoom();
  updateButtons();
}

function runHeal() {
  if (!state.wasm || !state.inputBytes) return;
  const t0 = performance.now();
  const fixedTs = state.wasm.tsFix(state.inputBytes);
  const fixedAudit = state.wasm.tsAudit(fixedTs);
  const fixedTimeline = state.wasm.tsTimeline(fixedTs);
  const autopsy = state.wasm.tsAutopsy(state.inputBytes, fixedTs);
  let fixedMp4 = null;
  let mp4Err = null;
  try {
    fixedMp4 = state.wasm.tsRemuxMp4(fixedTs);
  } catch (err) {
    mp4Err = err.message;
  }
  const elapsed = (performance.now() - t0).toFixed(1);

  state.healedBytes = fixedTs;
  state.healedAudit = fixedAudit;
  state.healedTimeline = fixedTimeline;
  state.clocks.after = buildClock(sideData("after"));
  state.healedAutopsy = autopsy;
  state.healedMp4Bytes = fixedMp4;

  state.healedMp4Url = setVideo(
    $("video-after"),
    $("placeholder-after"),
    fixedMp4,
    state.healedMp4Url,
  );
  setBadge($("after-badge"), fixedAudit);
  setBadge($("command-verdict"), fixedAudit);
  $("after-meta").textContent = fixedMp4
    ? `Zero-FFmpeg MP4 · ${fmtBytes(fixedMp4.length)}`
    : `Remux skipped (${mp4Err})`;

  $("perf-readout").innerHTML = `<span>Repaired in ${elapsed} ms · PES jumps ${state.inputAudit.jump_count} → ${fixedAudit.jump_count} · PCR jumps ${state.inputAudit.pcr_jump_count} → ${fixedAudit.pcr_jump_count}</span>`;

  renderAutopsyProof(autopsy);
  renderAudit(fixedAudit);
  drawScope();
  updateButtons();
  showToast(`Repaired & SHA-256 verified in ${elapsed} ms`);
}

// ---------------------------------------------------------------------------
// PixelVault & Frame Steganography Labs
// ---------------------------------------------------------------------------

function remuxOrNull(tsBytes) {
  try {
    return state.wasm.tsRemuxMp4(tsBytes);
  } catch {
    return null; // no H.264 / AAC tracks to preview
  }
}

/** First few seconds of the stream, cut just before a video frame starts. */
function firstPlayableClip(bytes, timeline, audit) {
  if (bytes.length <= VAULT_CLIP_BYTES) return bytes;
  const limit = Math.floor(VAULT_CLIP_BYTES / TS_PACKET_BYTES);
  const roles = classifyPidRoles(audit);
  let cut = 0;
  for (const ev of timeline?.events ?? []) {
    if (ev.kind === "pes" && roles.get(ev.pid) === "video" && ev.idx <= limit) {
      cut = Math.max(cut, ev.idx);
    }
  }
  return bytes.subarray(0, (cut || limit) * TS_PACKET_BYTES);
}

function hideVaultClip() {
  state.vaultClipUrl = setVideo(
    $("vault-video"),
    $("vault-video-placeholder"),
    null,
    state.vaultClipUrl,
  );
}

function resetVaultLab() {
  state.vaultRgb = null;
  state.vaultSourceBytes = null;
  state.vaultPngBytes = null;
  state.vaultScribbledPixels = 0;
  renderVaultCanvas();
  hideVaultClip();
  $("vault-meta").textContent = "Packs the first seconds of the open video into one picture.";
}

/** Paint a contiguous run of carrier bytes red and count the pixels. */
function damageVault(startByte, byteCount) {
  const end = Math.min(state.vaultRgb.length, startByte + byteCount);
  for (let i = startByte; i < end; i++) state.vaultRgb[i] = i % 3 === 0 ? 239 : 24;
  state.vaultScribbledPixels += Math.ceil((end - startByte) / 3);
  hideVaultClip();
  renderVaultCanvas();
}

function vaultDamageBytes() {
  return Math.ceil((state.vaultRgb.length * VAULT_DAMAGE_FRACTION) / 3) * 3;
}

function renderVaultCanvas() {
  const canvas = $("vault-canvas");
  if (!state.vaultRgb) {
    canvas.hidden = true;
    $("vault-placeholder").hidden = false;
    return;
  }
  canvas.hidden = false;
  $("vault-placeholder").hidden = true;
  canvas.width = state.vaultWidth;
  canvas.height = state.vaultHeight;
  const ctx = canvas.getContext("2d");
  const imgData = ctx.createImageData(state.vaultWidth, state.vaultHeight);
  const rgba = imgData.data;
  const rgb = state.vaultRgb;
  for (let i = 0, j = 0; i < rgb.length; i += 3, j += 4) {
    rgba[j] = rgb[i];
    rgba[j + 1] = rgb[i + 1];
    rgba[j + 2] = rgb[i + 2];
    rgba[j + 3] = 255;
  }
  ctx.putImageData(imgData, 0, 0);
}

function scribbleVaultAt(clientX, clientY) {
  if (!state.vaultRgb) return;
  const canvas = $("vault-canvas");
  const rect = canvas.getBoundingClientRect();
  const px = Math.floor(((clientX - rect.left) / rect.width) * state.vaultWidth);
  const py = Math.floor(((clientY - rect.top) / rect.height) * state.vaultHeight);
  if (px < 0 || py < 0 || px >= state.vaultWidth || py >= state.vaultHeight) return;
  // Keep the brush visible on large carriers.
  const brush = Math.max(1, Math.round(state.vaultWidth / VAULT_MIN_WIDTH));
  for (let dy = -brush; dy <= brush; dy++) {
    for (let dx = -brush; dx <= brush; dx++) {
      const x = px + dx;
      const y = py + dy;
      if (x >= 0 && y >= 0 && x < state.vaultWidth && y < state.vaultHeight) {
        const off = (y * state.vaultWidth + x) * 3;
        state.vaultRgb[off] = 239;
        state.vaultRgb[off + 1] = 68;
        state.vaultRgb[off + 2] = 68;
        state.vaultScribbledPixels += 1;
      }
    }
  }
  // Paint only the brush area; redrawing the whole carrier on every move is slow.
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "rgb(239, 68, 68)";
  ctx.fillRect(px - brush, py - brush, brush * 2 + 1, brush * 2 + 1);
  hideVaultClip();
  $("vault-meta").innerHTML = `
    <div style="color:var(--fault-ink)">Drew over ${state.vaultScribbledPixels.toLocaleString()} pixels</div>
    <div>Run “3. Recover the Video” to reconstruct the original transport stream</div>
  `;
}

function updateStegoDisplay() {
  const img = $("stego-out-img");
  const showDiff = $("toggle-stego-diff").checked;
  if (!state.stegoOutUrl) {
    img.hidden = true;
    $("stego-out-placeholder").hidden = false;
    return;
  }
  img.hidden = false;
  $("stego-out-placeholder").hidden = true;
  img.src = showDiff && state.stegoDiffUrl ? state.stegoDiffUrl : state.stegoOutUrl;
  $("stego-out-caption").textContent = showDiff
    ? "Amplified LSB Diff (×255 · lit pixels carry hidden bits)"
    : "Stego Frame (±1 LSB · visually identical)";
}

function activeVideo() {
  return [$("video-after"), $("video-before")].find((v) => !v.hidden) ?? null;
}

function resetStegoLab() {
  revokeUrl(state.stegoCoverUrl);
  revokeUrl(state.stegoOutUrl);
  revokeUrl(state.stegoDiffUrl);
  state.stegoCoverPng = null;
  state.stegoCoverUrl = null;
  state.stegoOutPng = null;
  state.stegoOutUrl = null;
  state.stegoDiffUrl = null;
  $("stego-orig-img").hidden = true;
  $("stego-orig-placeholder").hidden = false;
  $("stego-seek").value = "0";
  $("stego-seek-tc").textContent = fmtTimecode(0);
  $("stego-meta").textContent = "Pick a moment, then capture that frame.";
  updateStegoDisplay();
}

function seekVideo(vid, seconds) {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      vid.removeEventListener("seeked", done);
      resolve();
    };
    const timer = setTimeout(done, 5000);
    vid.addEventListener("seeked", done);
    vid.currentTime = seconds;
  });
}

async function seekStegoFrame() {
  const vid = activeVideo();
  if (!vid || !Number.isFinite(vid.duration)) return;
  vid.pause();
  const seconds = Number($("stego-seek").value) * vid.duration;
  $("stego-seek-tc").textContent = fmtTimecode(seconds);
  await seekVideo(vid, seconds);
  captureCoverFrame();
}

function captureCoverFrame() {
  if (!state.wasm) return;
  const vid = activeVideo();
  if (!vid || vid.readyState < 2 || vid.videoWidth === 0) {
    showToast("Open a video first, then capture a frame from it");
    return;
  }
  const scale = Math.min(1, FRAME_MAX_WIDTH / vid.videoWidth);
  const w = Math.round(vid.videoWidth * scale);
  const h = Math.round(vid.videoHeight * scale);
  const off = document.createElement("canvas");
  off.width = w;
  off.height = h;
  const ctx = off.getContext("2d");
  ctx.drawImage(vid, 0, 0, w, h);
  const frameTc = fmtTimecode(vid.currentTime);

  const rgba = ctx.getImageData(0, 0, w, h).data;
  const rgb = new Uint8Array(w * h * 3);
  for (let i = 0, j = 0; j < rgba.length; i += 3, j += 4) {
    rgb[i] = rgba[j];
    rgb[i + 1] = rgba[j + 1];
    rgb[i + 2] = rgba[j + 2];
  }
  const png = state.wasm.pngEncodeRgb(rgb, w, h);
  revokeUrl(state.stegoCoverUrl);
  state.stegoCoverPng = png;
  state.stegoCoverUrl = URL.createObjectURL(new Blob([png], { type: "image/png" }));
  $("stego-orig-img").src = state.stegoCoverUrl;
  $("stego-orig-img").hidden = false;
  $("stego-orig-placeholder").hidden = true;

  state.stegoOutPng = null;
  revokeUrl(state.stegoOutUrl);
  revokeUrl(state.stegoDiffUrl);
  state.stegoOutUrl = null;
  state.stegoDiffUrl = null;
  updateStegoDisplay();
  $("stego-meta").innerHTML = `
    <div>Frame at ${frameTc} captured: ${w}×${h} 8-bit RGB PNG (${fmtBytes(png.length)}) · LSB capacity: ${fmtBytes(Math.floor((w * h * 3) / 8))}</div>
  `;
  updateButtons();
}

// ---------------------------------------------------------------------------
// File Loading & Event Wiring
// ---------------------------------------------------------------------------

async function loadFixture(name) {
  try {
    const resp = await fetch(`/fixtures/${name}`);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} — run \`make fixtures\` first`);
    }
    const buf = new Uint8Array(await resp.arrayBuffer());
    const label = SAMPLE_LABELS[name] || name;
    loadBytesIntoStudio(buf, label);
    showToast(`Loaded ${label}`);
  } catch (err) {
    showToast(err.message);
  }
}

/** Byte ranges of every complete PNG inside a file (a PNG, or an MP4 of PNG frames). */
function findPngImages(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const images = [];
  let at = bytes.indexOf(PNG_SIGNATURE[0]);
  while (at !== -1) {
    let next = at + 1;
    if (PNG_SIGNATURE.every((b, i) => bytes[at + i] === b)) {
      let pos = at + PNG_SIGNATURE.length;
      while (pos + 12 <= bytes.length) {
        const isEnd = view.getUint32(pos + 4) === 0x49454e44; // "IEND"
        pos += 12 + view.getUint32(pos);
        if (isEnd && pos <= bytes.length) {
          images.push(bytes.subarray(at, pos));
          next = pos;
          break;
        }
      }
    }
    at = bytes.indexOf(PNG_SIGNATURE[0], next);
  }
  return images;
}

/** Return MPEG-TS bytes: unpack pixel videos frame by frame, pass anything else through. */
async function readStreamFile(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!/\.(mp4|png)$/i.test(file.name)) return [bytes];
  const images = findPngImages(bytes);
  if (!images.length) {
    throw new Error("this file has no pixel-packed video; open a .ts recording instead");
  }
  const segments = [];
  for (const [i, png] of images.entries()) {
    $("perf-readout").textContent = `Unpacking pixel frame ${i + 1} of ${images.length}…`;
    await new Promise((resolve) => setTimeout(resolve)); // let the page repaint
    segments.push(state.wasm.pngUnpack(png));
  }
  return segments;
}

async function handleFiles(fileList) {
  const files = [...fileList];
  const playlist = files.find((f) => /\.m3u8?$/i.test(f.name));
  if (playlist) {
    try {
      const link = linkFromPlaylist(await playlist.text());
      selectTab("live");
      await startLive(link);
    } catch (err) {
      showToast(`Could not open playlist: ${err.message}`);
    }
    return;
  }
  if (!files.length || !state.wasm) return;
  const buffers = [];
  try {
    for (const f of files) buffers.push(...(await readStreamFile(f)));
  } catch (err) {
    $("perf-readout").textContent = "Could not open that file";
    showToast(`Could not open file: ${err.message}`);
    return;
  }
  const total = buffers.reduce((s, b) => s + b.length, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const b of buffers) {
    merged.set(b, off);
    off += b.length;
  }
  const label =
    files.length === 1 ? files[0].name : `${files.length} stitched segments (${files[0].name} + …)`;
  try {
    loadBytesIntoStudio(merged, label);
    showToast(`Loaded ${label}`);
  } catch (err) {
    showToast(`Could not read ${label}: ${err.message}`);
  }
}

function startPlayheadLoop() {
  if (state.rafId !== null) return;
  const tick = () => {
    updatePlayheads();
    const playing = SIDES.some((side) => !$(`video-${side}`).paused);
    state.rafId = playing ? requestAnimationFrame(tick) : null;
  };
  state.rafId = requestAnimationFrame(tick);
}

function wirePlayheadSync(videoEl, tcEl) {
  const update = () => {
    const dur = videoEl.duration;
    const cur = videoEl.currentTime;
    tcEl.textContent =
      Number.isFinite(dur) && dur > 0
        ? `${fmtTimecode(cur)} / ${fmtTimecode(dur)}`
        : fmtTimecode(cur);
    updatePlayheads();
  };
  videoEl.addEventListener("timeupdate", update);
  videoEl.addEventListener("loadedmetadata", update);
  videoEl.addEventListener("seeked", update);
  videoEl.addEventListener("play", startPlayheadLoop);
}

/** Zoom, pan, inspect and click-to-seek on one side's graph. */
function wireScope(side) {
  const canvas = $(`scope-${side}`);
  const wrap = canvas.parentElement;

  const plotFraction = (e) => {
    const rect = canvas.getBoundingClientRect();
    return (e.clientX - rect.left - SCOPE_PAD.left) / Math.max(1, rect.width - SCOPE_PAD.left - SCOPE_PAD.right);
  };

  canvas.addEventListener(
    "wheel",
    (e) => {
      if (!state.inputTimeline) return;
      e.preventDefault();
      const anchor = Math.max(0, Math.min(1, plotFraction(e)));
      zoomAt(e.deltaY < 0 ? 0.78 : 1.28, anchor);
    },
    { passive: false },
  );

  canvas.addEventListener("dblclick", resetZoom);

  canvas.addEventListener("pointerdown", (e) => {
    state.panMoved = false;
    state.panOriginX = e.clientX;
    if (state.zoomEnd - state.zoomStart >= 0.999) return;
    state.isPanning = true;
    state.panStartSnapshot = state.zoomStart;
    state.panEndSnapshot = state.zoomEnd;
    wrap.classList.add("panning");
    canvas.setPointerCapture(e.pointerId);
  });

  canvas.addEventListener("pointermove", (e) => {
    const rect = canvas.getBoundingClientRect();
    if (state.isPanning) {
      const dx = e.clientX - state.panOriginX;
      if (Math.abs(dx) > 4) state.panMoved = true;
      const plotW = Math.max(10, rect.width - 90);
      const span = state.panEndSnapshot - state.panStartSnapshot;
      const shift = -(dx / plotW) * span;
      const [s, en] = clampZoom(state.panStartSnapshot + shift, state.panEndSnapshot + shift);
      state.zoomStart = s;
      state.zoomEnd = en;
      updateZoomBadge();
      drawScope();
      return;
    }
    state.hoverFrac = plotFraction(e);
    drawScope();
  });

  const endPan = () => {
    state.isPanning = false;
    wrap.classList.remove("panning");
  };
  canvas.addEventListener("pointerup", (e) => {
    const wasMoved = state.panMoved;
    endPan();
    if (wasMoved || !state.inputTimeline) return;
    // Click on a graph moves both videos to that packet
    const plotFrac = plotFraction(e);
    if (plotFrac < 0 || plotFrac > 1) return;
    const streamFrac = state.zoomStart + plotFrac * (state.zoomEnd - state.zoomStart);
    seekToPacket(Math.round(streamFrac * (state.totalPackets - 1)));
  });
  canvas.addEventListener("pointercancel", endPan);

  canvas.addEventListener("mouseleave", () => {
    state.hoverFrac = null;
    drawScope();
  });
}

function wireEvents() {
  $("btn-theme-toggle").addEventListener("click", () => {
    applyTheme(state.theme === "dark" ? "light" : "dark");
  });

  $("btn-sample-real").addEventListener("click", () => loadFixture(REAL_SAMPLE));
  $("btn-sample-jump").addEventListener("click", () => loadFixture("jump_0p6s.ts"));
  $("btn-sample-clean").addEventListener("click", () => loadFixture("clean.ts"));
  $("btn-sample-64s").addEventListener("click", () => loadFixture("jump_64s.ts"));

  $("file-input").addEventListener("change", (e) => {
    handleFiles(e.target.files);
    e.target.value = "";
  });
  $("btn-open").addEventListener("click", () => $("file-input").click());

  const overlay = $("drop-overlay");
  const hasFiles = (e) => e.dataTransfer?.types.includes("Files");
  window.addEventListener("dragover", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    overlay.hidden = false;
  });
  window.addEventListener("dragleave", (e) => {
    if (!e.relatedTarget) overlay.hidden = true;
  });
  window.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    overlay.hidden = true;
    handleFiles(e.dataTransfer.files);
  });

  for (const [i, name] of TABS.entries()) {
    $(`tab-${name}`).addEventListener("click", () => selectTab(name));
    $(`tab-${name}`).addEventListener("keydown", (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
      if (!step) return;
      const next = TABS[(i + step + TABS.length) % TABS.length];
      selectTab(next);
      $(`tab-${next}`).focus();
    });
  }

  $("btn-heal").addEventListener("click", runHeal);

  $("btn-chaos-0p6s").addEventListener("click", () => {
    const mid = Math.floor(state.inputBytes.length / 188 / 2);
    const mutated = state.wasm.tsChaosJump(state.inputBytes, mid, 54_000);
    loadBytesIntoStudio(mutated, `${state.sourceName} (+0.6 s splice)`, { keepOriginal: true });
    showToast(`Injected +54,000 ticks (+0.6 s) at packet ${mid}`);
  });

  $("btn-chaos-64s").addEventListener("click", () => {
    const mid = Math.floor(state.inputBytes.length / 188 / 2);
    const mutated = state.wasm.tsChaosJump(state.inputBytes, mid, 64 * 90_000);
    loadBytesIntoStudio(mutated, `${state.sourceName} (+64 s freeze)`, { keepOriginal: true });
    showToast(`Injected +64 s jump at packet ${mid}`);
  });

  $("btn-chaos-drop").addEventListener("click", () => {
    const mid = Math.floor(state.inputBytes.length / 188 / 2);
    const mutated = state.wasm.tsChaosDropPackets(state.inputBytes, mid, 2);
    loadBytesIntoStudio(mutated, `${state.sourceName} (dropped 2 pkts)`, { keepOriginal: true });
    showToast(`Dropped 2 TS packets at index ${mid}`);
  });

  $("btn-reset-input").addEventListener("click", () => {
    if (!state.originalBytes) return;
    loadBytesIntoStudio(state.originalBytes, state.sourceName, { keepOriginal: true });
    showToast("Restored original transport stream");
  });

  // Synced video playback & live oscilloscope playhead
  const vBefore = $("video-before");
  const vAfter = $("video-after");
  wirePlayheadSync(vBefore, $("before-tc"));
  wirePlayheadSync(vAfter, $("after-tc"));

  $("btn-sync-play").addEventListener("click", playBoth);
  $("btn-sync-pause").addEventListener("click", () => {
    vBefore.pause();
    vAfter.pause();
  });
  $("btn-sync-restart").addEventListener("click", () => {
    vBefore.currentTime = 0;
    vAfter.currentTime = 0;
    playBoth();
  });
  $("btn-play-fault").addEventListener("click", () => {
    seekToPacket(firstJumpPacket(), FAULT_LEAD_IN_SEC);
    playBoth();
  });

  $("btn-download-ts").addEventListener("click", () => {
    triggerDownload(state.healedBytes, "streamstitch-repaired.ts", "video/mp2t");
  });
  $("btn-download-mp4").addEventListener("click", () => {
    triggerDownload(state.healedMp4Bytes, "streamstitch-repaired.mp4", "video/mp4");
  });
  $("btn-export-json").addEventListener("click", () => {
    const payload = {
      tool: "Streamstitch Studio",
      source: state.sourceName,
      before: state.inputAudit,
      after: state.healedAudit,
      autopsy_proof: state.healedAutopsy,
    };
    triggerDownload(
      new TextEncoder().encode(JSON.stringify(payload, null, 2)),
      "streamstitch-forensic-report.json",
      "application/json",
    );
  });

  $("btn-copy-merkle").addEventListener("click", async () => {
    if (!state.healedAutopsy) return;
    const text = `Streamstitch SHA-256 Autopsy Proof | only_timestamps=${state.healedAutopsy.only_timestamps_modified} | video_frames=${state.healedAutopsy.video_frames_identical}/${state.healedAutopsy.video_frames_total} | audio_frames=${state.healedAutopsy.audio_frames_identical}/${state.healedAutopsy.audio_frames_total} | video_digest=${state.healedAutopsy.video_digest_after}`;
    try {
      await navigator.clipboard.writeText(text);
      showToast("Copied SHA-256 autopsy proof to clipboard");
    } catch {
      showToast(text);
    }
  });

  // PixelVault v3 Lab
  $("btn-vault-pack").addEventListener("click", () => {
    const src = state.healedBytes
      ? firstPlayableClip(state.healedBytes, state.healedTimeline, state.healedAudit)
      : firstPlayableClip(state.inputBytes, state.inputTimeline, state.inputAudit);
    const pixels = (src.length * VAULT_RS_EXPANSION) / 3;
    const width = Math.max(VAULT_MIN_WIDTH, Math.ceil(Math.sqrt((pixels * 16) / 9)));
    const pass = $("vault-pass").value;
    const t0 = performance.now();
    const png = state.wasm.vaultPack(src, pass, width);
    const decoded = state.wasm.pngDecodeRgb(png);
    const elapsed = (performance.now() - t0).toFixed(1);

    state.vaultSourceBytes = src.slice();
    state.vaultPngBytes = png;
    state.vaultRgb = decoded.pixels;
    state.vaultWidth = decoded.width;
    state.vaultHeight = decoded.height;
    state.vaultScribbledPixels = 0;
    hideVaultClip();
    renderVaultCanvas();
    $("vault-meta").innerHTML = `
      <div>Packed ${fmtBytes(src.length)} → ${decoded.width}×${decoded.height} TIKTIKV3 PNG (${fmtBytes(png.length)}) in ${elapsed} ms</div>
      <div>${pass ? "Encrypted (ChaCha20 + HMAC-SHA256 + PBKDF2 + random 96-bit salt)" : "Integrity-protected (SHA-256)"} · Draw on pixels or blast the header to test FEC recovery</div>
    `;
    updateButtons();
    showToast("Packed into PixelVault v3 carrier");
  });

  $("btn-vault-burst").addEventListener("click", () => {
    if (!state.vaultRgb) return;
    damageVault(Math.floor(state.vaultRgb.length / 9) * 3, vaultDamageBytes());
    $("vault-meta").innerHTML = `
      <div style="color:var(--fault-ink)">Wiped a stripe across the picture (${state.vaultScribbledPixels.toLocaleString()} damaged pixels)</div>
      <div>Run “3. Recover the Video” to heal all corrupted symbols</div>
    `;
  });

  $("btn-vault-obliterate-hdr").addEventListener("click", () => {
    if (!state.vaultRgb) return;
    damageVault(0, vaultDamageBytes());
    $("vault-meta").innerHTML = `
      <div style="color:var(--fault-ink)">Wiped the top of the picture, including the main header (HDR_0)</div>
      <div>Run “3. Recover the Video” — TIKTIKV3 will fall back to its replicated mid/tail header</div>
    `;
  });

  $("btn-vault-recover").addEventListener("click", () => {
    if (!state.vaultRgb) return;
    const pass = $("vault-pass").value;
    const t0 = performance.now();
    try {
      const damagedPng = state.wasm.pngEncodeRgb(
        state.vaultRgb,
        state.vaultWidth,
        state.vaultHeight,
      );
      const rep = state.wasm.vaultUnpack(damagedPng, pass);
      const elapsed = (performance.now() - t0).toFixed(1);
      let exact = rep.payload.length === state.vaultSourceBytes.length;
      if (exact) {
        for (let i = 0; i < rep.payload.length; i++) {
          if (rep.payload[i] !== state.vaultSourceBytes[i]) {
            exact = false;
            break;
          }
        }
      }
      state.vaultClipUrl = setVideo(
        $("vault-video"),
        $("vault-video-placeholder"),
        remuxOrNull(rep.payload),
        state.vaultClipUrl,
      );
      $("vault-meta").innerHTML = `
        <div style="color:var(--ok-ink)">RECOVERED in ${elapsed} ms · RS corrected <strong>${rep.bytesCorrected}</strong> corrupted bytes · ${exact ? "100% byte-identical" : "mismatch"}</div>
        <div>SHA-256: ${rep.sha256.slice(0, 28)}… · ${rep.encrypted ? "HMAC-SHA256 authenticated" : "SHA-256 verified"}</div>
      `;
      showToast(`Reed-Solomon repaired ${rep.bytesCorrected} bytes`);
    } catch (err) {
      hideVaultClip();
      $("vault-meta").innerHTML = `<div style="color:var(--fault-ink)">Recovery failed: ${escapeHtml(err.message)}</div>`;
      showToast(err.message);
    }
  });

  $("btn-vault-download").addEventListener("click", () => {
    if (!state.vaultRgb) return;
    const png = state.wasm.pngEncodeRgb(state.vaultRgb, state.vaultWidth, state.vaultHeight);
    triggerDownload(png, "streamstitch-pixelvault-v3.png", "image/png");
  });

  const vCanvas = $("vault-canvas");
  vCanvas.addEventListener("pointerdown", (e) => {
    state.vaultDrawing = true;
    scribbleVaultAt(e.clientX, e.clientY);
  });
  vCanvas.addEventListener("pointermove", (e) => {
    if (state.vaultDrawing) scribbleVaultAt(e.clientX, e.clientY);
  });
  window.addEventListener("pointerup", () => {
    state.vaultDrawing = false;
  });

  // Frame Stego Lab
  $("btn-stego-capture").addEventListener("click", captureCoverFrame);
  $("stego-seek").addEventListener("change", seekStegoFrame);

  $("btn-stego-hide").addEventListener("click", () => {
    if (!state.stegoCoverPng) return;
    const msg = $("stego-message").value;
    const pass = $("stego-pass").value;
    const t0 = performance.now();
    try {
      const stegoPng = state.wasm.stegoEmbed(state.stegoCoverPng, msg, pass);
      const diffPng = state.wasm.stegoDiff(state.stegoCoverPng, stegoPng);
      const elapsed = (performance.now() - t0).toFixed(1);
      revokeUrl(state.stegoOutUrl);
      revokeUrl(state.stegoDiffUrl);
      state.stegoOutPng = stegoPng;
      state.stegoOutUrl = URL.createObjectURL(new Blob([stegoPng], { type: "image/png" }));
      state.stegoDiffUrl = URL.createObjectURL(new Blob([diffPng], { type: "image/png" }));
      updateStegoDisplay();
      $("stego-meta").innerHTML = `
        <div style="color:var(--ok-ink)">Embedded ${msg.length} chars invisibly in RGB LSBs in ${elapsed} ms (${pass ? "ChaCha20 + HMAC-SHA256 + PBKDF2" : "unencrypted SHA-256"})</div>
        <div>Toggle “Amplify Pixel Diff (×255)” to reveal the modified LSB bitplane</div>
      `;
      updateButtons();
      showToast("Message hidden invisibly in frame pixels");
    } catch (err) {
      $("stego-meta").innerHTML = `<div style="color:var(--fault-ink)">Embed failed: ${escapeHtml(err.message)}</div>`;
    }
  });

  $("btn-stego-extract").addEventListener("click", () => {
    if (!state.stegoOutPng) return;
    const pass = $("stego-pass").value;
    try {
      const rep = state.wasm.stegoExtract(state.stegoOutPng, pass);
      $("stego-meta").innerHTML = `
        <div style="color:var(--ok-ink)">${rep.authenticated ? "HMAC-SHA256 AUTHENTICATED" : "SHA-256 INTEGRITY ONLY"}: “${escapeHtml(rep.message)}”</div>
        <div>Payload: ${rep.bytes_hidden} B of ${fmtBytes(rep.capacity_bytes)} RGB LSB capacity</div>
      `;
      showToast("Hidden message extracted & verified");
    } catch (err) {
      $("stego-meta").innerHTML = `<div style="color:var(--fault-ink)">Extraction failed: ${escapeHtml(err.message)}</div>`;
      showToast(err.message);
    }
  });

  $("btn-stego-download").addEventListener("click", () => {
    if (!state.stegoOutPng) return;
    triggerDownload(state.stegoOutPng, "streamstitch-stego-frame.png", "image/png");
  });

  $("toggle-stego-diff").addEventListener("change", updateStegoDisplay);

  // Oscilloscope controls: channels, mode, zoom, pan, hover
  for (const id of ["toggle-video", "toggle-audio", "toggle-pcr"]) {
    $(id).addEventListener("change", drawScope);
  }
  for (const side of SIDES) {
    $(`toggle-${side}`).addEventListener("change", () => toggleSide(side));
    wireScope(side);
  }
  $("btn-zoom-in").addEventListener("click", () => zoomAt(0.55));
  $("btn-zoom-out").addEventListener("click", () => zoomAt(1.8));
  $("btn-zoom-reset").addEventListener("click", resetZoom);

  window.addEventListener("resize", drawScope);
}

async function boot() {
  let savedTheme = "dark";
  try {
    const stored = localStorage.getItem("streamstitch-theme");
    if (stored === "light" || stored === "dark") savedTheme = stored;
  } catch {
    // ignore
  }
  applyTheme(savedTheme, false);
  wireEvents();
  initLive({
    showToast,
    openBytes: (bytes, name) => {
      loadBytesIntoStudio(bytes, name);
      selectTab("repair");
      showToast("Captured as it arrived. Press Repair & Remux, or use the other tabs.");
    },
  });
  const t0 = performance.now();
  try {
    state.wasm = await loadStreamstitchWasm("/wasm/stream_wasm.wasm");
    const elapsed = (performance.now() - t0).toFixed(0);
    $("engine-dot").classList.add("ready");
    $("engine-status").textContent = `WASM Ready · ${fmtBytes(state.wasm.wasmBytes)} · ${elapsed} ms`;
    const probe = await fetch(`/fixtures/${REAL_SAMPLE}`, { method: "HEAD" });
    if (probe.ok) {
      $("btn-sample-real").hidden = false;
      await loadFixture(REAL_SAMPLE);
    }
  } catch (err) {
    $("engine-dot").classList.add("error");
    $("engine-status").textContent = `WASM Error — run \`make wasm\` (${err.message})`;
  }
}

boot();
