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
  stegoCoverPng: null,
  stegoCoverUrl: null,
  stegoOutPng: null,
  stegoOutUrl: null,
  stegoDiffUrl: null,
  scopeMode: "input", // "input" | "healed" | "overlay"
  zoomStart: 0, // normalized [0, 1]
  zoomEnd: 1,
  isPanning: false,
  panOriginX: 0,
  panStartSnapshot: 0,
  panEndSnapshot: 1,
  hoverX: null,
  hoverY: null,
  playheadFrac: null, // [0, 1] live playback cursor synced from video monitors
  drawnPoints: [],
  totalPackets: 1,
  theme: "dark",
  panMoved: false,
  rafId: null,
};

const $ = (id) => document.getElementById(id);
const TABS = ["repair", "vault", "stego"];

const SAMPLE_LABELS = {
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

function focusOnPacket(packetIdx) {
  const total = Math.max(1, state.totalPackets);
  const frac = Math.max(0, Math.min(1, packetIdx / total));
  const halfSpan = Math.min(0.14, Math.max(0.04, 60 / total));
  const [s, e] = clampZoom(frac - halfSpan, frac + halfSpan);
  state.zoomStart = s;
  state.zoomEnd = e;
  updateZoomBadge();
  drawScope();
  $("scope-wrap").scrollIntoView({ behavior: "smooth", block: "nearest" });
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

function renderFaultChips(audit) {
  const bar = $("fault-chips-bar");
  const tabCount = $("tab-fault-count");
  if (!audit || !audit.findings.length) {
    bar.hidden = true;
    bar.innerHTML = "";
    tabCount.hidden = true;
    return;
  }
  tabCount.textContent = String(audit.findings.length);
  tabCount.hidden = false;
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
    btn.addEventListener("click", () => focusOnPacket(Number(btn.dataset.pkt)));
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
  renderFaultChips(audit);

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
      item.addEventListener("click", () => focusOnPacket(Number(item.dataset.pkt)));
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

function updatePlayheadOverlay() {
  const ph = $("scope-playhead");
  const canvas = $("scope-canvas");
  if (!ph || !canvas || state.playheadFrac === null || !state.inputTimeline) {
    if (ph) ph.hidden = true;
    return;
  }
  const rect = canvas.getBoundingClientRect();
  if (!rect.width) {
    ph.hidden = true;
    return;
  }
  const padLeft = 66;
  const padRight = 24;
  const plotW = Math.max(10, rect.width - padLeft - padRight);
  const frac = state.playheadFrac;
  if (frac < state.zoomStart || frac > state.zoomEnd) {
    ph.hidden = true;
    return;
  }
  const rel = (frac - state.zoomStart) / Math.max(1e-6, state.zoomEnd - state.zoomStart);
  const x = padLeft + rel * plotW;
  ph.hidden = false;
  ph.style.transform = `translateX(${x.toFixed(1)}px)`;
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

function drawScope() {
  const canvas = $("scope-canvas");
  const tooltip = $("scope-tooltip");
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
  const pad = { top: 24, right: 24, bottom: 30, left: 66 };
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

  const showVideo = $("toggle-video").checked;
  const showAudio = $("toggle-audio").checked;
  const showPcr = $("toggle-pcr").checked;

  const activeAudit =
    state.scopeMode === "healed" && state.healedAudit ? state.healedAudit : state.inputAudit;
  const roles = classifyPidRoles(activeAudit || state.inputAudit);

  const datasets = [];
  if ((state.scopeMode === "input" || state.scopeMode === "overlay") && state.inputTimeline) {
    datasets.push({
      label: "original",
      timeline: state.inputTimeline,
      jumps: jumpKeys(state.inputAudit),
      alpha: state.scopeMode === "overlay" ? 0.5 : 1.0,
      dashed: state.scopeMode === "overlay",
      fill: state.scopeMode === "input",
    });
  }
  if ((state.scopeMode === "healed" || state.scopeMode === "overlay") && state.healedTimeline) {
    datasets.push({
      label: "repaired",
      timeline: state.healedTimeline,
      jumps: jumpKeys(state.healedAudit),
      alpha: 1.0,
      dashed: false,
      fill: true,
    });
  }

  if (!datasets.length) {
    ctx.fillStyle = pal.emptyInk;
    ctx.font = '500 13px "Inter", sans-serif';
    ctx.textAlign = "center";
    ctx.fillText("Load a transport stream or select a sample above to plot PTS / DTS / PCR deltas", W / 2, H / 2);
    state.drawnPoints = [];
    tooltip.hidden = true;
    return;
  }

  // Compute global max index and visible zoom packet window
  let maxIdx = Math.max(1, state.totalPackets - 1);
  for (const ds of datasets) {
    for (const ev of ds.timeline.events) {
      if (ev.idx > maxIdx) maxIdx = ev.idx;
    }
  }
  const winMin = state.zoomStart * maxIdx;
  const winMax = Math.max(winMin + 1, state.zoomEnd * maxIdx);

  let maxObservedMs = 0;
  let peakClampedMs = 0;
  const series = [];

  for (const ds of datasets) {
    const byKey = new Map();
    for (const ev of ds.timeline.events) {
      if (ev.step === null) continue;
      if (ev.kind === "pcr" && !showPcr) continue;
      const role = roles.get(ev.pid) || "other";
      if (ev.kind === "pes") {
        if (role === "video" && !showVideo) continue;
        if ((role === "audio" || role === "audio_ac3") && !showAudio) continue;
      }
      const stepMs = ev.step / 90.0;
      if (ev.idx >= winMin && ev.idx <= winMax) {
        maxObservedMs = Math.max(maxObservedMs, Math.abs(stepMs));
        if (Math.abs(stepMs) > 2600) {
          peakClampedMs = Math.max(peakClampedMs, Math.abs(stepMs));
        }
      }
      const key = `${ds.label}:${ev.kind}:${ev.pid}`;
      if (!byKey.has(key)) {
        const color =
          ev.kind === "pcr"
            ? pal.pcr
            : role === "video"
              ? pal.video
              : role === "audio" || role === "audio_ac3"
                ? pal.audio
                : pal.other;
        byKey.set(key, {
          key,
          label: ds.label,
          kind: ev.kind,
          pid: ev.pid,
          role,
          color,
          alpha: ds.alpha,
          dashed: ds.dashed,
          fill: ds.fill,
          points: [],
        });
      }
      byKey.get(key).points.push({
        idx: ev.idx,
        stepTicks: ev.step,
        stepMs,
        tl: ev.tl,
        isJump: ds.jumps.has(`${ev.kind}:${ev.pid}:${ev.idx}`),
      });
    }
    for (const s of byKey.values()) series.push(s);
  }

  // Adaptive vertical range: zoom in cleanly on healthy/repaired streams (<= 120 ms),
  // expand cleanly up to 2600 ms (with explicit callout badges for >2.6 s spikes).
  const isCleanZoomedY = maxObservedMs <= 120;
  const yMax = isCleanZoomedY
    ? Math.max(80, Math.ceil((maxObservedMs * 1.45) / 20) * 20)
    : Math.max(600, Math.min(maxObservedMs * 1.18, 2600));

  // Raise the line when a track's normal block is itself longer than 500 ms.
  const typicalMs = longestTypicalMs(activeAudit);
  const longBlocks = typicalMs > BASE_THRESHOLD_MS;
  const thresholdMs = longBlocks
    ? Math.round(BASE_THRESHOLD_MS + typicalMs)
    : BASE_THRESHOLD_MS;
  const thresholdText = longBlocks
    ? `Threshold: +${thresholdMs} ms (normal blocks are ${Math.round(typicalMs)} ms)`
    : `Threshold: +${BASE_THRESHOLD_MS} ms`;

  $("scope-scale").textContent = isCleanZoomedY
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
  const markerAudit =
    state.scopeMode === "healed" && state.healedAudit ? state.healedAudit : state.inputAudit;
  if (markerAudit) {
    for (const f of markerAudit.findings) {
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
    if (s.fill && !s.dashed && s.points.length > 1) {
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
    ctx.globalAlpha = s.alpha;
    ctx.strokeStyle = s.color;
    ctx.lineWidth = s.label === "repaired" ? 2.1 : 1.7;
    ctx.lineJoin = "round";
    if (s.dashed) {
      ctx.setLineDash([5, 4]);
    } else if (!isLight) {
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
  if (state.hoverX !== null && flatPoints.length) {
    let bestDist = Infinity;
    for (const pt of flatPoints) {
      const d = Math.abs(pt.x - state.hoverX);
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
    ctx.fillText(`pkt ${idx.toLocaleString()}`, pad.left + (plotW * i) / xSteps, H - 9);
  }

  state.drawnPoints = flatPoints;
  updatePlayheadOverlay();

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

    $("scope-hover").textContent =
      `[${best.label}] pkt ${best.idx} · PID ${pidHex} (${best.kind}/${best.role}) · step ${best.stepTicks} ticks (${best.stepMs.toFixed(2)} ms) · ts ${best.tl}`;
  } else {
    tooltip.hidden = true;
  }
}

// ---------------------------------------------------------------------------
// Controls & Button State
// ---------------------------------------------------------------------------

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
  $("view-healed").disabled = !hasHealed;
  $("view-overlay").disabled = !hasHealed;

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

function setScopeMode(mode) {
  state.scopeMode = mode;
  for (const m of ["input", "healed", "overlay"]) {
    $(`view-${m}`).classList.toggle("active", m === mode);
    $(`view-${m}`).setAttribute("aria-pressed", String(m === mode));
  }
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
  state.playheadFrac = null;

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

  resetZoom();
  setScopeMode("input");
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
  setScopeMode("overlay");
  updateButtons();
  showToast(`Repaired & SHA-256 verified in ${elapsed} ms`);
}

// ---------------------------------------------------------------------------
// PixelVault & Frame Steganography Labs
// ---------------------------------------------------------------------------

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
  for (let dy = -1; dy <= 1; dy++) {
    for (let dx = -1; dx <= 1; dx++) {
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
  renderVaultCanvas();
  $("vault-meta").innerHTML = `
    <div style="color:var(--fault-ink)">Corrupted ${state.vaultScribbledPixels} pixel writes on carrier frame</div>
    <div>Run “3. Reed-Solomon Recover” to reconstruct the original transport stream</div>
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

function captureCoverFrame() {
  if (!state.wasm) return;
  const w = 320;
  const h = 240;
  const off = document.createElement("canvas");
  off.width = w;
  off.height = h;
  const ctx = off.getContext("2d");

  const vid = !$("video-after").hidden
    ? $("video-after")
    : !$("video-before").hidden
      ? $("video-before")
      : null;

  if (vid && vid.readyState >= 2 && vid.videoWidth > 0) {
    ctx.drawImage(vid, 0, 0, w, h);
  } else {
    const bars = ["#c0c0c0", "#c0c000", "#00c0c0", "#00c000", "#c000c0", "#c00000", "#0000c0"];
    const bw = w / bars.length;
    bars.forEach((c, idx) => {
      ctx.fillStyle = c;
      ctx.fillRect(idx * bw, 0, Math.ceil(bw), h * 0.72);
    });
    const grad = ctx.createLinearGradient(0, h * 0.72, w, h);
    grad.addColorStop(0, "#0b1019");
    grad.addColorStop(0.5, "#334155");
    grad.addColorStop(1, "#e2e8f0");
    ctx.fillStyle = grad;
    ctx.fillRect(0, h * 0.72, w, h * 0.28);
  }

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
    <div>Cover frame ready: ${w}×${h} 8-bit RGB PNG (${fmtBytes(png.length)}) · LSB capacity: ${fmtBytes(Math.floor((w * h * 3) / 8))}</div>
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

async function handleFiles(fileList) {
  const files = [...fileList];
  if (!files.length) return;
  const buffers = await Promise.all(
    files.map(async (f) => new Uint8Array(await f.arrayBuffer())),
  );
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
    const vAfter = $("video-after");
    const vBefore = $("video-before");
    const active = !vAfter.paused && !vAfter.hidden ? vAfter : !vBefore.paused && !vBefore.hidden ? vBefore : null;
    if (!active) {
      state.rafId = null;
      return;
    }
    if (Number.isFinite(active.duration) && active.duration > 0) {
      state.playheadFrac = Math.max(0, Math.min(1, active.currentTime / active.duration));
      updatePlayheadOverlay();
    }
    state.rafId = requestAnimationFrame(tick);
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
    if (Number.isFinite(dur) && dur > 0) {
      state.playheadFrac = Math.max(0, Math.min(1, cur / dur));
      updatePlayheadOverlay();
    }
  };
  videoEl.addEventListener("timeupdate", update);
  videoEl.addEventListener("loadedmetadata", update);
  videoEl.addEventListener("seeked", update);
  videoEl.addEventListener("play", startPlayheadLoop);
}

function wireEvents() {
  $("btn-theme-toggle").addEventListener("click", () => {
    applyTheme(state.theme === "dark" ? "light" : "dark");
  });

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

  $("btn-sync-play").addEventListener("click", () => {
    vBefore.play().catch(() => {});
    vAfter.play().catch(() => {});
  });
  $("btn-sync-pause").addEventListener("click", () => {
    vBefore.pause();
    vAfter.pause();
  });
  $("btn-sync-restart").addEventListener("click", () => {
    vBefore.currentTime = 0;
    vAfter.currentTime = 0;
    vBefore.play().catch(() => {});
    vAfter.play().catch(() => {});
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
    const full = state.healedBytes || state.inputBytes;
    const src = full.length > 64 * 1024 ? full.subarray(0, 64 * 1024) : full;
    const pass = $("vault-pass").value;
    const t0 = performance.now();
    const png = state.wasm.vaultPack(src, pass, 220);
    const decoded = state.wasm.pngDecodeRgb(png);
    const elapsed = (performance.now() - t0).toFixed(1);

    state.vaultSourceBytes = src.slice();
    state.vaultPngBytes = png;
    state.vaultRgb = decoded.pixels;
    state.vaultWidth = decoded.width;
    state.vaultHeight = decoded.height;
    state.vaultScribbledPixels = 0;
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
    const mid = Math.floor(state.vaultRgb.length / 3);
    for (let i = 0; i < 60 && mid + i < state.vaultRgb.length; i++) {
      state.vaultRgb[mid + i] = i % 3 === 0 ? 239 : 24;
    }
    state.vaultScribbledPixels += 20;
    renderVaultCanvas();
    $("vault-meta").innerHTML = `
      <div style="color:var(--fault-ink)">Injected 60-byte contiguous pixel burst (${state.vaultScribbledPixels} corrupted pixels)</div>
      <div>Run “3. Reed-Solomon Recover” to heal all corrupted symbols</div>
    `;
  });

  $("btn-vault-obliterate-hdr").addEventListener("click", () => {
    if (!state.vaultRgb) return;
    for (let i = 0; i < 96 && i < state.vaultRgb.length; i++) {
      state.vaultRgb[i] = i % 3 === 0 ? 239 : 16;
    }
    state.vaultScribbledPixels += 32;
    renderVaultCanvas();
    $("vault-meta").innerHTML = `
      <div style="color:var(--fault-ink)">Obliterated all 96 bytes of primary top-left RS header (HDR_0)</div>
      <div>Run “3. Reed-Solomon Recover” — TIKTIKV3 will fall back to its replicated mid/tail header</div>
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
      $("vault-meta").innerHTML = `
        <div style="color:var(--ok-ink)">RECOVERED in ${elapsed} ms · RS corrected <strong>${rep.bytesCorrected}</strong> corrupted bytes · ${exact ? "100% byte-identical" : "mismatch"}</div>
        <div>SHA-256: ${rep.sha256.slice(0, 28)}… · ${rep.encrypted ? "HMAC-SHA256 authenticated" : "SHA-256 verified"}</div>
      `;
      showToast(`Reed-Solomon repaired ${rep.bytesCorrected} bytes`);
    } catch (err) {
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
  for (const m of ["input", "healed", "overlay"]) {
    $(`view-${m}`).addEventListener("click", () => setScopeMode(m));
  }
  $("btn-zoom-in").addEventListener("click", () => zoomAt(0.55));
  $("btn-zoom-out").addEventListener("click", () => zoomAt(1.8));
  $("btn-zoom-reset").addEventListener("click", resetZoom);

  const canvas = $("scope-canvas");
  const wrap = $("scope-wrap");

  canvas.addEventListener(
    "wheel",
    (e) => {
      if (!state.inputTimeline) return;
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const anchor = Math.max(0, Math.min(1, (e.clientX - rect.left - 66) / Math.max(1, rect.width - 90)));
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
    state.hoverX = e.clientX - rect.left;
    state.hoverY = e.clientY - rect.top;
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
    // Click on oscilloscope seeks playable video monitors to that timeline position
    const rect = canvas.getBoundingClientRect();
    const plotFrac = (e.clientX - rect.left - 66) / Math.max(1, rect.width - 90);
    if (plotFrac < 0 || plotFrac > 1) return;
    const streamFrac = state.zoomStart + plotFrac * (state.zoomEnd - state.zoomStart);
    state.playheadFrac = Math.max(0, Math.min(1, streamFrac));
    for (const vid of [$("video-before"), $("video-after")]) {
      if (!vid.hidden && Number.isFinite(vid.duration) && vid.duration > 0) {
        vid.currentTime = state.playheadFrac * vid.duration;
      }
    }
    updatePlayheadOverlay();
  });
  canvas.addEventListener("pointercancel", endPan);

  canvas.addEventListener("mouseleave", () => {
    state.hoverX = null;
    state.hoverY = null;
    $("scope-tooltip").hidden = true;
    $("scope-hover").textContent = "Hover to inspect packet · scroll to zoom · drag to pan · double-click to reset";
    drawScope();
  });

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
  const t0 = performance.now();
  try {
    state.wasm = await loadStreamstitchWasm("/wasm/stream_wasm.wasm");
    const elapsed = (performance.now() - t0).toFixed(0);
    $("engine-dot").classList.add("ready");
    $("engine-status").textContent = `WASM Ready · ${fmtBytes(state.wasm.wasmBytes)} · ${elapsed} ms`;
    const probe = await fetch("/fixtures/jump_0p6s.ts", { method: "HEAD" });
    if (probe.ok) {
      await loadFixture("jump_0p6s.ts");
    }
  } catch (err) {
    $("engine-dot").classList.add("error");
    $("engine-status").textContent = `WASM Error — run \`make wasm\` (${err.message})`;
  }
}

boot();
