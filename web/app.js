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
  hoverX: null,
  drawnPoints: [],
};

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("visible");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.remove("visible"), 2600);
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function setBadge(el, audit) {
  el.className = "verdict-badge";
  if (!audit) {
    el.textContent = "—";
    return;
  }
  if (audit.verdict === "clean") {
    el.classList.add("clean");
    el.textContent = "CLEAN";
  } else {
    el.classList.add("anomalies");
    el.textContent = `${audit.jump_count} jump · ${audit.continuity_error_count} cc`;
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

function renderAudit(audit) {
  const badge = $("audit-verdict");
  setBadge(badge, audit);

  const metrics = [
    ["Packets", audit.packets.toLocaleString(), false],
    ["PES jumps", String(audit.jump_count), audit.jump_count > 0],
    ["PCR jumps", String(audit.pcr_jump_count), audit.pcr_jump_count > 0],
    [
      "Continuity gaps",
      `${audit.continuity_error_count} (~${audit.estimated_dropped_packets} drop)`,
      audit.continuity_error_count > 0,
    ],
    [
      "A/V skew drift",
      audit.av_skew_drift_ms === null ? "n/a" : `${audit.av_skew_drift_ms.toFixed(1)} ms`,
      audit.av_skew_drift_ms !== null && audit.av_skew_drift_ms > 80,
    ],
  ];
  $("metrics-row").innerHTML = metrics
    .map(
      ([k, v, warn]) =>
        `<div class="metric-cell"><div class="metric-k">${k}</div><div class="metric-v${warn ? " warn" : ""}">${v}</div></div>`,
    )
    .join("");

  $("pid-table-body").innerHTML = audit.pids
    .map(
      (p) => `<tr>
        <td class="mono">0x${p.pid.toString(16).padStart(4, "0")}</td>
        <td>${p.role}</td>
        <td class="num">${p.packets}</td>
        <td class="num">${p.pes_samples}</td>
        <td class="num">${p.typical_step_ticks ?? "—"}</td>
        <td class="num" style="color:${p.jumps > 0 ? "var(--fault)" : "inherit"}">${p.jumps}</td>
        <td class="num" style="color:${p.continuity_errors > 0 ? "var(--fault)" : "inherit"}">${p.continuity_errors}</td>
      </tr>`,
    )
    .join("");

  const list = $("findings-list");
  if (!audit.findings.length) {
    list.innerHTML = `<li class="ok">Clean container timeline — zero jumps, PCR discontinuities, or continuity gaps detected.</li>`;
  } else {
    list.innerHTML = audit.findings
      .map((f) => {
        const pidHex = `0x${f.pid.toString(16).padStart(4, "0")}`;
        if (f.kind === "continuity_gap") {
          return `<li>pkt ${f.packet_index} · PID ${pidHex} · continuity_gap (expected ${f.expected_cc}, got ${f.actual_cc}, ~${f.estimated_dropped} dropped)</li>`;
        }
        return `<li>pkt ${f.packet_index} · PID ${pidHex} · ${f.kind} (delta ${f.delta_ticks} ticks, ~${Number(f.missing_sec).toFixed(3)} s)</li>`;
      })
      .join("");
  }
}

function classifyPidRoles(audit) {
  const map = new Map();
  if (!audit) return map;
  for (const p of audit.pids) map.set(p.pid, p.role);
  return map;
}

function drawScope() {
  const canvas = $("scope-canvas");
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  canvas.width = Math.max(1, Math.floor(rect.width * dpr));
  canvas.height = Math.max(1, Math.floor(rect.height * dpr));
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);

  const W = rect.width;
  const H = rect.height;
  const pad = { top: 20, right: 20, bottom: 28, left: 62 };
  const plotW = Math.max(10, W - pad.left - pad.right);
  const plotH = Math.max(10, H - pad.top - pad.bottom);

  ctx.fillStyle = "#10151b";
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
      label: "input",
      timeline: state.inputTimeline,
      alpha: state.scopeMode === "overlay" ? 0.55 : 1.0,
      dashed: state.scopeMode === "overlay",
    });
  }
  if ((state.scopeMode === "healed" || state.scopeMode === "overlay") && state.healedTimeline) {
    datasets.push({
      label: "healed",
      timeline: state.healedTimeline,
      alpha: 1.0,
      dashed: false,
    });
  }

  if (!datasets.length) {
    ctx.fillStyle = "#7a8a9c";
    ctx.font = "13px var(--font-mono), monospace";
    ctx.textAlign = "center";
    ctx.fillText("Load an MPEG-TS stream to plot packet-level PTS / DTS / PCR step cadence", W / 2, H / 2);
    state.drawnPoints = [];
    return;
  }

  // Filter events and compute bounds
  let maxIdx = 1;
  let maxAbsMs = 600;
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
      maxIdx = Math.max(maxIdx, ev.idx);
      maxAbsMs = Math.max(maxAbsMs, Math.min(Math.abs(stepMs) * 1.15, 2500));
      const key = `${ds.label}:${ev.kind}:${ev.pid}`;
      if (!byKey.has(key)) {
        const color =
          ev.kind === "pcr"
            ? "#e0911f"
            : role === "video"
              ? "#2f7cf6"
              : role === "audio" || role === "audio_ac3"
                ? "#14a86e"
                : "#9aa5b1";
        byKey.set(key, {
          key,
          label: ds.label,
          kind: ev.kind,
          pid: ev.pid,
          role,
          color,
          alpha: ds.alpha,
          dashed: ds.dashed,
          points: [],
        });
      }
      byKey.get(key).points.push({ idx: ev.idx, stepTicks: ev.step, stepMs, tl: ev.tl });
    }
    for (const s of byKey.values()) series.push(s);
  }

  // Logarithmic-friendly compression when a 64 s spike exists alongside 40 ms frames
  const yMax = maxAbsMs;
  const yToPx = (ms) => {
    const clamped = Math.max(-yMax, Math.min(yMax, ms));
    // Map [0, yMax] cleanly to top 82%, negative steps to bottom 18%
    const zeroY = pad.top + plotH * 0.84;
    if (clamped >= 0) {
      return zeroY - (clamped / yMax) * (plotH * 0.8);
    }
    return zeroY + (Math.abs(clamped) / yMax) * (plotH * 0.14);
  };
  const xToPx = (idx) => pad.left + (idx / maxIdx) * plotW;

  // Graticule
  ctx.strokeStyle = "#1e2833";
  ctx.lineWidth = 1;
  ctx.font = "11px monospace";
  ctx.fillStyle = "#7a8a9c";
  ctx.textAlign = "right";

  const yTicks = [0, 40, 250, 500, Math.round(yMax)];
  const seenY = new Set();
  for (const ms of yTicks) {
    if (ms > yMax || seenY.has(ms)) continue;
    seenY.add(ms);
    const y = yToPx(ms);
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(pad.left + plotW, y);
    ctx.stroke();
    ctx.fillText(`${ms} ms`, pad.left - 8, y + 3);
  }

  // Threshold dashed line at +500 ms (45,000 ticks)
  if (500 <= yMax) {
    const thrY = yToPx(500);
    ctx.save();
    ctx.strokeStyle = "rgba(217, 56, 41, 0.55)";
    ctx.setLineDash([5, 4]);
    ctx.beginPath();
    ctx.moveTo(pad.left, thrY);
    ctx.lineTo(pad.left + plotW, thrY);
    ctx.stroke();
    ctx.restore();
  }

  // Fault vertical markers from active audit
  const markerAudit =
    state.scopeMode === "healed" && state.healedAudit ? state.healedAudit : state.inputAudit;
  if (markerAudit) {
    for (const f of markerAudit.findings) {
      const x = xToPx(f.packet_index);
      ctx.save();
      ctx.strokeStyle =
        f.kind === "continuity_gap" ? "rgba(224, 145, 31, 0.45)" : "rgba(217, 56, 41, 0.7)";
      ctx.lineWidth = f.kind === "continuity_gap" ? 1 : 1.5;
      ctx.beginPath();
      ctx.moveTo(x, pad.top);
      ctx.lineTo(x, pad.top + plotH);
      ctx.stroke();
      ctx.restore();
    }
  }

  // Draw traces
  const flatPoints = [];
  for (const s of series) {
    ctx.save();
    ctx.globalAlpha = s.alpha;
    ctx.strokeStyle = s.color;
    ctx.lineWidth = s.label === "healed" ? 2 : 1.6;
    if (s.dashed) ctx.setLineDash([4, 3]);
    ctx.beginPath();
    s.points.forEach((pt, i) => {
      const x = xToPx(pt.idx);
      const y = yToPx(pt.stepMs);
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
      flatPoints.push({ x, y, ...pt, kind: s.kind, pid: s.pid, role: s.role, label: s.label, color: s.color });
    });
    ctx.stroke();

    // Highlight outlier spikes (> 500 ms)
    for (const pt of s.points) {
      if (Math.abs(pt.stepMs) > 500) {
        const x = xToPx(pt.idx);
        const y = yToPx(pt.stepMs);
        ctx.fillStyle = "#d93829";
        ctx.beginPath();
        ctx.arc(x, y, 4, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.restore();
  }

  // X-axis labels
  ctx.fillStyle = "#7a8a9c";
  ctx.textAlign = "center";
  const xSteps = 5;
  for (let i = 0; i <= xSteps; i++) {
    const idx = Math.round((maxIdx * i) / xSteps);
    ctx.fillText(`pkt ${idx}`, xToPx(idx), H - 8);
  }

  state.drawnPoints = flatPoints;

  // Hover crosshair
  if (state.hoverX !== null && flatPoints.length) {
    let best = null;
    let bestDist = Infinity;
    for (const pt of flatPoints) {
      const d = Math.abs(pt.x - state.hoverX);
      if (d < bestDist) {
        bestDist = d;
        best = pt;
      }
    }
    if (best && bestDist < 36) {
      ctx.save();
      ctx.strokeStyle = "rgba(255,255,255,0.35)";
      ctx.beginPath();
      ctx.moveTo(best.x, pad.top);
      ctx.lineTo(best.x, pad.top + plotH);
      ctx.stroke();
      ctx.fillStyle = best.color;
      ctx.beginPath();
      ctx.arc(best.x, best.y, 4.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      $("scope-hover").textContent =
        `[${best.label}] pkt ${best.idx} · PID 0x${best.pid.toString(16).padStart(4, "0")} (${best.kind}/${best.role}) · step ${best.stepTicks} ticks (${best.stepMs.toFixed(2)} ms) · ts ${best.tl}`;
    }
  }
}

function updateButtons() {
  const hasInput = Boolean(state.wasm && state.inputBytes);
  const hasHealed = Boolean(state.healedBytes);
  const hasVault = Boolean(state.vaultRgb);

  $("btn-heal").disabled = !hasInput;
  $("btn-chaos-0p6s").disabled = !hasInput;
  $("btn-chaos-64s").disabled = !hasInput;
  $("btn-chaos-drop").disabled = !hasInput;
  $("btn-reset-input").disabled = !hasInput;
  $("btn-export-json").disabled = !hasInput;
  $("btn-vault-pack").disabled = !hasInput;

  $("btn-download-ts").disabled = !hasHealed;
  $("btn-download-mp4").disabled = !state.healedMp4Bytes;
  $("btn-sync-play").disabled = !(state.inputMp4Url && state.healedMp4Url);

  $("btn-vault-burst").disabled = !hasVault;
  $("btn-vault-recover").disabled = !hasVault;
  $("btn-vault-download").disabled = !hasVault;

  $("btn-stego-hide").disabled = !(state.wasm && state.stegoCoverPng);
  $("btn-stego-extract").disabled = !(state.wasm && state.stegoOutPng);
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
  for (let dy = -1; dy <= 1; dy++) {
    for (let dx = -1; dx <= 1; dx++) {
      const x = px + dx;
      const y = py + dy;
      if (x >= 0 && y >= 0 && x < state.vaultWidth && y < state.vaultHeight) {
        const off = (y * state.vaultWidth + x) * 3;
        state.vaultRgb[off] = 255;
        state.vaultRgb[off + 1] = 32;
        state.vaultRgb[off + 2] = 32;
        state.vaultScribbledPixels += 1;
      }
    }
  }
  renderVaultCanvas();
  $("vault-meta").innerHTML = `
    <div style="color:var(--fault)">Corrupted ${state.vaultScribbledPixels} pixel writes on carrier frame</div>
    <div>Click "Recover in WASM" to run GF(256) Reed-Solomon repair</div>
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
    ? "Amplified LSB diff (×255 — white pixels hold hidden bits)"
    : "Stego frame (±1 LSB — invisible to human eye)";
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
    // SMPTE-inspired broadcast test bars fallback
    const bars = ["#c0c0c0", "#c0c000", "#00c0c0", "#00c000", "#c000c0", "#c00000", "#0000c0"];
    const bw = w / bars.length;
    bars.forEach((c, idx) => {
      ctx.fillStyle = c;
      ctx.fillRect(idx * bw, 0, Math.ceil(bw), h * 0.72);
    });
    const grad = ctx.createLinearGradient(0, h * 0.72, w, h);
    grad.addColorStop(0, "#10151b");
    grad.addColorStop(0.5, "#3a4c5e");
    grad.addColorStop(1, "#e8ece4");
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
    <div>Cover frame ready: ${w}×${h} RGB PNG (${fmtBytes(png.length)}) · LSB capacity: ${fmtBytes(Math.floor((w * h * 3) / 8))}</div>
  `;
  updateButtons();
}

function loadBytesIntoStudio(bytes, name, { keepOriginal = false } = {}) {
  if (!state.wasm) return;
  const t0 = performance.now();
  if (!keepOriginal) {
    state.originalBytes = bytes;
    state.sourceName = name;
  }
  state.inputBytes = bytes;
  state.healedBytes = null;
  state.healedAudit = null;
  state.healedTimeline = null;
  state.healedMp4Bytes = null;
  state.healedMp4Url = setVideo(
    $("video-after"),
    $("placeholder-after"),
    null,
    state.healedMp4Url,
  );
  setBadge($("after-badge"), null);
  $("after-meta").textContent = "Waiting for repair";

  state.inputAudit = state.wasm.tsAudit(bytes);
  state.inputTimeline = state.wasm.tsTimeline(bytes);

  let remuxNote = "No H.264/AAC tracks";
  try {
    const rawMp4 = state.wasm.tsRemuxMp4(bytes);
    state.inputMp4Url = setVideo(
      $("video-before"),
      $("placeholder-before"),
      rawMp4,
      state.inputMp4Url,
    );
    remuxNote = `Raw WASM MP4: ${fmtBytes(rawMp4.length)}`;
  } catch (err) {
    state.inputMp4Url = setVideo(
      $("video-before"),
      $("placeholder-before"),
      null,
      state.inputMp4Url,
    );
    remuxNote = `Preview skipped (${err.message})`;
  }

  const elapsed = (performance.now() - t0).toFixed(1);
  $("source-name").textContent = state.sourceName;
  $("source-detail").textContent =
    `${fmtBytes(bytes.length)} · ${Math.floor(bytes.length / 188)} TS packets · analyzed + remuxed in ${elapsed} ms`;
  $("before-meta").textContent = remuxNote;
  setBadge($("before-badge"), state.inputAudit);
  renderAudit(state.inputAudit);

  $("perf-readout").innerHTML = `
    <div>Input audit: ${state.inputAudit.verdict} (${elapsed} ms)</div>
    <div>Jumps: ${state.inputAudit.jump_count} · CC gaps: ${state.inputAudit.continuity_error_count}</div>
  `;

  setScopeMode("input");
  updateButtons();
}

function runHeal() {
  if (!state.wasm || !state.inputBytes) return;
  const t0 = performance.now();
  const fixedTs = state.wasm.tsFix(state.inputBytes);
  const fixedAudit = state.wasm.tsAudit(fixedTs);
  const fixedTimeline = state.wasm.tsTimeline(fixedTs);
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
  state.healedMp4Bytes = fixedMp4;

  state.healedMp4Url = setVideo(
    $("video-after"),
    $("placeholder-after"),
    fixedMp4,
    state.healedMp4Url,
  );
  setBadge($("after-badge"), fixedAudit);
  $("after-meta").textContent = fixedMp4
    ? `Healed WASM MP4: ${fmtBytes(fixedMp4.length)} (${elapsed} ms)`
    : `Remux skipped (${mp4Err})`;

  $("perf-readout").innerHTML = `
    <div>Healed &amp; remuxed in <strong>${elapsed} ms</strong> (zero FFmpeg)</div>
    <div>Jumps: ${state.inputAudit.jump_count} → ${fixedAudit.jump_count} · PCR jumps: ${state.inputAudit.pcr_jump_count} → ${fixedAudit.pcr_jump_count}</div>
  `;

  renderAudit(fixedAudit);
  setScopeMode("overlay");
  updateButtons();
  showToast(`Repaired and remuxed in ${elapsed} ms`);
}

function setScopeMode(mode) {
  state.scopeMode = mode;
  for (const m of ["input", "healed", "overlay"]) {
    $(`view-${m}`).classList.toggle("active", m === mode);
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

async function loadFixture(name) {
  try {
    const resp = await fetch(`/fixtures/${name}`);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} — run \`make fixtures\` first`);
    }
    const buf = new Uint8Array(await resp.arrayBuffer());
    loadBytesIntoStudio(buf, name);
    showToast(`Loaded ${name}`);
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
    files.length === 1 ? files[0].name : `${files.length} stitched segments (${files[0].name} + ...)`;
  loadBytesIntoStudio(merged, label);
  showToast(`Loaded ${label}`);
}

function wireEvents() {
  $("btn-sample-jump").addEventListener("click", () => loadFixture("jump_0p6s.ts"));
  $("btn-sample-clean").addEventListener("click", () => loadFixture("clean.ts"));
  $("btn-sample-64s").addEventListener("click", () => loadFixture("jump_64s.ts"));

  $("file-input").addEventListener("change", (e) => {
    handleFiles(e.target.files);
    e.target.value = "";
  });

  const dz = $("drop-zone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    handleFiles(e.dataTransfer.files);
  });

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
    loadBytesIntoStudio(mutated, `${state.sourceName} (+64 s splice)`, { keepOriginal: true });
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
    showToast("Reset to original bytes");
  });

  $("btn-sync-play").addEventListener("click", () => {
    const v1 = $("video-before");
    const v2 = $("video-after");
    v1.currentTime = 0;
    v2.currentTime = 0;
    v1.play();
    v2.play();
  });

  $("btn-download-ts").addEventListener("click", () => {
    triggerDownload(state.healedBytes, "repaired.ts", "video/mp2t");
  });

  $("btn-download-mp4").addEventListener("click", () => {
    triggerDownload(state.healedMp4Bytes, "repaired.mp4", "video/mp4");
  });

  $("btn-export-json").addEventListener("click", () => {
    const payload = {
      source: state.sourceName,
      before: state.inputAudit,
      after: state.healedAudit,
    };
    triggerDownload(
      new TextEncoder().encode(JSON.stringify(payload, null, 2)),
      "streamlens-audit.json",
      "application/json",
    );
  });

  $("btn-vault-pack").addEventListener("click", () => {
    const full = state.healedBytes || state.inputBytes;
    // Cap demo carrier slice to 64 KB if user drops a huge multi-MB clip so scribble stays snappy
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
      <div>Packed ${fmtBytes(src.length)} → ${decoded.width}×${decoded.height} RS PNG (${fmtBytes(png.length)}) in ${elapsed} ms</div>
      <div>${pass ? "Encrypted (ChaCha20 + HMAC-SHA256)" : "Integrity-protected (SHA-256)"} · Draw on image to corrupt pixels</div>
    `;
    updateButtons();
  });

  $("btn-vault-burst").addEventListener("click", () => {
    if (!state.vaultRgb) return;
    const mid = Math.floor(state.vaultRgb.length / 2);
    for (let i = 0; i < 60 && mid + i < state.vaultRgb.length; i++) {
      state.vaultRgb[mid + i] = i % 3 === 0 ? 255 : 24;
    }
    state.vaultScribbledPixels += 20;
    renderVaultCanvas();
    $("vault-meta").innerHTML = `
      <div style="color:var(--fault)">Injected 60-byte contiguous pixel burst (${state.vaultScribbledPixels} corrupted pixels total)</div>
      <div>Click "Recover in WASM" to heal via Reed-Solomon</div>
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
        <div style="color:var(--ok)">RECOVERED in ${elapsed} ms · RS corrected <strong>${rep.bytesCorrected}</strong> corrupted bytes · ${exact ? "100% byte-identical" : "mismatch"}</div>
        <div>SHA-256: ${rep.sha256.slice(0, 24)}… · ${rep.encrypted ? "HMAC-SHA256 verified" : "SHA-256 verified"}</div>
      `;
      showToast(`Reed-Solomon repaired ${rep.bytesCorrected} bytes`);
    } catch (err) {
      $("vault-meta").innerHTML = `<div style="color:var(--fault)">Recovery failed: ${err.message}</div>`;
      showToast(err.message);
    }
  });

  $("btn-vault-download").addEventListener("click", () => {
    if (!state.vaultRgb) return;
    const png = state.wasm.pngEncodeRgb(state.vaultRgb, state.vaultWidth, state.vaultHeight);
    triggerDownload(png, "pixelvault-v2.png", "image/png");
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
        <div style="color:var(--ok)">Hid ${msg.length} chars invisibly in RGB LSBs in ${elapsed} ms (${pass ? "ChaCha20 + HMAC-SHA256" : "SHA-256"})</div>
        <div>Toggle "Amplify pixel diff (×255)" to reveal modified bitplane</div>
      `;
      updateButtons();
      showToast("Message hidden invisibly in frame pixels");
    } catch (err) {
      $("stego-meta").innerHTML = `<div style="color:var(--fault)">Hide failed: ${err.message}</div>`;
    }
  });

  $("btn-stego-extract").addEventListener("click", () => {
    if (!state.stegoOutPng) return;
    const pass = $("stego-pass").value;
    try {
      const rep = state.wasm.stegoExtract(state.stegoOutPng, pass);
      $("stego-meta").innerHTML = `
        <div style="color:var(--ok)">VERIFIED (${rep.encrypted ? "HMAC-SHA256 + ChaCha20" : "SHA-256"}): "${rep.message}"</div>
        <div>Used ${rep.bytes_hidden} B of ${fmtBytes(rep.capacity_bytes)} LSB frame capacity</div>
      `;
      showToast("Hidden message extracted & verified");
    } catch (err) {
      $("stego-meta").innerHTML = `<div style="color:var(--fault)">Extraction failed: ${err.message}</div>`;
      showToast(err.message);
    }
  });

  $("toggle-stego-diff").addEventListener("change", updateStegoDisplay);

  for (const id of ["toggle-video", "toggle-audio", "toggle-pcr"]) {
    $(id).addEventListener("change", drawScope);
  }
  for (const m of ["input", "healed", "overlay"]) {
    $(`view-${m}`).addEventListener("click", () => setScopeMode(m));
  }

  const canvas = $("scope-canvas");
  canvas.addEventListener("mousemove", (e) => {
    const rect = canvas.getBoundingClientRect();
    state.hoverX = e.clientX - rect.left;
    drawScope();
  });
  canvas.addEventListener("mouseleave", () => {
    state.hoverX = null;
    $("scope-hover").textContent = "Move pointer across scope to inspect packet timestamps";
    drawScope();
  });
  window.addEventListener("resize", drawScope);
}

async function boot() {
  wireEvents();
  const t0 = performance.now();
  try {
    state.wasm = await loadStreamstitchWasm("/wasm/stream_wasm.wasm");
    const elapsed = (performance.now() - t0).toFixed(0);
    $("engine-dot").classList.add("ready");
    $("engine-status").textContent =
      `stream_wasm.wasm (${fmtBytes(state.wasm.wasmBytes)}) · ready in ${elapsed} ms`;
    // Auto-load jump_0p6s.ts if fixtures/out/ is present for an instant pitch demo.
    const probe = await fetch("/fixtures/jump_0p6s.ts", { method: "HEAD" });
    if (probe.ok) {
      await loadFixture("jump_0p6s.ts");
    }
  } catch (err) {
    $("engine-dot").classList.add("error");
    $("engine-status").textContent = `WASM load failed: ${err.message}`;
  }
}

boot();
