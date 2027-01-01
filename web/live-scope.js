// The live oscilloscope: timing steps of every frame, as they arrive and after
// repair, moving with the video. The server sends the steps (/scope.json).

const SIDES = ["before", "after"];
const CHANNELS = [
  { name: "video", kind: 0, css: "--video" },
  { name: "audio", kind: 1, css: "--audio" },
  { name: "pcr", kind: 2, css: "--pcr" },
];
const VIDEO = 0;
const PAST_SEC = 14; // drawn left of the "now" line
const FUTURE_SEC = 6; // already in the buffer, not yet on screen
const KEEP_SEC = 40;
const MIN_DRAW_MS = 30;
const THRESHOLD_MS = 500;
const CALM_MS = 120; // below this the graph zooms in
const CALM_RANGE_MS = 120;
const MAX_RANGE_MS = 2600;
const FLAT_MS = 1;
const LINE_BREAK_SEC = 1.5; // nothing arrived: leave a gap
const SAME_FAULT_SEC = 5; // longest distance between the tracks of one jump
const FAULT_NOTE_SEC = 8;
const FROZEN_SEC = 1.5; // the unrepaired picture has stood still this long
const BLAME_SEC = 5; // a freeze this soon after a fault comes from it, not from a slow computer
const PAD = { top: 24, right: 14, bottom: 28, left: 60 };
const ZERO_SHARE = 0.84;

const $ = (id) => document.getElementById(id);
const seconds = (ms) => `${ms > 0 ? "+" : "−"}${(Math.abs(ms) / 1000).toFixed(1)} s`;

/**
 * One jump hits video, audio and PCR, at moments that can be seconds apart because
 * streams send sound and picture apart. Returns one entry per jump, placed on the video.
 * `missed` marks the return after an outage, where each track may have lost a different amount.
 */
export function groupFaults(events) {
  const groups = [];
  for (const [at, kind, step, correction, missed = false] of [...events].sort((a, b) => a[0] - b[0])) {
    if (!correction) continue;
    const same = groups.find(
      (g) =>
        at - g.at < SAME_FAULT_SEC &&
        g.missed === missed &&
        !g.kinds.has(kind) &&
        (missed || Math.abs(g.correction - correction) < THRESHOLD_MS),
    );
    if (!same) {
      groups.push({ at, step, correction, missed, kinds: new Set([kind]) });
      continue;
    }
    same.kinds.add(kind);
    if (kind === VIDEO) Object.assign(same, { at, step, correction });
  }
  return groups;
}

function markText(fault, bad) {
  if (fault.missed) return bad ? `missed ${(Math.abs(fault.step) / 1000).toFixed(1)} s` : "back live";
  return bad ? `jump ${seconds(fault.step)}` : `corrected ${seconds(fault.correction)}`;
}

/** Points of one track's line: a flat stretch needs only its two ends. */
export function outline(events, kind) {
  const points = [];
  for (const [at, k, step] of events) {
    if (k !== kind) continue;
    const [a, b] = [points.at(-2), points.at(-1)];
    const flat = a && Math.abs(a[1] - step) < FLAT_MS && Math.abs(b[1] - step) < FLAT_MS;
    if (flat && at - a[0] < LINE_BREAK_SEC) points[points.length - 1] = [at, step];
    else points.push([at, step]);
  }
  return points;
}

/** The last step of `kind` at or before `now`. */
export function stepAt(events, kind, now) {
  let found = null;
  for (const e of events) {
    if (e[0] > now) break;
    if (e[1] === kind) found = e;
  }
  return found;
}

/**
 * `playingAt` gives the wall-clock time (ms) of the repaired picture on screen, or
 * null. `originalFrozenSec` tells how long the unrepaired picture has stood still.
 */
export function createLiveScope({ traceUrl, playingAt, originalFrozenSec }) {
  let running = false;
  let epoch = 0;
  let lastSeq = -1;
  let segments = [];
  let afterCard = false;
  let drawnAt = 0;
  let lastJump = null; // the newest jump that reached the screen
  let faultAt = -Infinity; // when a fault was last on screen
  let range = CALM_RANGE_MS;
  let theme = null;
  const colours = new Map();

  function colour(name) {
    const current = document.documentElement.dataset.theme;
    if (current !== theme) {
      theme = current;
      colours.clear();
    }
    if (!colours.has(name)) colours.set(name, getComputedStyle(document.documentElement).getPropertyValue(name).trim());
    return colours.get(name);
  }

  const reset = () => {
    lastSeq = -1;
    segments = [];
    afterCard = false;
  };

  async function load() {
    const resp = await fetch(`${traceUrl}?after=${lastSeq}`);
    if (!resp.ok || !running) return;
    const data = await resp.json();
    if (data.epoch !== epoch) {
      const restarted = epoch !== 0 && lastSeq >= 0;
      epoch = data.epoch;
      reset();
      if (restarted) return; // another stream started: ask again from its beginning
    }
    for (const seg of data.segments) {
      if (seg.seq <= lastSeq) continue;
      lastSeq = seg.seq;
      for (const side of SIDES) {
        seg[side].sort((a, b) => a[0] - b[0]);
        seg[`${side}Lines`] = CHANNELS.map((c) => outline(seg[side], c.kind));
      }
      // After an outage the steps show what was missed; that is no clock fault.
      seg.faults = seg.before.filter((e) => e[3]).map((e) => [...e, afterCard && !seg.slate]);
      afterCard = seg.slate;
      segments.push(seg);
    }
  }

  function now() {
    const at = playingAt();
    return at === null || !epoch ? null : at / 1000 - epoch;
  }

  function frame(time) {
    if (!running) return;
    requestAnimationFrame(frame);
    if (time - drawnAt < MIN_DRAW_MS) return;
    drawnAt = time;
    draw();
  }

  function draw() {
    const at = now();
    if (at !== null) segments = segments.filter((s) => s.start + s.duration > at - KEEP_SEC);
    const shown = new Set(CHANNELS.filter((c) => $(`live-show-${c.name}`).checked).map((c) => c.kind));
    const view = at === null ? [] : segments.filter((s) => s.start < at + FUTURE_SEC && s.start + s.duration > at - PAST_SEC - LINE_BREAK_SEC);
    const lines = {};
    let peak = 0;
    for (const side of SIDES) {
      lines[side] = CHANNELS.map((_, i) => view.flatMap((s) => s[`${side}Lines`][i]));
      for (const channel of CHANNELS) {
        if (!shown.has(channel.kind)) continue;
        for (const [x, step] of lines[side][channel.kind]) {
          if (x > at - PAST_SEC && x < at + FUTURE_SEC) peak = Math.max(peak, Math.abs(step));
        }
      }
    }
    // Both sides share one scale, and it changes smoothly.
    const wanted = peak <= CALM_MS ? CALM_RANGE_MS : Math.min(MAX_RANGE_MS, Math.max(THRESHOLD_MS * 1.2, peak * 1.2));
    range += (wanted - range) * 0.2;
    if (Math.abs(wanted - range) < 1) range = wanted;
    const raw = view.flatMap((s) => s.faults);
    const faults = groupFaults(raw.filter((e) => shown.has(e[1])));
    const jump = groupFaults(raw).findLast((f) => f.at <= at && at - f.at < FAULT_NOTE_SEC);
    const cards = view.filter((s) => s.slate);
    const onCard = cards.some((s) => s.start <= at && at < s.start + s.duration);
    if (onCard || (jump && jump.at !== lastJump)) faultAt = performance.now() / 1000;
    if (jump) lastJump = jump.at;
    for (const side of SIDES) {
      if (!$(`live-show-${side}`).checked) continue;
      drawSide(side, at, lines[side], shown, faults, cards);
      describe(side, at, jump, onCard);
    }
  }

  function describe(side, at, jump, onCard) {
    const out = $(`live-read-${side}`);
    const [text, bad] = reading(side, at, jump, onCard);
    if (out.textContent !== text) out.textContent = text;
    out.classList.toggle("frozen", bad);
  }

  function reading(side, at, jump, onCard) {
    if (at === null) return ["Waiting for the live video…", false];
    const current = segments.findLast((s) => s.start <= at);
    const step = current ? stepAt(current[side], VIDEO, at) : null;
    const calm = step ? `Normal · frame lasts ${Math.round(step[2])} ms` : "Normal";
    if (side === "before") {
      if (onCard) return ["NOTHING IS ARRIVING · the network is down", true];
      const frozen = originalFrozenSec();
      const blamed = performance.now() / 1000 - faultAt < frozen + BLAME_SEC;
      if (frozen > FROZEN_SEC && blamed) return [`PICTURE FROZEN for ${frozen.toFixed(0)} s · no repair on this side`, true];
      if (jump?.missed) return [`MISSED ${(Math.abs(jump.step) / 1000).toFixed(1)} s · lost during the outage`, true];
      if (jump) return [`TIME JUMP ${seconds(jump.step)} · without repair, video players stick or skip here`, true];
      return [calm, false];
    }
    if (onCard) return ["Signal-lost card on screen · the clock keeps running", false];
    const lasts = `frame lasts ${step ? Math.round(step[2]) : "–"} ms`;
    if (jump) return [`${jump.missed ? "BACK LIVE" : `CORRECTED ${seconds(jump.correction)}`} · ${lasts}`, false];
    return [calm, false];
  }

  function drawSide(side, at, lines, shown, faults, cards) {
    const canvas = $(`live-scope-${side}`);
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width) return;
    const ratio = window.devicePixelRatio || 1;
    const [w, h] = [Math.round(width * ratio), Math.round(height * ratio)];
    if (canvas.width !== w || canvas.height !== h) Object.assign(canvas, { width: w, height: h });
    const ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const plotW = width - PAD.left - PAD.right;
    const plotH = height - PAD.top - PAD.bottom;
    const zeroY = PAD.top + plotH * ZERO_SHARE;
    const x = (sec) => PAD.left + ((sec - at + PAST_SEC) / (PAST_SEC + FUTURE_SEC)) * plotW;
    const y = (ms) => {
      const share = Math.max(-1, Math.min(1, ms / range));
      return zeroY - share * plotH * (share > 0 ? ZERO_SHARE : 1 - ZERO_SHARE);
    };
    const mono = (size, weight = "") => `${weight} ${size}px ${colour("--font-mono")}`;
    const line = (x1, y1, x2, y2) => {
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.stroke();
    };

    // Scale
    ctx.lineWidth = 1;
    ctx.font = mono(10);
    ctx.textBaseline = "middle";
    ctx.textAlign = "right";
    for (const ms of range <= THRESHOLD_MS ? [0, 40, 80, 120] : [0, 500, 1000, 1500, 2000, 2500]) {
      if (ms > range * 1.01) continue;
      ctx.strokeStyle = colour(ms ? "--border" : "--border-strong");
      line(PAD.left, y(ms), width - PAD.right, y(ms));
      ctx.fillStyle = colour("--muted");
      ctx.fillText(ms >= 1000 ? `${ms / 1000} s` : `${ms} ms`, PAD.left - 8, y(ms));
    }
    ctx.textBaseline = "alphabetic";
    ctx.textAlign = "center";
    const small = plotW < 380;
    for (let s = -PAST_SEC + 4; s <= FUTURE_SEC; s += small ? 10 : 5) {
      if (s) ctx.fillText(`${s > 0 ? "+" : "−"}${Math.abs(s)} s`, x((at ?? 0) + s), height - 10);
    }
    if (at === null) return;

    ctx.save();
    ctx.beginPath();
    ctx.rect(PAD.left, 0, plotW, PAD.top + plotH);
    ctx.clip();

    // Outages
    for (const card of cards) {
      ctx.fillStyle = colour(side === "before" ? "--fault-soft" : "--warn-soft");
      ctx.fillRect(x(card.start), PAD.top, x(card.start + card.duration) - x(card.start) + 0.5, plotH);
    }
    if (cards.length) {
      ctx.fillStyle = colour(side === "before" ? "--fault-ink" : "--warn-ink");
      ctx.font = mono(11, "600");
      const last = cards.at(-1);
      const middle = (Math.max(x(cards[0].start), PAD.left) + Math.min(x(last.start + last.duration), width - PAD.right)) / 2;
      ctx.fillText(side === "before" ? "nothing arrives" : "signal-lost card", middle, PAD.top + 30);
    }

    // Steps above this line freeze or skip the picture
    if (range > THRESHOLD_MS) {
      ctx.strokeStyle = colour("--fault-border");
      ctx.setLineDash([6, 4]);
      line(PAD.left, y(THRESHOLD_MS), width - PAD.right, y(THRESHOLD_MS));
      ctx.setLineDash([]);
    }

    for (const channel of CHANNELS) {
      if (!shown.has(channel.kind)) continue;
      ctx.strokeStyle = colour(channel.css);
      ctx.lineWidth = 1.6;
      ctx.lineJoin = "bevel";
      ctx.beginPath();
      let previous = -Infinity;
      for (const [sec, step] of lines[channel.kind]) {
        if (sec - previous > LINE_BREAK_SEC) ctx.moveTo(x(sec), y(step));
        else ctx.lineTo(x(sec), y(step));
        previous = sec;
      }
      ctx.stroke();
    }

    // Jumps: red where they arrive, green where they were taken out
    const labels = [];
    for (const fault of faults) {
      const bad = side === "before";
      const fx = x(fault.at);
      const fy = bad ? y(fault.step) : zeroY;
      ctx.strokeStyle = colour(bad ? "--fault" : "--ok");
      ctx.lineWidth = 1.5;
      line(fx, PAD.top, fx, PAD.top + plotH);
      ctx.beginPath();
      ctx.arc(fx, fy, 5, 0, Math.PI * 2);
      ctx.stroke();
      labels.push(() => {
        ctx.fillStyle = colour(bad ? "--fault-ink" : "--ok-ink");
        ctx.font = mono(11, "600");
        const text = markText(fault, bad);
        const onLeft = fx - ctx.measureText(text).width - 14 > PAD.left;
        ctx.textAlign = onLeft ? "right" : "left";
        ctx.fillText(text, fx + (onLeft ? -10 : 10), PAD.top + 12);
      });
    }

    // What is still in the buffer is dimmed
    ctx.globalAlpha = 0.45;
    ctx.fillStyle = colour("--scope-bg");
    ctx.fillRect(x(at), PAD.top, width, plotH);
    ctx.globalAlpha = 1;
    for (const label of labels) label();
    ctx.restore();

    ctx.strokeStyle = colour("--playhead-color");
    ctx.lineWidth = 2;
    line(x(at), PAD.top - 4, x(at), PAD.top + plotH);
    ctx.fillStyle = colour("--ink-secondary");
    ctx.font = mono(10, "600");
    ctx.textAlign = "center";
    ctx.fillText("ON SCREEN NOW", x(at), 13);
  }

  for (const side of SIDES) {
    const box = $(`live-show-${side}`);
    box.addEventListener("change", () => {
      const other = $(`live-show-${SIDES.find((s) => s !== side)}`);
      if (!box.checked && !other.checked) other.checked = true; // never an empty screen
      for (const s of SIDES) $(`live-side-${s}`).hidden = !$(`live-show-${s}`).checked;
      $("live-deck").classList.toggle("single", !(box.checked && other.checked));
      draw();
    });
  }
  window.addEventListener("resize", draw);
  draw();

  return {
    load: () => load().catch(() => {}), // the next poll tries again
    start() {
      if (running) return;
      running = true;
      requestAnimationFrame(frame);
    },
    stop() {
      running = false;
      epoch = 0;
      lastJump = null;
      faultAt = -Infinity;
      reset();
      draw();
    },
  };
}
