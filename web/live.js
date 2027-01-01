// Live tab: paste an HLS link and watch it being repaired while it plays.
// The server side (web/live_api.py) runs the stadium box.

import { attachLive, watchPicture } from "/live-player.js";
import { createLiveScope } from "/live-scope.js";

const API = "/live-api";
const POLL_MS = 1000;
const FIRST_SEGMENTS = 2;
const CAPTURE_SEC = 20;
const ALIGN_MS = 250; // how often the unrepaired side is lined up at the start
const ALIGN_TRIES = 40;
const ALIGNED_MS = 300;
const MIN_CLOCK_RANGE_SEC = 2;
const GRAPH_PAD = { top: 14, right: 16, bottom: 14, left: 64 };
const PLAYLIST_LINK = /^https?:\/\/\S+$/i;
const MEDIA_PIECE = /\.(ts|aac|mp4|m4s|m4a|mp3|vtt)(\?|$)/i;

const STATES = {
  idle: ["Not running", "", "Paste a live link and press Start."],
  starting: ["Starting", "warn", "Filling the safety buffer. This takes up to half a minute."],
  on_air: ["On air", "ok", "Repaired and playing."],
  holding: ["Signal lost", "fault", "Viewers see the signal-lost card until the stream returns."],
  ended: ["Ended", "", "The stream has finished."],
  failed: ["Stopped", "fault", "The box cannot carry this stream. See what happened below."],
};

const $ = (id) => document.getElementById(id);
let repaired = null; // the running players
let original = null;
let originalPicture = null;
let alignTimer = 0;
let scope = null;
let replayUrl = null;
let lastStatus = { state: "idle" };
let showToast = () => {};
let openBytes = () => {};

async function post(action, body = {}) {
  const resp = await fetch(`${API}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok) throw new Error((await resp.text()).trim());
}

/** Find the stream link inside an opened .m3u or .m3u8 file. */
export function linkFromPlaylist(text) {
  const links = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => PLAYLIST_LINK.test(l));
  const link = links.find((l) => !MEDIA_PIECE.test(l));
  if (link) return link;
  throw new Error("this playlist file has no stream link inside. Paste the link it came from instead");
}

export async function startLive(url) {
  stopPlayer();
  $("live-url").value = url;
  try {
    await post("start", { url });
    render({ state: "starting", events: [], clock: [] });
  } catch (err) {
    showToast(`Could not start: ${err.message}`);
  }
}

function stopPlayer() {
  stopOriginal();
  scope.stop();
  repaired?.stop();
  repaired = null;
  $("live-video").hidden = true;
  $("live-placeholder").hidden = false;
}

function startPlayer() {
  $("live-video").hidden = false;
  $("live-placeholder").hidden = true;
  repaired = attachLive($("live-video"), `${API}/live/index.m3u8`, { rescue: true });
  $("btn-live-original").disabled = false;
  scope.start();
}

// The stream without repair, for comparison. Off at first: two videos are twice the work.
function startOriginal() {
  $("live-original").hidden = false;
  $("live-original-placeholder").hidden = true;
  $("btn-live-original").textContent = "Stop this side";
  original = attachLive($("live-original"), `${API}/original/index.m3u8`);
  originalPicture = watchPicture($("live-original"));
  alignOriginal(ALIGN_TRIES);
}

/** Put both sides on the same picture once. After that the unrepaired side is on its own. */
function alignOriginal(tries) {
  alignTimer = setTimeout(() => {
    const [left, right] = [original?.playingAt() ?? null, repaired?.playingAt() ?? null];
    const video = $("live-original");
    if (left !== null && right !== null && video.readyState >= HTMLMediaElement.HAVE_FUTURE_DATA) {
      const off = right - left;
      if (Math.abs(off) < ALIGNED_MS) return;
      video.currentTime += off / 1000;
    }
    if (tries > 1) alignOriginal(tries - 1);
  }, ALIGN_MS);
}

function stopOriginal() {
  clearTimeout(alignTimer);
  original?.stop();
  originalPicture?.stop();
  original = originalPicture = null;
  $("live-original").hidden = true;
  $("live-original-placeholder").hidden = false;
  $("btn-live-original").textContent = "Play without repair";
  $("btn-live-original").disabled = !repaired;
}

function setFacts(s) {
  const facts = [
    ["Safety buffer", `${s.ready_sec ?? 0} s`],
    ["Time jumps repaired", s.jumps_repaired ?? 0],
    ["Outages covered", `${s.outages ?? 0} (${Math.round(s.slate_seconds ?? 0)} s of card)`],
    ["Pieces lost or skipped", (s.lost_segments ?? 0) + (s.skipped_segments ?? 0)],
    ["Network speed", s.network_mbps ? `${s.network_mbps} Mbit/s` : "–"],
    ["Stream quality", s.stream_mbps ? `${s.stream_mbps} Mbit/s` : "–"],
  ];
  $("live-facts").replaceChildren(
    ...facts.flatMap(([name, value]) => {
      const dt = document.createElement("dt");
      const dd = document.createElement("dd");
      dt.textContent = name;
      dd.textContent = value;
      return [dt, dd];
    }),
  );
}

function setEvents(events) {
  $("live-events").replaceChildren(
    ...events.map((e) => {
      const li = document.createElement("li");
      const time = document.createElement("time");
      li.dataset.kind = e.kind;
      time.textContent = new Date(e.time * 1000).toLocaleTimeString();
      li.append(time, e.text);
      return li;
    }),
  );
}

function render(s) {
  lastStatus = s;
  const running = !["idle", "failed"].includes(s.state);
  const shaky = s.state === "on_air" && s.network !== "ok";
  let [label, kind, note] = STATES[s.state] ?? [s.state, "", ""];
  if (shaky) [label, kind, note] = ["On air", "warn", "The network is down. Viewers are watching the safety buffer."];
  if (s.state === "failed" && s.events?.length) note = s.events.find((e) => e.kind === "error")?.text ?? note;
  $("live-state").textContent = label;
  $("live-state").dataset.kind = kind;
  $("live-note").textContent = note;
  const ready = s.replay_sec > 0;
  $("btn-live-stop").disabled = s.state === "idle";
  for (const el of document.querySelectorAll("[data-live-test]")) el.disabled = !running || s.state === "ended" || !ready;
  for (const el of document.querySelectorAll("[data-replay]")) el.disabled = !ready;
  $("btn-live-capture").disabled = !ready;
  setFacts(s);
  setEvents(s.events ?? []);
  drawClock();
  if (running && !repaired && s.live_segments >= FIRST_SEGMENTS) startPlayer();
  if (!running && repaired) stopPlayer();
}

// The graph: how far each video clock is from real time, before and after repair.
function drawClock() {
  const canvas = $("live-clock");
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  if (!width) return;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  const css = getComputedStyle(document.documentElement);
  const colour = (name) => css.getPropertyValue(name).trim();
  const points = lastStatus.clock ?? [];
  const values = points.flat().filter((v) => v !== null);
  let low = Math.min(0, ...values);
  let high = Math.max(0, ...values);
  const spare = Math.max(MIN_CLOCK_RANGE_SEC - (high - low), (high - low) * 0.15) / 2;
  low -= spare;
  high += spare;
  const x = (i) =>
    GRAPH_PAD.left + (i / Math.max(1, points.length - 1)) * (width - GRAPH_PAD.left - GRAPH_PAD.right);
  const y = (v) => GRAPH_PAD.top + ((high - v) / (high - low)) * (height - GRAPH_PAD.top - GRAPH_PAD.bottom);

  ctx.font = `11px ${colour("--font-mono")}`;
  ctx.textAlign = "right";
  ctx.textBaseline = "middle";
  const marks = new Set([0, Math.round(Math.max(0, ...values)), Math.round(Math.min(0, ...values))]);
  for (const mark of marks) {
    ctx.strokeStyle = colour("--border");
    ctx.beginPath();
    ctx.moveTo(GRAPH_PAD.left, y(mark));
    ctx.lineTo(width - GRAPH_PAD.right, y(mark));
    ctx.stroke();
    ctx.fillStyle = colour("--muted");
    ctx.fillText(mark === 0 ? "on time" : `${mark > 0 ? "+" : ""}${mark} s`, GRAPH_PAD.left - 8, y(mark));
  }
  for (const [side, name] of [[0, "--fault"], [1, "--ok"]]) {
    ctx.strokeStyle = colour(name);
    ctx.fillStyle = colour(name);
    ctx.lineWidth = 2;
    ctx.beginPath();
    let drawing = false;
    points.forEach((pair, i) => {
      if (pair[side] === null) {
        drawing = false; // nothing arrived: leave a gap
        return;
      }
      if (drawing) ctx.lineTo(x(i), y(pair[side]));
      else ctx.moveTo(x(i), y(pair[side]));
      drawing = true;
    });
    ctx.stroke();
    const last = points.at(-1)?.[side];
    if (last !== undefined && last !== null) {
      ctx.beginPath();
      ctx.arc(x(points.length - 1), y(last), 3.5, 0, Math.PI * 2);
      ctx.fill();
    }
  }
}

async function replay(seconds) {
  $("live-replay-note").textContent = "Preparing…";
  try {
    const resp = await fetch(`${API}/replay.mp4?seconds=${seconds}`);
    if (!resp.ok) throw new Error((await resp.text()).trim());
    if (replayUrl) URL.revokeObjectURL(replayUrl);
    replayUrl = URL.createObjectURL(await resp.blob());
    const video = $("live-replay");
    video.src = replayUrl;
    video.hidden = false;
    $("live-replay-placeholder").hidden = true;
    $("live-replay-save").href = replayUrl;
    $("live-replay-save").hidden = false;
    $("live-replay-note").textContent = `Last ${seconds} s, repaired`;
    video.play().catch(() => {});
  } catch (err) {
    $("live-replay-note").textContent = `No replay: ${err.message}`;
  }
}

async function capture() {
  const button = $("btn-live-capture");
  button.disabled = true;
  try {
    const resp = await fetch(`${API}/original.ts?seconds=${CAPTURE_SEC}`);
    if (!resp.ok) throw new Error((await resp.text()).trim());
    openBytes(new Uint8Array(await resp.arrayBuffer()), "Live capture");
  } catch (err) {
    showToast(`Could not capture: ${err.message}`);
  }
  button.disabled = false;
}

async function poll() {
  try {
    const resp = await fetch(`${API}/status.json`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    render(await resp.json());
    if (repaired) scope.load();
  } catch {
    $("live-state").textContent = "Not available";
    $("live-state").dataset.kind = "fault";
    $("live-note").textContent = "Live repair needs the Studio server. Start it with: make web";
  }
  setTimeout(poll, POLL_MS);
}

export function initLive(hooks) {
  showToast = hooks.showToast;
  openBytes = hooks.openBytes;
  scope = createLiveScope({
    traceUrl: `${API}/scope.json`,
    playingAt: () => repaired?.playingAt() ?? null,
    originalFrozenSec: () => originalPicture?.frozenSec() ?? 0,
  });
  $("btn-live-original").addEventListener("click", () => (original ? stopOriginal() : startOriginal()));
  $("live-form").addEventListener("submit", (e) => {
    e.preventDefault();
    startLive($("live-url").value.trim());
  });
  $("btn-live-stop").addEventListener("click", () => {
    stopPlayer();
    post("stop").catch((err) => showToast(err.message));
  });
  for (const el of document.querySelectorAll("[data-live-link]")) {
    el.addEventListener("click", () => startLive(el.dataset.liveLink));
  }
  for (const el of document.querySelectorAll("[data-live-test]")) {
    el.addEventListener("click", () => post("test", { kind: el.dataset.liveTest }).catch((err) => showToast(err.message)));
  }
  for (const el of document.querySelectorAll("[data-replay]")) {
    el.addEventListener("click", () => replay(Number(el.dataset.replay)));
  }
  $("btn-live-capture").addEventListener("click", capture);
  window.addEventListener("resize", drawClock);
  poll();
}
