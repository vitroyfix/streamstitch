#!/usr/bin/env python3
"""Stadium box: keep a live HLS stream playing on a bad network, with instant replay.

Pulls an HLS stream, resumes broken downloads, repairs timestamps, and republishes
it a few seconds later with a steady clock. When nothing arrives in time it shows a
"signal lost" card instead of freezing. The last minutes stay in memory for replay.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import math
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Optional, Sequence

import slate as slate_maker
from ts_clip import ContinuityJoiner, Layout, SilenceFiller, cut_clip, looks_like_ts, read_layout, silent_block, tsfix

WEB_PAGE = Path(__file__).resolve().parents[1] / "web" / "index.html"
READ_CHUNK = 32 * 1024
SOCKET_TIMEOUT_S = 4.0
BACKOFF_FIRST_S = 0.25
BACKOFF_MAX_S = 2.0
MAX_SEGMENT_BYTES = 64 * 1024 * 1024
MAX_PLAYLIST_BYTES = 2 * 1024 * 1024
MAX_BUFFER_BYTES = 1024 * 1024 * 1024
GONE_ATTEMPTS = 3  # a 404/410 this many times means the segment is lost
SEGMENT_PATIENCE = 3.0  # target durations to spend on one segment before looking again
# The output playlist lists at least this much, so a viewer who falls behind can catch up.
LIVE_WINDOW = 6  # segments
LIVE_WINDOW_S = 30.0
VARIANT_HEADROOM = 0.7  # use at most this share of the measured network speed
SPEED_SMOOTHING = 0.4
REPLAY_ENCODERS = 2
MAX_EVENTS = 60


class SegmentGone(Exception):
    """The origin says this segment does not exist."""


class NetworkTrouble(Exception):
    """Could not finish a download; `partial` may allow resuming later."""


# --------------------------------------------------------------------------
# Playlists
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceSegment:
    seq: int
    uri: str
    duration: float
    discontinuity: bool


@dataclass(frozen=True)
class MediaPlaylist:
    target: float
    segments: list[SourceSegment]
    ended: bool
    encrypted: bool


@dataclass(frozen=True)
class Variant:
    bandwidth: int
    uri: str


def parse_master(text: str, base: str) -> list[Variant]:
    """Variants sorted from lowest to highest bandwidth; empty for a media playlist."""
    variants = []
    bandwidth: Optional[int] = None
    for line in (raw.strip() for raw in text.splitlines()):
        if line.startswith("#EXT-X-STREAM-INF:"):
            fields = line.split(":", 1)[1].split(",")
            value = next((f.split("=", 1)[1] for f in fields if f.strip().startswith("BANDWIDTH=")), "0")
            bandwidth = int(value) if value.isdigit() else 0
        elif line and not line.startswith("#") and bandwidth is not None:
            variants.append(Variant(bandwidth, urllib.parse.urljoin(base, line)))
            bandwidth = None
    return sorted(variants, key=lambda v: v.bandwidth)


def parse_media(text: str, base: str) -> MediaPlaylist:
    if not text.lstrip().startswith("#EXTM3U"):
        raise ValueError("not an HLS playlist")
    seq, target, duration = 0, 0.0, 0.0
    ended = encrypted = discontinuity = False
    segments: list[SourceSegment] = []
    for line in (raw.strip() for raw in text.splitlines()):
        if line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
            seq = int(line.split(":", 1)[1])
        elif line.startswith("#EXT-X-TARGETDURATION:"):
            target = float(line.split(":", 1)[1])
        elif line.startswith("#EXTINF:"):
            duration = float(line.split(":", 1)[1].split(",", 1)[0])
        elif line == "#EXT-X-DISCONTINUITY":
            discontinuity = True
        elif line.startswith("#EXT-X-KEY:") and "METHOD=NONE" not in line:
            encrypted = True
        elif line == "#EXT-X-ENDLIST":
            ended = True
        elif line and not line.startswith("#"):
            segments.append(
                SourceSegment(seq + len(segments), urllib.parse.urljoin(base, line), duration, discontinuity)
            )
            discontinuity = False
    longest = max((s.duration for s in segments), default=0.0)
    return MediaPlaylist(target or longest or 1.0, segments, ended, encrypted)


def safe_url(url: str) -> str:
    """URL without credentials or query, for logs and the status page."""
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.hostname or ''}{':%d' % parts.port if parts.port else ''}{parts.path}"


# --------------------------------------------------------------------------
# Downloading
# --------------------------------------------------------------------------


class Downloader:
    """HTTP downloads that keep what already arrived and measure network speed."""

    def __init__(self) -> None:
        self.bits_per_sec: Optional[float] = None
        self.resumed = 0
        self.retries = 0
        self._partial_url = ""
        self._partial = bytearray()

    def _open(self, url: str, offset: int = 0):
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("only http and https sources are allowed")
        headers = {"User-Agent": "streamstitch-box"}
        if offset:
            headers["Range"] = f"bytes={offset}-"
        return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=SOCKET_TIMEOUT_S)

    def text(self, url: str) -> tuple[str, str]:
        """(final URL after redirects, playlist text)."""
        with self._open(url) as resp:
            body = resp.read(MAX_PLAYLIST_BYTES + 1)
            if len(body) > MAX_PLAYLIST_BYTES:
                raise ValueError("playlist is too large")
            return resp.geturl(), body.decode("utf-8", errors="replace")

    def segment(self, url: str, deadline: float, stopped: Callable[[], bool]) -> bytes:
        """Download one segment, resuming after drops, until `deadline` (monotonic)."""
        if self._partial_url != url:
            self._partial_url, self._partial = url, bytearray()
        gone, backoff = 0, BACKOFF_FIRST_S
        while not stopped():
            try:
                if self._attempt(url):
                    body = bytes(self._partial)
                    self._partial_url, self._partial = "", bytearray()
                    return body
            except urllib.error.HTTPError as exc:
                exc.close()
                if exc.code == 416:  # our partial copy does not fit this file
                    self._partial = bytearray()
                elif exc.code in (404, 410):
                    gone += 1
                    if gone >= GONE_ATTEMPTS:
                        raise SegmentGone(url) from exc
            except (OSError, http.client.HTTPException):
                pass
            if time.monotonic() + backoff > deadline:
                raise NetworkTrouble("segment did not arrive in time")
            self.retries += 1
            time.sleep(backoff)
            backoff = min(BACKOFF_MAX_S, backoff * 2)
        raise NetworkTrouble("stopped")

    def _attempt(self, url: str) -> bool:
        """One request; True when the file is complete."""
        offset = len(self._partial)
        with self._open(url, offset) as resp:
            if offset and resp.status == 206 and resp.headers.get("Content-Range", "").startswith(f"bytes {offset}-"):
                self.resumed += 1
            else:
                self._partial = bytearray()
                offset = 0
            length = resp.headers.get("Content-Length")
            expected = offset + int(length) if length else None
            began, start_size = time.monotonic(), len(self._partial)
            try:
                while chunk := resp.read1(READ_CHUNK):
                    self._partial += chunk
                    if len(self._partial) > MAX_SEGMENT_BYTES:
                        raise ValueError("segment is too large")
            finally:
                self._measure(len(self._partial) - start_size, time.monotonic() - began)
        return expected is None or len(self._partial) == expected

    def _measure(self, size: int, seconds: float) -> None:
        if size < READ_CHUNK:
            return
        speed = size * 8 / max(seconds, 1e-3)
        old = self.bits_per_sec
        # Believe a slowdown at once, but a speed-up only gradually.
        if old is None or speed < old:
            self.bits_per_sec = speed
        else:
            self.bits_per_sec = old + SPEED_SMOOTHING * (speed - old)


# --------------------------------------------------------------------------
# The box
# --------------------------------------------------------------------------


@dataclass
class Ready:
    """A segment waiting for its turn; `body` is None when the origin lost it."""

    duration: float
    body: Optional[bytes]
    spliced: bool


@dataclass
class Published:
    seq: int
    duration: float
    body: bytes
    slate: bool
    discontinuity: bool


@dataclass
class Settings:
    origin: str
    delay: float = 10.0
    buffer: float = 300.0


@dataclass
class Counters:
    live_segments: int = 0
    jumps_repaired: int = 0
    slate_seconds: float = 0.0
    outages: int = 0
    lost_segments: int = 0
    skipped_segments: int = 0
    quality_changes: int = 0


@dataclass
class _Shared:
    """Everything the threads share, guarded by `lock`."""

    lock: threading.Condition = field(default_factory=threading.Condition)
    queue: Deque[Ready] = field(default_factory=deque)
    ring: Deque[Published] = field(default_factory=deque)
    events: Deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=MAX_EVENTS))
    counters: Counters = field(default_factory=Counters)
    state: str = "starting"
    network: str = "connecting"
    source_done: bool = False
    dropped_discontinuities: int = 0


class StadiumBox:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.net = Downloader()
        self.shared = _Shared()
        self.layout: Optional[Layout] = None
        self.quality: Optional[int] = None
        self._format: Optional[slate_maker.MediaFormat] = None
        self._format_tried = False
        self._slates: dict[int, bytes] = {}
        self._slate_lock = threading.Lock()
        self._target = 1.0
        self._stop = threading.Event()
        self._fixer = tsfix.TsFixer()
        self._joiner = ContinuityJoiner()
        self._filler: Optional[SilenceFiller] = None
        self._next_seq = 0
        self._was_slate = False
        self._replay_slots = threading.BoundedSemaphore(REPLAY_ENCODERS)
        self._threads = [
            threading.Thread(target=self._run, args=(work,), daemon=True) for work in (self._pull, self._publish)
        ]

    def start(self) -> None:
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self._stop.set()
        with self.shared.lock:
            self.shared.lock.notify_all()
        for t in self._threads:
            t.join(timeout=SOCKET_TIMEOUT_S + BACKOFF_MAX_S)

    def _run(self, work: Callable[[], None]) -> None:
        try:
            work()
        except Exception as exc:  # noqa: BLE001 - a dead thread must be visible to the crew
            self._event("error", f"Box stopped working: {exc}")
            with self.shared.lock:
                self.shared.state = "failed"

    def _event(self, kind: str, text: str) -> None:
        with self.shared.lock:
            self.shared.events.append({"time": time.time(), "kind": kind, "text": text})

    def _queued_seconds(self) -> float:
        return sum(item.duration for item in self.shared.queue)

    # -- pulling ------------------------------------------------------------

    def _pull(self) -> None:
        variants: list[Variant] = []
        current: Optional[Variant] = None
        next_seq: Optional[int] = None
        spliced = False
        backoff = BACKOFF_FIRST_S
        while not self._stop.is_set():
            try:
                if not variants:
                    url, text = self.net.text(self.settings.origin)
                    variants = parse_master(text, url) or [Variant(0, url)]
                    current = variants[len(variants) // 2]
                chosen = self._choose_variant(variants, current)
                if chosen != current:
                    better = chosen.bandwidth > current.bandwidth
                    self._event("quality", f"Switched to {'higher' if better else 'lower'} quality for this network")
                    self.shared.counters.quality_changes += 1
                    current, spliced = chosen, True
                self.quality = current.bandwidth or None
                url, text = self.net.text(current.uri)
                playlist = parse_media(text, url)
            except (OSError, ValueError, http.client.HTTPException) as exc:
                self._set_network("down", f"Cannot reach the stream ({type(exc).__name__}). Retrying.")
                self._stop.wait(backoff)
                backoff = min(BACKOFF_MAX_S, backoff * 2)
                continue
            backoff = BACKOFF_FIRST_S
            if playlist.encrypted:
                raise RuntimeError("the stream is encrypted, which the box does not support")
            if not playlist.segments:
                self._stop.wait(min(1.0, self._target / 2))
                continue
            self._target = playlist.target

            first, last = playlist.segments[0].seq, playlist.segments[-1].seq
            if next_seq is not None and last + 1 < next_seq:
                self._event("restart", "The camera feed restarted. Following the new feed.")
                next_seq, spliced = None, True
            if next_seq is None:
                next_seq = self._start_seq(playlist)
            elif next_seq < first:
                self._count_skipped(first - next_seq, "were gone before the network came back")
                next_seq, spliced = first, True
            if not playlist.ended:
                jump = self._catch_up(playlist, next_seq)
                if jump > next_seq:
                    self._count_skipped(jump - next_seq, "skipped to get back to live")
                    next_seq, spliced = jump, True

            todo = [s for s in playlist.segments if s.seq >= next_seq]
            if not todo:
                if playlist.ended:
                    with self.shared.lock:
                        self.shared.source_done = True
                        self.shared.lock.notify_all()
                    return
                self._set_network("ok", "")
                self._stop.wait(min(1.0, playlist.target / 2))
                continue
            if self._fetch_into_queue(todo[0], spliced):
                next_seq, spliced = todo[0].seq + 1, False

    def _start_seq(self, playlist: MediaPlaylist) -> int:
        if playlist.ended:
            return playlist.segments[0].seq
        seconds = 0.0
        for seg in reversed(playlist.segments):
            seconds += seg.duration
            if seconds >= self.settings.delay:
                return seg.seq
        return playlist.segments[0].seq

    def _catch_up(self, playlist: MediaPlaylist, next_seq: int) -> int:
        """First segment worth fetching so the output stays near its chosen delay."""
        with self.shared.lock:
            queued = self._queued_seconds()
        limit = self.settings.delay + 2 * playlist.target
        waiting = [s for s in playlist.segments if s.seq >= next_seq]
        behind = queued + sum(s.duration for s in waiting)
        for seg in waiting:
            if behind <= limit:
                return seg.seq
            behind -= seg.duration
        return next_seq

    def _count_skipped(self, count: int, why: str) -> None:
        with self.shared.lock:
            self.shared.counters.skipped_segments += count
        self._event("skip", f"{count} segment{'s' if count != 1 else ''} {why}")

    def _choose_variant(self, variants: list[Variant], current: Variant) -> Variant:
        speed = self.net.bits_per_sec
        if speed is None or len(variants) == 1:
            return current
        fitting = [v for v in variants if v.bandwidth <= speed * VARIANT_HEADROOM]
        return fitting[-1] if fitting else variants[0]

    def _fetch_into_queue(self, seg: SourceSegment, spliced: bool) -> bool:
        """Download one segment into the queue; False means try again later."""
        room = max(self.settings.delay * 2, 3 * self._target)
        with self.shared.lock:
            while self._queued_seconds() >= room and not self._stop.is_set():
                self.shared.lock.wait(0.5)
        deadline = time.monotonic() + SEGMENT_PATIENCE * self._target
        try:
            body: Optional[bytes] = self.net.segment(seg.uri, deadline, self._stop.is_set)
        except SegmentGone:
            body = None
        except NetworkTrouble:
            self._set_network("down", "The network is too slow or has dropped. Still trying.")
            return False
        if body is not None and not looks_like_ts(body):
            body = None
        if body is None:
            with self.shared.lock:
                self.shared.counters.lost_segments += 1
            self._event("lost", f"Segment {seg.seq} never arrived from the camera feed")
        else:
            self._set_network("ok", "")
            self._learn_format(body)
        with self.shared.lock:
            self.shared.queue.append(Ready(seg.duration or self._target, body, spliced or seg.discontinuity))
            self.shared.lock.notify_all()
        return True

    def _set_network(self, network: str, text: str) -> None:
        with self.shared.lock:
            changed = self.shared.network != network
            self.shared.network = network
        if changed and network == "ok":
            self._event("network", "Connected to the camera feed")
        elif changed:
            self._event("network", text)

    # -- slate ---------------------------------------------------------------

    def _learn_format(self, body: bytes) -> None:
        """Prepare the "signal lost" card once, from the first good segment."""
        if self._format_tried:
            return
        self._format_tried = True
        self.layout = read_layout(body)
        if self.layout is None or self.layout.video_pid is None:
            self._event("error", "No H.264 video found, so there is no signal-lost card")
            return
        threading.Thread(target=self._prepare_slate, args=(body,), daemon=True).start()

    def _prepare_slate(self, body: bytes) -> None:
        """Runs in the background, because encoding must not hold up downloads."""
        with self._slate_lock:
            self._format = slate_maker.probe_format(body)
            if self._format is None:
                self._event("error", "Could not read the video format, so there is no signal-lost card")
        card = self._slate(self._target)
        if card and self.layout and self.layout.audio_pid is not None:
            silence = silent_block(card, self.layout.audio_pid)
            if silence:
                self._filler = SilenceFiller(self.layout.audio_pid, silence)

    def _slate(self, seconds: float) -> Optional[bytes]:
        with self._slate_lock:
            return self._slate_locked(max(1, math.ceil(seconds)))

    def _slate_locked(self, key: int) -> Optional[bytes]:
        if self._format is None or self.layout is None:
            return None
        if key not in self._slates:
            try:
                self._slates[key] = slate_maker.make_slate(self._format, self.layout, key)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                self._event("error", f"Could not make the signal-lost card ({type(exc).__name__})")
                self._format = None
                return None
        return self._slates[key]

    # -- publishing ----------------------------------------------------------

    def _publish(self) -> None:
        with self.shared.lock:
            while not self._stop.is_set() and not self.shared.source_done:
                if self._queued_seconds() >= self.settings.delay:
                    break
                self.shared.lock.wait(0.2)
        due = time.monotonic()
        holding = False
        while not self._stop.is_set():
            with self.shared.lock:
                queued, done = self._queued_seconds(), self.shared.source_done
                if holding and (queued >= self.settings.delay / 2 or done):
                    holding = False
                item = self.shared.queue.popleft() if self.shared.queue and not holding else None
                self.shared.lock.notify_all()
            if item is None and done:
                self._finish()
                return
            if item is None and not holding:
                holding = True
                with self.shared.lock:
                    self.shared.counters.outages += 1
                self._event("outage", "Nothing arrived in time. Showing the signal-lost card.")
            if item is not None and item.body is not None:
                due += self._emit(item.body, item.duration, slate=False, spliced=item.spliced)
            else:
                due += self._emit_slate(item.duration if item else self._target)
            now = time.monotonic()
            if due < now - self.settings.delay:  # the computer slept; do not rush to catch up
                due = now
            self._stop.wait(max(0.0, due - now))

    def _emit_slate(self, wanted: float) -> float:
        body = self._slate(wanted)
        if body is None:
            return wanted
        return self._emit(body, float(max(1, math.ceil(wanted))), slate=True, spliced=True)

    def _emit(self, raw: bytes, duration: float, *, slate: bool, spliced: bool) -> float:
        spliced = spliced or slate != self._was_slate
        jumps_before = self._fixer.stats.jumps
        fixed = self._fixer.push(raw) + self._fixer.flush()
        # Joins made by the box itself also move the clock; they are not camera faults.
        jumps = 0 if spliced else self._fixer.stats.jumps - jumps_before
        body = self._joiner.join(fixed, spliced)
        if self._filler:
            body = self._filler.fill(body)
        with self.shared.lock:
            back = self._was_slate and not slate
            self._was_slate = slate
            sh = self.shared
            sh.counters.jumps_repaired += jumps
            sh.ring.append(Published(self._next_seq, duration, body, slate, spliced and self._next_seq > 0))
            self._next_seq += 1
            sh.state = "holding" if slate else "on_air"
            if slate:
                sh.counters.slate_seconds += duration
            else:
                sh.counters.live_segments += 1
            self._trim_ring()
        if back:
            self._event("back", "Live picture is back")
        return duration

    def _trim_ring(self) -> None:
        ring = self.shared.ring
        seconds = sum(p.duration for p in ring)
        size = sum(len(p.body) for p in ring)
        while len(ring) > LIVE_WINDOW + 2 and (
            seconds - ring[0].duration >= self.settings.buffer or size > MAX_BUFFER_BYTES
        ):
            old = ring.popleft()
            seconds -= old.duration
            size -= len(old.body)
            self.shared.dropped_discontinuities += old.discontinuity

    def _finish(self) -> None:
        with self.shared.lock:
            self.shared.state = "ended"
        self._event("ended", "The stream has ended")

    # -- what viewers and the crew ask for -------------------------------------

    def playlist(self) -> Optional[str]:
        with self.shared.lock:
            ring = list(self.shared.ring)
            ended = self.shared.state == "ended"
            disc_seq = self.shared.dropped_discontinuities
        if not ring:
            return None
        size, seconds = 0, 0.0
        while size < len(ring) and (size < LIVE_WINDOW or seconds < LIVE_WINDOW_S):
            size += 1
            seconds += ring[-size].duration
        window = ring[-size:]
        disc_seq += sum(p.discontinuity for p in ring[: -len(window)])
        lines = [
            "#EXTM3U",
            "#EXT-X-VERSION:3",
            f"#EXT-X-TARGETDURATION:{max(1, max(math.floor(p.duration + 0.5) for p in ring))}",
            f"#EXT-X-MEDIA-SEQUENCE:{window[0].seq}",
            f"#EXT-X-DISCONTINUITY-SEQUENCE:{disc_seq}",
        ]
        for p in window:
            if p.discontinuity:
                lines.append("#EXT-X-DISCONTINUITY")
            lines += [f"#EXTINF:{p.duration:.3f},", f"seg_{p.seq}.ts"]
        if ended:
            lines.append("#EXT-X-ENDLIST")
        return "\n".join(lines) + "\n"

    def segment(self, seq: int) -> Optional[bytes]:
        with self.shared.lock:
            return next((p.body for p in self.shared.ring if p.seq == seq), None)

    def replay_ts(self, seconds: float, ago: float = 0.0) -> bytes:
        """The requested moment as MPEG-TS, starting on a keyframe."""
        with self.shared.lock:
            ring = list(self.shared.ring)
        if self.layout is None or not ring:
            raise ValueError("nothing recorded yet")
        # One extra segment in front leaves room to step back to a keyframe.
        picked: list[Published] = []
        have = 0.0
        for p in reversed(ring):
            picked.append(p)
            if have >= seconds + ago:
                break
            have += p.duration
        return cut_clip(b"".join(p.body for p in reversed(picked)), self.layout, seconds, ago)

    def replay_mp4(self, seconds: float, ago: float = 0.0) -> bytes:
        clip = self.replay_ts(seconds, ago)
        with self._replay_slots, tempfile.TemporaryDirectory(prefix="stadium-replay-") as tmp:
            out = Path(tmp) / "replay.mp4"
            cmd = [
                "ffmpeg", "-v", "error", "-y", "-f", "mpegts", "-i", "pipe:0", "-c", "copy",
                "-bsf:a", "aac_adtstoasc", "-avoid_negative_ts", "make_zero", "-movflags", "+faststart", str(out),
            ]
            subprocess.run(cmd, input=clip, check=True, capture_output=True, timeout=slate_maker.FFMPEG_TIMEOUT_S)
            return out.read_bytes()

    def status(self) -> dict[str, Any]:
        with self.shared.lock:
            sh = self.shared
            return {
                "state": sh.state,
                "network": sh.network,
                "source": safe_url(self.settings.origin),
                "delay_sec": self.settings.delay,
                "ready_sec": round(self._queued_seconds(), 1),
                "replay_sec": round(sum(p.duration for p in sh.ring), 1),
                "network_mbps": round(self.net.bits_per_sec / 1e6, 1) if self.net.bits_per_sec else None,
                "stream_mbps": round(self.quality / 1e6, 1) if self.quality else None,
                "downloads_resumed": self.net.resumed,
                "download_retries": self.net.retries,
                **vars(sh.counters),
                "events": list(sh.events)[::-1],
            }


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


def _query_number(query: dict[str, list[str]], name: str, default: float, low: float, high: float) -> float:
    value = float(query.get(name, [str(default)])[0])
    if not low <= value <= high:  # also rejects NaN
        raise ValueError(f"{name} must be between {low:g} and {high:g}")
    return value


def make_handler(box: StadiumBox):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, status: int, body: bytes, ctype: str, **headers: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in headers.items():
                self.send_header(key.replace("_", "-"), value)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # the viewer left

        def do_GET(self) -> None:
            parts = urllib.parse.urlsplit(self.path)
            path = parts.path
            if path == "/":
                self._send(200, WEB_PAGE.read_bytes(), "text/html; charset=utf-8")
            elif path == "/status.json":
                self._send(200, json.dumps(box.status()).encode(), "application/json")
            elif path == "/live/index.m3u8":
                text = box.playlist()
                if text is None:
                    self._send(503, b"not on air yet\n", "text/plain", Retry_After="1")
                else:
                    self._send(200, text.encode(), "application/vnd.apple.mpegurl")
            elif path.startswith("/live/seg_") and path.endswith(".ts"):
                number = path[len("/live/seg_") : -3]
                body = box.segment(int(number)) if number.isascii() and number.isdigit() and len(number) < 12 else None
                if body is None:
                    self._send(404, b"not in the buffer\n", "text/plain")
                else:
                    self._send(200, body, "video/mp2t")
            elif path in ("/replay.mp4", "/replay.ts"):
                self._replay(path, urllib.parse.parse_qs(parts.query))
            else:
                self._send(404, b"not found\n", "text/plain")

        def _replay(self, path: str, query: dict[str, list[str]]) -> None:
            longest = box.settings.buffer
            try:
                seconds = _query_number(query, "seconds", 10, 1, longest)
                ago = _query_number(query, "ago", 0, 0, longest)
                if path.endswith(".ts"):
                    self._send(200, box.replay_ts(seconds, ago), "video/mp2t")
                else:
                    self._send(200, box.replay_mp4(seconds, ago), "video/mp4")
            except ValueError as exc:
                self._send(400, f"{exc}\n".encode(), "text/plain")
            except (OSError, subprocess.SubprocessError):
                self._send(500, b"could not build the replay\n", "text/plain")

    return Handler


def create_server(box: StadiumBox, host: str, port: int) -> http.server.ThreadingHTTPServer:
    server = http.server.ThreadingHTTPServer((host, port), make_handler(box))
    server.daemon_threads = True
    return server


def _positive(text: str) -> float:
    value = float(text)
    if not 0 < value < 86_400:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Keep a live HLS stream on air over a bad network, with instant replay.")
    parser.add_argument("--origin", required=True, help="HLS playlist URL to pull (master or media .m3u8)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1, this computer only)")
    parser.add_argument("--port", type=int, default=8095, help="Listen port (default: 8095)")
    parser.add_argument("--delay", type=_positive, default=10.0, help="Safety buffer in seconds (default: 10)")
    parser.add_argument("--buffer", type=_positive, default=300.0, help="Seconds kept for replay (default: 300)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if urllib.parse.urlsplit(args.origin).scheme not in ("http", "https"):
        print("error: --origin must be an http or https URL", file=sys.stderr)
        return 2
    box = StadiumBox(Settings(args.origin, args.delay, args.buffer))
    server = create_server(box, args.host, args.port)
    box.start()
    print(f"Stadium box: http://{args.host}:{args.port}/  (stream: /live/index.m3u8)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()
        box.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
