"""Stadium box tests: a real ffmpeg stream served by an origin that misbehaves on purpose."""

from __future__ import annotations

import http.server
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "box" / "python"))

import slate  # noqa: E402
import stadium_box  # noqa: E402
import ts_clip  # noqa: E402

FPS = 25
JUMP_SEC = 64
JUMP_AT = 6
CLIP_SECONDS = 24


def make_segments(folder: Path) -> list[bytes]:
    """One-second H.264/AAC segments with a keyframe at the start of each."""
    subprocess.run(
        [
            "ffmpeg", "-nostdin", "-v", "error", "-y",
            "-f", "lavfi", "-i", f"testsrc=size=320x180:rate={FPS}",
            "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000",
            "-t", str(CLIP_SECONDS), "-c:v", "libx264", "-preset", "ultrafast", "-g", str(FPS), "-keyint_min", str(FPS),
            "-sc_threshold", "0", "-b:v", "400k", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ac", "2",
            "-f", "hls", "-hls_time", "1", "-hls_list_size", "0",
            "-hls_segment_filename", str(folder / "s%03d.ts"), str(folder / "i.m3u8"),
        ],
        check=True,
    )
    return [p.read_bytes() for p in sorted(folder.glob("s*.ts"))]


def shift_time(data: bytes, seconds: float) -> bytes:
    """Move every PTS, DTS and PCR forward, like an encoder clock jump."""
    ticks = int(seconds * ts_clip.TICKS_PER_SEC)
    mask = (1 << 33) - 1
    out = bytearray(data)

    def bump(pos: int) -> None:
        b = out[pos : pos + 5]
        t = ((b[0] >> 1) & 7) << 30 | b[1] << 22 | (b[2] >> 1) << 15 | b[3] << 7 | b[4] >> 1
        t = (t + ticks) & mask
        out[pos] = (b[0] & 0xF1) | ((t >> 30) & 7) << 1
        out[pos + 1] = (t >> 22) & 0xFF
        out[pos + 2] = ((t >> 15) & 0x7F) << 1 | 1
        out[pos + 3] = (t >> 7) & 0xFF
        out[pos + 4] = (t & 0x7F) << 1 | 1

    for base in ts_clip.packets(data):
        if data[base + 3] & 0x20 and data[base + 4] >= 7 and data[base + 5] & 0x10:
            p = base + 6
            t = (int.from_bytes(out[p : p + 4], "big") << 1 | out[p + 4] >> 7) + ticks & mask
            out[p : p + 4] = (t >> 1).to_bytes(4, "big")
            out[p + 4] = (out[p + 4] & 0x7F) | (t & 1) << 7
        if data[base + 1] & 0x40:
            body = ts_clip._payload(data, base)
            if data[body : body + 3] == b"\x00\x00\x01" and data[body + 3] >= 0xC0:
                flags = data[body + 7] >> 6
                if flags & 2:
                    bump(body + 9)
                if flags == 3:
                    bump(body + 14)
    return bytes(out)


class FlakyOrigin:
    """A live HLS origin whose network can be cut, throttled, or made to drop mid-file."""

    def __init__(self, segments: list[bytes], live_edge: int = 5) -> None:
        self.segments = segments
        self.began = time.monotonic()
        self.live_edge = live_edge
        self.down = False
        self.missing: set[int] = set()
        self.drop_once: set[int] = set()
        self.range_requests = 0
        self.vod = False
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                return

            def do_GET(self) -> None:
                outer.serve(self)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/live.m3u8"

    def playlist(self) -> str:
        if self.vod:
            first, last = 0, len(self.segments) - 1
        else:
            last = min(len(self.segments) - 1, self.live_edge + int(time.monotonic() - self.began))
            first = max(0, last - 7)
        lines = ["#EXTM3U", "#EXT-X-TARGETDURATION:1", f"#EXT-X-MEDIA-SEQUENCE:{first}"]
        for i in range(first, last + 1):
            lines += ["#EXTINF:1.0,", f"s{i}.ts?token=secret"]
        if self.vod:
            lines.append("#EXT-X-ENDLIST")
        return "\n".join(lines)

    def serve(self, req: http.server.BaseHTTPRequestHandler) -> None:
        if self.down:
            req.close_connection = True
            return
        name = req.path.split("?")[0]
        if name == "/live.m3u8":
            body, status, start = self.playlist().encode(), 200, 0
        else:
            number = int(name[2:-3])
            if number in self.missing:
                req.send_error(404)
                return
            whole = self.segments[number]
            wanted = req.headers.get("Range")
            start = int(wanted[6:-1]) if wanted else 0
            self.range_requests += bool(wanted)
            body, status = whole[start:], 206 if wanted else 200
        req.send_response(status)
        req.send_header("Content-Length", str(len(body)))
        if start:
            req.send_header("Content-Range", f"bytes {start}-{start + len(body) - 1}/{start + len(body)}")
        req.end_headers()
        if name != "/live.m3u8" and number in self.drop_once:
            self.drop_once.discard(number)
            body = body[: len(body) // 2]
        req.wfile.write(body)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Running:
    """A box with its web server, collecting everything it publishes."""

    def __init__(self, origin: FlakyOrigin, delay: float = 3.0) -> None:
        self.box = stadium_box.StadiumBox(stadium_box.Settings(origin.url, delay=delay, buffer=120))
        self.server = stadium_box.create_server(self.box, "127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.box.start()

    def get(self, path: str) -> bytes:
        with urllib.request.urlopen(self.base + path, timeout=20) as resp:
            return resp.read()

    def status(self) -> dict:
        return json.loads(self.get("/status.json"))

    def wait(self, check, seconds: float) -> dict:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            status = self.status()
            if check(status):
                return status
            time.sleep(0.1)
        raise AssertionError(f"timed out; last status: {self.status()}")

    def output(self) -> bytes:
        return b"".join(p.body for p in list(self.box.shared.ring))

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.box.stop()


def decode_errors(data: bytes) -> str:
    run = subprocess.run(
        ["ffmpeg", "-v", "error", "-f", "mpegts", "-i", "pipe:0", "-f", "null", "-"], input=data, capture_output=True
    )
    return run.stderr.decode()


def largest_video_gap(data: bytes) -> float:
    pid = ts_clip.read_layout(data).video_pid
    ticks = [f.ticks for f in ts_clip.video_frames(data, pid)]
    return max(b - a for a, b in zip(ticks, ticks[1:])) / ts_clip.TICKS_PER_SEC


@unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "needs ffmpeg")
class StadiumBoxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cls.segments = make_segments(Path(tmp))

    def run_box(self, origin: FlakyOrigin, delay: float = 3.0) -> Running:
        self.addCleanup(origin.close)
        running = Running(origin, delay)
        self.addCleanup(running.close)
        return running

    def assert_clean(self, data: bytes) -> None:
        self.assertEqual(decode_errors(data), "")
        self.assertLess(largest_video_gap(data), 0.5)

    def test_short_drop_is_hidden_by_the_buffer(self) -> None:
        jumped = [s if i < JUMP_AT else shift_time(s, JUMP_SEC) for i, s in enumerate(self.segments)]
        self.assertGreater(largest_video_gap(b"".join(jumped)), JUMP_SEC - 1)
        origin = FlakyOrigin(jumped)
        origin.drop_once = {5, 7}
        run = self.run_box(origin)
        run.wait(lambda s: s["live_segments"] >= 2, 10)
        origin.down = True
        time.sleep(1.5)
        origin.down = False
        status = run.wait(lambda s: s["live_segments"] >= 8, 15)
        self.assertEqual(status["outages"], 0)
        self.assertEqual(status["slate_seconds"], 0)
        self.assertEqual(status["jumps_repaired"], 1)
        self.assertGreaterEqual(origin.range_requests, 1)
        self.assertGreaterEqual(status["downloads_resumed"], 1)
        self.assertNotIn("secret", json.dumps(status))
        self.assert_clean(run.output())

    def test_long_outage_shows_card_then_recovers_and_replays(self) -> None:
        origin = FlakyOrigin(self.segments)
        run = self.run_box(origin, delay=2.0)
        run.wait(lambda s: s["live_segments"] >= 2, 10)
        origin.down = True
        run.wait(lambda s: s["state"] == "holding", 10)
        before = run.get("/live/index.m3u8")
        time.sleep(1.5)
        self.assertNotEqual(run.get("/live/index.m3u8"), before, "playlist must keep moving during an outage")
        origin.down = False
        status = run.wait(lambda s: s["state"] == "on_air", 12)
        self.assertEqual(status["outages"], 1)
        self.assertEqual(status["jumps_repaired"], 0, "the box's own joins are not camera faults")
        run.wait(lambda s: s["live_segments"] >= 5, 10)
        self.assertIn(b"#EXT-X-DISCONTINUITY\n", run.get("/live/index.m3u8"))
        self.assert_clean(run.output())
        self.check_outage_on_scope(run)

        clip = run.get("/replay.ts?seconds=4")
        frames = ts_clip.video_frames(clip, ts_clip.read_layout(clip).video_pid)
        self.assertTrue(frames[0].keyframe)
        self.assertAlmostEqual(frames[-1].ticks / ts_clip.TICKS_PER_SEC, 4, delta=1.1)
        self.assert_clean(clip)
        movie = run.get("/replay.mp4?seconds=4")
        self.assertEqual(movie[4:8], b"ftyp")
        for bad in ("seconds=nan", "seconds=0", "seconds=x", "seconds=5&ago=9999"):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                run.get(f"/replay.mp4?{bad}")
            self.assertEqual(caught.exception.code, 400)
            caught.exception.close()

    def check_outage_on_scope(self, run: Running) -> None:
        segments = json.loads(run.get("/scope.json"))["segments"]
        cards = [s for s in segments if s["slate"]]
        self.assertTrue(cards)
        self.assertTrue(all(s["after"] and not s["before"] for s in cards), "nothing arrives while the card is shown")
        self.assertLess(max(abs(step) for s in segments for _, _, step in s["after"]), 500, "no step is a fault")
        listed = run.get("/original/index.m3u8").decode().count("#EXTINF")
        self.assertEqual(listed, sum(not s["slate"] for s in segments), "the unrepaired stream has no card in it")

    def test_short_sound_hole_is_filled_with_silence(self) -> None:
        layout = ts_clip.read_layout(self.segments[0])
        card = slate.make_slate(slate.probe_format(self.segments[0]), layout, 1)
        source = b"".join(self.segments[:4])
        starts = [
            b for b in ts_clip.packets(source) if ts_clip._pid(source, b) == layout.audio_pid and source[b + 1] & 0x40
        ]
        lost = range(starts[5], starts[6])
        holed = b"".join(
            source[b : b + 188]
            for b in ts_clip.packets(source)
            if not (b in lost and ts_clip._pid(source, b) == layout.audio_pid)
        )

        def filled(data: bytes) -> tuple[bytes, int]:
            filler = ts_clip.SilenceFiller(layout.audio_pid, ts_clip.silent_block(card, layout.audio_pid))
            half = len(data) // 376 * 188
            return filler.fill(data[:half]) + filler.fill(data[half:]), filler.filled_ticks

        def biggest_step(data: bytes) -> float:
            run = subprocess.run(
                ["ffprobe", "-v", "error", "-select_streams", "a", "-show_entries", "packet=pts_time", "-of", "json", "-"],
                input=data, capture_output=True, check=True,
            )
            times = [float(p["pts_time"]) for p in json.loads(run.stdout)["packets"]]
            return max(b - a for a, b in zip(times, times[1:]))

        self.assertEqual(filled(source), (source, 0), "healthy sound must not change by a single byte")
        self.assertGreater(biggest_step(holed), 0.1)
        fixed, _ = filled(holed)
        self.assertLess(biggest_step(fixed), 0.045)
        self.assertEqual(decode_errors(fixed), "")
        # ffmpeg forgives wrong marker bits before a time stamp; browsers do not.
        for base in ts_clip.packets(fixed):
            if ts_clip._pid(fixed, base) == layout.audio_pid and fixed[base + 1] & 0x40:
                self.assertEqual(fixed[ts_clip._payload(fixed, base) + 9] >> 4, 2)

    def test_missing_segment_and_end_of_recording(self) -> None:
        origin = FlakyOrigin(self.segments[:6])
        origin.vod = True
        origin.missing = {3}
        run = self.run_box(origin, delay=2.0)
        status = run.wait(lambda s: s["state"] == "ended", 20)
        self.assertEqual((status["live_segments"], status["lost_segments"], status["slate_seconds"]), (5, 1, 1))
        self.assertTrue(run.get("/live/index.m3u8").endswith(b"#EXT-X-ENDLIST\n"))
        self.assert_clean(run.output())


class PlaylistTest(unittest.TestCase):
    def test_media_playlist(self) -> None:
        text = "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:7\n#EXTINF:4,\na.ts\n#EXT-X-DISCONTINUITY\n#EXTINF:3.5,x\nb.ts\n"
        got = stadium_box.parse_media(text, "https://example.com/live/i.m3u8")
        self.assertEqual([(s.seq, s.duration, s.discontinuity) for s in got.segments], [(7, 4, False), (8, 3.5, True)])
        self.assertEqual(got.segments[1].uri, "https://example.com/live/b.ts")
        self.assertFalse(got.ended or got.unsupported)
        for tag in ('#EXT-X-KEY:METHOD=AES-128,URI="k"', '#EXT-X-MAP:URI="i.mp4"', "#EXT-X-BYTERANGE:9@0"):
            self.assertTrue(stadium_box.parse_media(f"#EXTM3U\n{tag}\n#EXTINF:4,\na.ts\n", "https://example.com/").unsupported)
        self.assertTrue(stadium_box.has_separate_audio('#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="a",URI="a.m3u8"'))
        self.assertFalse(stadium_box.has_separate_audio('#EXT-X-MEDIA:TYPE=SUBTITLES,URI="s.m3u8"'))
        with self.assertRaises(ValueError):
            stadium_box.parse_media("<html>login</html>", "https://example.com/")

    def test_quality_follows_network_speed(self) -> None:
        text = '#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=6000000,CODECS="a,b"\nhi.m3u8\n#EXT-X-STREAM-INF:AVERAGE-BANDWIDTH=1,BANDWIDTH=1000000\nlo.m3u8\n'
        variants = stadium_box.parse_master(text, "https://example.com/m.m3u8")
        self.assertEqual([v.bandwidth for v in variants], [1_000_000, 6_000_000])
        box = stadium_box.StadiumBox(stadium_box.Settings("https://example.com/m.m3u8"))
        for speed, want in ((20e6, 6_000_000), (3e6, 1_000_000), (1e5, 1_000_000)):
            box.net.bits_per_sec = speed
            self.assertEqual(box._choose_variant(variants, variants[1]).bandwidth, want)

    def test_quality_does_not_flip_back_and_forth(self) -> None:
        low, high = stadium_box.Variant(4_000_000, "lo"), stadium_box.Variant(6_200_000, "hi")
        box = stadium_box.StadiumBox(stadium_box.Settings("https://example.com/m.m3u8"))
        current, changes = high, 0
        for speed in (9e6, 8e6, 7e6, 20e6, 7.5e6, 5e6, 20e6, 5e6, 20e6):
            box.net.bits_per_sec = speed
            chosen = box._choose_variant([low, high], current)
            changes += chosen != current
            current = chosen
        self.assertEqual((changes, current), (1, low))
        box.shared.queue.append(stadium_box.Ready(box.settings.delay, b"", False))
        box.net.bits_per_sec = 5e6
        self.assertEqual(box._choose_variant([low, high], high), high, "a full buffer rides out a dip")
        box.net.bits_per_sec = 1e6
        self.assertEqual(box._choose_variant([low, high], high), low, "but not a collapse")
        box.net.bits_per_sec = 20e6
        box._step_up_after = 0.0  # the wait is over
        self.assertEqual(box._choose_variant([low, high], current), high)

    def test_sound_only_quality_is_never_chosen(self) -> None:
        sound = '#EXT-X-STREAM-INF:BANDWIDTH=64000,CODECS="mp4a.40.2"\nsound.m3u8\n'
        video = '#EXT-X-STREAM-INF:BANDWIDTH=900000,CODECS="mp4a.40.2, avc1.4d401e"\nvideo.m3u8\n'
        got = stadium_box.parse_master("#EXTM3U\n" + sound + video, "https://example.com/m.m3u8")
        self.assertEqual([v.bandwidth for v in got], [900_000])
        self.assertEqual(len(stadium_box.parse_master("#EXTM3U\n" + sound, "https://example.com/m.m3u8")), 1)

    def test_old_playlist_is_not_a_restart(self) -> None:
        box = stadium_box.StadiumBox(stadium_box.Settings("https://example.com/m.m3u8"))
        self.assertFalse(box._has_restarted(last=96, next_seq=100))
        self.assertFalse(box._has_restarted(last=99, next_seq=100))
        self.assertIsNone(box._behind_since)
        self.assertTrue(box._has_restarted(last=3, next_seq=100))
        self.assertFalse(box._has_restarted(last=96, next_seq=100))
        box._behind_since -= stadium_box.STALE_PATIENCE * box._target + 1
        self.assertTrue(box._has_restarted(last=96, next_seq=100), "it stayed behind")

    def test_playlist_leaves_room_to_catch_up(self) -> None:
        box = stadium_box.StadiumBox(stadium_box.Settings("https://example.com/i.m3u8"))
        for seq in range(100):
            box.shared.ring.append(stadium_box.Published(seq, 1.05, b"", False, seq in (10, 90)))
        text = box.playlist() or ""
        self.assertIn("#EXT-X-TARGETDURATION:1\n", text)
        self.assertGreaterEqual(text.count("#EXTINF") * 1.05, 30)
        self.assertIn("#EXT-X-MEDIA-SEQUENCE:71\n#EXT-X-DISCONTINUITY-SEQUENCE:1\n", text)

    def test_slowdown_is_believed_at_once(self) -> None:
        net = stadium_box.Downloader()
        net._measure(1_000_000, 0.01)
        net._measure(1_000_000, 8)
        self.assertEqual(net.bits_per_sec, 1_000_000)
        net._measure(1_000_000, 1)
        self.assertLess(net.bits_per_sec, 8_000_000)

    def test_only_http_and_no_secrets(self) -> None:
        with self.assertRaises(ValueError):
            stadium_box.Downloader().text("file:///etc/hostname")
        self.assertEqual(stadium_box.safe_url("https://u:p@example.com:8443/a.m3u8?t=1"), "https://example.com:8443/a.m3u8")


if __name__ == "__main__":
    unittest.main()
