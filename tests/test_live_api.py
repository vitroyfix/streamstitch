"""The Studio's live API: start a link, break it on purpose, and compare before and after."""

from __future__ import annotations

import http.server
import json
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "web"), str(ROOT / "tests")]

import live_api  # noqa: E402
import serve  # noqa: E402
import test_stadium_box as box_tests  # noqa: E402

JSON = {"Content-Type": "application/json"}


class LiveApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), serve.StudioHandler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(serve.LIVE.stop)

    def get(self, path: str) -> bytes:
        with urllib.request.urlopen(self.base + path, timeout=20) as resp:
            return resp.read()

    def status(self) -> dict:
        return json.loads(self.get("/live-api/status.json"))

    def post(self, action: str, body: dict, headers: dict = JSON) -> int:
        req = urllib.request.Request(f"{self.base}/live-api/{action}", json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            exc.close()
            return exc.code

    def wait(self, check, seconds: float) -> dict:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            status = self.status()
            if check(status):
                return status
            time.sleep(0.1)
        raise AssertionError(f"timed out; last status: {self.status()}")

    def test_other_websites_and_bad_links_are_refused(self) -> None:
        link = {"url": "http://127.0.0.1:9/x.m3u8"}
        self.assertEqual(self.post("start", link, {**JSON, "Origin": "http://evil.example"}), 403)
        self.assertEqual(self.post("start", link, {**JSON, "Host": "evil.example"}), 403)
        self.assertEqual(self.post("start", link, {"Content-Type": "text/plain"}), 403)
        self.assertEqual(self.post("start", {"url": "file:///etc/hostname"}), 400)
        self.assertEqual(self.post("test", {"kind": "jump"}), 400)
        self.assertEqual(self.post("nothing", {}), 404)
        self.assertEqual(self.status(), {"state": "idle"})

    def test_studio_pages_can_load_the_player(self) -> None:
        self.assertIn(b"Live Repair", self.get("/"))
        for path in ("/live.js", "/live-player.js", "/vendor/hls.light.min.js"):
            self.assertGreater(len(self.get(path)), 500)

    @unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "needs ffmpeg")
    def test_jump_added_on_air_is_repaired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            origin = box_tests.FlakyOrigin(box_tests.make_segments(Path(tmp)))
        self.addCleanup(origin.close)
        old_delay, live_api.DELAY_S = live_api.DELAY_S, 2.0
        self.addCleanup(setattr, live_api, "DELAY_S", old_delay)

        self.assertEqual(self.post("start", {"url": origin.url}), 200)
        self.wait(lambda s: s.get("live_segments", 0) >= 2, 15)
        self.assertEqual(self.post("test", {"kind": "jump"}), 200)
        status = self.wait(lambda s: s["jumps_repaired"] == 1, 10)
        count = status["live_segments"]
        status = self.wait(lambda s: s["live_segments"] >= count + 2, 10)
        before, after = status["clock"][-1]
        self.assertAlmostEqual(before, 64, delta=0.1)
        self.assertAlmostEqual(after, 0, delta=0.1)
        self.assertTrue(any("+64.0 s" in e["text"] for e in status["events"]))
        self.assertGreater(box_tests.largest_video_gap(self.get("/live-api/original.ts?seconds=8")), 63)
        self.assertLess(box_tests.largest_video_gap(self.get("/live-api/replay.ts?seconds=8")), 0.5)


if __name__ == "__main__":
    unittest.main()
