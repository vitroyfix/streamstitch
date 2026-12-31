#!/usr/bin/env python3
"""Live HTTP integration tests for the self-healing HLS edge proxy (Python & Rust)."""

from __future__ import annotations

import http.server
import importlib.util
import json
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from make_cross_fixtures import JUMP_64S, make_pes_packet  # noqa: E402

PROXY_RUST = ROOT / "target" / "debug" / "proxy-rust"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hls_proxy = _load(ROOT / "proxy" / "python" / "hls_proxy.py", "streamstitch_hls_proxy")
audit = _load(ROOT / "inspect" / "python" / "audit_stream.py", "streamstitch_audit_proxy")


def _build_split_hls_segments() -> tuple[bytes, bytes]:
    """Two HLS .ts segments with a +64 s ad-splice jump across the segment boundary."""
    vstep, astep = 3600, 1920
    seg0_pkts: list[bytes] = []
    seg1_pkts: list[bytes] = []
    for i in range(12):
        bump = JUMP_64S if i >= 6 else 0
        v_pts = 90_000 + i * vstep + bump
        v_dts = v_pts - 3000
        a_pts = 90_000 + i * astep + bump
        vp = make_pes_packet(
            0x100, i & 0x0F, pts=v_pts, dts=v_dts, pcr_base=v_dts, stream_id=0xE0
        )
        ap = make_pes_packet(0x101, i & 0x0F, pts=a_pts, stream_id=0xC0)
        if i < 6:
            seg0_pkts.extend((vp, ap))
        else:
            seg1_pkts.extend((vp, ap))
    return b"".join(seg0_pkts), b"".join(seg1_pkts)


def _start_mock_origin(
    seg0: bytes, seg1: bytes
) -> tuple[http.server.ThreadingHTTPServer, threading.Thread, str]:
    playlist = (
        "#EXTM3U\n"
        "#EXT-X-VERSION:3\n"
        "#EXT-X-TARGETDURATION:2\n"
        "#EXTINF:1.500,\n"
        "seg0.ts\n"
        "#EXT-X-DISCONTINUITY\n"
        "#EXTINF:1.500,\n"
        "seg1.ts\n"
        "#EXT-X-ENDLIST\n"
    ).encode("utf-8")

    class OriginHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            routes = {
                "/live/ch1/index.m3u8": ("application/vnd.apple.mpegurl", playlist),
                "/live/ch1/seg0.ts": ("video/mp2t", seg0),
                "/live/ch1/seg1.ts": ("video/mp2t", seg1),
            }
            item = routes.get(self.path)
            if item is None:
                self.send_response(404)
                self.end_headers()
                return
            ctype, body = item
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t, f"http://127.0.0.1:{port}"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _http_get(url: str) -> tuple[int, dict[str, str], bytes]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp.status, headers, resp.read()


def _http_post(url: str) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=b"", method="POST")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read()


class TestSelfHealingHlsProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.seg0, cls.seg1 = _build_split_hls_segments()
        # Sanity check: raw concatenated origin definitely contains the +64 s jump.
        raw_rep = audit.audit_mpegts(cls.seg0 + cls.seg1)
        assert raw_rep["jump_count"] >= 1
        cls.origin_srv, cls.origin_thread, cls.origin_url = _start_mock_origin(
            cls.seg0, cls.seg1
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.origin_srv.shutdown()
        cls.origin_srv.server_close()

    def _exercise_proxy(self, base_url: str) -> tuple[bytes, bytes]:
        # 1. Playlist fetch strips #EXT-X-DISCONTINUITY
        st, _hdr, m3u8 = _http_get(f"{base_url}/live/ch1/index.m3u8")
        self.assertEqual(st, 200)
        self.assertNotIn(b"#EXT-X-DISCONTINUITY", m3u8)
        self.assertIn(b"seg1.ts", m3u8)

        # 2. Fetch seg0 then seg1 across the splice boundary
        st0, h0, out0 = _http_get(f"{base_url}/live/ch1/seg0.ts")
        self.assertEqual(st0, 200)
        self.assertEqual(h0.get("x-streamstitch-jumps-healed"), "0")

        st1, h1, out1 = _http_get(f"{base_url}/live/ch1/seg1.ts")
        self.assertEqual(st1, 200)
        self.assertEqual(h1.get("x-streamstitch-jumps-healed"), "1")

        # 3. Measure healed combined stream with StreamLens
        healed_rep = audit.audit_mpegts(out0 + out1)
        self.assertEqual(healed_rep["verdict"], "clean")
        self.assertEqual(healed_rep["jump_count"], 0)
        self.assertEqual(healed_rep["pcr_jump_count"], 0)

        # 4. Verify /healthz JSON and /metrics Prometheus telemetry
        st_h, _, health_bytes = _http_get(f"{base_url}/healthz")
        self.assertEqual(st_h, 200)
        health = json.loads(health_bytes.decode("utf-8"))
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["segments_served"], 2)
        self.assertEqual(health["playlists_served"], 1)
        self.assertEqual(health["jumps_healed_total"], 1)
        self.assertIn("/live/ch1/", health["channels"])

        st_m, _, metrics_bytes = _http_get(f"{base_url}/metrics")
        self.assertEqual(st_m, 200)
        metrics_txt = metrics_bytes.decode("utf-8")
        self.assertIn("streamstitch_segments_total 2", metrics_txt)
        self.assertIn("streamstitch_jumps_healed_total 1", metrics_txt)

        # 5. POST /reset clears state
        st_r, _ = _http_post(f"{base_url}/reset")
        self.assertEqual(st_r, 200)
        _, _, after_reset = _http_get(f"{base_url}/healthz")
        self.assertEqual(json.loads(after_reset.decode("utf-8"))["segments_served"], 0)
        return out0, out1

    def test_python_and_rust_proxies_heal_across_segments_byte_identically(self) -> None:
        py_srv, _ = hls_proxy.create_server(
            "127.0.0.1", 0, self.origin_url, strip_discontinuity=True
        )
        py_port = py_srv.server_address[1]
        py_thread = threading.Thread(target=py_srv.serve_forever, daemon=True)
        py_thread.start()
        try:
            py_seg0, py_seg1 = self._exercise_proxy(f"http://127.0.0.1:{py_port}")
        finally:
            py_srv.shutdown()
            py_srv.server_close()

        if PROXY_RUST.is_file():
            rs_port = _free_port()
            proc = subprocess.Popen(
                [
                    str(PROXY_RUST),
                    "--origin",
                    self.origin_url,
                    "--listen",
                    f"127.0.0.1:{rs_port}",
                    "--strip-discontinuity",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                # Wait briefly for listener to come up
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    try:
                        _http_get(f"http://127.0.0.1:{rs_port}/healthz")
                        break
                    except Exception:
                        time.sleep(0.05)
                rs_seg0, rs_seg1 = self._exercise_proxy(f"http://127.0.0.1:{rs_port}")
                self.assertEqual(rs_seg0, py_seg0, "proxy-rust seg0 diverged from Python")
                self.assertEqual(rs_seg1, py_seg1, "proxy-rust seg1 diverged from Python")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
