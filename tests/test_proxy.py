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


def _http_post(url: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=b"", method="POST", headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()
        code = exc.code
        exc.close()
        return code, body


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
        self.assertEqual(h0.get("x-streamstitch-cache"), "MISS")

        st1, h1, out1 = _http_get(f"{base_url}/live/ch1/seg1.ts")
        self.assertEqual(st1, 200)
        self.assertEqual(h1.get("x-streamstitch-jumps-healed"), "1")
        self.assertEqual(h1.get("x-streamstitch-cache"), "MISS")

        # 2b. Second viewer / retry replay (seg0, seg1 again) must serve cached byte-identical output
        st0_b, h0_b, out0_b = _http_get(f"{base_url}/live/ch1/seg0.ts")
        st1_b, h1_b, out1_b = _http_get(f"{base_url}/live/ch1/seg1.ts")
        self.assertEqual(st0_b, 200)
        self.assertEqual(st1_b, 200)
        self.assertEqual(h0_b.get("x-streamstitch-cache"), "HIT")
        self.assertEqual(h1_b.get("x-streamstitch-cache"), "HIT")
        self.assertEqual(out0_b, out0)
        self.assertEqual(out1_b, out1)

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
        self.assertEqual(health["segments_served"], 4)
        self.assertEqual(health["cache_hits"], 2)
        self.assertEqual(health["playlists_served"], 1)
        self.assertEqual(health["jumps_healed_total"], 1)
        self.assertIn("/live/ch1/index.m3u8", health["channels"])

        st_m, _, metrics_bytes = _http_get(f"{base_url}/metrics")
        self.assertEqual(st_m, 200)
        metrics_txt = metrics_bytes.decode("utf-8")
        self.assertIn("streamstitch_segments_total 4", metrics_txt)
        self.assertIn("streamstitch_cache_hits_total 2", metrics_txt)
        self.assertIn("streamstitch_jumps_healed_total 1", metrics_txt)

        # 5. POST /reset requires X-Streamstitch-Reset: 1 header
        st_r_forbid, _ = _http_post(f"{base_url}/reset")
        self.assertEqual(st_r_forbid, 403)
        st_r, _ = _http_post(f"{base_url}/reset", headers={"X-Streamstitch-Reset": "1"})
        self.assertEqual(st_r, 200)
        _, _, after_reset = _http_get(f"{base_url}/healthz")
        self.assertEqual(json.loads(after_reset.decode("utf-8"))["segments_served"], 0)

        # 6. Out-of-order request (fetch playlist, then seg1 before seg0): seg0 must bypass stateful TsFixer
        _http_get(f"{base_url}/live/ch1/index.m3u8")
        _, _, _ = _http_get(f"{base_url}/live/ch1/seg1.ts")
        st_ooo, h_ooo, _ = _http_get(f"{base_url}/live/ch1/seg0.ts")
        self.assertEqual(st_ooo, 200)
        self.assertEqual(h_ooo.get("x-streamstitch-cache"), "BYPASS-OOO")
        _, _, after_ooo = _http_get(f"{base_url}/healthz")
        self.assertEqual(json.loads(after_ooo.decode("utf-8"))["jumps_healed_total"], 0)
        _http_post(f"{base_url}/reset", headers={"X-Streamstitch-Reset": "1"})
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

    def test_proxy_edge_cases_in_both_python_and_rust(self) -> None:
        """Verify query URIs, rolling names, truncation, forward-skip gap heal,
        multi-variant playlists, subdir segments, epoch reset, and 404 isolation."""
        files: dict[str, bytes] = {}
        trunc: set[str] = set()

        def make_seg(start_pts: int, n: int = 10) -> bytes:
            return b"".join(
                make_pes_packet(0x100, i & 0x0F, pts=start_pts + i * 3600, stream_id=0xE0)
                for i in range(n)
            )

        def first_pts(data: bytes) -> int:
            buf = bytearray(data[:188])
            off = hls_proxy.tsfix._payload_offset(buf, 0)
            assert off is not None
            parsed = hls_proxy.tsfix._parse_pes_timestamps(buf, off, 188)
            assert parsed is not None
            return parsed[4]

        def m3u(names: list[str], seq: int = 0) -> bytes:
            body = f"#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:{seq}\n" + "".join(
                f"#EXTINF:0.4,\n{n}\n" for n in names
            )
            return body.encode("utf-8")

        class EdgeOrigin(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                body = files.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                ctype = "application/vnd.apple.mpegurl" if ".m3u8" in self.path else "video/mp2t"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.path in trunc:
                    self.wfile.write(body[: 188 * 3])
                    self.close_connection = True
                else:
                    self.wfile.write(body)

        origin_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EdgeOrigin)
        origin_url = f"http://127.0.0.1:{origin_srv.server_address[1]}"
        threading.Thread(target=origin_srv.serve_forever, daemon=True).start()

        def run_suite(base: str) -> None:
            step, base_ts, jump = 36_000, 900_000, 9_000_000

            def get_raw(path: str) -> tuple[int, dict[str, str], bytes]:
                try:
                    return _http_get(f"{base}{path}")
                except urllib.error.HTTPError as exc:
                    code, data = exc.code, exc.read()
                    exc.close()
                    return code, {}, data

            # 1. Query-named segments
            files.clear()
            trunc.clear()
            files["/q/seg.ts?n=1"] = make_seg(base_ts)
            files["/q/seg.ts?n=2"] = make_seg(base_ts + step)
            _, _, b1 = get_raw("/q/seg.ts?n=1")
            _, _, b2 = get_raw("/q/seg.ts?n=2")
            self.assertEqual(first_pts(b1), base_ts)
            self.assertEqual(first_pts(b2), base_ts + step)

            # 2. Rolling reused filename with new content
            files["/r/s0.ts"] = make_seg(base_ts)
            _, _, r1 = get_raw("/r/s0.ts")
            self.assertEqual(first_pts(r1), base_ts)
            files["/r/s0.ts"] = make_seg(base_ts + 10 * step)
            _, _, r2 = get_raw("/r/s0.ts")
            self.assertEqual(first_pts(r2), base_ts + 10 * step)

            # 3. Truncated upstream must return 502 and never cache short body
            files["/t/s0.ts"] = make_seg(base_ts)
            trunc.add("/t/s0.ts")
            st_bad, _, _ = get_raw("/t/s0.ts")
            self.assertEqual(st_bad, 502)
            trunc.clear()
            st_ok, h_ok, b_ok = get_raw("/t/s0.ts")
            self.assertEqual(st_ok, 200)
            self.assertEqual(len(b_ok), 188 * 10)
            self.assertEqual(h_ok.get("x-streamstitch-cache"), "MISS")

            # 4. Forward skip s0, s3, s1, s2 on continuous playlist (gap pre-fetch)
            for i in range(4):
                files[f"/f/s{i}.ts"] = make_seg(base_ts + i * step)
            files["/f/i.m3u8"] = m3u([f"s{i}.ts" for i in range(4)])
            get_raw("/f/i.m3u8")
            got_f = [first_pts(get_raw(f"/f/s{i}.ts")[2]) for i in (0, 3, 1, 2)]
            self.assertEqual(got_f, [base_ts, base_ts + 3 * step, base_ts + step, base_ts + 2 * step])

            # 5. Two variants in same directory heal splice independently
            _http_post(f"{base}/reset", headers={"X-Streamstitch-Reset": "1"})
            for i in range(3):
                files[f"/v/low{i}.ts"] = make_seg(base_ts + i * step + (jump if i else 0))
                files[f"/v/high{i}.ts"] = make_seg(base_ts + i * step + (jump if i else 0))
            for name in ("low", "high"):
                files[f"/v/{name}.m3u8"] = m3u([f"{name}{i}.ts" for i in range(3)])
                get_raw(f"/v/{name}.m3u8")
            got_low = [first_pts(get_raw(f"/v/low{i}.ts")[2]) for i in range(3)]
            got_high = [first_pts(get_raw(f"/v/high{i}.ts")[2]) for i in range(3)]
            self.assertEqual(got_low, [base_ts, base_ts + step, base_ts + 2 * step])
            self.assertEqual(got_high, [base_ts, base_ts + step, base_ts + 2 * step])

            # 6. Subdirectory segments order 0, 2, 1
            _http_post(f"{base}/reset", headers={"X-Streamstitch-Reset": "1"})
            for i in range(3):
                files[f"/d/seg/s{i}.ts"] = make_seg(base_ts + i * step)
            files["/d/i.m3u8"] = m3u([f"seg/s{i}.ts" for i in range(3)])
            get_raw("/d/i.m3u8")
            got_d = [first_pts(get_raw(f"/d/seg/s{i}.ts")[2]) for i in (0, 2, 1)]
            self.assertEqual(got_d, [base_ts, base_ts + 2 * step, base_ts + step])

            # 7. Origin restart / media-sequence rollback (100 -> 0) starts fresh epoch
            _http_post(f"{base}/reset", headers={"X-Streamstitch-Reset": "1"})
            for i in range(2):
                files[f"/o/a{i}.ts"] = make_seg(base_ts + i * step)
                files[f"/o/b{i}.ts"] = make_seg(base_ts + i * step + (jump if i else 0))
            files["/o/i.m3u8"] = m3u(["a0.ts", "a1.ts"], 100)
            get_raw("/o/i.m3u8")
            get_raw("/o/a0.ts")
            get_raw("/o/a1.ts")
            files["/o/i.m3u8"] = m3u(["b0.ts", "b1.ts"], 0)
            get_raw("/o/i.m3u8")
            _, hb0, bb0 = get_raw("/o/b0.ts")
            _, hb1, bb1 = get_raw("/o/b1.ts")
            self.assertEqual(hb0.get("x-streamstitch-cache"), "MISS")
            self.assertEqual(hb1.get("x-streamstitch-cache"), "MISS")
            self.assertEqual([first_pts(bb0), first_pts(bb1)], [base_ts, base_ts + step])

            # 8. 404 requests never create channels
            _http_post(f"{base}/reset", headers={"X-Streamstitch-Reset": "1"})
            for i in range(15):
                st404, _, _ = get_raw(f"/junk{i}/x.ts")
                self.assertEqual(st404, 404)
            _, _, hz = get_raw("/healthz")
            self.assertEqual(len(json.loads(hz.decode("utf-8"))["channels"]), 0)

            # 9. Viewer pauses 50 segments (unfillable gap > 16); splice at s51 must still heal
            _http_post(f"{base}/reset", headers={"X-Streamstitch-Reset": "1"})
            for i in range(60):
                files[f"/g/s{i}.ts"] = make_seg(base_ts + i * step + (jump if i >= 51 else 0))
            files["/g/i.m3u8"] = m3u([f"s{i}.ts" for i in range(0, 3)], 0)
            get_raw("/g/i.m3u8")
            get_raw("/g/s0.ts")
            files["/g/i.m3u8"] = m3u([f"s{i}.ts" for i in range(50, 54)], 50)
            get_raw("/g/i.m3u8")
            got_g = [first_pts(get_raw(f"/g/s{i}.ts")[2]) for i in range(50, 54)]
            self.assertEqual(got_g, [base_ts + i * step for i in range(50, 54)])

            # 10. One segment expires (404) at origin; later splice at s4 must still heal
            for i in range(8):
                files[f"/x/s{i}.ts"] = make_seg(base_ts + i * step + (jump if i >= 4 else 0))
            files["/x/i.m3u8"] = m3u([f"s{i}.ts" for i in range(0, 3)], 0)
            get_raw("/x/i.m3u8")
            get_raw("/x/s0.ts")
            del files["/x/s1.ts"]
            files["/x/i.m3u8"] = m3u([f"s{i}.ts" for i in range(2, 7)], 2)
            get_raw("/x/i.m3u8")
            got_x = [first_pts(get_raw(f"/x/s{i}.ts")[2]) for i in range(2, 7)]
            self.assertEqual(got_x, [base_ts + i * step for i in range(2, 7)])

            # 11. 80-segment VOD (>64 cache cap) with splice at s1: second viewer must match first
            for i in range(80):
                files[f"/vod/s{i}.ts"] = make_seg(base_ts + i * step + (jump if i >= 1 else 0))
            files["/vod/i.m3u8"] = m3u([f"s{i}.ts" for i in range(80)], 0)
            get_raw("/vod/i.m3u8")
            first_pass = [first_pts(get_raw(f"/vod/s{i}.ts")[2]) for i in range(80)]
            second_pass = [first_pts(get_raw(f"/vod/s{i}.ts")[2]) for i in range(80)]
            self.assertEqual(second_pass, first_pass)
            self.assertEqual(first_pass[:5], [base_ts + i * step for i in range(5)])

        try:
            py_srv, _ = hls_proxy.create_server("127.0.0.1", 0, origin_url)
            py_port = py_srv.server_address[1]
            threading.Thread(target=py_srv.serve_forever, daemon=True).start()
            try:
                run_suite(f"http://127.0.0.1:{py_port}")
            finally:
                py_srv.shutdown()
                py_srv.server_close()

            if PROXY_RUST.is_file():
                rs_port = _free_port()
                proc = subprocess.Popen(
                    [str(PROXY_RUST), "--origin", origin_url, "--listen", f"127.0.0.1:{rs_port}"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                try:
                    deadline = time.time() + 5.0
                    while time.time() < deadline:
                        try:
                            _http_get(f"http://127.0.0.1:{rs_port}/healthz")
                            break
                        except Exception:
                            time.sleep(0.05)
                    run_suite(f"http://127.0.0.1:{rs_port}")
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
        finally:
            origin_srv.shutdown()
            origin_srv.server_close()


if __name__ == "__main__":
    unittest.main()
