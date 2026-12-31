#!/usr/bin/env python3
"""Timestamp patterns seen in public HLS streams, rebuilt from synthetic packets.

Covers long audio blocks (0.7 s per PES), looping clips, and ad breaks that
arrive on their own PIDs, in Python, TypeScript, and Rust.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import test_proxy  # noqa: E402
from make_cross_fixtures import make_pes_packet  # noqa: E402
from test_cross import (  # noqa: E402
    REPAIR_RUST,
    STREAM_UTILS,
    _node_available,
    _pes_timelines,
)

audit = test_proxy.audit
hls_proxy = test_proxy.hls_proxy
tsfix = hls_proxy.tsfix
sys.modules.setdefault("tsfix", tsfix)  # used by _pes_timelines
INSPECT_RUST = ROOT / "target" / "debug" / "inspect-rust"

HZ = 90_000
FRAME = 3600
LONG_BLOCK = 63_360  # 33 AAC frames at 48 kHz = 0.704 s
SHORT_BLOCK = 15_360
VIDEO, AUDIO, AD_VIDEO, AD_AUDIO = 0x1E1, 0x1E2, 0x100, 0x101


class Mux:
    """Interleaves video and audio PES by time, keeping continuity counters."""

    def __init__(self) -> None:
        self.data = bytearray()
        self._cc: dict[int, int] = {}

    def pes(self, pid: int, ts: int, stream_id: int, pcr: bool = False) -> None:
        cc = self._cc.get(pid, -1) + 1 & 0x0F
        self._cc[pid] = cc
        self.data += make_pes_packet(
            pid, cc, pts=ts, pcr_base=ts if pcr else None, stream_id=stream_id
        )

    def clip(
        self,
        start: int,
        seconds: float,
        video: int = VIDEO,
        audio: int = AUDIO,
        block: int = LONG_BLOCK,
        audio_shift: int = 0,
    ) -> int:
        """Append a clip; return the timestamp right after its last frame."""
        length = round(seconds * HZ / FRAME) * FRAME
        events = [(t, 0, video) for t in range(0, length, FRAME)]
        events += [(t, 1, audio) for t in range(0, length, block)]
        for t, is_audio, pid in sorted(events):
            if is_audio:
                self.pes(pid, start + t + audio_shift, 0xC0)
            else:
                self.pes(pid, start + t, 0xE0, pcr=True)
        return start + length


def healthy_long_blocks() -> bytes:
    mux = Mux()
    mux.clip(10 * HZ, 12)
    return bytes(mux.data)


def healthy_block_size_change() -> bytes:
    mux = Mux()
    mux.clip(mux.clip(10 * HZ, 8.448, block=SHORT_BLOCK), 8.448, block=LONG_BLOCK)
    return bytes(mux.data)


def healthy_segment_video_first() -> bytes:
    """Each 6 s segment stores all its video, then all its audio."""
    mux = Mux()
    for seg in range(4):
        base = 10 * HZ + seg * 6 * HZ
        for t in range(0, 6 * HZ, FRAME):
            mux.pes(VIDEO, base + t, 0xE0, pcr=True)
        for t in range(0, 6 * HZ, 18_000):
            mux.pes(AUDIO, base + t, 0xC0)
    return bytes(mux.data)


def looping_clip() -> bytes:
    mux = Mux()
    for _ in range(4):
        mux.clip(HZ, 7.04)
    return bytes(mux.data)


def long_blocks_with_splice() -> bytes:
    mux = Mux()
    mux.clip(mux.clip(10 * HZ, 7.04) + 64 * HZ, 7.04)
    return bytes(mux.data)


def ad_break() -> bytes:
    """Programme, two ads on their own PIDs and clock, programme resumes."""
    mux = Mux()
    end = mux.clip(70_000 * HZ, 10)
    mux.clip(HZ, 20, AD_VIDEO, AD_AUDIO, SHORT_BLOCK)
    mux.clip(HZ, 30, AD_VIDEO, AD_AUDIO, SHORT_BLOCK)
    mux.clip(end + 50 * HZ, 10)
    return bytes(mux.data)


HEALTHY = {
    "long_blocks": healthy_long_blocks,
    "block_size_change": healthy_block_size_change,
    "segment_video_first": healthy_segment_video_first,
}
DAMAGED = {
    "looping_clip": looping_clip,
    "long_blocks_with_splice": long_blocks_with_splice,
    "ad_break": ad_break,
}


class TestRealWorldCadence(unittest.TestCase):
    def test_healthy_streams_are_untouched_and_audit_clean(self) -> None:
        for name, build in HEALTHY.items():
            with self.subTest(name=name):
                src = build()
                self.assertEqual(audit.audit_mpegts(src)["verdict"], "clean")
                self.assertEqual(tsfix.fix_timestamps(src), src)

    def test_damaged_streams_are_closed_and_stay_in_sync(self) -> None:
        for name, build in DAMAGED.items():
            with self.subTest(name=name):
                src = build()
                self.assertGreater(audit.audit_mpegts(src)["jump_count"], 0)
                report = audit.audit_mpegts(tsfix.fix_timestamps(src))
                self.assertEqual(report["verdict"], "clean", report["findings"])

    def test_splices_leave_no_gap_and_keep_lip_sync(self) -> None:
        for build in (looping_clip, long_blocks_with_splice):
            with self.subTest(name=build.__name__):
                got = _pes_timelines(tsfix.fix_timestamps(build()))
                video, sound = got[VIDEO], got[AUDIO]
                self.assertEqual({b - a for a, b in zip(video, video[1:])}, {FRAME})
                self.assertEqual({b - a for a, b in zip(sound, sound[1:])}, {LONG_BLOCK})

    def test_ads_fill_the_break_and_programme_keeps_its_clock(self) -> None:
        src = ad_break()
        before, after = _pes_timelines(src), _pes_timelines(tsfix.fix_timestamps(src))
        self.assertEqual(after[VIDEO], before[VIDEO])
        self.assertEqual(after[AUDIO], before[AUDIO])
        joined = sorted(after[VIDEO] + after[AD_VIDEO])
        self.assertEqual({b - a for a, b in zip(joined, joined[1:])}, {FRAME})
        self.assertEqual(after[AD_AUDIO][0], after[AD_VIDEO][0])

    def test_audit_reports_audio_sliding_away_from_video(self) -> None:
        """The damage the old repair did: audio steps shrank to one video frame."""
        mux = Mux()
        for i in range(300):
            mux.pes(VIDEO, 10 * HZ + i * FRAME, 0xE0, pcr=True)
            if i % 18 == 0:
                mux.pes(AUDIO, 10 * HZ + i // 18 * FRAME, 0xC0)
        report = audit.audit_mpegts(bytes(mux.data))
        self.assertEqual(report["verdict"], "anomalies_detected")
        self.assertEqual(report["av_desync_count"], 1)
        self.assertEqual(report["findings"][-1]["kind"], "av_desync")
        strict = audit.evaluate_policy(report, {"max_av_desyncs": 0})
        self.assertEqual(len(strict), 1)

    def test_languages_agree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="streamstitch_cadence_") as tmp:
            for name, build in {**HEALTHY, **DAMAGED}.items():
                src = Path(tmp) / f"{name}.ts"
                src.write_bytes(build())
                want = tsfix.fix_timestamps(src.read_bytes())
                rep = audit.audit_mpegts(src.read_bytes())
                counts = [
                    rep["verdict"], rep["jump_count"], rep["pcr_jump_count"],
                    rep["av_desync_count"], len(rep["findings"]),
                ]
                if REPAIR_RUST.is_file() and INSPECT_RUST.is_file():
                    with self.subTest(name=name, lang="rust"):
                        out = Path(tmp) / "rust.ts"
                        subprocess.run([REPAIR_RUST, src, out], check=True, capture_output=True)
                        self.assertEqual(out.read_bytes(), want)
                        line = subprocess.run(
                            [INSPECT_RUST, "--audit", src], capture_output=True, text=True
                        ).stdout.splitlines()[0]
                        got = dict(kv.split("=") for kv in line.split())
                        self.assertEqual(
                            [got["verdict"], int(got["jumps"]), int(got["pcr_jumps"]),
                             int(got["av_desyncs"]), int(got["findings"])],
                            counts,
                        )
                if _node_available() and shutil.which("node"):
                    with self.subTest(name=name, lang="typescript"):
                        self._check_typescript(Path(tmp), src, want, counts)

    def _check_typescript(self, tmp: Path, src: Path, want: bytes, counts: list) -> None:
        runner, out = tmp / "run.ts", tmp / "ts.ts"
        runner.write_text(
            'import { readFileSync, writeFileSync } from "node:fs";\n'
            f'import {{ auditMpegTs, fixTimestamps }} from "{STREAM_UTILS.as_posix()}";\n'
            "const d = new Uint8Array(readFileSync(process.argv[2]!));\n"
            "writeFileSync(process.argv[3]!, fixTimestamps(d));\n"
            "const r = auditMpegTs(d);\n"
            "console.log(JSON.stringify([r.verdict, r.jumpCount, r.pcrJumpCount,"
            " r.avDesyncCount, r.findings.length]));\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["node", "--experimental-strip-types", runner, src, out],
            capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(out.read_bytes(), want)
        self.assertEqual(json.loads(proc.stdout), counts)


class TestProxyEncryptedSegments(unittest.TestCase):
    """Encrypted segments cannot be repaired, so the proxy must not edit them."""

    PLAYLIST = (
        "#EXTM3U\n#EXTINF:5,\nseg0.ts\n#EXT-X-DISCONTINUITY\n"
        '#EXT-X-KEY:METHOD=AES-128,URI="key"\n#EXTINF:5,\nseg1.ts\n'
    )

    def _check(self, base_url: str, secret: bytes) -> None:
        test_proxy._http_get(f"{base_url}/live/ch1/seg0.ts")
        _, _, body = test_proxy._http_get(f"{base_url}/live/ch1/seg1.ts")
        self.assertEqual(body, secret)

    def test_ciphertext_passes_through_byte_identical(self) -> None:
        clear = long_blocks_with_splice()  # leaves a 64 s offset behind
        # Ciphertext that happens to hold a packet with a sync byte and a PCR.
        secret = b"\x9c" * 188 + clear[:188] + b"\x31" * 188
        origin, _, origin_url = test_proxy._start_mock_origin(clear, secret)
        server, _ = hls_proxy.create_server("127.0.0.1", 0, origin_url)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with self.subTest(lang="python"):
                self._check(f"http://127.0.0.1:{server.server_address[1]}", secret)
            if test_proxy.PROXY_RUST.is_file():
                with self.subTest(lang="rust"):
                    self._check_rust(origin_url, secret)
        finally:
            for srv in (server, origin):
                srv.shutdown()
                srv.server_close()

    def _check_rust(self, origin_url: str, secret: bytes) -> None:
        port = test_proxy._free_port()
        proc = subprocess.Popen(
            [test_proxy.PROXY_RUST, "--origin", origin_url, "--listen", f"127.0.0.1:{port}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(100):
                try:
                    test_proxy._http_get(f"http://127.0.0.1:{port}/healthz")
                    break
                except OSError:
                    threading.Event().wait(0.05)
            self._check(f"http://127.0.0.1:{port}", secret)
        finally:
            proc.terminate()
            proc.wait()

    def test_discontinuity_tags_survive_when_a_key_is_present(self) -> None:
        state = hls_proxy.ProxyState("http://origin", strip_discontinuity=True)
        kept = state.rewrite_playlist("/a/index.m3u8", self.PLAYLIST)
        self.assertIn("#EXT-X-DISCONTINUITY", kept)
        clear = self.PLAYLIST.replace('AES-128,URI="key"', "NONE")
        self.assertNotIn(
            "#EXT-X-DISCONTINUITY", state.rewrite_playlist("/b/index.m3u8", clear)
        )


if __name__ == "__main__":
    unittest.main()
