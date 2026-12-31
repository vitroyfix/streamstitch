#!/usr/bin/env python3
"""Integration tests for the pure-Rust MPEG-TS -> MP4 remuxer (zero FFmpeg)."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPAIR_RUST = ROOT / "target" / "debug" / "repair-rust"
FIXTURES_OUT = ROOT / "fixtures" / "out"


def _load_diag_out():
    path = ROOT / "inspect" / "python" / "diag_out.py"
    spec = importlib.util.spec_from_file_location("streamstitch_diag_out_remux", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["streamstitch_diag_out_remux"] = mod
    spec.loader.exec_module(mod)
    return mod


diag_out = _load_diag_out()


@unittest.skipUnless(
    REPAIR_RUST.is_file() and (FIXTURES_OUT / "jump_0p6s.ts").is_file(),
    "repair-rust or fixtures/out/jump_0p6s.ts not built",
)
class TestPureRustRemux(unittest.TestCase):
    def test_repair_and_remux_removes_frozen_frame_without_ffmpeg(self) -> None:
        src = FIXTURES_OUT / "jump_0p6s.ts"
        with tempfile.TemporaryDirectory(prefix="streamstitch_remux_") as tmp:
            broken_mp4 = Path(tmp) / "broken.mp4"
            fixed_mp4 = Path(tmp) / "fixed.mp4"

            proc_broken = subprocess.run(
                [str(REPAIR_RUST), "--remux-only", str(src), str(broken_mp4)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_broken.returncode, 0, proc_broken.stderr)
            rep_broken = diag_out.analyze_mp4(broken_mp4.read_bytes())
            self.assertEqual(len(rep_broken["tracks"]), 2)
            v_broken = rep_broken["tracks"][0]
            self.assertEqual(v_broken["timescale"], 90_000)
            self.assertEqual(v_broken["outlier_count"], 1)

            proc_fixed = subprocess.run(
                [str(REPAIR_RUST), "--mp4", str(src), str(fixed_mp4)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_fixed.returncode, 0, proc_fixed.stderr)
            rep_fixed = diag_out.analyze_mp4(fixed_mp4.read_bytes())
            self.assertEqual(len(rep_fixed["tracks"]), 2)
            v_fixed = rep_fixed["tracks"][0]
            self.assertEqual(v_fixed["timescale"], 90_000)
            self.assertEqual(v_fixed["modal_duration"], 3600)
            self.assertEqual(v_fixed["outlier_count"], 0)

            # Verify every video + audio frame decodes cleanly with ffmpeg.
            if shutil.which("ffmpeg"):
                dec = subprocess.run(
                    ["ffmpeg", "-v", "error", "-i", str(fixed_mp4), "-f", "null", "-"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(dec.returncode, 0, dec.stderr)
                self.assertEqual(dec.stderr.strip(), "")

    @unittest.skipUnless(
        shutil.which("ffmpeg") and shutil.which("ffprobe"),
        "ffmpeg/ffprobe required for resolution-change and lip-sync tests",
    )
    def test_midstream_resolution_change_and_av_lipsync_edit_list(self) -> None:
        with tempfile.TemporaryDirectory(prefix="streamstitch_remux_adv_") as tmp:
            tmp_dir = Path(tmp)
            seg_a = tmp_dir / "a.ts"
            seg_b = tmp_dir / "b.ts"
            joined = tmp_dir / "joined.ts"
            out_avc3 = tmp_dir / "avc3.mp4"

            # 1. Mid-stream SPS/PPS resolution switch (320x240 -> 640x360) must produce avc3 & decode cleanly.
            for out_p, size in ((seg_a, "320x240"), (seg_b, "640x360")):
                p = subprocess.run(
                    [
                        "ffmpeg", "-y", "-v", "error",
                        "-f", "lavfi", "-i", f"testsrc2=size={size}:rate=25:duration=1",
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-bf", "0",
                        "-f", "mpegts", str(out_p),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
            joined.write_bytes(seg_a.read_bytes() + seg_b.read_bytes())

            remux_p = subprocess.run(
                [str(REPAIR_RUST), "--mp4", str(joined), str(out_avc3)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(remux_p.returncode, 0, remux_p.stderr)
            mp4_bytes = out_avc3.read_bytes()
            self.assertIn(b"avc3", mp4_bytes)
            dec = subprocess.run(
                ["ffmpeg", "-v", "error", "-i", str(out_avc3), "-f", "null", "-"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(dec.returncode, 0, dec.stderr)
            self.assertEqual(dec.stderr.strip(), "")

            # 2. Audio starting 0.5s after video must preserve lip-sync via edts/elst.
            skew_ts = tmp_dir / "av_offset.ts"
            skew_mp4 = tmp_dir / "av_offset.mp4"
            p_skew = subprocess.run(
                [
                    "ffmpeg", "-y", "-v", "error",
                    "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=25:duration=2",
                    "-itsoffset", "0.5",
                    "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=1.5",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-bf", "0",
                    "-c:a", "aac", "-f", "mpegts", str(skew_ts),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_skew.returncode, 0, p_skew.stderr)
            remux_s = subprocess.run(
                [str(REPAIR_RUST), "--remux-only", str(skew_ts), str(skew_mp4)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(remux_s.returncode, 0, remux_s.stderr)
            self.assertIn(b"elst", skew_mp4.read_bytes())

            probe = subprocess.run(
                [
                    "ffprobe", "-v", "error",
                    "-show_entries", "stream=codec_type,start_time",
                    "-of", "csv=p=0", str(skew_mp4),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(probe.returncode, 0, probe.stderr)
            starts = {}
            for line in probe.stdout.strip().splitlines():
                parts = line.split(",")
                if len(parts) == 2:
                    starts[parts[0]] = float(parts[1])
            self.assertIn("video", starts)
            self.assertIn("audio", starts)
            self.assertGreaterEqual(starts["audio"] - starts["video"], 0.40)


if __name__ == "__main__":
    unittest.main()
