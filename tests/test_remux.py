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


if __name__ == "__main__":
    unittest.main()
