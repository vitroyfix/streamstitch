#!/usr/bin/env python3
"""End-to-end execution tests for compiled stream_wasm.wasm via web/wasm-bridge.js."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WASM_PATH = ROOT / "target" / "wasm32-unknown-unknown" / "release" / "stream_wasm.wasm"
BRIDGE_PATH = ROOT / "web" / "wasm-bridge.js"
FIXTURE_JUMP = ROOT / "fixtures" / "out" / "jump_0p6s.ts"
FIXTURE_CLEAN = ROOT / "fixtures" / "out" / "clean.ts"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


tsfix = _load(ROOT / "repair" / "python" / "tsfix.py", "streamstitch_tsfix_wasm_test")
diag_out = _load(ROOT / "inspect" / "python" / "diag_out.py", "streamstitch_diag_out_wasm_test")


@unittest.skipUnless(
    shutil.which("node") and WASM_PATH.is_file() and FIXTURE_JUMP.is_file(),
    "node, compiled stream_wasm.wasm, or fixtures/out/jump_0p6s.ts missing",
)
class TestStreamWasmExecution(unittest.TestCase):
    def test_wasm_executes_fix_audit_timeline_chaos_remux_and_png_carrier(self) -> None:
        with tempfile.TemporaryDirectory(prefix="streamstitch_wasm_test_") as tmp:
            tmp_dir = Path(tmp)
            runner = tmp_dir / "wasm_runner.mjs"
            fixed_ts_out = tmp_dir / "fixed.ts"
            fixed_mp4_out = tmp_dir / "fixed.mp4"
            summary_out = tmp_dir / "summary.json"

            runner.write_text(
                textwrap.dedent(
                    f"""\
                    import {{ readFileSync, writeFileSync }} from "node:fs";
                    import {{ loadStreamstitchWasm }} from "{BRIDGE_PATH.resolve().as_uri()}";

                    const wasmBytes = new Uint8Array(readFileSync("{WASM_PATH.resolve().as_posix()}"));
                    const wasm = await loadStreamstitchWasm(wasmBytes);

                    const jumpTs = new Uint8Array(readFileSync("{FIXTURE_JUMP.resolve().as_posix()}"));
                    const cleanTs = new Uint8Array(readFileSync("{FIXTURE_CLEAN.resolve().as_posix()}"));

                    const auditBefore = wasm.tsAudit(jumpTs);
                    const timelineBefore = wasm.tsTimeline(jumpTs);
                    const fixedTs = wasm.tsFix(jumpTs);
                    const auditAfter = wasm.tsAudit(fixedTs);
                    const autopsy = wasm.tsAutopsy(jumpTs, fixedTs);
                    const fixedMp4 = wasm.tsRepairToMp4(jumpTs);

                    // Chaos fault injection on clean stream
                    const chaosed = wasm.tsChaosJump(cleanTs, 100, 54000);
                    const auditChaos = wasm.tsAudit(chaosed);

                    // PNG carrier pack -> unpack byte-exact inside WASM
                    const sample = cleanTs.subarray(0, 188 * 16);
                    const png = wasm.pngPack(sample, 160);
                    const unpacked = wasm.pngUnpack(png);
                    let pngExact = unpacked.length === sample.length;
                    if (pngExact) {{
                      for (let i = 0; i < sample.length; i++) {{
                        if (unpacked[i] !== sample[i]) {{ pngExact = false; break; }}
                      }}
                    }}

                    writeFileSync("{fixed_ts_out.as_posix()}", fixedTs);
                    writeFileSync("{fixed_mp4_out.as_posix()}", fixedMp4);
                    writeFileSync("{summary_out.as_posix()}", JSON.stringify({{
                      auditBefore,
                      auditAfter,
                      auditChaos,
                      autopsy,
                      timelineCount: timelineBefore.events.length,
                      pngExact,
                    }}));
                    """
                ),
                encoding="utf-8",
            )

            proc = subprocess.run(
                ["node", str(runner)],
                capture_output=True,
                text=True,
                cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, f"WASM runner failed:\n{proc.stderr}")

            summary = json.loads(summary_out.read_text(encoding="utf-8"))
            self.assertEqual(summary["auditBefore"]["verdict"], "anomalies_detected")
            self.assertGreaterEqual(summary["auditBefore"]["jump_count"], 1)
            self.assertEqual(summary["auditAfter"]["jump_count"], 0)
            self.assertGreaterEqual(summary["auditChaos"]["jump_count"], 1)
            self.assertGreater(summary["timelineCount"], 100)
            self.assertTrue(summary["pngExact"], "WASM PNG carrier round-trip mismatch")
            self.assertTrue(summary["autopsy"]["all_payloads_identical"])
            self.assertTrue(summary["autopsy"]["only_timestamps_modified"])
            self.assertGreater(summary["autopsy"]["video_frames_total"], 0)
            self.assertEqual(
                summary["autopsy"]["video_frames_identical"],
                summary["autopsy"]["video_frames_total"],
            )
            self.assertEqual(
                summary["autopsy"]["video_digest_before"],
                summary["autopsy"]["video_digest_after"],
            )
            self.assertGreater(summary["autopsy"]["bytes_changed"], 0)

            # Byte-identical tsFix parity with Python reference
            want_ts = tsfix.fix_timestamps(FIXTURE_JUMP.read_bytes())
            self.assertEqual(fixed_ts_out.read_bytes(), want_ts)

            # Valid zero-FFmpeg MP4 produced inside WASM with 0 video outliers
            mp4_report = diag_out.analyze_mp4(fixed_mp4_out.read_bytes())
            self.assertEqual(len(mp4_report["tracks"]), 2)
            self.assertEqual(mp4_report["tracks"][0]["outlier_count"], 0)

    def test_web_serve_blocks_path_traversal(self) -> None:
        serve = _load(ROOT / "web" / "serve.py", "streamstitch_web_serve_test")
        self.assertIsNotNone(serve.resolve_safe_path("/"))
        self.assertIsNotNone(serve.resolve_safe_path("/index.html"))
        self.assertIsNone(serve.resolve_safe_path("/fixtures/../../../etc/passwd"))
        self.assertIsNone(serve.resolve_safe_path("/fixtures/%2e%2e/%2e%2e/%2e%2e/etc/passwd"))
        self.assertIsNone(serve.resolve_safe_path("/wasm/../../Cargo.toml"))
        self.assertIsNone(serve.resolve_safe_path("/../Cargo.toml"))


if __name__ == "__main__":
    unittest.main()
