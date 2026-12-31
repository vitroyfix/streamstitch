#!/usr/bin/env python3
"""Tests for StreamChaos (inject_fault.py / chaos-rust / TS) and StreamLens (audit_stream.py / inspect-rust --audit / TS)."""

from __future__ import annotations

import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

from make_cross_fixtures import make_pes_packet  # noqa: E402
from test_inspect import _build_minimal_mp4  # noqa: E402

STREAM_UTILS = ROOT / "packages" / "stream-utils" / "src" / "index.ts"
CHAOS_RUST = ROOT / "target" / "debug" / "chaos-rust"
INSPECT_RUST = ROOT / "target" / "debug" / "inspect-rust"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


chaos = _load(ROOT / "chaos" / "python" / "inject_fault.py", "inject_fault")
audit = _load(ROOT / "inspect" / "python" / "audit_stream.py", "audit_stream")
tsfix = _load(ROOT / "repair" / "python" / "tsfix.py", "streamstitch_tsfix_phase2")


def _clean_av_stream(frames: int = 12) -> bytes:
    """Healthy 25 fps video (0x100) + 48 kHz audio (0x101) with PCR on video."""
    vstep, astep = 3600, 1920
    packets: list[bytes] = []
    for i in range(frames):
        v_pts = 90_000 + i * vstep
        v_dts = v_pts - 3000
        packets.append(
            make_pes_packet(
                0x100, i & 0x0F, pts=v_pts, dts=v_dts, pcr_base=v_dts, stream_id=0xE0
            )
        )
        a_pts = 90_000 + i * astep
        packets.append(make_pes_packet(0x101, i & 0x0F, pts=a_pts, stream_id=0xC0))
    return b"".join(packets)


class TestStreamChaosAndLens(unittest.TestCase):
    def test_chaos_audit_heal_audit_closed_loop(self) -> None:
        clean = _clean_av_stream(12)
        rep_clean = audit.audit_mpegts(clean)
        self.assertEqual(rep_clean["verdict"], "clean")
        self.assertEqual(rep_clean["jump_count"], 0)
        self.assertEqual(rep_clean["continuity_error_count"], 0)

        # Inject a 0.6 s forward splice + 2 dropped video packets.
        broken = chaos.inject_faults(
            clean,
            [
                {"kind": "jump", "at_packet": 10, "delta_ticks": 54_000},
                {"kind": "drop_packets", "at_packet": 14, "count": 2, "pid": 0x100},
            ],
        )
        rep_broken = audit.audit_mpegts(broken)
        self.assertEqual(rep_broken["verdict"], "anomalies_detected")
        self.assertGreaterEqual(rep_broken["jump_count"], 1)
        self.assertEqual(rep_broken["continuity_error_count"], 1)
        self.assertEqual(rep_broken["estimated_dropped_packets"], 2)

        # Repair timestamps with tsfix and re-measure with StreamLens.
        healed = tsfix.fix_timestamps(broken)
        rep_healed = audit.audit_mpegts(healed)
        self.assertEqual(rep_healed["jump_count"], 0)
        self.assertEqual(rep_healed["pcr_jump_count"], 0)
        # Packet loss remains visible forensically.
        self.assertEqual(rep_healed["continuity_error_count"], 1)

    def test_rollover_fault_is_clean_under_audit_and_tsfix(self) -> None:
        clean = _clean_av_stream(12)
        rolled = chaos.inject_faults(
            clean, [{"kind": "rollover", "at_packet": 0, "lead_ticks": 14_400}]
        )
        self.assertNotEqual(rolled, clean)
        rep = audit.audit_mpegts(rolled)
        self.assertEqual(rep["verdict"], "clean")
        self.assertEqual(rep["jump_count"], 0)
        self.assertEqual(tsfix.fix_timestamps(rolled), rolled)

    def test_av_skew_and_ci_assertion_exit_codes(self) -> None:
        # Equal cadence on video & audio so baseline A/V skew drift is 0 ms.
        packets = []
        for i in range(10):
            ts = 90_000 + i * 3600
            packets.append(make_pes_packet(0x100, i, pts=ts, pcr_base=ts, stream_id=0xE0))
            packets.append(make_pes_packet(0x101, i, pts=ts, stream_id=0xC0))
        clean = b"".join(packets)
        skewed = chaos.inject_faults(
            clean, [{"kind": "av_skew", "at_packet": 10, "pid": 0x101, "delta_ticks": 9_000}]
        )

        with tempfile.TemporaryDirectory(prefix="streamstitch_audit_") as tmp:
            clean_path = Path(tmp) / "clean.ts"
            skewed_path = Path(tmp) / "skewed.ts"
            clean_path.write_bytes(clean)
            skewed_path.write_bytes(skewed)

            out_ok = io.StringIO()
            with redirect_stdout(out_ok):
                rc_ok = audit.main(
                    [str(clean_path), "--strict", "--max-av-skew-drift-ms", "50", "--json"]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(out_ok.getvalue())["assertions_passed"])

            out_fail = io.StringIO()
            with redirect_stdout(out_fail):
                rc_fail = audit.main(
                    [str(skewed_path), "--max-av-skew-drift-ms", "50", "--json"]
                )
            self.assertEqual(rc_fail, 1)
            payload = json.loads(out_fail.getvalue())
            self.assertFalse(payload["assertions_passed"])
            self.assertGreaterEqual(payload["av_skew_drift_ms"], 99.0)

    def test_mp4_audit_ci_gate(self) -> None:
        good_mp4 = _build_minimal_mp4(timescale=90_000, stts_entries=[(5, 3600)])
        bad_mp4 = _build_minimal_mp4(timescale=90_000, stts_entries=[(3, 3600), (1, 54_000), (2, 3600)])
        with tempfile.TemporaryDirectory(prefix="streamstitch_mp4_audit_") as tmp:
            good_p = Path(tmp) / "good.mp4"
            bad_p = Path(tmp) / "bad.mp4"
            good_p.write_bytes(good_mp4)
            bad_p.write_bytes(bad_mp4)

            with redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main([str(good_p), "--strict"]), 0)
                self.assertEqual(audit.main([str(bad_p), "--strict"]), 1)

    def test_cross_language_chaos_and_audit_parity(self) -> None:
        clean = _clean_av_stream(10)
        with tempfile.TemporaryDirectory(prefix="streamstitch_chaos_cross_") as tmp:
            tmp_dir = Path(tmp)
            in_ts = tmp_dir / "clean.ts"
            in_ts.write_bytes(clean)

            # Python reference via CLI
            py_out = tmp_dir / "py.ts"
            rc = chaos.main(
                [
                    str(in_ts),
                    str(py_out),
                    "--jump",
                    "8:54000",
                    "--drop-packets",
                    "12:1:0x100",
                    "--corrupt-cc",
                    "14:3:0x101",
                    "--drop-pcr",
                    "2:1",
                ]
            )
            self.assertEqual(rc, 0)
            want = py_out.read_bytes()
            py_audit = audit.audit_mpegts(want)

            # Rust chaos-rust + inspect-rust --audit parity
            if CHAOS_RUST.is_file():
                rs_out = tmp_dir / "rs.ts"
                proc = subprocess.run(
                    [
                        str(CHAOS_RUST),
                        str(in_ts),
                        str(rs_out),
                        "--jump",
                        "8:54000",
                        "--drop-packets",
                        "12:1:0x100",
                        "--corrupt-cc",
                        "14:3:0x101",
                        "--drop-pcr",
                        "2:1",
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(rs_out.read_bytes(), want, "chaos-rust diverged from Python")

            if INSPECT_RUST.is_file():
                proc_fail = subprocess.run(
                    [str(INSPECT_RUST), "--audit", "--strict", str(py_out)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_fail.returncode, 1)
                self.assertIn("verdict=anomalies_detected", proc_fail.stdout)
                proc_ok = subprocess.run(
                    [str(INSPECT_RUST), "--audit", "--strict", str(in_ts)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
                self.assertIn("verdict=clean", proc_ok.stdout)

            # TypeScript injectFaults + auditMpegTs parity
            if shutil.which("node"):
                runner = tmp_dir / "runner.ts"
                runner.write_text(
                    textwrap.dedent(
                        f"""\
                        import {{ readFileSync, writeFileSync }} from "node:fs";
                        import {{ injectFaults, auditMpegTs }} from "{STREAM_UTILS.resolve().as_posix()}";

                        const raw = new Uint8Array(readFileSync(process.argv[2]!));
                        const mutated = injectFaults(raw, [
                          {{ kind: "jump", atPacket: 8, deltaTicks: 54000 }},
                          {{ kind: "drop_packets", atPacket: 12, count: 1, pid: 0x100 }},
                          {{ kind: "corrupt_continuity", atPacket: 14, delta: 3, pid: 0x101 }},
                          {{ kind: "drop_pcr", atPacket: 2, count: 1 }},
                        ]);
                        writeFileSync(process.argv[3]!, mutated);
                        const rep = auditMpegTs(mutated);
                        writeFileSync(process.argv[4]!, JSON.stringify(rep));
                        """
                    ),
                    encoding="utf-8",
                )
                ts_out = tmp_dir / "ts.ts"
                ts_rep = tmp_dir / "ts_rep.json"
                proc = subprocess.run(
                    [
                        "node",
                        "--experimental-strip-types",
                        str(runner),
                        str(in_ts),
                        str(ts_out),
                        str(ts_rep),
                    ],
                    capture_output=True,
                    text=True,
                    cwd=str(ROOT),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(ts_out.read_bytes(), want, "TS injectFaults diverged from Python")
                rep = json.loads(ts_rep.read_text(encoding="utf-8"))
                self.assertEqual(rep["verdict"], py_audit["verdict"])
                self.assertEqual(rep["jumpCount"], py_audit["jump_count"])
                self.assertEqual(rep["pcrJumpCount"], py_audit["pcr_jump_count"])
                self.assertEqual(
                    rep["continuityErrorCount"], py_audit["continuity_error_count"]
                )
                self.assertEqual(
                    rep["estimatedDroppedPackets"], py_audit["estimated_dropped_packets"]
                )

    def test_invalid_or_empty_input_fails_audit_across_all_languages(self) -> None:
        cases = {
            "empty.ts": b"",
            "zeros.ts": b"\x00" * (188 * 10),
            "html.ts": b"<html><body>404 Not Found</body></html>" * 10,
        }
        with tempfile.TemporaryDirectory(prefix="streamstitch_audit_invalid_") as tmp:
            tmp_dir = Path(tmp)
            for name, data in cases.items():
                p = tmp_dir / name
                p.write_bytes(data)
                rep = audit.audit_mpegts(data)
                self.assertEqual(rep["verdict"], "invalid_stream", name)
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(audit.main([str(p), "--strict"]), 1, name)

                if INSPECT_RUST.is_file():
                    proc = subprocess.run(
                        [str(INSPECT_RUST), "--audit", "--strict", str(p)],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(proc.returncode, 1, f"Rust strict should fail on {name}")
                    self.assertIn("verdict=invalid_stream", proc.stdout)

            if shutil.which("node"):
                runner = tmp_dir / "invalid_ts.ts"
                runner.write_text(
                    textwrap.dedent(
                        f"""\
                        import {{ readFileSync }} from "node:fs";
                        import {{ auditMpegTs, evaluateAuditPolicy }} from "{STREAM_UTILS.resolve().as_posix()}";

                        for (const path of process.argv.slice(2)) {{
                          const rep = auditMpegTs(new Uint8Array(readFileSync(path)));
                          const failures = evaluateAuditPolicy(rep, {{ strict: true }});
                          if (rep.verdict !== "invalid_stream" || failures.length === 0) {{
                            console.error("Unexpected pass on", path, rep, failures);
                            process.exit(1);
                          }}
                        }}
                        """
                    ),
                    encoding="utf-8",
                )
                proc = subprocess.run(
                    [
                        "node",
                        "--experimental-strip-types",
                        str(runner),
                        *[str(tmp_dir / n) for n in cases],
                    ],
                    capture_output=True,
                    text=True,
                    cwd=str(ROOT),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
