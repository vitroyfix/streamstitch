#!/usr/bin/env python3
"""Forensic container integrity auditor & CI contract gate (StreamLens).

Inspects MPEG-TS or MP4 streams for cadence-relative splices, continuity gaps
(dropped packets), PCR jumps/drift, A/V skew drift, and MP4 stts outlier
frames. Supports machine-checked CI assertions (exit 0 = pass, 1 = violation).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Set

TS_PACKET_SIZE = 188
TS_SYNC = 0x47
TS_NULL_PID = 0x1FFF
PTS_MOD = 1 << 33
CLOCK_HZ = 90_000
JUMP_THRESHOLD = 45_000
# Audio and video ending this much further apart than they started = lost sync.
AV_DESYNC_TICKS = 3 * CLOCK_HZ

_NO_PTS_DTS_STREAM_IDS = frozenset(
    {0xBC, 0xBE, 0xBF, 0xF0, 0xF1, 0xF2, 0xF8, 0xFF}
)
_AC3_REG_IDS = (b"AC-3", b"EAC3")


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# The auditor judges steps with the repairer's own rule.
_tsfix = _load_module(
    "streamstitch_tsfix_audit",
    Path(__file__).resolve().parents[2] / "repair" / "python" / "tsfix.py",
)


def _signed_delta(prev: int, curr: int) -> int:
    raw = (curr - prev) % PTS_MOD
    if raw > (PTS_MOD >> 1):
        return raw - PTS_MOD
    return raw


def _read_pts(pkt: bytes, off: int) -> int:
    return (
        ((pkt[off] & 0x0E) << 29)
        | (pkt[off + 1] << 22)
        | ((pkt[off + 2] & 0xFE) << 14)
        | (pkt[off + 3] << 7)
        | ((pkt[off + 4] & 0xFE) >> 1)
    )


def _payload_offset(pkt: bytes) -> Optional[int]:
    afc = (pkt[3] >> 4) & 0x03
    if afc in (0, 2):
        return None
    if afc == 1:
        return 4
    return 5 + pkt[4]


def _pcr_base_from_packet(pkt: bytes) -> Optional[int]:
    afc = (pkt[3] >> 4) & 0x03
    if afc not in (2, 3):
        return None
    if pkt[4] < 7 or not (pkt[5] & 0x10):
        return None
    return (
        (pkt[6] << 25)
        | (pkt[7] << 17)
        | (pkt[8] << 9)
        | (pkt[9] << 1)
        | (pkt[10] >> 7)
    )


def _parse_pat(pkt: bytes, payload_off: int, pmt_pids: Set[int]) -> int:
    if payload_off >= TS_PACKET_SIZE:
        return 0
    sec = payload_off + 1 + pkt[payload_off]
    if sec + 3 > TS_PACKET_SIZE or pkt[sec] != 0x00 or (pkt[sec + 1] & 0x80) == 0:
        return 0
    sec_len = ((pkt[sec + 1] & 0x0F) << 8) | pkt[sec + 2]
    sec_end = sec + 3 + sec_len
    if sec_len < 9 or sec_end > TS_PACKET_SIZE:
        return 0
    body_end = sec_end - 4
    pos = sec + 8
    programs = 0
    while pos + 4 <= body_end:
        prog = (pkt[pos] << 8) | pkt[pos + 1]
        prog_pid = ((pkt[pos + 2] & 0x1F) << 8) | pkt[pos + 3]
        if prog != 0:
            pmt_pids.add(prog_pid)
            programs += 1
        pos += 4
    return programs


def _descriptors_indicate_ac3(pkt: bytes, start: int, end: int) -> bool:
    pos = start
    while pos + 2 <= end:
        tag = pkt[pos]
        dlen = pkt[pos + 1]
        if pos + 2 + dlen > end:
            break
        if tag in (0x6A, 0x7A):
            return True
        if tag == 0x05 and dlen >= 4 and pkt[pos + 2 : pos + 6] in _AC3_REG_IDS:
            return True
        pos += 2 + dlen
    return False


def _parse_pmt(pkt: bytes, payload_off: int, ac3_pids: Set[int]) -> None:
    if payload_off >= TS_PACKET_SIZE:
        return
    sec = payload_off + 1 + pkt[payload_off]
    if sec + 3 > TS_PACKET_SIZE or pkt[sec] != 0x02 or (pkt[sec + 1] & 0x80) == 0:
        return
    sec_len = ((pkt[sec + 1] & 0x0F) << 8) | pkt[sec + 2]
    sec_end = sec + 3 + sec_len
    if sec_len < 13 or sec_end > TS_PACKET_SIZE:
        return
    body_end = sec_end - 4
    if sec + 12 > body_end:
        return
    prog_info_len = ((pkt[sec + 10] & 0x0F) << 8) | pkt[sec + 11]
    pos = sec + 12 + prog_info_len
    while pos + 5 <= body_end:
        stream_type = pkt[pos]
        elem_pid = ((pkt[pos + 1] & 0x1F) << 8) | pkt[pos + 2]
        es_info_len = ((pkt[pos + 3] & 0x0F) << 8) | pkt[pos + 4]
        d_start = pos + 5
        d_end = d_start + es_info_len
        if d_end > body_end:
            break
        is_ac3 = stream_type in (0x81, 0x87) or (
            stream_type == 0x06 and _descriptors_indicate_ac3(pkt, d_start, d_end)
        )
        if is_ac3:
            ac3_pids.add(elem_pid)
        else:
            ac3_pids.discard(elem_pid)
        pos = d_end


def _parse_pes_header(pkt: bytes, off: int) -> Optional[tuple[int, int]]:
    if off + 9 > TS_PACKET_SIZE:
        return None
    if pkt[off : off + 3] != b"\x00\x00\x01":
        return None
    stream_id = pkt[off + 3]
    if stream_id in _NO_PTS_DTS_STREAM_IDS:
        return None
    pts_dts_flags = (pkt[off + 7] >> 6) & 0x03
    hdr_len = pkt[off + 8]
    start = off + 9
    if start + hdr_len > TS_PACKET_SIZE:
        return None
    if pts_dts_flags == 0x02 and hdr_len >= 5:
        return stream_id, _read_pts(pkt, start)
    if pts_dts_flags == 0x03 and hdr_len >= 10:
        return stream_id, _read_pts(pkt, start + 5)
    return None


def _classify_stream_id(stream_id: int, pid: int, ac3_pids: Set[int]) -> str:
    if 0xE0 <= stream_id <= 0xEF:
        return "video"
    if 0xC0 <= stream_id <= 0xDF:
        return "audio"
    if stream_id == 0xBD and pid in ac3_pids:
        return "audio_ac3"
    return "subtitle_or_private"


def _pcr_step_explained(rule: Any, clock_then: Optional[int], delta: int) -> bool:
    """True if a long PCR step matches what the tracks played meanwhile."""
    if clock_then is None:
        return False
    advance = _signed_delta(clock_then, rule.clock(clock_then))
    return abs(delta - advance) <= JUMP_THRESHOLD // 2


def audit_mpegts(data: bytes) -> dict[str, Any]:
    """Run a full forensic container audit on an MPEG-TS byte string."""
    n_packets = len(data) // TS_PACKET_SIZE
    pid_info: Dict[int, dict[str, Any]] = {}
    timeline_rule = _tsfix.Timeline()
    # Per PID, the total of the jumps already reported, so one splice is
    # reported once per track and later steps are judged on a healed timeline.
    healed: Dict[int, int] = {}
    prev_pcr: Dict[int, int] = {}
    clock_at_pcr: Dict[int, Optional[int]] = {}
    prev_cc: Dict[int, int] = {}
    pmt_pids: Set[int] = set()
    ac3_pids: Set[int] = set()
    findings: list[dict[str, Any]] = []

    last_pcr_global: Optional[int] = None
    max_pcr_drift_ticks: Optional[int] = None

    primary_video_pid: Optional[int] = None
    primary_audio_pid: Optional[int] = None
    last_video_ts: Optional[int] = None
    last_audio_ts: Optional[int] = None
    first_video_ts: Optional[int] = None
    first_audio_ts: Optional[int] = None
    last_audio_index = 0
    initial_av_skew_ms: Optional[float] = None
    final_av_skew_ms: Optional[float] = None
    max_av_skew_ms: Optional[float] = None

    valid_sync_packets = 0
    bad_sync_packets = 0

    for idx in range(n_packets):
        pkt = data[idx * TS_PACKET_SIZE : (idx + 1) * TS_PACKET_SIZE]
        if pkt[0] != TS_SYNC:
            bad_sync_packets += 1
            if bad_sync_packets <= 8:
                findings.append({"kind": "invalid_sync", "packet_index": idx, "pid": 0})
            continue
        valid_sync_packets += 1
        pid = ((pkt[1] & 0x1F) << 8) | pkt[2]
        pusi = (pkt[1] >> 6) & 0x01
        afc = (pkt[3] >> 4) & 0x03
        cc = pkt[3] & 0x0F

        entry = pid_info.get(pid)
        if entry is None:
            role = "null" if pid == TS_NULL_PID else ("psi" if pid == 0x0000 else "other")
            entry = {
                "pid": pid,
                "role": role,
                "packets": 0,
                "pes_samples": 0,
                "pcr_samples": 0,
                "typical_step_ticks": None,
                "jumps": 0,
                "pcr_jumps": 0,
                "continuity_errors": 0,
                "estimated_dropped_packets": 0,
            }
            pid_info[pid] = entry
        entry["packets"] += 1

        discontinuity = afc in (2, 3) and pkt[4] >= 1 and (pkt[5] & 0x80) != 0
        if pid != TS_NULL_PID:
            if afc in (1, 3):
                prev = prev_cc.get(pid)
                if prev is not None and not discontinuity and cc != prev and cc != ((prev + 1) & 0x0F):
                    expected = (prev + 1) & 0x0F
                    dropped = (cc - expected) & 0x0F
                    entry["continuity_errors"] += 1
                    entry["estimated_dropped_packets"] += dropped
                    findings.append(
                        {
                            "kind": "continuity_gap",
                            "packet_index": idx,
                            "pid": pid,
                            "expected_cc": expected,
                            "actual_cc": cc,
                            "estimated_dropped": dropped,
                        }
                    )
                prev_cc[pid] = cc
            elif discontinuity:
                prev_cc.pop(pid, None)

        pcr_base = _pcr_base_from_packet(pkt)
        if pcr_base is not None:
            entry["pcr_samples"] += 1
            prev = prev_pcr.get(pid)
            if prev is not None:
                delta = _signed_delta(prev, pcr_base)
                if (
                    not discontinuity
                    and abs(delta) > JUMP_THRESHOLD
                    and not _pcr_step_explained(timeline_rule, clock_at_pcr[pid], delta)
                ):
                    entry["pcr_jumps"] += 1
                    findings.append(
                        {
                            "kind": "pcr_jump",
                            "packet_index": idx,
                            "pid": pid,
                            "delta_ticks": delta,
                            "missing_sec": round(delta / CLOCK_HZ, 6),
                        }
                    )
            prev_pcr[pid] = pcr_base
            clock_at_pcr[pid] = timeline_rule.clock(pcr_base)
            last_pcr_global = pcr_base

        if pusi:
            payload_off = _payload_offset(pkt)
            if payload_off is not None and payload_off < TS_PACKET_SIZE:
                if pid == 0x0000:
                    if _parse_pat(pkt, payload_off, pmt_pids) > 1:
                        timeline_rule.multi_program = True
                elif pid in pmt_pids:
                    entry["role"] = "psi"
                    _parse_pmt(pkt, payload_off, ac3_pids)
                else:
                    parsed = _parse_pes_header(pkt, payload_off)
                    if parsed is not None:
                        stream_id, timeline = parsed
                        role = _classify_stream_id(stream_id, pid, ac3_pids)
                        entry["role"] = role
                        entry["pes_samples"] += 1

                        if last_pcr_global is not None:
                            drift = abs(_signed_delta(last_pcr_global, timeline))
                            if max_pcr_drift_ticks is None or drift > max_pcr_drift_ticks:
                                max_pcr_drift_ticks = drift

                        if role in ("video", "audio", "audio_ac3"):
                            ts = (timeline - healed.get(pid, 0)) % PTS_MOD
                            returning = timeline_rule.is_returning(pid, ts)
                            target = timeline_rule.jump_target(pid, ts)
                            if target is not None:
                                entry["jumps"] += 1
                                base = timeline_rule.last.get(pid)
                                if base is None:
                                    base = timeline_rule.clock(ts, pid)
                                delta = _signed_delta(base, ts)
                                excess = _signed_delta(target, ts)
                                findings.append(
                                    {
                                        "kind": (
                                            "forward_jump" if delta > 0 else "backward_jump"
                                        ),
                                        "packet_index": idx,
                                        "pid": pid,
                                        "delta_ticks": delta,
                                        "missing_sec": round(excess / CLOCK_HZ, 6),
                                    }
                                )
                                healed[pid] = (timeline - target) % PTS_MOD
                                ts = target
                            timeline_rule.accept(
                                pid,
                                ts,
                                learn=not (target is not None or returning),
                                returning=returning,
                            )

                            if role == "video":
                                if primary_video_pid is None:
                                    primary_video_pid = pid
                                if pid == primary_video_pid:
                                    last_video_ts = timeline
                                    if first_video_ts is None:
                                        first_video_ts = timeline
                            elif role in ("audio", "audio_ac3"):
                                if primary_audio_pid is None:
                                    primary_audio_pid = pid
                                if pid == primary_audio_pid:
                                    last_audio_ts = timeline
                                    last_audio_index = idx
                                    if first_audio_ts is None:
                                        first_audio_ts = timeline

                            if last_video_ts is not None and last_audio_ts is not None:
                                skew_ms = _signed_delta(last_video_ts, last_audio_ts) / 90.0
                                if initial_av_skew_ms is None:
                                    initial_av_skew_ms = skew_ms
                                final_av_skew_ms = skew_ms
                                abs_ms = abs(skew_ms)
                                if max_av_skew_ms is None or abs_ms > max_av_skew_ms:
                                    max_av_skew_ms = abs_ms

    av_desync_count = 0
    if (
        first_video_ts is not None
        and last_video_ts is not None
        and first_audio_ts is not None
        and last_audio_ts is not None
    ):
        slip = _signed_delta(last_video_ts, last_audio_ts) - _signed_delta(
            first_video_ts, first_audio_ts
        )
        if abs(slip) > AV_DESYNC_TICKS:
            av_desync_count = 1
            findings.append(
                {
                    "kind": "av_desync",
                    "packet_index": last_audio_index,
                    "pid": primary_audio_pid,
                    "delta_ticks": slip,
                    "missing_sec": round(slip / CLOCK_HZ, 6),
                }
            )

    pids_out = []
    jump_count = 0
    pcr_jump_count = 0
    continuity_error_count = 0
    estimated_dropped_packets = 0
    for pid in sorted(pid_info):
        info = pid_info[pid]
        if timeline_rule.recent.get(pid):
            info["typical_step_ticks"] = timeline_rule.typical(pid)
        jump_count += info["jumps"]
        pcr_jump_count += info["pcr_jumps"]
        continuity_error_count += info["continuity_errors"]
        estimated_dropped_packets += info["estimated_dropped_packets"]
        pids_out.append(info)

    av_skew_drift_ms = (
        abs(final_av_skew_ms - initial_av_skew_ms)
        if initial_av_skew_ms is not None and final_av_skew_ms is not None
        else None
    )
    max_pcr_drift_ms = (
        max_pcr_drift_ticks / 90.0 if max_pcr_drift_ticks is not None else None
    )

    if valid_sync_packets == 0 or bad_sync_packets > 0:
        verdict = "invalid_stream"
    elif (
        jump_count == 0
        and pcr_jump_count == 0
        and continuity_error_count == 0
        and av_desync_count == 0
    ):
        verdict = "clean"
    else:
        verdict = "anomalies_detected"

    return {
        "format": "mpegts",
        "packets": n_packets,
        "clock_hz": CLOCK_HZ,
        "pids": pids_out,
        "jump_count": jump_count,
        "pcr_jump_count": pcr_jump_count,
        "continuity_error_count": continuity_error_count,
        "estimated_dropped_packets": estimated_dropped_packets,
        "av_desync_count": av_desync_count,
        "initial_av_skew_ms": initial_av_skew_ms,
        "final_av_skew_ms": final_av_skew_ms,
        "max_av_skew_ms": max_av_skew_ms,
        "av_skew_drift_ms": av_skew_drift_ms,
        "max_pcr_drift_ms": max_pcr_drift_ms,
        "findings": findings,
        "verdict": verdict,
    }


def _load_diag_out():
    return _load_module(
        "streamstitch_diag_out", Path(__file__).resolve().parent / "diag_out.py"
    )


def audit_mp4(data: bytes) -> dict[str, Any]:
    """Audit an MP4 file for stts sample-duration outliers (frozen frames)."""
    diag_out = _load_diag_out()
    raw = diag_out.analyze_mp4(data)
    total_outliers = sum(t["outlier_count"] for t in raw["tracks"])
    findings = []
    for t in raw["tracks"]:
        for f in t["frames"]:
            if f["outlier"]:
                findings.append(
                    {
                        "kind": "stts_outlier",
                        "track_id": t["track_id"],
                        "sample_index": f["sample_index"],
                        "duration": f["duration"],
                        "duration_sec": f["duration_sec"],
                        "modal_duration": t["modal_duration"],
                    }
                )
    return {
        "format": "mp4",
        "tracks": raw["tracks"],
        "stts_outlier_count": total_outliers,
        "findings": findings,
        "verdict": "clean" if total_outliers == 0 else "anomalies_detected",
    }


def evaluate_policy(report: dict[str, Any], policy: dict[str, Any]) -> list[str]:
    """Check an audit report against CI assertion thresholds; return violation strings."""
    violations: list[str] = []
    fmt = report.get("format", "mpegts")
    if fmt == "mpegts":
        if report.get("verdict") == "invalid_stream":
            violations.append("invalid_stream: no valid 0x47 MPEG-TS packets or bad sync bytes")
        if policy.get("max_jumps") is not None and report["jump_count"] > policy["max_jumps"]:
            violations.append(
                f"jump_count {report['jump_count']} > max_jumps {policy['max_jumps']}"
            )
        if (
            policy.get("max_pcr_jumps") is not None
            and report["pcr_jump_count"] > policy["max_pcr_jumps"]
        ):
            violations.append(
                f"pcr_jump_count {report['pcr_jump_count']} > max_pcr_jumps {policy['max_pcr_jumps']}"
            )
        if (
            policy.get("max_continuity_errors") is not None
            and report["continuity_error_count"] > policy["max_continuity_errors"]
        ):
            violations.append(
                f"continuity_error_count {report['continuity_error_count']} "
                f"> max_continuity_errors {policy['max_continuity_errors']}"
            )
        if (
            policy.get("max_av_desyncs") is not None
            and report["av_desync_count"] > policy["max_av_desyncs"]
        ):
            violations.append(
                f"av_desync_count {report['av_desync_count']} "
                f"> max_av_desyncs {policy['max_av_desyncs']}"
            )
        if (
            policy.get("max_av_skew_ms") is not None
            and report.get("max_av_skew_ms") is not None
            and report["max_av_skew_ms"] > policy["max_av_skew_ms"]
        ):
            violations.append(
                f"max_av_skew_ms {report['max_av_skew_ms']:.3f} > {policy['max_av_skew_ms']:.3f}"
            )
        if (
            policy.get("max_av_skew_drift_ms") is not None
            and report.get("av_skew_drift_ms") is not None
            and report["av_skew_drift_ms"] > policy["max_av_skew_drift_ms"]
        ):
            violations.append(
                f"av_skew_drift_ms {report['av_skew_drift_ms']:.3f} "
                f"> {policy['max_av_skew_drift_ms']:.3f}"
            )
        if (
            policy.get("max_pcr_drift_ms") is not None
            and report.get("max_pcr_drift_ms") is not None
            and report["max_pcr_drift_ms"] > policy["max_pcr_drift_ms"]
        ):
            violations.append(
                f"max_pcr_drift_ms {report['max_pcr_drift_ms']:.3f} "
                f"> {policy['max_pcr_drift_ms']:.3f}"
            )
    elif fmt == "mp4":
        if (
            policy.get("max_stts_outliers") is not None
            and report["stts_outlier_count"] > policy["max_stts_outliers"]
        ):
            violations.append(
                f"stts_outlier_count {report['stts_outlier_count']} "
                f"> max_stts_outliers {policy['max_stts_outliers']}"
            )
    return violations


def _detect_format(data: bytes, path: Path) -> str:
    if len(data) >= 8 and data[4:8] in (b"ftyp", b"moov", b"mdat", b"free"):
        return "mp4"
    if path.suffix.lower() in (".mp4", ".m4v", ".m4a", ".mov"):
        return "mp4"
    return "mpegts"


def format_human_report(report: dict[str, Any], violations: list[str]) -> str:
    lines = [f"StreamLens Forensic Audit ({report['format']}) — verdict: {report['verdict'].upper()}"]
    if report["format"] == "mpegts":
        lines.append(
            f"  packets={report['packets']} jumps={report['jump_count']} "
            f"pcr_jumps={report['pcr_jump_count']} "
            f"continuity_errors={report['continuity_error_count']} "
            f"(~{report['estimated_dropped_packets']} dropped)"
        )
        if report["av_skew_drift_ms"] is not None:
            lines.append(
                f"  av_skew: initial={report['initial_av_skew_ms']:.2f} ms, "
                f"final={report['final_av_skew_ms']:.2f} ms, "
                f"max={report['max_av_skew_ms']:.2f} ms, "
                f"drift={report['av_skew_drift_ms']:.2f} ms"
            )
        if report["max_pcr_drift_ms"] is not None:
            lines.append(f"  max_pcr_drift: {report['max_pcr_drift_ms']:.2f} ms")
        lines.append("")
        lines.append("PIDs:")
        for p in report["pids"]:
            typ = "-" if p["typical_step_ticks"] is None else str(p["typical_step_ticks"])
            lines.append(
                f"  0x{p['pid']:04x} ({p['role']}): pkts={p['packets']} pes={p['pes_samples']} "
                f"pcr={p['pcr_samples']} typical={typ} jumps={p['jumps']} "
                f"cc_err={p['continuity_errors']}"
            )
    else:
        lines.append(
            f"  tracks={len(report['tracks'])} stts_outliers={report['stts_outlier_count']}"
        )
    if report["findings"]:
        lines.append("")
        lines.append(f"Findings ({len(report['findings'])}):")
        for f in report["findings"]:
            lines.append(f"  - {f}")
    if violations:
        lines.append("")
        lines.append("CI Assertion Failures:")
        for v in violations:
            lines.append(f"  FAIL: {v}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Forensic MPEG-TS/MP4 container auditor and CI contract gate (StreamLens)."
    )
    parser.add_argument("input", type=Path, help="Input MPEG-TS or MP4 file")
    parser.add_argument(
        "--format",
        choices=("auto", "mpegts", "mp4"),
        default="auto",
        help="Input container format (default: auto)",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail (exit 1) if any jump, PCR jump, continuity gap, A/V desync, or stts outlier exists",
    )
    parser.add_argument("--max-jumps", type=int, default=None)
    parser.add_argument("--max-pcr-jumps", type=int, default=None)
    parser.add_argument("--max-continuity-errors", type=int, default=None)
    parser.add_argument("--max-av-skew-ms", type=float, default=None)
    parser.add_argument("--max-av-skew-drift-ms", type=float, default=None)
    parser.add_argument("--max-pcr-drift-ms", type=float, default=None)
    parser.add_argument("--max-stts-outliers", type=int, default=None)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    data = args.input.read_bytes()
    fmt = _detect_format(data, args.input) if args.format == "auto" else args.format
    report = audit_mp4(data) if fmt == "mp4" else audit_mpegts(data)

    policy: dict[str, Any] = {
        "max_jumps": args.max_jumps,
        "max_pcr_jumps": args.max_pcr_jumps,
        "max_continuity_errors": args.max_continuity_errors,
        "max_av_desyncs": None,
        "max_av_skew_ms": args.max_av_skew_ms,
        "max_av_skew_drift_ms": args.max_av_skew_drift_ms,
        "max_pcr_drift_ms": args.max_pcr_drift_ms,
        "max_stts_outliers": args.max_stts_outliers,
    }
    if args.strict:
        for key in (
            "max_jumps",
            "max_pcr_jumps",
            "max_continuity_errors",
            "max_av_desyncs",
            "max_stts_outliers",
        ):
            if policy[key] is None:
                policy[key] = 0

    violations = evaluate_policy(report, policy)
    report["assertions_passed"] = len(violations) == 0
    report["violations"] = violations

    if args.json:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_human_report(report, violations))
    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
