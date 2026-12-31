#!/usr/bin/env python3
"""Deterministic MPEG-TS bitstream fault injector (StreamChaos).

Injects reproducible broadcast/streaming faults into any MPEG-TS byte stream
for pipeline chaos testing, regression gates, and repair verification.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

TS_PACKET_SIZE = 188
TS_SYNC = 0x47
PTS_MOD = 1 << 33
_NO_PTS_DTS_STREAM_IDS = frozenset(
    {0xBC, 0xBE, 0xBF, 0xF0, 0xF1, 0xF2, 0xF8, 0xFF}
)


def _read_pts(buf: bytearray, off: int) -> int:
    return (
        ((buf[off] & 0x0E) << 29)
        | (buf[off + 1] << 22)
        | ((buf[off + 2] & 0xFE) << 14)
        | (buf[off + 3] << 7)
        | ((buf[off + 4] & 0xFE) >> 1)
    )


def _write_pts(buf: bytearray, off: int, ts: int, prefix: int) -> None:
    ts &= PTS_MOD - 1
    buf[off] = ((prefix & 0xF) << 4) | (((ts >> 30) & 0x7) << 1) | 0x01
    buf[off + 1] = (ts >> 22) & 0xFF
    buf[off + 2] = (((ts >> 15) & 0x7F) << 1) | 0x01
    buf[off + 3] = (ts >> 7) & 0xFF
    buf[off + 4] = ((ts & 0x7F) << 1) | 0x01


def _read_pcr_base(buf: bytearray, off: int) -> int:
    return (
        (buf[off] << 25)
        | (buf[off + 1] << 17)
        | (buf[off + 2] << 9)
        | (buf[off + 3] << 1)
        | (buf[off + 4] >> 7)
    )


def _write_pcr_base(buf: bytearray, off: int, pcr_base: int) -> None:
    pcr_base &= PTS_MOD - 1
    reserved = (buf[off + 4] >> 1) & 0x3F
    ext_hi = buf[off + 4] & 0x01
    buf[off] = (pcr_base >> 25) & 0xFF
    buf[off + 1] = (pcr_base >> 17) & 0xFF
    buf[off + 2] = (pcr_base >> 9) & 0xFF
    buf[off + 3] = (pcr_base >> 1) & 0xFF
    buf[off + 4] = ((pcr_base & 0x01) << 7) | (reserved << 1) | ext_hi


def _payload_offset(buf: bytearray, base: int) -> Optional[int]:
    afc = (buf[base + 3] >> 4) & 0x03
    if afc in (0, 2):
        return None
    if afc == 1:
        return base + 4
    return base + 5 + buf[base + 4]


def _pcr_offset(buf: bytearray, base: int) -> Optional[int]:
    afc = (buf[base + 3] >> 4) & 0x03
    if afc not in (2, 3):
        return None
    if buf[base + 4] < 7:
        return None
    if not (buf[base + 5] & 0x10):
        return None
    return base + 6


def _pes_timestamp_offsets(
    buf: bytearray, base: int
) -> tuple[Optional[int], Optional[int]]:
    if not ((buf[base + 1] >> 6) & 0x01):
        return None, None
    payload = _payload_offset(buf, base)
    packet_end = base + TS_PACKET_SIZE
    if payload is None or payload + 9 > packet_end:
        return None, None
    if buf[payload] != 0x00 or buf[payload + 1] != 0x00 or buf[payload + 2] != 0x01:
        return None, None
    if buf[payload + 3] in _NO_PTS_DTS_STREAM_IDS:
        return None, None
    pts_dts_flags = (buf[payload + 7] >> 6) & 0x03
    hdr_len = buf[payload + 8]
    data_start = payload + 9
    if data_start + hdr_len > packet_end:
        return None, None
    if pts_dts_flags == 0x02 and hdr_len >= 5:
        return data_start, None
    if pts_dts_flags == 0x03 and hdr_len >= 10:
        return data_start, data_start + 5
    return None, None


def _shift_packet_timestamps(buf: bytearray, base: int, delta_ticks: int) -> None:
    pts_off, dts_off = _pes_timestamp_offsets(buf, base)
    if pts_off is not None:
        prefix = (buf[pts_off] >> 4) & 0x0F
        _write_pts(buf, pts_off, (_read_pts(buf, pts_off) + delta_ticks) % PTS_MOD, prefix)
    if dts_off is not None:
        prefix = (buf[dts_off] >> 4) & 0x0F
        _write_pts(buf, dts_off, (_read_pts(buf, dts_off) + delta_ticks) % PTS_MOD, prefix)
    pcr_off = _pcr_offset(buf, base)
    if pcr_off is not None and pcr_off + 6 <= base + TS_PACKET_SIZE:
        _write_pcr_base(buf, pcr_off, (_read_pcr_base(buf, pcr_off) + delta_ticks) % PTS_MOD)


def _apply_jump(
    buf: bytearray, at_packet: int, delta_ticks: int, pid_filter: Optional[int] = None
) -> bytearray:
    n_packets = len(buf) // TS_PACKET_SIZE
    for idx in range(max(0, at_packet), n_packets):
        base = idx * TS_PACKET_SIZE
        if buf[base] != TS_SYNC:
            continue
        pid = ((buf[base + 1] & 0x1F) << 8) | buf[base + 2]
        if pid_filter is not None and pid != pid_filter:
            continue
        _shift_packet_timestamps(buf, base, delta_ticks)
    return buf


def _apply_rollover(buf: bytearray, at_packet: int, lead_ticks: int) -> bytearray:
    n_packets = len(buf) // TS_PACKET_SIZE
    anchor: Optional[int] = None
    for idx in range(max(0, at_packet), n_packets):
        base = idx * TS_PACKET_SIZE
        if buf[base] != TS_SYNC:
            continue
        pts_off, dts_off = _pes_timestamp_offsets(buf, base)
        if dts_off is not None:
            anchor = _read_pts(buf, dts_off)
            break
        if pts_off is not None:
            anchor = _read_pts(buf, pts_off)
            break
    if anchor is None:
        return buf
    target = (PTS_MOD - (lead_ticks % PTS_MOD)) % PTS_MOD
    shift = (target - anchor) % PTS_MOD
    return _apply_jump(buf, 0, shift, None)


def _apply_drop_packets(
    buf: bytearray, at_packet: int, count: int, pid_filter: Optional[int] = None
) -> bytearray:
    if count <= 0:
        return buf
    n_packets = len(buf) // TS_PACKET_SIZE
    tail = bytes(buf[n_packets * TS_PACKET_SIZE :])
    out = bytearray()
    dropped = 0
    for idx in range(n_packets):
        base = idx * TS_PACKET_SIZE
        pkt = buf[base : base + TS_PACKET_SIZE]
        if idx >= at_packet and dropped < count and pkt[0] == TS_SYNC:
            pid = ((pkt[1] & 0x1F) << 8) | pkt[2]
            if pid_filter is None or pid == pid_filter:
                dropped += 1
                continue
        out.extend(pkt)
    out.extend(tail)
    return out


def _apply_corrupt_continuity(
    buf: bytearray, at_packet: int, delta: int, pid_filter: Optional[int] = None
) -> bytearray:
    n_packets = len(buf) // TS_PACKET_SIZE
    for idx in range(max(0, at_packet), n_packets):
        base = idx * TS_PACKET_SIZE
        if buf[base] != TS_SYNC:
            continue
        pid = ((buf[base + 1] & 0x1F) << 8) | buf[base + 2]
        if pid_filter is not None and pid != pid_filter:
            continue
        cc = buf[base + 3] & 0x0F
        buf[base + 3] = (buf[base + 3] & 0xF0) | ((cc + delta) & 0x0F)
    return buf


def _apply_drop_pcr(
    buf: bytearray, at_packet: int, count: int, pid_filter: Optional[int] = None
) -> bytearray:
    if count <= 0:
        return buf
    n_packets = len(buf) // TS_PACKET_SIZE
    cleared = 0
    for idx in range(max(0, at_packet), n_packets):
        if cleared >= count:
            break
        base = idx * TS_PACKET_SIZE
        if buf[base] != TS_SYNC:
            continue
        pid = ((buf[base + 1] & 0x1F) << 8) | buf[base + 2]
        if pid_filter is not None and pid != pid_filter:
            continue
        if _pcr_offset(buf, base) is not None:
            buf[base + 5] &= ~0x10
            cleared += 1
    return buf


def inject_faults(data: bytes, faults: Sequence[dict[str, Any]]) -> bytes:
    """Apply a sequence of deterministic MPEG-TS faults in order.

    Supported fault dicts:
      - {"kind": "jump", "at_packet": int, "delta_ticks": int, "pid": Optional[int]}
      - {"kind": "rollover", "at_packet": int, "lead_ticks": int}
      - {"kind": "drop_packets", "at_packet": int, "count": int, "pid": Optional[int]}
      - {"kind": "corrupt_continuity", "at_packet": int, "delta": int, "pid": Optional[int]}
      - {"kind": "drop_pcr", "at_packet": int, "count": int, "pid": Optional[int]}
      - {"kind": "av_skew", "at_packet": int, "pid": int, "delta_ticks": int}
    """
    buf = bytearray(data)
    for fault in faults:
        kind = fault.get("kind")
        if kind == "jump":
            buf = _apply_jump(
                buf,
                int(fault["at_packet"]),
                int(fault["delta_ticks"]),
                None if fault.get("pid") is None else int(fault["pid"]),
            )
        elif kind == "rollover":
            buf = _apply_rollover(
                buf,
                int(fault.get("at_packet", 0)),
                int(fault["lead_ticks"]),
            )
        elif kind == "drop_packets":
            buf = _apply_drop_packets(
                buf,
                int(fault["at_packet"]),
                int(fault["count"]),
                None if fault.get("pid") is None else int(fault["pid"]),
            )
        elif kind == "corrupt_continuity":
            buf = _apply_corrupt_continuity(
                buf,
                int(fault["at_packet"]),
                int(fault["delta"]),
                None if fault.get("pid") is None else int(fault["pid"]),
            )
        elif kind == "drop_pcr":
            buf = _apply_drop_pcr(
                buf,
                int(fault["at_packet"]),
                int(fault["count"]),
                None if fault.get("pid") is None else int(fault["pid"]),
            )
        elif kind == "av_skew":
            buf = _apply_jump(
                buf,
                int(fault["at_packet"]),
                int(fault["delta_ticks"]),
                int(fault["pid"]),
            )
        else:
            raise ValueError(f"unknown chaos fault kind: {kind!r}")
    return bytes(buf)


def _parse_int(value: str) -> int:
    return int(value, 0)


def _parse_spec(spec: str, *, allow_pid: bool = True) -> tuple[int, int, Optional[int]]:
    """Parse ``at_packet:value[:pid]``."""
    parts = spec.split(":")
    if len(parts) == 2:
        return _parse_int(parts[0]), _parse_int(parts[1]), None
    if allow_pid and len(parts) == 3:
        return _parse_int(parts[0]), _parse_int(parts[1]), _parse_int(parts[2])
    raise ValueError(f"invalid fault spec {spec!r}; expected at_packet:value[:pid]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inject deterministic faults into an MPEG-TS stream (StreamChaos)."
    )
    parser.add_argument("input", type=Path, help="Input MPEG-TS path")
    parser.add_argument("output", type=Path, help="Output mutated MPEG-TS path")
    parser.add_argument(
        "--jump",
        action="append",
        default=[],
        metavar="PKT:TICKS[:PID]",
        help="Shift PTS/DTS/PCR by TICKS from packet PKT onward (optional PID)",
    )
    parser.add_argument(
        "--rollover",
        action="append",
        default=[],
        metavar="PKT:LEAD_TICKS",
        help="Shift timeline so packet PKT starts LEAD_TICKS before 2^33",
    )
    parser.add_argument(
        "--drop-packets",
        action="append",
        default=[],
        metavar="PKT:COUNT[:PID]",
        help="Drop COUNT TS packets starting at packet PKT (optional PID)",
    )
    parser.add_argument(
        "--corrupt-cc",
        action="append",
        default=[],
        metavar="PKT:DELTA[:PID]",
        help="Add DELTA (mod 16) to continuity counters from PKT onward",
    )
    parser.add_argument(
        "--drop-pcr",
        action="append",
        default=[],
        metavar="PKT:COUNT[:PID]",
        help="Clear PCR flag on COUNT PCR-bearing packets starting at PKT",
    )
    parser.add_argument(
        "--av-skew",
        action="append",
        default=[],
        metavar="PKT:TICKS:PID",
        help="Shift timestamps on one PID by TICKS from PKT onward",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print applied faults summary as JSON to stdout",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    faults: list[dict[str, Any]] = []
    for spec in args.jump:
        at_pkt, ticks, pid = _parse_spec(spec)
        faults.append({"kind": "jump", "at_packet": at_pkt, "delta_ticks": ticks, "pid": pid})
    for spec in args.rollover:
        at_pkt, lead, _ = _parse_spec(spec, allow_pid=False)
        faults.append({"kind": "rollover", "at_packet": at_pkt, "lead_ticks": lead})
    for spec in args.drop_packets:
        at_pkt, count, pid = _parse_spec(spec)
        faults.append({"kind": "drop_packets", "at_packet": at_pkt, "count": count, "pid": pid})
    for spec in args.corrupt_cc:
        at_pkt, delta, pid = _parse_spec(spec)
        faults.append({"kind": "corrupt_continuity", "at_packet": at_pkt, "delta": delta, "pid": pid})
    for spec in args.drop_pcr:
        at_pkt, count, pid = _parse_spec(spec)
        faults.append({"kind": "drop_pcr", "at_packet": at_pkt, "count": count, "pid": pid})
    for spec in args.av_skew:
        at_pkt, ticks, pid = _parse_spec(spec)
        if pid is None:
            parser.error("--av-skew requires PKT:TICKS:PID")
        faults.append({"kind": "av_skew", "at_packet": at_pkt, "delta_ticks": ticks, "pid": pid})

    data = args.input.read_bytes()
    out = inject_faults(data, faults)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(out)

    if args.json:
        json.dump(
            {
                "in_bytes": len(data),
                "out_bytes": len(out),
                "in_packets": len(data) // TS_PACKET_SIZE,
                "out_packets": len(out) // TS_PACKET_SIZE,
                "faults": faults,
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
        )
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
