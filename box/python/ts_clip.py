"""MPEG-TS helpers for the stadium box: track layout, clean joins, and keyframe cuts."""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

PACKET = 188
SYNC = 0x47
PAT_PID = 0
TICKS_PER_SEC = 90_000
H264_STREAM_TYPE = 0x1B
AAC_STREAM_TYPE = 0x0F
NAL_SLICE = 1
NAL_IDR = 5


def load_tsfix():
    """Load the shared repair engine from repair/python (it is not a package)."""
    name = "streamstitch_tsfix_box"
    if name in sys.modules:
        return sys.modules[name]
    path = Path(__file__).resolve().parents[2] / "repair" / "python" / "tsfix.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


tsfix = load_tsfix()


@dataclass(frozen=True)
class Layout:
    """PIDs of the first program in a stream."""

    program: int
    pmt_pid: int
    video_pid: Optional[int]
    audio_pid: Optional[int]
    video_type: Optional[int]
    audio_type: Optional[int]


def _pid(data: bytes, base: int) -> int:
    return ((data[base + 1] & 0x1F) << 8) | data[base + 2]


def _starts_unit(data: bytes, base: int) -> bool:
    return bool(data[base + 1] & 0x40)


def _has_payload(data: bytes, base: int) -> bool:
    return bool(data[base + 3] & 0x10)


def _payload(data: bytes, base: int) -> int:
    """Offset of the payload inside `data`, or the packet end when there is none."""
    if not _has_payload(data, base):
        return base + PACKET
    if data[base + 3] & 0x20:
        return min(base + PACKET, base + 5 + data[base + 4])
    return base + 4


def packets(data: bytes) -> Iterator[int]:
    """Offsets of all well-formed packets."""
    for base in range(0, len(data) - PACKET + 1, PACKET):
        if data[base] == SYNC:
            yield base


def looks_like_ts(data: bytes) -> bool:
    """False for encrypted, truncated-to-nothing, or non-TS bodies."""
    head = data[: PACKET * 5 : PACKET]
    return len(data) >= PACKET and all(b == SYNC for b in head)


def _section(data: bytes, base: int, table_id: int) -> Optional[tuple[int, int]]:
    """(start, end without CRC) of a single-packet PSI section."""
    start = _payload(data, base)
    limit = base + PACKET
    if start >= limit:
        return None
    start += 1 + data[start]
    if start + 3 > limit or data[start] != table_id:
        return None
    end = start + 3 + (((data[start + 1] & 0x0F) << 8) | data[start + 2]) - 4
    return (start, end) if end <= limit else None


def read_layout(data: bytes) -> Optional[Layout]:
    program = pmt_pid = None
    for base in packets(data):
        if not _starts_unit(data, base):
            continue
        pid = _pid(data, base)
        if pid == PAT_PID and pmt_pid is None:
            sec = _section(data, base, 0x00)
            if sec is None:
                continue
            for pos in range(sec[0] + 8, sec[1] - 3, 4):
                number = (data[pos] << 8) | data[pos + 1]
                if number:
                    program = number
                    pmt_pid = ((data[pos + 2] & 0x1F) << 8) | data[pos + 3]
                    break
        elif pid == pmt_pid and program is not None:
            sec = _section(data, base, 0x02)
            if sec is None:
                continue
            pos = sec[0] + 12 + (((data[sec[0] + 10] & 0x0F) << 8) | data[sec[0] + 11])
            video = audio = (None, None)
            while pos + 5 <= sec[1]:
                kind = data[pos]
                elem = ((data[pos + 1] & 0x1F) << 8) | data[pos + 2]
                if kind == H264_STREAM_TYPE and video[0] is None:
                    video = (elem, kind)
                elif kind == AAC_STREAM_TYPE and audio[0] is None:
                    audio = (elem, kind)
                pos += 5 + (((data[pos + 3] & 0x0F) << 8) | data[pos + 4])
            return Layout(program, pmt_pid, video[0], audio[0], video[1], audio[1])
    return None


class ContinuityJoiner:
    """Renumber continuity counters across splices, leaving real packet loss visible."""

    def __init__(self) -> None:
        self._last: dict[int, int] = {}
        self._shift: dict[int, int] = {}

    def join(self, data: bytes, spliced: bool) -> bytes:
        out = bytearray(data)
        pending = set(self._last) if spliced else set()
        for base in packets(data):
            pid = _pid(data, base)
            if pid == tsfix.TS_NULL_PID:
                continue
            cc = data[base + 3] & 0x0F
            if pid in pending:
                pending.discard(pid)
                want = self._last[pid] + (1 if _has_payload(data, base) else 0)
                self._shift[pid] = (want - cc) & 0x0F
            cc = (cc + self._shift.get(pid, 0)) & 0x0F
            out[base + 3] = (out[base + 3] & 0xF0) | cc
            self._last[pid] = cc
        return bytes(out)


@dataclass(frozen=True)
class Frame:
    """One video access unit: where it starts, its decode time, and if it is an IDR."""

    offset: int
    ticks: int
    keyframe: bool


def _first_slice_type(es: bytes) -> Optional[int]:
    """NAL type of the first coded slice in an Annex B buffer."""
    pos = es.find(b"\x00\x00\x01")
    while pos != -1 and pos + 3 < len(es):
        kind = es[pos + 3] & 0x1F
        if kind in (NAL_SLICE, NAL_IDR):
            return kind
        pos = es.find(b"\x00\x00\x01", pos + 3)
    return None


def video_frames(data: bytes, video_pid: int) -> list[Frame]:
    """Every video frame; `ticks` count up from the first frame (33-bit wrap safe)."""
    starts: list[tuple[int, int]] = []
    units: list[bytearray] = []
    decided: list[Optional[int]] = []
    for base in packets(data):
        if _pid(data, base) != video_pid:
            continue
        body = _payload(data, base)
        if _starts_unit(data, base):
            times = tsfix._parse_pes_timestamps(data, body, base + PACKET)
            if times is None:
                continue
            starts.append((base, times[4]))
            units.append(bytearray())
            decided.append(None)
            body += 9 + data[body + 8]
        if units and decided[-1] is None:
            units[-1] += data[body : base + PACKET]
            decided[-1] = _first_slice_type(bytes(units[-1]))
    frames: list[Frame] = []
    ticks = 0
    for i, (offset, stamp) in enumerate(starts):
        if i:
            ticks += tsfix._signed_delta(starts[i - 1][1], stamp)
        frames.append(Frame(offset, ticks, decided[i] == NAL_IDR))
    return frames


def _psi_packets(data: bytes, layout: Layout) -> bytes:
    """First PAT and PMT packets, so a clip can start anywhere."""
    found: dict[int, bytes] = {}
    for base in packets(data):
        pid = _pid(data, base)
        if pid in (PAT_PID, layout.pmt_pid) and pid not in found and _starts_unit(data, base):
            found[pid] = data[base : base + PACKET]
            if len(found) == 2:
                break
    return b"".join(found[p] for p in (PAT_PID, layout.pmt_pid) if p in found)


def cut_clip(data: bytes, layout: Layout, seconds: float, ago: float = 0.0) -> bytes:
    """
    Cut the `seconds` that end `ago` seconds before the end of `data`.

    The clip starts on the last keyframe at or before the requested start, so it
    decodes cleanly from its first frame and may be slightly longer than asked.
    """
    if layout.video_pid is None:
        raise ValueError("stream has no H.264 video")
    frames = video_frames(data, layout.video_pid)
    keys = [f for f in frames if f.keyframe]
    if not keys:
        raise ValueError("no keyframe in the buffer yet")
    end_ticks = frames[-1].ticks - ago * TICKS_PER_SEC
    start_ticks = end_ticks - seconds * TICKS_PER_SEC
    start = next((f for f in reversed(keys) if f.ticks <= start_ticks), keys[0])
    stop = next((f.offset for f in frames if f.ticks > end_ticks), len(data)) if ago > 0 else len(data)
    if stop <= start.offset:
        raise ValueError("nothing in the buffer that far back")

    bases = [b for b in packets(data) if start.offset <= b < stop]
    # Other tracks: drop the partial unit at the front, and at the back when cut mid-stream.
    first_unit: dict[int, int] = {}
    last_unit: dict[int, int] = {}
    for base in bases:
        if _starts_unit(data, base):
            pid = _pid(data, base)
            first_unit.setdefault(pid, base)
            last_unit[pid] = base
    out = bytearray(_psi_packets(data, layout))
    for base in bases:
        pid = _pid(data, base)
        if pid != layout.video_pid:
            if base < first_unit.get(pid, stop):
                continue
            if ago > 0 and pid == layout.audio_pid and base >= last_unit[pid]:
                continue
        out += data[base : base + PACKET]
    return bytes(out)
