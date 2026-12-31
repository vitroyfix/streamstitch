#!/usr/bin/env python3
"""Repair MPEG-TS timestamp jumps in place (188-byte packets, shared offset)."""

from __future__ import annotations

import argparse
import sys
from collections import deque
from typing import Deque, Dict, Optional, Set

TS_PACKET_SIZE = 188
TS_NULL_PID = 0x1FFF
PTS_MOD = 1 << 33
JUMP_THRESHOLD = 45000  # 0.5 s at 90 kHz
# Recent positive steps kept per PID; typical = median of this window.
_RECENT_STEPS = 8
# A track is away once the other tracks have played this much without it (e.g.
# the programme's PIDs during an ad break). Tracks that left together return
# together: for this long after the first one, the rest follow its offset.
_AWAY_TICKS = 5 * 90000
# The first track back keeps its own clock if it lands this close: the inserted
# clip's audio and video rarely end on the same instant.
_RETURN_TOLERANCE = 90000
# A brand-new track may start this far from the output clock before it counts
# as a splice: segments muxed video-first start audio a whole segment behind.
_NEW_TRACK_TOLERANCE = 15 * 90000

# Stream IDs whose PES header has no PTS/DTS fields (ISO 13818-1).
_NO_PTS_DTS_STREAM_IDS = frozenset(
    {0xBC, 0xBE, 0xBF, 0xF0, 0xF1, 0xF2, 0xF8, 0xFF}
)
# Only these PES stream IDs (plus PMT-declared AC-3/E-AC-3 on 0xBD) drive jump
# detection (ISO 13818-1 Table 2-22). Other timestamped PES (e.g. subtitles on
# 0xBD, metadata on 0xFD) still receive the shared offset.
_VIDEO_STREAM_ID_MIN, _VIDEO_STREAM_ID_MAX = 0xE0, 0xEF
_AUDIO_STREAM_ID_MIN, _AUDIO_STREAM_ID_MAX = 0xC0, 0xDF
_PRIVATE_STREAM_1 = 0xBD

# PMT stream_type and DVB/ATSC descriptor tags for AC-3 / E-AC-3 audio.
_PMT_STREAM_TYPE_PRIVATE_DATA = 0x06
_PMT_STREAM_TYPE_AC3 = 0x81
_PMT_STREAM_TYPE_EAC3 = 0x87
_DESC_REGISTRATION = 0x05
_DESC_DVB_AC3 = 0x6A
_DESC_DVB_EAC3 = 0x7A
_AC3_REG_IDS = (b"AC-3", b"EAC3")


class TsFixStats:
    __slots__ = (
        "packets",
        "pes_timestamps",
        "jumps",
        "final_offset",
        "pcrs_adjusted",
        "continuity_errors",
    )

    def __init__(
        self,
        packets: int = 0,
        pes_timestamps: int = 0,
        jumps: int = 0,
        final_offset: int = 0,
        pcrs_adjusted: int = 0,
        continuity_errors: int = 0,
    ) -> None:
        self.packets = packets
        self.pes_timestamps = pes_timestamps
        self.jumps = jumps
        self.final_offset = final_offset
        self.pcrs_adjusted = pcrs_adjusted
        self.continuity_errors = continuity_errors

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TsFixStats):
            return NotImplemented
        return (
            self.packets,
            self.pes_timestamps,
            self.jumps,
            self.final_offset,
            self.pcrs_adjusted,
            self.continuity_errors,
        ) == (
            other.packets,
            other.pes_timestamps,
            other.jumps,
            other.final_offset,
            other.pcrs_adjusted,
            other.continuity_errors,
        )

    def __repr__(self) -> str:
        return (
            f"TsFixStats(packets={self.packets}, pes_timestamps={self.pes_timestamps}, "
            f"jumps={self.jumps}, final_offset={self.final_offset}, "
            f"pcrs_adjusted={self.pcrs_adjusted}, continuity_errors={self.continuity_errors})"
        )


def _detects_jumps(
    stream_id: int,
    pid: int = -1,
    audio_private_pids: Optional[Set[int]] = None,
) -> bool:
    """True for MPEG video (0xE0-0xEF), MPEG audio (0xC0-0xDF), or PMT-declared AC-3/E-AC-3 on 0xBD."""
    if _VIDEO_STREAM_ID_MIN <= stream_id <= _VIDEO_STREAM_ID_MAX:
        return True
    if _AUDIO_STREAM_ID_MIN <= stream_id <= _AUDIO_STREAM_ID_MAX:
        return True
    if (
        stream_id == _PRIVATE_STREAM_1
        and audio_private_pids is not None
        and pid in audio_private_pids
    ):
        return True
    return False


def _descriptors_indicate_ac3(buf: bytearray, start: int, end: int) -> bool:
    pos = start
    while pos + 2 <= end:
        tag = buf[pos]
        dlen = buf[pos + 1]
        if pos + 2 + dlen > end:
            break
        if tag in (_DESC_DVB_AC3, _DESC_DVB_EAC3):
            return True
        if tag == _DESC_REGISTRATION and dlen >= 4:
            if bytes(buf[pos + 2 : pos + 6]) in _AC3_REG_IDS:
                return True
        pos += 2 + dlen
    return False


def _parse_pat_section(
    buf: bytearray, payload: int, limit: int, pmt_pids: Set[int]
) -> int:
    """Collect PMT PIDs; return how many programs this PAT section lists."""
    if payload >= limit:
        return 0
    pointer = buf[payload]
    sec = payload + 1 + pointer
    if sec + 3 > limit:
        return 0
    if buf[sec] != 0x00 or (buf[sec + 1] & 0x80) == 0:
        return 0
    sec_len = ((buf[sec + 1] & 0x0F) << 8) | buf[sec + 2]
    sec_end = sec + 3 + sec_len
    if sec_len < 9 or sec_end > limit:
        return 0
    body_end = sec_end - 4
    pos = sec + 8
    programs = 0
    while pos + 4 <= body_end:
        program_num = (buf[pos] << 8) | buf[pos + 1]
        prog_pid = ((buf[pos + 2] & 0x1F) << 8) | buf[pos + 3]
        if program_num != 0:
            pmt_pids.add(prog_pid)
            programs += 1
        pos += 4
    return programs


def _parse_pmt_section(
    buf: bytearray, payload: int, limit: int, audio_private_pids: Set[int]
) -> None:
    if payload >= limit:
        return
    pointer = buf[payload]
    sec = payload + 1 + pointer
    if sec + 3 > limit:
        return
    if buf[sec] != 0x02 or (buf[sec + 1] & 0x80) == 0:
        return
    sec_len = ((buf[sec + 1] & 0x0F) << 8) | buf[sec + 2]
    sec_end = sec + 3 + sec_len
    if sec_len < 13 or sec_end > limit:
        return
    body_end = sec_end - 4
    if sec + 12 > body_end:
        return
    prog_info_len = ((buf[sec + 10] & 0x0F) << 8) | buf[sec + 11]
    pos = sec + 12 + prog_info_len
    while pos + 5 <= body_end:
        stream_type = buf[pos]
        elem_pid = ((buf[pos + 1] & 0x1F) << 8) | buf[pos + 2]
        es_info_len = ((buf[pos + 3] & 0x0F) << 8) | buf[pos + 4]
        desc_start = pos + 5
        desc_end = desc_start + es_info_len
        if desc_end > body_end:
            break
        is_ac3 = stream_type in (_PMT_STREAM_TYPE_AC3, _PMT_STREAM_TYPE_EAC3) or (
            stream_type == _PMT_STREAM_TYPE_PRIVATE_DATA
            and _descriptors_indicate_ac3(buf, desc_start, desc_end)
        )
        if is_ac3:
            audio_private_pids.add(elem_pid)
        else:
            audio_private_pids.discard(elem_pid)
        pos = desc_end


def _read_pts(buf: bytearray, off: int) -> int:
    b0 = buf[off]
    b1 = buf[off + 1]
    b2 = buf[off + 2]
    b3 = buf[off + 3]
    b4 = buf[off + 4]
    return (
        ((b0 & 0x0E) << 29)
        | (b1 << 22)
        | ((b2 & 0xFE) << 14)
        | (b3 << 7)
        | ((b4 & 0xFE) >> 1)
    )


def _write_pts(buf: bytearray, off: int, ts: int, prefix: int) -> None:
    ts &= PTS_MOD - 1
    buf[off] = ((prefix & 0xF) << 4) | (((ts >> 30) & 0x7) << 1) | 0x01
    buf[off + 1] = (ts >> 22) & 0xFF
    buf[off + 2] = (((ts >> 15) & 0x7F) << 1) | 0x01
    buf[off + 3] = (ts >> 7) & 0xFF
    buf[off + 4] = ((ts & 0x7F) << 1) | 0x01


def _pts_prefix(buf: bytearray, off: int) -> int:
    """Return the original 4-bit PTS/DTS prefix nibble at off."""
    return (buf[off] >> 4) & 0x0F


def _median(values: list[int]) -> int:
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


def _signed_delta(prev: int, curr: int) -> int:
    """Signed step on the 33-bit timeline in (-2^32, 2^32]."""
    raw = (curr - prev) % PTS_MOD
    if raw > (PTS_MOD >> 1):
        return raw - PTS_MOD
    return raw


class Timeline:
    """Decides whether a track's next timestamp is believable.

    Holds, per PID, the last output timestamp, the recent normal steps, and
    where the other tracks' output clock stood when that PID was last seen.
    Shared by the repairer and the auditor so both judge by one rule.
    """

    def __init__(self) -> None:
        self.recent: Dict[int, Deque[int]] = {}
        self.last: Dict[int, int] = {}
        self._clock_at: Dict[int, int] = {}
        self._returned_at: Optional[int] = None
        # Independent programs in one TS have unrelated clocks.
        self.multi_program = False

    def reset(self) -> None:
        self.recent.clear()
        self.last.clear()
        self._clock_at.clear()
        self._returned_at = None

    def typical(self, pid: int) -> Optional[int]:
        """Median of pid's recent steps; else median of other PIDs'; else None."""
        samples = self.recent.get(pid)
        if samples:
            return _median(list(samples))
        others = [_median(list(v)) for v in self.recent.values() if v]
        return _median(others) if others else None

    def clock(self, near: int, skip_pid: int = -1) -> Optional[int]:
        """Furthest output timestamp of any track except skip_pid."""
        ahead = [
            _signed_delta(near, ts) for pid, ts in self.last.items() if pid != skip_pid
        ]
        return (near + max(ahead)) % PTS_MOD if ahead else None

    def _advance(self, pid: int) -> int:
        """How far the other tracks have played since pid was last seen."""
        prev = self.last.get(pid)
        if prev is None:
            return 0
        clock = self.clock(prev, pid)
        if clock is None:
            return 0
        return max(0, _signed_delta(self._clock_at[pid], clock))

    def _normal_step(self, pid: int, ts: int) -> bool:
        typ = self.typical(pid)
        step = _signed_delta(self.last[pid], ts)
        return step >= -JUMP_THRESHOLD and (
            typ is None or step <= typ + JUMP_THRESHOLD
        )

    def is_returning(self, pid: int, ts: int) -> bool:
        """True if pid skipped ahead or back after the others played without it."""
        return (
            pid in self.last
            and self._advance(pid) > _AWAY_TICKS
            and not self._normal_step(pid, ts)
        )

    def companion_returned(self, near: int) -> bool:
        """True if another away track came back only just now."""
        if self._returned_at is None:
            return False
        clock = self.clock(near)
        return (
            clock is not None
            and abs(_signed_delta(self._returned_at, clock)) <= _AWAY_TICKS
        )

    def _resume_point(self, near: int, skip_pid: int) -> int:
        """Where a track cut in at a splice belongs: right after the clock."""
        clock = self.clock(near, skip_pid)
        steps = [_median(list(v)) for v in self.recent.values() if v]
        return ((near if clock is None else clock) + min(steps, default=0)) % PTS_MOD

    def jump_target(self, pid: int, ts: int) -> Optional[int]:
        """None if ts is believable for pid, else the timestamp it should have.

        A step is normal when it is within JUMP_THRESHOLD of the typical step.
        A longer forward step is still not a jump when the other tracks moved
        by the same amount: the track sends large blocks (0.7 s audio PES are
        common), changed its block size, or was away.
        """
        prev = self.last.get(pid)
        if prev is None:
            clock = None if self.multi_program else self.clock(ts, pid)
            if clock is None or abs(_signed_delta(clock, ts)) <= _NEW_TRACK_TOLERANCE:
                return None
            return self._resume_point(ts, pid)
        if self._normal_step(pid, ts):
            return None

        step = _signed_delta(prev, ts)
        advance = self._advance(pid)
        if advance > _AWAY_TICKS:
            tolerance = (
                _AWAY_TICKS if self.companion_returned(prev) else _RETURN_TOLERANCE
            )
            clock = self.clock(prev, pid)
            assert clock is not None  # advance > 0 means others exist
            if abs(_signed_delta(clock, ts)) <= tolerance:
                return None
            return self._resume_point(prev, pid)
        if self.recent.get(pid):
            # Tighter: a real splice only just over the threshold must not hide
            # behind the other track's ordinary progress.
            believable = step > 0 and abs(step - advance) <= JUMP_THRESHOLD // 2
        else:
            believable = 0 < step <= advance + JUMP_THRESHOLD
        if believable:
            return None
        return (prev + (self.typical(pid) or 0)) % PTS_MOD

    def accept(self, pid: int, ts: int, learn: bool, returning: bool) -> None:
        """Record pid's output timestamp; learn=True also samples its step."""
        prev = self.last.get(pid)
        if returning and not self.companion_returned(ts):
            self._returned_at = ts
        if learn and prev is not None:
            step = _signed_delta(prev, ts)
            if step > 0:
                bucket = self.recent.get(pid)
                if bucket is None:
                    bucket = deque(maxlen=_RECENT_STEPS)
                    self.recent[pid] = bucket
                bucket.append(step)
        clock = self.clock(ts, pid)
        self._clock_at[pid] = ts if clock is None else clock
        self.last[pid] = ts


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
    # buf[off + 5] (extension low) unchanged


def _payload_offset(buf: bytearray, base: int) -> Optional[int]:
    """Return index of first payload byte, or None if no payload."""
    afc = (buf[base + 3] >> 4) & 0x03
    if afc == 0 or afc == 2:
        return None
    if afc == 1:
        return base + 4
    # adaptation + payload
    adapt_len = buf[base + 4]
    return base + 5 + adapt_len


def _pcr_offset(buf: bytearray, base: int) -> Optional[int]:
    """Return index of PCR base (6 bytes total field), or None."""
    afc = (buf[base + 3] >> 4) & 0x03
    if afc != 2 and afc != 3:
        return None
    adapt_len = buf[base + 4]
    # flags byte + 6-byte PCR must fit inside the adaptation field
    if adapt_len < 7:
        return None
    flags = buf[base + 5]
    if not (flags & 0x10):
        return None
    # PCR starts immediately after flags
    return base + 6


def _parse_pes_timestamps(
    buf: bytearray, pes_off: int, limit: int
) -> Optional[tuple[Optional[int], Optional[int], Optional[int], Optional[int], int]]:
    """
    Parse PTS/DTS from a PES header starting at pes_off.

    Returns (pts, dts, pts_off, dts_off, timeline_ts) where timeline_ts is
    DTS if present else PTS. Offsets are absolute indices into buf.
    """
    if pes_off + 9 > limit:
        return None
    if buf[pes_off] != 0x00 or buf[pes_off + 1] != 0x00 or buf[pes_off + 2] != 0x01:
        return None
    stream_id = buf[pes_off + 3]
    if stream_id in _NO_PTS_DTS_STREAM_IDS:
        return None
    flags = buf[pes_off + 7]
    pts_dts_flags = (flags >> 6) & 0x03
    hdr_len = buf[pes_off + 8]
    data_start = pes_off + 9
    if data_start + hdr_len > limit:
        return None

    pts = dts = None
    pts_off = dts_off = None

    if pts_dts_flags == 0x02:
        if hdr_len < 5:
            return None
        pts_off = data_start
        pts = _read_pts(buf, pts_off)
    elif pts_dts_flags == 0x03:
        if hdr_len < 10:
            return None
        pts_off = data_start
        dts_off = data_start + 5
        pts = _read_pts(buf, pts_off)
        dts = _read_pts(buf, dts_off)
    else:
        return None

    timeline = dts if dts is not None else pts
    if timeline is None:
        return None
    return pts, dts, pts_off, dts_off, timeline


class TsFixer:
    """Constant-memory streaming MPEG-TS timestamp repairer.

    Accepts arbitrarily sized chunks via ``push()``, buffers at most 187
    trailing bytes across calls, repairs every complete 188-byte packet in
    place, tracks PAT/PMT AC-3 audio PIDs and continuity counters, and yields
    any trailing non-aligned bytes on ``flush()``.
    """

    def __init__(self) -> None:
        self._offset = 0
        self._applied: Dict[int, int] = {}
        self._video_pid: Optional[int] = None
        self._timeline = Timeline()
        self._pmt_pids: Set[int] = set()
        self._audio_private_pids: Set[int] = set()
        self._prev_cc: Dict[int, int] = {}
        self._carry = bytearray()
        self.stats = TsFixStats()

    def reset_cadence_keeping_offset(self) -> None:
        """Carry current offset(s) and PAT/PMT metadata across an unfillable gap."""
        self._timeline.reset()
        self._prev_cc.clear()
        self._carry.clear()

    def _repair_offset(self, pid: int, timeline: int, is_video: bool) -> int:
        """Choose pid's offset for this PES, updating the shared one on a jump."""
        tl = self._timeline
        new_track = pid not in tl.last
        own = self._applied.get(pid, self._offset)
        ts = (timeline - own) % PTS_MOD
        returning = tl.is_returning(pid, ts)
        if returning and tl.companion_returned(ts):
            candidates = [self._offset, own]
        elif new_track:
            candidates = [own] + [self._applied[p] for p in sorted(self._applied)]
        else:
            # Another track may have closed this same splice already.
            candidates = [own, self._offset]
        jumped = tl.jump_target(pid, ts) is not None
        for candidate in candidates:
            if tl.jump_target(pid, (timeline - candidate) % PTS_MOD) is None:
                own = candidate
                if returning:
                    self._offset = own
                break
        else:
            target = tl.jump_target(pid, ts)
            assert target is not None
            own = (timeline - target) % PTS_MOD
            self._offset = own
            self.stats.jumps += 1
        if is_video and (
            self._video_pid is None
            or ((new_track or returning or jumped) and own != self._applied.get(self._video_pid))
        ):
            self._video_pid = pid
        self._applied[pid] = own
        tl.accept(
            pid,
            (timeline - own) % PTS_MOD,
            learn=not (jumped or returning),
            returning=returning,
        )
        return own

    def _track_continuity(self, buf: bytearray, base: int, pid: int) -> None:
        if pid == TS_NULL_PID:
            return
        afc = (buf[base + 3] >> 4) & 0x03
        cc = buf[base + 3] & 0x0F
        discontinuity = False
        if afc in (2, 3):
            adapt_len = buf[base + 4]
            if adapt_len >= 1 and (buf[base + 5] & 0x80) != 0:
                discontinuity = True
        if afc not in (1, 3):
            if discontinuity:
                self._prev_cc.pop(pid, None)
            return
        prev = self._prev_cc.get(pid)
        if prev is not None and not discontinuity:
            if cc != prev and cc != ((prev + 1) & 0x0F):
                self.stats.continuity_errors += 1
        self._prev_cc[pid] = cc

    def _process_packet(self, buf: bytearray, base: int) -> None:
        self.stats.packets += 1
        if buf[base] != 0x47:
            return

        pid = ((buf[base + 1] & 0x1F) << 8) | buf[base + 2]
        pusi = (buf[base + 1] >> 6) & 0x01
        packet_end = base + TS_PACKET_SIZE

        self._track_continuity(buf, base, pid)

        # Update shared offset from PES timeline before rewriting PCR/PTS/DTS
        # so a jump packet applies the new offset to PCR and PES together.
        if pusi:
            payload = _payload_offset(buf, base)
            if payload is not None and payload < packet_end:
                if pid == 0x0000:
                    if _parse_pat_section(
                        buf, payload, packet_end, self._pmt_pids
                    ) > 1:
                        self._timeline.multi_program = True
                elif pid in self._pmt_pids:
                    _parse_pmt_section(
                        buf, payload, packet_end, self._audio_private_pids
                    )
                else:
                    parsed = _parse_pes_timestamps(buf, payload, packet_end)
                    if parsed is not None:
                        pts, dts, pts_off, dts_off, timeline = parsed
                        self.stats.pes_timestamps += 1
                        stream_id = buf[payload + 3]
                        if (
                            self._video_pid is not None
                            and self._video_pid in self._applied
                        ):
                            own = self._applied[self._video_pid]
                        else:
                            own = self._offset
                        if _detects_jumps(
                            stream_id, pid, self._audio_private_pids
                        ):
                            own = self._repair_offset(
                                pid,
                                timeline,
                                _VIDEO_STREAM_ID_MIN
                                <= stream_id
                                <= _VIDEO_STREAM_ID_MAX,
                            )

                        if pts is not None and pts_off is not None:
                            pts_prefix = _pts_prefix(buf, pts_off)
                            _write_pts(
                                buf,
                                pts_off,
                                (pts - own) % PTS_MOD,
                                pts_prefix,
                            )
                        if dts is not None and dts_off is not None:
                            dts_prefix = _pts_prefix(buf, dts_off)
                            _write_pts(
                                buf,
                                dts_off,
                                (dts - own) % PTS_MOD,
                                dts_prefix,
                            )

        pcr_off = _pcr_offset(buf, base)
        if pcr_off is not None and pcr_off + 6 <= packet_end:
            pcr_base = _read_pcr_base(buf, pcr_off)
            if pid in self._applied:
                pcr_apply = self._applied[pid]
            elif self._video_pid is not None and self._video_pid in self._applied:
                pcr_apply = self._applied[self._video_pid]
            else:
                pcr_apply = self._offset
            _write_pcr_base(buf, pcr_off, (pcr_base - pcr_apply) % PTS_MOD)
            self.stats.pcrs_adjusted += 1

        self.stats.final_offset = self._offset

    def push(self, chunk: bytes | bytearray | memoryview) -> bytes:
        """Feed an arbitrary byte chunk and return repaired complete packets."""
        if not chunk:
            return b""
        if self._carry:
            buf = bytearray(self._carry)
            buf.extend(chunk)
            self._carry.clear()
        else:
            buf = bytearray(chunk)

        complete = len(buf) - (len(buf) % TS_PACKET_SIZE)
        for base in range(0, complete, TS_PACKET_SIZE):
            self._process_packet(buf, base)

        if complete < len(buf):
            self._carry.extend(buf[complete:])
        return bytes(buf[:complete])

    def flush(self) -> bytes:
        """Return any buffered trailing (<188 B) bytes untouched and clear carry."""
        if not self._carry:
            return b""
        out = bytes(self._carry)
        self._carry.clear()
        return out


def fix_timestamps(data: bytes) -> bytes:
    """
    Remove large timestamp jumps from an MPEG-TS byte string.

    Walks 188-byte packets. At each PES start, reads DTS (or PTS if no DTS).
    Maintains one shared offset across PIDs. Per PID, typical is the median of
    the last few positive normal steps. A step on PID X is a jump only if
    step > typical[X] + 45000 or step < -45000 (with fallback before samples
    exist) and, for a forward step, the other tracks did not advance equally;
    then (step - typical) is added to the shared offset. A new track, or one
    back after an absence, is checked against the output clock instead.
    Video (0xE0-0xEF), MPEG audio (0xC0-0xDF), and PMT-declared AC-3/E-AC-3
    audio (0xBD) PES drive jump detection. Subtracts the offset from every
    PTS, DTS, and PCR base, modulo 2^33. Rewrites bytes in place; packet
    count is unchanged. PTS/DTS prefix nibbles are preserved.
    """
    if len(data) < TS_PACKET_SIZE:
        return data
    fixer = TsFixer()
    head = fixer.push(data)
    tail = fixer.flush()
    return head + tail if tail else head


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Remove large PTS/DTS/PCR jumps from an MPEG-TS file."
    )
    parser.add_argument("input", help="Input MPEG-TS path")
    parser.add_argument("output", help="Output MPEG-TS path")
    args = parser.parse_args(argv)

    with open(args.input, "rb") as f:
        data = f.read()
    fixed = fix_timestamps(data)
    with open(args.output, "wb") as f:
        f.write(fixed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
