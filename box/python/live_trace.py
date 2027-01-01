"""Timing steps of every frame, as they arrive and after repair, for the live oscilloscope."""

from __future__ import annotations

from typing import Iterator, Optional

from ts_clip import PACKET, TICKS_PER_SEC, _payload, _pid, _starts_unit, packets, tsfix

VIDEO, AUDIO, PCR = 0, 1, 2
WRAP = 1 << 33
TICKS_PER_MS = TICKS_PER_SEC / 1000
FAULT_MS = 500  # a step this far from its repaired size is a fault

Stamp = tuple[int, int, int, int]  # packet offset, kind, PID, ticks
Track = tuple[int, int]  # kind, PID


def _stamps(data: bytes) -> Iterator[Stamp]:
    for base in packets(data):
        pid = _pid(data, base)
        pcr = tsfix._pcr_offset(data, base)
        if pcr is not None:
            yield base, PCR, pid, tsfix._read_pcr_base(data, pcr)
        if not _starts_unit(data, base):
            continue
        body = _payload(data, base)
        times = tsfix._parse_pes_timestamps(data, body, base + PACKET)
        if times is None:
            continue
        stream_id = data[body + 3]
        if 0xE0 <= stream_id <= 0xEF:
            yield base, VIDEO, pid, times[4]
        elif 0xC0 <= stream_id <= 0xDF:
            yield base, AUDIO, pid, times[4]


def _step_ms(last: dict[Track, int], track: Track, ticks: int) -> Optional[float]:
    before, last[track] = last.get(track), ticks
    return None if before is None else tsfix._signed_delta(before, ticks) / TICKS_PER_MS


class _Ruler:
    """Places events on the box's own steady time, in seconds."""

    def __init__(self, stamps: list[Stamp], start: float) -> None:
        video = (ticks for _, kind, _, ticks in stamps if kind == VIDEO)
        sound = (ticks for _, kind, _, ticks in stamps if kind == AUDIO)
        self._anchor = next(video, next(sound, 0))
        self._start = self._at = start

    def place(self, kind: int, ticks: int) -> float:
        # A PCR runs ahead of the pictures, so it is drawn where it was sent.
        if kind != PCR:
            self._at = self._start + tsfix._signed_delta(self._anchor, ticks) / TICKS_PER_SEC
        return round(self._at, 3)


class LiveTrace:
    """Remembers the last timestamp of each track, so steps continue across segments."""

    def __init__(self) -> None:
        self._raw: dict[Track, int] = {}
        self._fixed: dict[Track, int] = {}
        self._sent: dict[Track, int] = {}

    def add(self, raw: bytes, fixed: bytes, body: bytes, slate: bool, start: float) -> dict[str, list]:
        """Steps of one segment.

        `raw` and `fixed` hold the same packets; `body` is what viewers get.
        before: [seconds, kind, step ms, correction ms or 0]; after: [seconds, kind, step ms].
        """
        before, after = [], []
        repaired = list(_stamps(fixed))
        arrived = repaired if slate else list(_stamps(raw))
        ruler = _Ruler(repaired, start)
        for (_, kind, pid, ticks), (_, _, _, right) in zip(arrived, repaired):
            at = ruler.place(kind, right)
            good = _step_ms(self._fixed, (kind, pid), right)
            if slate:  # nothing arrived
                continue
            step = _step_ms(self._raw, (kind, pid), ticks)
            if step is None or good is None:
                continue
            correction = good - step
            before.append([at, kind, round(step, 1), round(correction) if abs(correction) > FAULT_MS else 0])
        sent = list(_stamps(body))
        ruler = _Ruler(sent, start)
        for _, kind, pid, ticks in sent:
            at = ruler.place(kind, ticks)
            step = _step_ms(self._sent, (kind, pid), ticks)
            if step is not None:
                after.append([at, kind, round(step, 1)])
        return {"before": before, "after": after}
