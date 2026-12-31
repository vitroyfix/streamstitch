"""Make a "signal lost" card that matches the live stream's codec, size and PIDs."""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ts_clip import Layout, read_layout

FFMPEG_TIMEOUT_S = 60
# AAC sound comes in blocks that rarely fill a segment exactly. Starting the card's
# silence this late, and ending it this early, keeps it off the live sound around it.
SOUND_MARGIN_S = 0.045
BACKGROUND = (12, 18, 32)
INK = (240, 244, 250)
ACCENT = (239, 68, 68)
# 5x7 dot letters, one string per row, so no font file is needed.
GLYPHS = {
    "A": (" ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"),
    "B": ("#### ", "#   #", "#   #", "#### ", "#   #", "#   #", "#### "),
    "C": (" ####", "#    ", "#    ", "#    ", "#    ", "#    ", " ####"),
    "E": ("#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#####"),
    "G": (" ####", "#    ", "#    ", "#  ##", "#   #", "#   #", " ####"),
    "H": ("#   #", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"),
    "I": ("#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "#####"),
    "K": ("#   #", "#  # ", "# #  ", "##   ", "# #  ", "#  # ", "#   #"),
    "L": ("#    ", "#    ", "#    ", "#    ", "#    ", "#    ", "#####"),
    "N": ("#   #", "##  #", "# # #", "#  ##", "#   #", "#   #", "#   #"),
    "O": (" ### ", "#   #", "#   #", "#   #", "#   #", "#   #", " ### "),
    "R": ("#### ", "#   #", "#   #", "#### ", "# #  ", "#  # ", "#   #"),
    "S": (" ####", "#    ", "#    ", " ### ", "    #", "    #", "#### "),
    "T": ("#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  "),
    " ": ("     ",) * 7,
}


@dataclass(frozen=True)
class MediaFormat:
    width: int
    height: int
    fps: str
    sample_rate: Optional[int]
    channels: Optional[int]


def probe_format(segment: bytes) -> Optional[MediaFormat]:
    """Read size, frame rate and audio shape of a segment with ffprobe."""
    cmd = [
        "ffprobe", "-v", "error", "-f", "mpegts", "-i", "pipe:0", "-of", "json",
        "-show_entries", "stream=codec_name,width,height,r_frame_rate,sample_rate,channels",
    ]
    try:
        run = subprocess.run(cmd, input=segment, capture_output=True, timeout=FFMPEG_TIMEOUT_S)
        streams = json.loads(run.stdout or b"{}").get("streams", [])
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    video = next((s for s in streams if s.get("codec_name") == "h264" and s.get("width")), None)
    audio = next((s for s in streams if s.get("codec_name") == "aac" and s.get("channels")), None)
    if video is None:
        return None
    return MediaFormat(
        int(video["width"]),
        int(video["height"]),
        video["r_frame_rate"],
        int(audio["sample_rate"]) if audio else None,
        int(audio["channels"]) if audio else None,
    )


def draw_card(width: int, height: int, lines: tuple[str, ...]) -> bytes:
    """A PPM image with centred dot-matrix text and a red bar."""
    longest = max(len(line) for line in lines)
    dot = max(1, min(width // (longest * 6 + 8), height // (len(lines) * 10 + 6)))
    rows = [bytearray(bytes(BACKGROUND) * width) for _ in range(height)]

    def fill(x: int, y: int, w: int, h: int, colour: tuple[int, int, int]) -> None:
        for row in rows[max(0, y) : min(height, y + h)]:
            row[x * 3 : (x + w) * 3] = bytes(colour) * w

    top = (height - len(lines) * 10 * dot) // 2
    for n, line in enumerate(lines):
        left = (width - (len(line) * 6 - 1) * dot) // 2
        for i, char in enumerate(line):
            for gy, bits in enumerate(GLYPHS[char]):
                for gx, bit in enumerate(bits):
                    if bit == "#":
                        fill(left + (i * 6 + gx) * dot, top + (n * 10 + gy) * dot, dot, dot, INK)
    fill(width // 4, max(0, top - 3 * dot), width // 2, dot, ACCENT)
    return b"P6\n%d %d\n255\n" % (width, height) + b"".join(rows)


def make_slate(
    fmt: MediaFormat, layout: Layout, seconds: float, lines: tuple[str, ...] = ("SIGNAL LOST", "RECONNECTING")
) -> bytes:
    """Encode the card as MPEG-TS on the same PIDs as the live stream."""
    with tempfile.TemporaryDirectory(prefix="stadium-slate-") as tmp:
        card = Path(tmp) / "card.ppm"
        card.write_bytes(draw_card(fmt.width, fmt.height, lines))
        cmd = ["ffmpeg", "-nostdin", "-v", "error", "-y", "-loop", "1", "-framerate", fmt.fps, "-i", str(card)]
        if layout.audio_pid is not None and fmt.sample_rate:
            cmd += ["-itsoffset", str(SOUND_MARGIN_S), "-t", f"{seconds - 2 * SOUND_MARGIN_S:.3f}"]
            cmd += ["-f", "lavfi", "-i", f"anullsrc=r={fmt.sample_rate}:cl={'mono' if fmt.channels == 1 else 'stereo'}"]
        cmd += [
            "-t", f"{seconds:.3f}", "-c:v", "libx264", "-preset", "ultrafast", "-tune", "stillimage",
            "-pix_fmt", "yuv420p", "-bf", "0", "-g", "50", "-c:a", "aac", "-b:a", "64k",
            "-mpegts_service_id", str(layout.program), "-mpegts_pmt_start_pid", str(layout.pmt_pid),
            "-streamid", f"0:{layout.video_pid}",
        ]
        if layout.audio_pid is not None and fmt.sample_rate:
            cmd += ["-streamid", f"1:{layout.audio_pid}"]
        out = Path(tmp) / "slate.ts"
        subprocess.run(cmd + ["-f", "mpegts", str(out)], check=True, timeout=FFMPEG_TIMEOUT_S, capture_output=True)
        data = out.read_bytes()
    made = read_layout(data)
    if made is None or made.video_pid != layout.video_pid:
        raise ValueError("slate PIDs do not match the live stream")
    return data
