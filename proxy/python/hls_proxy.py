#!/usr/bin/env python3
"""Self-healing live HLS edge proxy (Python stdlib reference).

Sits in front of an HTTP HLS origin, streams `.ts` segments chunk-by-chunk
through a per-stream constant-memory `TsFixer` so timestamp splices both
inside a segment and across segment boundaries are healed at wire speed,
and exposes `/healthz` JSON + `/metrics` Prometheus telemetry.
"""

from __future__ import annotations

import argparse
import http.server
import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

ROOT = Path(__file__).resolve().parents[2]
CHUNK_SIZE = 16 * 1024


def _load_tsfix():
    path = ROOT / "repair" / "python" / "tsfix.py"
    spec = importlib.util.spec_from_file_location("streamstitch_tsfix_proxy", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["streamstitch_tsfix_proxy"] = mod
    spec.loader.exec_module(mod)
    return mod


tsfix = _load_tsfix()


def stream_key_for_path(path: str) -> str:
    """Group segments by their parent directory so each HLS channel shares one TsFixer."""
    clean = path.split("?", 1)[0]
    idx = clean.rfind("/")
    return clean[: idx + 1] if idx >= 0 else "/"


class ProxyState:
    """Thread-safe per-channel streaming fixer registry and telemetry counters."""

    def __init__(self, origin: str, strip_discontinuity: bool = False) -> None:
        self.origin = origin.rstrip("/")
        self.strip_discontinuity = strip_discontinuity
        self._lock = threading.Lock()
        self._fixers: Dict[str, Any] = {}
        self.segments_served = 0
        self.playlists_served = 0
        self.bytes_proxied = 0

    def reset(self) -> None:
        with self._lock:
            self._fixers.clear()
            self.segments_served = 0
            self.playlists_served = 0
            self.bytes_proxied = 0

    def heal_segment_stream(self, path: str, upstream) -> tuple[bytes, dict[str, int]]:
        """Stream upstream segment bytes in fixed chunks through the channel's TsFixer."""
        key = stream_key_for_path(path)
        with self._lock:
            fixer = self._fixers.get(key)
            if fixer is None:
                fixer = tsfix.TsFixer()
                self._fixers[key] = fixer

            jumps_before = fixer.stats.jumps
            cc_before = fixer.stats.continuity_errors
            out = bytearray()
            while True:
                chunk = upstream.read(CHUNK_SIZE)
                if not chunk:
                    break
                repaired = fixer.push(chunk)
                if repaired:
                    out.extend(repaired)
            tail = fixer.flush()
            if tail:
                out.extend(tail)

            self.segments_served += 1
            self.bytes_proxied += len(out)
            delta = {
                "jumps_healed": fixer.stats.jumps - jumps_before,
                "total_jumps": fixer.stats.jumps,
                "final_offset": fixer.stats.final_offset,
                "continuity_errors": fixer.stats.continuity_errors - cc_before,
            }
            return bytes(out), delta

    def rewrite_playlist(self, text: str) -> str:
        lines = []
        for line in text.splitlines():
            if self.strip_discontinuity and line.strip() == "#EXT-X-DISCONTINUITY":
                continue
            lines.append(line)
        with self._lock:
            self.playlists_served += 1
        return "\n".join(lines) + ("\n" if text.endswith("\n") else "")

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            channels: dict[str, Any] = {}
            total_packets = 0
            total_jumps = 0
            total_pcrs = 0
            total_cc = 0
            for key, fixer in sorted(self._fixers.items()):
                st = fixer.stats
                total_packets += st.packets
                total_jumps += st.jumps
                total_pcrs += st.pcrs_adjusted
                total_cc += st.continuity_errors
                channels[key] = {
                    "packets": st.packets,
                    "pes_timestamps": st.pes_timestamps,
                    "jumps_healed": st.jumps,
                    "final_offset": st.final_offset,
                    "pcrs_adjusted": st.pcrs_adjusted,
                    "continuity_errors": st.continuity_errors,
                }
            return {
                "status": "ok",
                "origin": self.origin,
                "segments_served": self.segments_served,
                "playlists_served": self.playlists_served,
                "bytes_proxied": self.bytes_proxied,
                "packets_processed": total_packets,
                "jumps_healed_total": total_jumps,
                "pcrs_adjusted_total": total_pcrs,
                "continuity_errors_total": total_cc,
                "channels": channels,
            }

    def prometheus_metrics(self) -> str:
        snap = self.snapshot()
        lines = [
            "# HELP streamstitch_segments_total Total MPEG-TS segments proxied and healed.",
            "# TYPE streamstitch_segments_total counter",
            f"streamstitch_segments_total {snap['segments_served']}",
            "# HELP streamstitch_playlists_total Total HLS playlists served.",
            "# TYPE streamstitch_playlists_total counter",
            f"streamstitch_playlists_total {snap['playlists_served']}",
            "# HELP streamstitch_bytes_proxied_total Total repaired segment bytes emitted.",
            "# TYPE streamstitch_bytes_proxied_total counter",
            f"streamstitch_bytes_proxied_total {snap['bytes_proxied']}",
            "# HELP streamstitch_packets_processed_total Total 188-byte TS packets processed.",
            "# TYPE streamstitch_packets_processed_total counter",
            f"streamstitch_packets_processed_total {snap['packets_processed']}",
            "# HELP streamstitch_jumps_healed_total Total timestamp discontinuities healed.",
            "# TYPE streamstitch_jumps_healed_total counter",
            f"streamstitch_jumps_healed_total {snap['jumps_healed_total']}",
            "# HELP streamstitch_pcrs_adjusted_total Total PCR timestamps adjusted.",
            "# TYPE streamstitch_pcrs_adjusted_total counter",
            f"streamstitch_pcrs_adjusted_total {snap['pcrs_adjusted_total']}",
            "# HELP streamstitch_continuity_errors_total Total MPEG-TS continuity counter gaps observed.",
            "# TYPE streamstitch_continuity_errors_total counter",
            f"streamstitch_continuity_errors_total {snap['continuity_errors_total']}",
        ]
        return "\n".join(lines) + "\n"


def make_handler(state: ProxyState):
    class HlsProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: Optional[dict[str, str]] = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            clean = self.path.split("?", 1)[0]
            if clean == "/reset":
                state.reset()
                self._send_bytes(200, b'{"reset":true}\n', "application/json")
                return
            self._send_bytes(404, b"not found\n", "text/plain")

        def do_GET(self) -> None:
            clean = self.path.split("?", 1)[0]
            if clean == "/healthz":
                body = (json.dumps(state.snapshot(), indent=2, sort_keys=True) + "\n").encode("utf-8")
                self._send_bytes(200, body, "application/json")
                return
            if clean == "/metrics":
                body = state.prometheus_metrics().encode("utf-8")
                self._send_bytes(200, body, "text/plain; version=0.0.4; charset=utf-8")
                return

            upstream_url = f"{state.origin}{self.path}"
            try:
                with urllib.request.urlopen(upstream_url, timeout=15) as resp:
                    ctype = resp.headers.get("Content-Type", "application/octet-stream")
                    if clean.endswith(".ts") or clean.endswith(".m2ts") or "mp2t" in ctype:
                        repaired, delta = state.heal_segment_stream(self.path, resp)
                        self._send_bytes(
                            200,
                            repaired,
                            "video/mp2t",
                            {
                                "X-Streamstitch-Jumps-Healed": str(delta["jumps_healed"]),
                                "X-Streamstitch-Total-Jumps": str(delta["total_jumps"]),
                                "X-Streamstitch-Offset": str(delta["final_offset"]),
                                "X-Streamstitch-Continuity-Errors": str(delta["continuity_errors"]),
                            },
                        )
                    elif clean.endswith(".m3u8") or "mpegurl" in ctype.lower():
                        raw_text = resp.read().decode("utf-8", errors="replace")
                        rewritten = state.rewrite_playlist(raw_text).encode("utf-8")
                        self._send_bytes(200, rewritten, "application/vnd.apple.mpegurl")
                    else:
                        body = resp.read()
                        self._send_bytes(200, body, ctype)
            except urllib.error.HTTPError as exc:
                self._send_bytes(exc.code, exc.read(), "text/plain")
            except Exception as exc:  # noqa: BLE001
                self._send_bytes(502, f"upstream error: {exc}\n".encode("utf-8"), "text/plain")

    return HlsProxyHandler


def create_server(
    host: str, port: int, origin: str, *, strip_discontinuity: bool = False
) -> tuple[http.server.ThreadingHTTPServer, ProxyState]:
    state = ProxyState(origin, strip_discontinuity=strip_discontinuity)
    server = http.server.ThreadingHTTPServer((host, port), make_handler(state))
    return server, state


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Self-healing live HLS edge proxy powered by streaming TsFixer."
    )
    parser.add_argument("--origin", required=True, help="Upstream HLS origin URL (e.g. http://127.0.0.1:9000)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8090, help="Listen port (default: 8090)")
    parser.add_argument(
        "--strip-discontinuity",
        action="store_true",
        help="Strip #EXT-X-DISCONTINUITY tags from proxied .m3u8 playlists",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    server, _ = create_server(
        args.host,
        args.port,
        args.origin,
        strip_discontinuity=args.strip_discontinuity,
    )
    print(f"Streamstitch HLS proxy listening on http://{args.host}:{args.port} -> {args.origin}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping proxy.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
