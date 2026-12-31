#!/usr/bin/env python3
"""Self-healing live HLS edge proxy (Python stdlib reference).

Sits in front of an HTTP HLS origin, maintaining per-playlist constant-memory
`TsFixer` state with strict `#EXT-X-MEDIA-SEQUENCE` ordering, bounded gap
pre-fetching, epoch reset on origin restart, `Content-Length` truncation
verification, content-addressed segment caching, and `/healthz` + `/metrics`.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import http.server
import importlib.util
import json
import posixpath
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any, Deque, Dict, Optional, Sequence, Set

ROOT = Path(__file__).resolve().parents[2]
CHUNK_SIZE = 16 * 1024
UPSTREAM_TIMEOUT_S = 10
MAX_UPSTREAM_BYTES = 64 * 1024 * 1024
MAX_CACHED_SEGMENTS = 64
MAX_SEEN_PATHS = 4096
MAX_SEQ_SNAPSHOTS = 4096
MAX_ROUTE_ENTRIES = 8192
MAX_GAP_PREFETCH = 16
TS_PACKET_SIZE = 188
SYNC_PROBE_PACKETS = 5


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


def dir_prefix_for_path(path: str) -> str:
    clean = path.split("?", 1)[0]
    idx = clean.rfind("/")
    return clean[: idx + 1] if idx >= 0 else "/"


def normalize_uri(raw: str) -> str:
    if "?" in raw:
        p, q = raw.split("?", 1)
        norm = posixpath.normpath(p)
        if not norm.startswith("/"):
            norm = "/" + norm
        return f"{norm}?{q}"
    norm = posixpath.normpath(raw)
    return norm if norm.startswith("/") else "/" + norm


def resolve_uri(base_dir: str, raw_uri: str) -> str:
    if raw_uri.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(raw_uri)
        p = parsed.path or "/"
        return normalize_uri(f"{p}?{parsed.query}" if parsed.query else p)
    if raw_uri.startswith("/"):
        return normalize_uri(raw_uri)
    return normalize_uri(f"{base_dir}{raw_uri}")


def _fetch_upstream(origin: str, path: str) -> tuple[int, str, bytes]:
    if not path.startswith("/") or "\r" in path or "\n" in path:
        raise ValueError("invalid upstream request path")
    upstream_url = f"{origin}{path}"
    with urllib.request.urlopen(upstream_url, timeout=UPSTREAM_TIMEOUT_S) as resp:
        ctype = resp.headers.get("Content-Type", "application/octet-stream")
        cl_hdr = resp.headers.get("Content-Length")
        te_hdr = (resp.headers.get("Transfer-Encoding") or "").lower()
        out = bytearray()
        while True:
            chunk = resp.read(CHUNK_SIZE)
            if not chunk:
                break
            if len(out) + len(chunk) > MAX_UPSTREAM_BYTES:
                raise ValueError(f"upstream response exceeded {MAX_UPSTREAM_BYTES} bytes")
            out.extend(chunk)
        raw = bytes(out)
        if cl_hdr is not None and "chunked" not in te_hdr:
            expected = int(cl_hdr.strip())
            if len(raw) != expected:
                raise ValueError(
                    f"truncated upstream body: got {len(raw)} bytes, Content-Length={expected}"
                )
        return resp.status, ctype, raw


def looks_like_ts(raw: bytes) -> bool:
    """False for encrypted (or otherwise non-TS) bodies, which must not be edited."""
    head = raw[: TS_PACKET_SIZE * SYNC_PROBE_PACKETS : TS_PACKET_SIZE]
    return all(b == 0x47 for b in head)


def has_encrypted_segments(playlist: str) -> bool:
    return any(
        line.strip().startswith("#EXT-X-KEY:") and "METHOD=NONE" not in line
        for line in playlist.splitlines()
    )


def _heal_with_fixer(fixer: Any, raw_hash: bytes, raw: bytes) -> dict[str, Any]:
    if not looks_like_ts(raw):
        return {
            "raw_hash": raw_hash,
            "body": raw,
            "jumps_healed": 0,
            "total_jumps": fixer.stats.jumps,
            "final_offset": fixer.stats.final_offset,
            "continuity_errors": 0,
        }
    jumps_before = fixer.stats.jumps
    cc_before = fixer.stats.continuity_errors
    out = bytearray()
    for i in range(0, len(raw), CHUNK_SIZE):
        repaired = fixer.push(raw[i : i + CHUNK_SIZE])
        if repaired:
            out.extend(repaired)
    tail = fixer.flush()
    if tail:
        out.extend(tail)
    return {
        "raw_hash": raw_hash,
        "body": bytes(out),
        "jumps_healed": fixer.stats.jumps - jumps_before,
        "total_jumps": fixer.stats.jumps,
        "final_offset": fixer.stats.final_offset,
        "continuity_errors": fixer.stats.continuity_errors - cc_before,
    }


class ChannelState:
    """Per-playlist streaming TsFixer, content-checked cache, and sequence tracker."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.epoch = 0
        self.fixer = tsfix.TsFixer()
        self.cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.seen_uris: Set[str] = set()
        self.seen_order: Deque[str] = deque()
        self.playlist_seq: Dict[str, int] = {}
        self.seq_to_uri: Dict[int, str] = {}
        self.seq_snapshots: OrderedDict[int, Any] = OrderedDict()
        self.last_playlist_seq_base: Optional[int] = None
        self.last_healed_seq: Optional[int] = None

    def reset_epoch(self) -> None:
        self.epoch += 1
        self.fixer = tsfix.TsFixer()
        self.cache.clear()
        self.seen_uris.clear()
        self.seen_order.clear()
        self.playlist_seq.clear()
        self.seq_to_uri.clear()
        self.seq_snapshots.clear()
        self.last_healed_seq = None

    def save_seq_snapshot(self, seq: int, snap: Any) -> None:
        self.seq_snapshots[seq] = snap
        self.seq_snapshots.move_to_end(seq)
        while len(self.seq_snapshots) > MAX_SEQ_SNAPSHOTS:
            self.seq_snapshots.popitem(last=False)

    def record_playlist(self, playlist_dir: str, text: str) -> list[str]:
        seq_base = 0
        uris: list[str] = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("#EXT-X-MEDIA-SEQUENCE:"):
                try:
                    seq_base = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
                continue
            if line.startswith("#"):
                continue
            uris.append(resolve_uri(playlist_dir, line))

        if self.last_playlist_seq_base is not None and seq_base < self.last_playlist_seq_base:
            self.reset_epoch()
        self.last_playlist_seq_base = seq_base

        for idx, uri in enumerate(uris):
            seq = seq_base + idx
            self.playlist_seq[uri] = seq
            self.seq_to_uri[seq] = uri

        if len(self.playlist_seq) > MAX_SEEN_PATHS:
            cutoff = seq_base - (MAX_SEEN_PATHS // 2)
            self.playlist_seq = {k: v for k, v in self.playlist_seq.items() if v >= cutoff}
            self.seq_to_uri = {k: v for k, v in self.seq_to_uri.items() if k >= cutoff}
        return uris

    def remember_seen(self, uri: str) -> None:
        if uri not in self.seen_uris:
            self.seen_uris.add(uri)
            self.seen_order.append(uri)
            while len(self.seen_order) > MAX_SEEN_PATHS:
                old = self.seen_order.popleft()
                self.seen_uris.discard(old)

    def put_cache(self, uri: str, entry: dict[str, Any]) -> None:
        self.cache[uri] = entry
        self.cache.move_to_end(uri)
        while len(self.cache) > MAX_CACHED_SEGMENTS:
            self.cache.popitem(last=False)


class ProxyState:
    """Thread-safe per-playlist streaming fixer registry and telemetry counters."""

    def __init__(self, origin: str, strip_discontinuity: bool = False) -> None:
        self.origin = origin.rstrip("/")
        self.strip_discontinuity = strip_discontinuity
        self._lock = threading.Lock()
        self._channels: Dict[str, ChannelState] = {}
        self._segment_routes: OrderedDict[str, str] = OrderedDict()
        self.segments_served = 0
        self.playlists_served = 0
        self.bytes_proxied = 0
        self.cache_hits = 0

    def _register_routes(self, playlist_key: str, uris: list[str]) -> None:
        with self._lock:
            for u in uris:
                self._segment_routes[u] = playlist_key
                self._segment_routes.move_to_end(u)
            while len(self._segment_routes) > MAX_ROUTE_ENTRIES:
                self._segment_routes.popitem(last=False)

    def _channel_key_for_segment(self, full_uri: str) -> str:
        with self._lock:
            pl = self._segment_routes.get(full_uri)
        return pl if pl is not None else dir_prefix_for_path(full_uri)

    def _get_or_create_channel(self, key: str) -> ChannelState:
        with self._lock:
            ch = self._channels.get(key)
            if ch is None:
                ch = ChannelState()
                self._channels[key] = ch
            return ch

    def reset(self) -> None:
        with self._lock:
            self._channels.clear()
            self._segment_routes.clear()
            self.segments_served = 0
            self.playlists_served = 0
            self.bytes_proxied = 0
            self.cache_hits = 0

    def process_segment(self, full_uri: str, raw: bytes) -> tuple[dict[str, Any], str]:
        raw_hash = hashlib.sha256(raw).digest()
        ch = self._get_or_create_channel(self._channel_key_for_segment(full_uri))

        # Phase 1: check cache or plan bounded gap pre-fetch.
        gap_plan: Optional[tuple[int, list[tuple[int, str]]]] = None
        with ch.lock:
            cached = ch.cache.get(full_uri)
            if cached is not None and cached["raw_hash"] == raw_hash:
                with self._lock:
                    self.cache_hits += 1
                    self.segments_served += 1
                    self.bytes_proxied += len(cached["body"])
                return cached, "HIT"

            target_seq = ch.playlist_seq.get(full_uri)
            if (
                target_seq is not None
                and ch.last_healed_seq is not None
                and target_seq > ch.last_healed_seq + 1
                and (target_seq - ch.last_healed_seq - 1) <= MAX_GAP_PREFETCH
            ):
                missing: list[tuple[int, str]] = []
                complete = True
                for s in range(ch.last_healed_seq + 1, target_seq):
                    u = ch.seq_to_uri.get(s)
                    if u is None:
                        complete = False
                        break
                    missing.append((s, u))
                if complete:
                    gap_plan = (ch.epoch, missing)

        prefetched: list[tuple[int, str, bytes, bytes]] = []
        gap_epoch: Optional[int] = None
        prefetch_ok = True
        if gap_plan is not None:
            gap_epoch, missing_list = gap_plan
            for seq, uri in missing_list:
                try:
                    st_code, _, gap_body = _fetch_upstream(self.origin, uri)
                    if st_code != 200:
                        prefetch_ok = False
                        break
                    prefetched.append((seq, uri, hashlib.sha256(gap_body).digest(), gap_body))
                except urllib.error.HTTPError as exc:
                    exc.close()
                    prefetch_ok = False
                    break
                except Exception:  # noqa: BLE001
                    prefetch_ok = False
                    break

        with ch.lock:
            cached = ch.cache.get(full_uri)
            if cached is not None and cached["raw_hash"] == raw_hash:
                entry, status = cached, "HIT"
            else:
                if prefetch_ok and gap_epoch == ch.epoch:
                    for seq, uri, h, gap_body in prefetched:
                        if ch.last_healed_seq is None or seq > ch.last_healed_seq:
                            ch.save_seq_snapshot(seq, copy.deepcopy(ch.fixer))
                            g_entry = _heal_with_fixer(ch.fixer, h, gap_body)
                            ch.last_healed_seq = seq
                            ch.remember_seen(uri)
                            ch.put_cache(uri, g_entry)

                req_seq = ch.playlist_seq.get(full_uri)
                if req_seq is not None:
                    if ch.last_healed_seq is not None and req_seq <= ch.last_healed_seq:
                        snap = ch.seq_snapshots.get(req_seq)
                        if snap is not None:
                            entry = _heal_with_fixer(copy.deepcopy(snap), raw_hash, raw)
                            ch.put_cache(full_uri, entry)
                            status = "REHEAL"
                        else:
                            entry = _heal_with_fixer(tsfix.TsFixer(), raw_hash, raw)
                            status = "BYPASS-OOO"
                    elif ch.last_healed_seq is not None and req_seq > ch.last_healed_seq + 1:
                        # Unfillable forward gap (viewer paused > 16 segs or gap segment expired):
                        # carry current offset into a fresh cadence and advance last_healed_seq.
                        ch.fixer.reset_cadence_keeping_offset()
                        ch.save_seq_snapshot(req_seq, copy.deepcopy(ch.fixer))
                        entry = _heal_with_fixer(ch.fixer, raw_hash, raw)
                        ch.last_healed_seq = req_seq
                        ch.remember_seen(full_uri)
                        ch.put_cache(full_uri, entry)
                        status = "RESUMED"
                    else:
                        ch.save_seq_snapshot(req_seq, copy.deepcopy(ch.fixer))
                        entry = _heal_with_fixer(ch.fixer, raw_hash, raw)
                        ch.last_healed_seq = req_seq
                        ch.remember_seen(full_uri)
                        ch.put_cache(full_uri, entry)
                        status = "MISS"
                elif full_uri in ch.seen_uris:
                    # Same unsequenced URI overwritten with new bytes (rolling live filename).
                    entry = _heal_with_fixer(tsfix.TsFixer(), raw_hash, raw)
                    ch.put_cache(full_uri, entry)
                    status = "MISS"
                else:
                    entry = _heal_with_fixer(ch.fixer, raw_hash, raw)
                    ch.remember_seen(full_uri)
                    ch.put_cache(full_uri, entry)
                    status = "MISS"

        with self._lock:
            if status == "HIT":
                self.cache_hits += 1
            self.segments_served += 1
            self.bytes_proxied += len(entry["body"])
        return entry, status

    def rewrite_playlist(self, clean_path: str, text: str) -> str:
        pl_dir = dir_prefix_for_path(clean_path)
        ch = self._get_or_create_channel(clean_path)
        with ch.lock:
            uris = ch.record_playlist(pl_dir, text)
        self._register_routes(clean_path, uris)

        # Encrypted segments pass through unrepaired, so players still need the tags.
        strip = self.strip_discontinuity and not has_encrypted_segments(text)
        lines = []
        for line in text.splitlines():
            if strip and line.strip() == "#EXT-X-DISCONTINUITY":
                continue
            lines.append(line)
        with self._lock:
            self.playlists_served += 1
        return "\n".join(lines) + ("\n" if text.endswith("\n") else "")

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            items = sorted(self._channels.items())
            seg_served = self.segments_served
            pl_served = self.playlists_served
            b_proxied = self.bytes_proxied
            c_hits = self.cache_hits

        channels: dict[str, Any] = {}
        total_packets = 0
        total_jumps = 0
        total_pcrs = 0
        total_cc = 0
        for key, ch in items:
            with ch.lock:
                st = ch.fixer.stats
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
            "segments_served": seg_served,
            "playlists_served": pl_served,
            "bytes_proxied": b_proxied,
            "cache_hits": c_hits,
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
            "# HELP streamstitch_cache_hits_total Total healed MPEG-TS segments served from per-channel cache.",
            "# TYPE streamstitch_cache_hits_total counter",
            f"streamstitch_cache_hits_total {snap['cache_hits']}",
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
                hdr = (self.headers.get("X-Streamstitch-Reset") or "").strip().lower()
                if hdr not in ("1", "true"):
                    self._send_bytes(
                        403,
                        b'{"error":"X-Streamstitch-Reset: 1 header required"}\n',
                        "application/json",
                    )
                    return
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

            if not self.path.startswith("/") or "\r" in self.path or "\n" in self.path:
                self._send_bytes(400, b"invalid path\n", "text/plain")
                return

            norm_full_uri = normalize_uri(self.path)
            is_ts_ext = clean.endswith(".ts") or clean.endswith(".m2ts")

            try:
                status, ctype, raw = _fetch_upstream(state.origin, self.path)
                if status != 200:
                    self._send_bytes(status, raw, ctype)
                    return
                if is_ts_ext or "mp2t" in ctype:
                    entry, cache_status = state.process_segment(norm_full_uri, raw)
                    self._send_bytes(
                        200,
                        entry["body"],
                        "video/mp2t",
                        {
                            "X-Streamstitch-Cache": cache_status,
                            "X-Streamstitch-Jumps-Healed": str(entry["jumps_healed"]),
                            "X-Streamstitch-Total-Jumps": str(entry["total_jumps"]),
                            "X-Streamstitch-Offset": str(entry["final_offset"]),
                            "X-Streamstitch-Continuity-Errors": str(entry["continuity_errors"]),
                        },
                    )
                elif clean.endswith(".m3u8") or "mpegurl" in ctype.lower():
                    raw_text = raw.decode("utf-8", errors="replace")
                    rewritten = state.rewrite_playlist(clean, raw_text).encode("utf-8")
                    self._send_bytes(200, rewritten, "application/vnd.apple.mpegurl")
                else:
                    self._send_bytes(200, raw, ctype)
            except urllib.error.HTTPError as exc:
                err_body = exc.read()
                code = exc.code
                exc.close()
                self._send_bytes(code, err_body, "text/plain")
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
