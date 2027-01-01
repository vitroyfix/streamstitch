#!/usr/bin/env python3
"""Zero-dependency local HTTP server for Streamstitch Studio.

Serves:
  /                 -> web/
  /wasm/<file>      -> target/wasm32-unknown-unknown/release/<file>
  /fixtures/<file>  -> fixtures/out/<file>
  /assets/<file>    -> assets/<file>
  /live-api/...     -> live repair (web/live_api.py)

Strictly confines all resolved paths inside their intended root directories.
"""

from __future__ import annotations

import argparse
import http.server
import mimetypes
import sys
import urllib.parse
from pathlib import Path
from typing import Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import live_api  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = (ROOT / "web").resolve()
WASM_DIR = (ROOT / "target" / "wasm32-unknown-unknown" / "release").resolve()
FIXTURES_DIR = (ROOT / "fixtures" / "out").resolve()
ASSETS_DIR = (ROOT / "assets").resolve()

mimetypes.add_type("application/wasm", ".wasm")
mimetypes.add_type("video/mp2t", ".ts")
mimetypes.add_type("application/javascript", ".js")


def resolve_safe_path(request_path: str) -> Optional[Path]:
    """Map an HTTP request path to a file strictly inside its allowed root, or None."""
    clean = urllib.parse.unquote(request_path.split("?", 1)[0].split("#", 1)[0])
    if "\x00" in clean:
        return None
    if clean.startswith("/wasm/"):
        base = WASM_DIR
        rel = clean[len("/wasm/") :].lstrip("/")
    elif clean.startswith("/fixtures/"):
        base = FIXTURES_DIR
        rel = clean[len("/fixtures/") :].lstrip("/")
    elif clean.startswith("/assets/"):
        base = ASSETS_DIR
        rel = clean[len("/assets/") :].lstrip("/")
    elif clean in ("", "/"):
        base = WEB_DIR
        rel = "index.html"
    else:
        base = WEB_DIR
        rel = clean.lstrip("/")

    candidate = (base / rel).resolve()
    if not candidate.is_relative_to(base):
        return None
    return candidate


LIVE = live_api.LiveApi()


class StudioHandler(http.server.SimpleHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path.startswith(live_api.PREFIX + "/"):
            LIVE.post(self)
        else:
            self.send_error(405, "Method Not Allowed")

    def log_request(self, code="-", size="-") -> None:
        if not self.path.startswith(live_api.PREFIX + "/"):  # the Live tab asks every second
            super().log_request(code, size)

    def do_GET(self) -> None:
        if self.path.startswith(live_api.PREFIX + "/"):
            LIVE.get(self)
            return
        if resolve_safe_path(self.path) is None:
            self.send_error(403, "Forbidden")
            return
        super().do_GET()

    def do_HEAD(self) -> None:
        if resolve_safe_path(self.path) is None:
            self.send_error(403, "Forbidden")
            return
        super().do_HEAD()

    def translate_path(self, path: str) -> str:
        safe = resolve_safe_path(path)
        if safe is None:
            # Never fall through to a real path outside allowed roots.
            return str(WEB_DIR / "__forbidden__")
        return str(safe)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Serve Streamstitch Studio locally with WASM and fixtures."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port (default: 8080)")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    wasm_path = WASM_DIR / "stream_wasm.wasm"
    if not wasm_path.is_file():
        print(
            f"warning: {wasm_path} not found — run `make wasm` first",
            file=sys.stderr,
        )
    server = http.server.ThreadingHTTPServer((args.host, args.port), StudioHandler)
    print(f"Streamstitch Studio listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        LIVE.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
