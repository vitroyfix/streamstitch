#!/usr/bin/env python3
"""Zero-dependency local HTTP server for the StreamDoctor Web Studio.

Serves:
  /                 -> web/
  /wasm/<file>      -> target/wasm32-unknown-unknown/release/<file>
  /fixtures/<file>  -> fixtures/out/<file>
  /assets/<file>    -> assets/<file>
"""

from __future__ import annotations

import argparse
import http.server
import mimetypes
import sys
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web"
WASM_DIR = ROOT / "target" / "wasm32-unknown-unknown" / "release"
FIXTURES_DIR = ROOT / "fixtures" / "out"
ASSETS_DIR = ROOT / "assets"

mimetypes.add_type("application/wasm", ".wasm")
mimetypes.add_type("video/mp2t", ".ts")
mimetypes.add_type("application/javascript", ".js")


class StudioHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean.startswith("/wasm/"):
            rel = clean[len("/wasm/") :].lstrip("/")
            return str((WASM_DIR / rel).resolve())
        if clean.startswith("/fixtures/"):
            rel = clean[len("/fixtures/") :].lstrip("/")
            return str((FIXTURES_DIR / rel).resolve())
        if clean.startswith("/assets/"):
            rel = clean[len("/assets/") :].lstrip("/")
            return str((ASSETS_DIR / rel).resolve())
        if clean in ("", "/"):
            return str((WEB_DIR / "index.html").resolve())
        rel = clean.lstrip("/")
        return str((WEB_DIR / rel).resolve())

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Serve StreamDoctor Web Studio locally with WASM and fixtures."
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
    print(f"StreamDoctor Studio listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
