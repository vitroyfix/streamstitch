"""Live repair for the Studio: runs one stadium box and answers /live-api/ requests."""

from __future__ import annotations

import http.server
import ipaddress
import json
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "box" / "python"))

from stadium_box import Reply, Settings, StadiumBox, respond, send_reply  # noqa: E402

PREFIX = "/live-api"
MAX_BODY = 8 * 1024
DELAY_S = 20.0


def _is_local_name(host: str) -> bool:
    """Accept only this computer's own names, so a website cannot reach the API by DNS tricks."""
    name = urllib.parse.urlsplit(f"//{host}").hostname or ""
    if name == "localhost":
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


class LiveApi:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._box: Optional[StadiumBox] = None

    def start(self, url: str) -> None:
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise ValueError("the link must start with http:// or https://")
        box = StadiumBox(Settings(url, delay=DELAY_S))
        self._replace(box)
        box.start()

    def stop(self) -> None:
        self._replace(None)

    def _replace(self, box: Optional[StadiumBox]) -> None:
        with self._lock:
            old, self._box = self._box, box
        if old:
            threading.Thread(target=old.stop, daemon=True).start()

    def get(self, handler: http.server.BaseHTTPRequestHandler) -> None:
        box = self._box
        target = handler.path[len(PREFIX) :]
        if not _is_local_name(handler.headers.get("Host", "")):
            reply = Reply.text(403, "forbidden")
        elif box:
            reply = respond(box, target)
        elif target == "/status.json":
            reply = Reply(200, b'{"state": "idle"}', "application/json")
        else:
            reply = Reply.text(404, "no live stream is running")
        send_reply(handler, reply)

    def post(self, handler: http.server.BaseHTTPRequestHandler) -> None:
        send_reply(handler, self._post_reply(handler))

    def _post_reply(self, handler: http.server.BaseHTTPRequestHandler) -> Reply:
        headers = handler.headers
        host, origin = headers.get("Host", ""), headers.get("Origin")
        same_site = origin is None or urllib.parse.urlsplit(origin).netloc == host
        # Other websites cannot send JSON here without a permission this server never gives.
        if not _is_local_name(host) or not same_site or headers.get_content_type() != "application/json":
            return Reply.text(403, "forbidden")
        try:
            size = int(headers.get("Content-Length", "0"))
            if not 0 <= size <= MAX_BODY:
                raise ValueError("request is too large")
            body: Any = json.loads(handler.rfile.read(size) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
            self._act(handler.path[len(PREFIX) :], body)
        except LookupError:
            return Reply.text(404, "not found")
        except ValueError as exc:
            return Reply.text(400, str(exc))
        return Reply(200, b"{}", "application/json")

    def _act(self, action: str, body: dict[str, Any]) -> None:
        if action == "/start":
            self.start(str(body.get("url", "")).strip())
        elif action == "/stop":
            self.stop()
        elif action == "/test":
            box = self._box
            if box is None:
                raise ValueError("no live stream is running")
            box.test_fault(str(body.get("kind", "")))
        else:
            raise LookupError(action)
