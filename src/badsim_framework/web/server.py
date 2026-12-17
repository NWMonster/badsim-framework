"""The web front end's HTTP server: the page, the JSON API and the event stream.

Standard library only.  A ``ThreadingHTTPServer`` serves on its own thread, so no browser
can hold up the bridge; whatever a request needs from the bridge goes through
:class:`~badsim_framework.web.api.WebApi`, which takes it to the bridge's event loop.

Threads: one accepts connections, one more serves each for as long as it lasts.  An event
stream holds its thread until the page goes away.
"""

from __future__ import annotations

import functools
import json
import logging
import queue
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

from badsim_framework.web.api import WebApi, WebError

logger = logging.getLogger(__name__)

#: Largest request body accepted; a command is a few dozen bytes.
MAX_BODY_BYTES = 64 * 1024

#: Seconds a connection may sit idle: a keep-alive one between requests, an event stream
#: whose page stopped reading.  A stream sends a heartbeat well within that time.
IDLE_SECONDS = 30.0
HEARTBEAT_SECONDS = 15.0
_HEARTBEAT = b": heartbeat\n\n"

_STATIC_TYPES = {
    "index.html": "text/html; charset=utf-8",
    "app.js": "text/javascript; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
}

_PATHS = frozenset(
    {
        "/",
        "/index.html",
        "/app.js",
        "/style.css",
        "/api/state",
        "/api/events",
        "/api/capture",
        "/api/capture/check",
        "/api/load/check",
        "/api/command",
        "/api/op",
        "/api/decode_proactive",
        "/api/proactive_commands",
    }
)

#: Addresses that stand for "every interface"; such a server answers to any name.
_WILDCARD_HOSTS = frozenset({"", "0.0.0.0", "::"})
_LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})

#: How a wildcard bind address is named in the URL a user is told to open.
_URL_HOSTS = {"0.0.0.0": "127.0.0.1", "::": "[::1]"}


def _serves_name(host_header: str | None, bind_host: str) -> bool:
    """Whether a request under ``host_header`` is meant for this server.

    A page on another site can be made to reach this port under its own name (DNS
    rebinding), which would leave it free to read the answers.  So the name has to be a
    local one, or the address the server was bound to; bound to every interface, it serves
    every name.
    """
    if bind_host.lower() in _WILDCARD_HOSTS:
        return True
    try:
        name = urlsplit("//" + host_header).hostname if host_header else None
    except ValueError:
        return False
    return name is None or name in _LOOPBACK_NAMES or name == bind_host.lower()


@functools.cache
def _static_files() -> dict[str, tuple[bytes, str]]:
    """The page's files as shipped in the package, each with its content type."""
    root = Path(__file__).with_name("static")
    return {
        name: ((root / name).read_bytes(), content_type)
        for name, content_type in _STATIC_TYPES.items()
    }


class _RequestHandler(BaseHTTPRequestHandler):
    """One connection's requests: the page, the API, the event stream."""

    protocol_version = "HTTP/1.1"
    server_version = "badsim-console"
    sys_version = ""
    timeout = IDLE_SECONDS
    disable_nagle_algorithm = True

    @property
    def _http(self) -> _HttpServer:
        return cast("_HttpServer", self.server)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("%s %s", self.address_string(), format % args)

    def _dispatch(self, method: str) -> None:
        route = urlsplit(self.path)
        try:
            if not _serves_name(self.headers.get("Host"), self._http.bind_host):
                raise WebError(403, "Not a name this server answers to")
            match (method, route.path):
                case ("GET", "/" | "/index.html"):
                    self._send_static("index.html")
                case ("GET", "/app.js"):
                    self._send_static("app.js")
                case ("GET", "/style.css"):
                    self._send_static("style.css")
                case ("GET", "/api/state"):
                    self._send_json(200, self._http.api.state())
                case ("GET", "/api/capture"):
                    self._send_json(200, self._http.api.capture())
                case ("GET", "/api/capture/check"):
                    raw = parse_qs(route.query).get("path", [""])[0]
                    self._send_json(200, self._http.api.check_path(raw))
                case ("GET", "/api/load/check"):
                    raw = parse_qs(route.query).get("path", [""])[0]
                    self._send_json(200, self._http.api.check_load_path(raw))
                case ("GET", "/api/op"):
                    query = parse_qs(route.query)
                    self._send_json(
                        200,
                        self._http.api.op(query.get("path", [""])[0], query.get("index", [""])[0]),
                    )
                case ("GET", "/api/decode_proactive"):
                    raw = parse_qs(route.query).get("hex", [""])[0]
                    self._send_json(200, self._http.api.decode_proactive(raw))
                case ("GET", "/api/proactive_commands"):
                    self._send_json(200, self._http.api.proactive_commands())
                case ("GET", "/api/events"):
                    self._send_events()
                case ("POST", "/api/command"):
                    self._send_json(200, self._http.api.command(self._read_json_body()))
                case (_, path) if path in _PATHS:
                    raise WebError(405, f"{method} is not allowed on {path}")
                case _:
                    raise WebError(404, f"No such resource: {route.path}")
        except WebError as exc:
            # A refused request may have left its body unread; the connection cannot go on.
            self.close_connection = True
            self._send_json(exc.status, {"error": exc.message})

    def _read_json_body(self) -> dict[str, Any]:
        """The JSON object a POST carries.

        Nothing but JSON is accepted: a page on another site cannot post JSON here without
        asking this server's leave first, which is never given.
        """
        if self.headers.get_content_type() != "application/json":
            self.close_connection = True
            raise WebError(415, "Send JSON, with Content-Type: application/json")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError as exc:
            self.close_connection = True
            raise WebError(411, "Content-Length is required") from exc
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            raise WebError(413, "The request body is too large")
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError as exc:
            self.close_connection = True
            raise WebError(400, "The body is not valid JSON") from exc
        if not isinstance(body, dict):
            raise WebError(400, "Expected a JSON object")
        return body

    def _send_static(self, name: str) -> None:
        body, content_type = _static_files()[name]
        self._send_bytes(200, content_type, body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        """Send ``body`` whole, uncached: an updated page shows on reload."""
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _send_events(self) -> None:
        """Stream the event feed until the page goes away or the bridge stops."""
        api = self._http.api
        subscriber = api.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            while frame := self._next(subscriber):
                self.wfile.write(frame)
        except OSError:
            pass  # the page went away
        finally:
            api.unsubscribe(subscriber)

    @staticmethod
    def _next(subscriber: queue.Queue[bytes]) -> bytes:
        """The next frame, a heartbeat when none came in time, nothing at all once ended."""
        try:
            return subscriber.get(timeout=HEARTBEAT_SECONDS)
        except queue.Empty:
            return _HEARTBEAT


class _HttpServer(ThreadingHTTPServer):
    """The standard library's server, carrying the API and the address it was bound to."""

    daemon_threads = True
    # A page keeping a connection open must not hold up the exit.
    block_on_close = False
    # On Windows, SO_REUSEADDR would let a second server bind a port that is already taken.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, address: tuple[str, int], api: WebApi) -> None:
        super().__init__(address, _RequestHandler)
        self.api = api
        self.bind_host = address[0]

    def handle_error(self, request: Any, client_address: Any) -> None:
        logger.debug("Request from %s failed", client_address, exc_info=True)


class WebServer:
    """Serves the page and the API on its own thread, from :meth:`start` to :meth:`stop`."""

    def __init__(self, api: WebApi) -> None:
        self._api = api
        self._http: _HttpServer | None = None
        self._thread: threading.Thread | None = None

    def start(self, host: str, port: int) -> str:
        """Bind ``host:port`` and serve in the background; returns the URL to open.

        Raises:
            OSError: If the address cannot be bound: the port is taken, or the address is
                not one of this machine's.
        """
        http = _HttpServer((host, port), self._api)
        thread = threading.Thread(
            target=http.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="badsim-web-http",
            daemon=True,
        )
        self._http, self._thread = http, thread
        thread.start()
        bound_host, bound_port = cast("tuple[str, int]", http.server_address)
        return f"http://{_URL_HOSTS.get(bound_host, bound_host)}:{bound_port}"

    def stop(self) -> None:
        """Stop listening.  Streams still open are ended by :meth:`WebApi.end_streams`."""
        http, thread = self._http, self._thread
        self._http = self._thread = None
        if http is not None:
            http.shutdown()
            http.server_close()
        if thread is not None:
            thread.join(timeout=2.0)
