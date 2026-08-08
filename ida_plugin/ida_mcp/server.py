"""Background HTTP MCP server (stdlib). Default: 127.0.0.1:8765."""

from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from .auth import authenticate_headers
from .config import Config, get_config, load_config
from .dispatcher import get_dispatcher
from .errors import ToolError
from .logger import get_logger
from .permissions import permission_status
from .protocol import (
    PARSE_ERROR,
    make_error,
    new_session_id,
    parse_json_body,
)

log = get_logger("server")


class _MCPHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, mcp_server: "MCPServer"):
        super().__init__(server_address, RequestHandlerClass)
        self.mcp_server = mcp_server


class _MCPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    @property
    def mcp(self) -> "MCPServer":
        return self.server.mcp_server  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        log.debug("HTTP: " + fmt, *args)

    def _cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Accept, Authorization, X-IDA-MCP-Token, "
            "Mcp-Session-Id, Last-Event-ID",
        )
        self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id")

    def _send_json(self, status: int, payload: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return b""
        # Hard cap to avoid memory abuse (64 MiB).
        if length > 64 * 1024 * 1024:
            raise ToolError("SIZE_LIMIT", "Request body too large")
        return self.rfile.read(length)

    def _headers_dict(self) -> Dict[str, str]:
        return {str(k): str(v) for k, v in self.headers.items()}

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self._cors_headers()
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path in ("/health", "/healthz"):
            self._send_json(200, {"status": "ok", "running": self.mcp.is_running})
            return

        if path == "/status":
            self._send_json(200, self.mcp.status())
            return

        if path == "/mcp":
            # Open a short-lived SSE stream for clients that probe GET /mcp.
            try:
                authenticate_headers(self._headers_dict())
            except ToolError as exc:
                self._send_json(401, {"error": exc.to_dict()})
                return
            session = self.headers.get("Mcp-Session-Id") or new_session_id()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.send_header("Mcp-Session-Id", session)
            self._cors_headers()
            self.end_headers()
            try:
                # Priming comment + endpoint event then close.
                self.wfile.write(b": connected\n\n")
                self.wfile.write(b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\",\"data\":\"ida-mcp ready\"}}\n\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        self._send_json(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path == "/mcp":
            # Session teardown — acknowledge.
            self._send_json(200, {"status": "session closed"})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path != "/mcp":
            self._send_json(404, {"error": "not found", "hint": "POST JSON-RPC to /mcp"})
            return

        headers = self._headers_dict()
        try:
            body = self._read_body()
            payload = parse_json_body(body)
        except ToolError as exc:
            self._send_json(400, make_error(None, PARSE_ERROR, exc.message))
            return
        except ValueError as exc:
            self._send_json(400, make_error(None, PARSE_ERROR, str(exc)))
            return

        session = headers.get("Mcp-Session-Id") or new_session_id()
        dispatcher = get_dispatcher()
        accept = (headers.get("Accept") or "").lower()
        prefer_sse = "text/event-stream" in accept and "application/json" not in accept

        def handle_one(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            return dispatcher.handle(msg, headers=headers)

        try:
            if isinstance(payload, list):
                responses = [handle_one(m) for m in payload if isinstance(m, dict)]
                responses = [r for r in responses if r is not None]
                out: Any = responses
            elif isinstance(payload, dict):
                out = handle_one(payload)
            else:
                self._send_json(400, make_error(None, PARSE_ERROR, "Invalid JSON-RPC payload"))
                return
        except Exception as exc:  # noqa: BLE001
            log.exception("POST /mcp failed")
            self._send_json(500, make_error(None, -32603, str(exc)))
            return

        # Notifications may produce no response body.
        if out is None:
            self.send_response(202)
            self.send_header("Mcp-Session-Id", session)
            self._cors_headers()
            self.end_headers()
            return

        if prefer_sse:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Mcp-Session-Id", session)
            self._cors_headers()
            self.end_headers()
            data = json.dumps(out, ensure_ascii=False, default=str)
            try:
                self.wfile.write(f"event: message\ndata: {data}\n\n".encode("utf-8"))
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        self._send_json(200, out, extra_headers={"Mcp-Session-Id": session})


class MCPServer:
    """Lifecycle manager for the background HTTP MCP server."""

    def __init__(self) -> None:
        self._httpd: Optional[_MCPHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self._started_at: Optional[float] = None
        self._config: Optional[Config] = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    def status(self) -> Dict[str, Any]:
        cfg = self._config or get_config()
        return {
            "running": self.is_running,
            "host": cfg.host,
            "port": cfg.port,
            "endpoint": f"http://{cfg.host}:{cfg.port}/mcp",
            "started_at": self._started_at,
            "uptime_seconds": (time.time() - self._started_at) if self._started_at else 0,
            "permissions": permission_status(),
            "loopback_only": cfg.is_loopback_only(),
        }

    def start(self, config: Optional[Config] = None) -> Dict[str, Any]:
        with self._lock:
            if self.is_running:
                return self.status()

            cfg = config or load_config(force_reload=True)
            cfg.validate()
            if cfg.host in {"0.0.0.0", "::"}:
                log.warning(
                    "Binding to %s exposes the MCP server on all interfaces. "
                    "Ensure a token is configured.",
                    cfg.host,
                )
                if not cfg.token:
                    raise ToolError(
                        "PERMISSION_DENIED",
                        "Refusing to bind on all interfaces without IDA_MCP_TOKEN",
                    )

            try:
                httpd = _MCPHTTPServer((cfg.host, int(cfg.port)), _MCPHandler, self)
            except OSError as exc:
                raise ToolError(
                    "SERVER_ERROR",
                    f"Failed to bind {cfg.host}:{cfg.port}: {exc}",
                ) from exc

            self._httpd = httpd
            self._config = cfg
            self._started_at = time.time()

            def _serve() -> None:
                log.info("MCP server listening on http://%s:%s/mcp", cfg.host, cfg.port)
                try:
                    httpd.serve_forever(poll_interval=0.5)
                finally:
                    log.info("MCP server stopped")

            t = threading.Thread(target=_serve, name="IDA-MCP-Server", daemon=True)
            self._thread = t
            t.start()
            # Reload tool modules from disk so Stop/Start picks up updates.
            from .tools import reset_registry

            reset_registry(reload_modules=True)
            from .tools import get_registry

            n = len(get_registry().names())
            log.info("Registered %d MCP tools", n)
            return self.status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            httpd = self._httpd
            thread = self._thread
            self._httpd = None
            self._thread = None
            self._started_at = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:  # noqa: BLE001
                pass
            try:
                httpd.server_close()
            except Exception:  # noqa: BLE001
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=5.0)
        log.info("MCP server shutdown complete")
        return {"running": False}

    def restart(self) -> Dict[str, Any]:
        self.stop()
        return self.start()


_SERVER: Optional[MCPServer] = None
_SERVER_LOCK = threading.Lock()


def get_server() -> MCPServer:
    global _SERVER
    with _SERVER_LOCK:
        if _SERVER is None:
            _SERVER = MCPServer()
        return _SERVER


def is_port_available(host: str, port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()
