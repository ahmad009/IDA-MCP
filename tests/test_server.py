"""HTTP server smoke tests (stdlib server, no IDA)."""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "ida_plugin"
sys.path.insert(0, str(ROOT))

from ida_mcp.config import Config, load_config  # noqa: E402
from ida_mcp.server import MCPServer  # noqa: E402
from ida_mcp.tools import reset_registry  # noqa: E402


def _free_port():
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture
def mcp_http(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.json"
    port = _free_port()
    cfg_path.write_text(
        json.dumps({"host": "127.0.0.1", "port": port, "token": ""}),
        encoding="utf-8",
    )
    monkeypatch.delenv("IDA_MCP_TOKEN", raising=False)
    load_config(cfg_path, force_reload=True)
    reset_registry()
    server = MCPServer()
    status = server.start(Config(host="127.0.0.1", port=port))
    assert status["running"]
    # Give the thread a moment.
    time.sleep(0.2)
    yield f"http://127.0.0.1:{port}"
    server.stop()
    reset_registry()


def _post(url: str, payload: dict):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url + "/mcp",
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def test_health(mcp_http):
    with urllib.request.urlopen(mcp_http + "/health", timeout=5) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    assert body["status"] == "ok"


def test_initialize_via_http(mcp_http):
    result = _post(
        mcp_http,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "0"},
            },
        },
    )
    assert result["result"]["serverInfo"]["name"] == "ida-mcp"


def test_tools_list_via_http(mcp_http):
    result = _post(
        mcp_http,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    )
    assert any(t["name"] == "list_functions" for t in result["result"]["tools"])
