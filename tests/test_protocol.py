"""Unit tests for protocol helpers."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "ida_plugin"
sys.path.insert(0, str(ROOT))

from ida_mcp.protocol import (  # noqa: E402
    JsonRpcRequest,
    initialize_result,
    make_error,
    make_result,
    parse_json_body,
    tool_result_error,
    tool_result_ok,
)


def test_parse_json_body():
    assert parse_json_body(b'{"a":1}') == {"a": 1}


def test_parse_json_body_invalid():
    with pytest.raises(ValueError):
        parse_json_body(b"not-json")


def test_jsonrpc_request():
    req = JsonRpcRequest.from_dict(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    )
    assert req.method == "tools/list"
    assert not req.is_notification


def test_notification():
    req = JsonRpcRequest.from_dict(
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
    )
    assert req.is_notification


def test_make_result_and_error():
    assert make_result(1, {"ok": True})["result"]["ok"] is True
    err = make_error(1, -32600, "bad")
    assert err["error"]["code"] == -32600


def test_initialize_result():
    result = initialize_result()
    assert "serverInfo" in result
    assert result["serverInfo"]["name"] == "ida-mcp"
    assert "tools" in result["capabilities"]


def test_tool_result_wrappers():
    ok = tool_result_ok({"success": True, "data": 1})
    assert ok["isError"] is False
    assert ok["structuredContent"]["success"] is True
    bad = tool_result_error("nope", {"success": False})
    assert bad["isError"] is True
