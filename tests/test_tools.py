"""Tool registration and dispatcher tests (no IDA required)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "ida_plugin"
sys.path.insert(0, str(ROOT))

from ida_mcp.config import load_config  # noqa: E402
from ida_mcp.dispatcher import Dispatcher  # noqa: E402
from ida_mcp.tools import get_registry, reset_registry  # noqa: E402


PRIORITY_TOOLS = [
    "get_database_info",
    "list_functions",
    "get_function",
    "get_disassembly",
    "decompile_function",
    "list_strings",
    "find_string",
    "get_xrefs_to",
    "get_xrefs_from",
    "list_imports",
    "list_exports",
    "read_memory",
    "search_bytes",
    "search_text",
    "get_callers",
    "get_callees",
]


@pytest.fixture(autouse=True)
def _reload(tmp_path, monkeypatch):
    cfg = tmp_path / "config.json"
    cfg.write_text("{}", encoding="utf-8")
    monkeypatch.delenv("IDA_MCP_TOKEN", raising=False)
    load_config(cfg, force_reload=True)
    reset_registry()
    yield
    reset_registry()


def test_tool_registration_includes_priority_tools():
    reg = get_registry()
    names = set(reg.names())
    missing = [t for t in PRIORITY_TOOLS if t not in names]
    assert not missing, f"Missing tools: {missing}"
    assert len(names) >= 40


def test_tools_list_mcp_shape():
    tools = get_registry().list_tools()
    assert tools
    for t in tools:
        assert "name" in t and "description" in t and "inputSchema" in t


def test_dispatcher_initialize_and_tools_list():
    d = Dispatcher()
    init = d.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        }
    )
    assert init["result"]["serverInfo"]["name"] == "ida-mcp"

    listed = d.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    names = {t["name"] for t in listed["result"]["tools"]}
    assert "get_database_info" in names


def test_dispatcher_unknown_tool():
    d = Dispatcher()
    resp = d.handle(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "no_such_tool", "arguments": {}},
        }
    )
    assert resp["result"]["isError"] is True


def test_write_tool_permission_denied():
    d = Dispatcher()
    resp = d.handle(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "set_name",
                "arguments": {"address": "0x1000", "name": "foo"},
            },
        }
    )
    assert resp["result"]["isError"] is True
    text = resp["result"]["content"][0]["text"]
    assert "PERMISSION_DENIED" in text


def test_patch_tool_permission_denied():
    d = Dispatcher()
    resp = d.handle(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "patch_bytes",
                "arguments": {"address": "0x1000", "bytes": "90"},
            },
        }
    )
    assert resp["result"]["isError"] is True


def test_prompts_list():
    d = Dispatcher()
    resp = d.handle({"jsonrpc": "2.0", "id": 6, "method": "prompts/list", "params": {}})
    names = {p["name"] for p in resp["result"]["prompts"]}
    assert "analyze_current_function" in names
    assert "trace_network_activity" in names


def test_resources_list():
    d = Dispatcher()
    resp = d.handle({"jsonrpc": "2.0", "id": 7, "method": "resources/list", "params": {}})
    uris = {r["uri"] for r in resp["result"]["resources"]}
    assert "ida://database" in uris
