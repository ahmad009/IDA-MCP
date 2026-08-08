"""Tests for configuration, auth, address parsing, permissions, validation."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "ida_plugin"
sys.path.insert(0, str(ROOT))

from ida_mcp.address import format_address, parse_address, parse_size  # noqa: E402
from ida_mcp.auth import authenticate_headers, extract_token  # noqa: E402
from ida_mcp.config import Config, load_config  # noqa: E402
from ida_mcp.errors import ToolError  # noqa: E402
from ida_mcp.permissions import require_patch, require_write  # noqa: E402
from ida_mcp.validation import validate_against_schema  # noqa: E402


def test_parse_hex_address():
    assert parse_address("0x140001000") == 0x140001000
    assert parse_address("140001000") == 0x140001000
    assert format_address(0x140001000) == "0x140001000"


def test_parse_decimal_short():
    assert parse_address("1234") == 1234


def test_parse_address_rejects_bad():
    with pytest.raises(ToolError) as ei:
        parse_address("not_an_address")
    assert ei.value.code == "ADDRESS_INVALID"


def test_parse_size_limit():
    assert parse_size(16, maximum=100) == 16
    with pytest.raises(ToolError) as ei:
        parse_size(200, maximum=100)
    assert ei.value.code == "SIZE_LIMIT"


def test_config_defaults(monkeypatch, tmp_path):
    monkeypatch.delenv("IDA_MCP_HOST", raising=False)
    monkeypatch.delenv("IDA_MCP_PORT", raising=False)
    monkeypatch.delenv("IDA_MCP_TOKEN", raising=False)
    monkeypatch.delenv("IDA_MCP_ALLOW_WRITE", raising=False)
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text("{}", encoding="utf-8")
    cfg = load_config(cfg_path, force_reload=True)
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8765
    assert cfg.allow_write is False
    assert cfg.allow_patch is False
    assert cfg.allow_execution is False


def test_config_env_override(monkeypatch, tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps({"host": "127.0.0.1", "port": 8765, "allow_write": False}),
        encoding="utf-8",
    )
    monkeypatch.setenv("IDA_MCP_PORT", "9001")
    monkeypatch.setenv("IDA_MCP_ALLOW_WRITE", "true")
    cfg = load_config(cfg_path, force_reload=True)
    assert cfg.port == 9001
    assert cfg.allow_write is True


def test_auth_disabled_without_token(monkeypatch, tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"token": ""}), encoding="utf-8")
    monkeypatch.delenv("IDA_MCP_TOKEN", raising=False)
    load_config(cfg_path, force_reload=True)
    authenticate_headers({})  # should not raise


def test_auth_required(monkeypatch, tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"token": "secret"}), encoding="utf-8")
    monkeypatch.setenv("IDA_MCP_TOKEN", "secret")
    load_config(cfg_path, force_reload=True)
    with pytest.raises(ToolError) as ei:
        authenticate_headers({})
    assert ei.value.code == "AUTH_REQUIRED"
    authenticate_headers({"Authorization": "Bearer secret"})


def test_auth_failed(monkeypatch, tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("IDA_MCP_TOKEN", "secret")
    load_config(cfg_path, force_reload=True)
    with pytest.raises(ToolError) as ei:
        authenticate_headers({"Authorization": "Bearer wrong"})
    assert ei.value.code == "AUTH_FAILED"


def test_extract_token_variants():
    assert extract_token({"Authorization": "Bearer abc"}) == "abc"
    assert extract_token({"X-IDA-MCP-Token": "xyz"}) == "xyz"


def test_permissions_write_denied(monkeypatch, tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"allow_write": False}), encoding="utf-8")
    monkeypatch.delenv("IDA_MCP_ALLOW_WRITE", raising=False)
    load_config(cfg_path, force_reload=True)
    with pytest.raises(ToolError) as ei:
        require_write("set_name")
    assert ei.value.code == "PERMISSION_DENIED"


def test_permissions_patch_denied(monkeypatch, tmp_path):
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"allow_patch": False}), encoding="utf-8")
    monkeypatch.delenv("IDA_MCP_ALLOW_PATCH", raising=False)
    load_config(cfg_path, force_reload=True)
    with pytest.raises(ToolError) as ei:
        require_patch("patch_bytes")
    assert ei.value.code == "PERMISSION_DENIED"


def test_schema_validation():
    schema = {
        "type": "object",
        "properties": {
            "address": {"type": "string"},
            "size": {"type": "integer", "minimum": 1},
        },
        "required": ["address"],
        "additionalProperties": False,
    }
    validate_against_schema({"address": "0x1", "size": 4}, schema)
    with pytest.raises(ToolError):
        validate_against_schema({"size": 4}, schema)
    with pytest.raises(ToolError):
        validate_against_schema({"address": "0x1", "extra": 1}, schema)
