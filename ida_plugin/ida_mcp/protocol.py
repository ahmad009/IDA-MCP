"""Minimal MCP JSON-RPC helpers (stdlib). Enough for Streamable HTTP clients."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "ida-mcp"
SERVER_VERSION = "1.0.0"

JsonDict = Dict[str, Any]
JsonRpcId = Union[str, int, None]


@dataclass
class JsonRpcRequest:
    method: str
    params: JsonDict = field(default_factory=dict)
    id: JsonRpcId = None
    jsonrpc: str = "2.0"

    @property
    def is_notification(self) -> bool:
        return self.id is None

    @classmethod
    def from_dict(cls, data: JsonDict) -> "JsonRpcRequest":
        if not isinstance(data, dict):
            raise ValueError("JSON-RPC request must be an object")
        if data.get("jsonrpc") != "2.0":
            raise ValueError("jsonrpc must be '2.0'")
        method = data.get("method")
        if not isinstance(method, str) or not method:
            raise ValueError("method must be a non-empty string")
        params = data.get("params") or {}
        if not isinstance(params, dict):
            # MCP tools/call uses object params; positional arrays are unused.
            if isinstance(params, list):
                raise ValueError("positional params arrays are not supported")
            raise ValueError("params must be an object")
        return cls(method=method, params=params, id=data.get("id"), jsonrpc="2.0")


def make_result(req_id: JsonRpcId, result: Any) -> JsonDict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def make_error(
    req_id: JsonRpcId,
    code: int,
    message: str,
    data: Any = None,
) -> JsonDict:
    err: JsonDict = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


# JSON-RPC / MCP error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
APPLICATION_ERROR = -32000


def text_content(text: str) -> JsonDict:
    return {"type": "text", "text": text}


def tool_result_ok(payload: Any, structured: Optional[JsonDict] = None) -> JsonDict:
    """Build MCP CallToolResult."""
    if isinstance(payload, str):
        text = payload
        structured_content = structured
    else:
        text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
        structured_content = structured if structured is not None else (
            payload if isinstance(payload, dict) else {"result": payload}
        )
    result: JsonDict = {
        "content": [text_content(text)],
        "isError": False,
    }
    if structured_content is not None:
        result["structuredContent"] = structured_content
    return result


def tool_result_error(message: str, structured: Optional[JsonDict] = None) -> JsonDict:
    result: JsonDict = {
        "content": [text_content(message)],
        "isError": True,
    }
    if structured is not None:
        result["structuredContent"] = structured
    return result


def initialize_result(capabilities: Optional[JsonDict] = None) -> JsonDict:
    caps = capabilities or {
        "tools": {"listChanged": False},
        "resources": {"subscribe": False, "listChanged": False},
        "prompts": {"listChanged": False},
    }
    return {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": caps,
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
        },
        "instructions": (
            "IDA reverse-engineering tools for the currently open database. "
            "Write/patch/execution tools stay disabled unless configured."
        ),
    }


def new_session_id() -> str:
    return str(uuid.uuid4())


def parse_json_body(body: bytes) -> Any:
    try:
        text = body.decode("utf-8")
        if not text.strip():
            raise ValueError("empty body")
        return json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON: {exc}") from exc
