"""Memory read tools with hard size limits."""

from __future__ import annotations

from typing import Any, Dict

from ..address import format_address, parse_address, parse_size
from ..config import get_config
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import optional_str
from ._ida_util import ensure_ida, hex_bytes, require_valid_ea


def _read_memory(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    cfg = get_config()
    size = parse_size(args.get("size", 256), field="size", maximum=cfg.max_read_size)
    encoding = (optional_str(args, "encoding", "hex") or "hex").lower()

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_bytes
        import ida_segment

        seg = ida_segment.getseg(ea)
        if not seg:
            raise ToolError("SEGMENT_NOT_FOUND", f"No segment contains {format_address(ea)}")

        data = ida_bytes.get_bytes(ea, size)
        if data is None:
            raise ToolError("IDA_ERROR", f"Failed to read {size} bytes at {format_address(ea)}")
        if not isinstance(data, (bytes, bytearray)):
            data = bytes(data)

        payload: Dict[str, Any] = {
            "address": format_address(ea),
            "size": len(data),
            "requested_size": size,
            "hex": hex_bytes(bytes(data)),
        }
        if encoding in {"base64", "b64"}:
            import base64

            payload["base64"] = base64.b64encode(bytes(data)).decode("ascii")
        elif encoding in {"latin1", "raw_latin1"}:
            payload["latin1"] = bytes(data).decode("latin1")
        return payload

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    schema = {
        "type": "object",
        "properties": {
            "address": {"type": "string"},
            "size": {"type": ["integer", "string"], "minimum": 0},
            "encoding": {"type": "string", "enum": ["hex", "base64", "latin1"]},
        },
        "required": ["address"],
        "additionalProperties": False,
    }
    registry.register(
        ToolSpec(
            name="read_memory",
            description="Read bytes from the IDB (hex by default). Hard-capped by max_read_size (default 1 MiB).",
            input_schema=schema,
            handler=_read_memory,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="read_bytes",
            description="Alias of read_memory.",
            input_schema=schema,
            handler=_read_memory,
            annotations={"readOnlyHint": True},
        )
    )
