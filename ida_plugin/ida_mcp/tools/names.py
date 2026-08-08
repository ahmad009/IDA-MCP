"""Name get/set tools (writes gated by allow_write)."""

from __future__ import annotations

from typing import Any, Dict

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from ..logger import get_logger
from .registry import ToolRegistry, ToolSpec
from ..validation import optional_str
from ._ida_util import ensure_ida, get_func_or_raise, require_valid_ea

log = get_logger("names")


def _get_name(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])

    def work() -> Dict[str, Any]:
        ensure_ida()
        require_valid_ea(ea)
        import ida_name

        name = ida_name.get_ea_name(ea) or ida_name.get_name(ea) or ""
        return {"address": format_address(ea), "name": name}

    return execute_in_ida_thread(work, mode="read")


def _set_name_impl(ea: int, name: str) -> Dict[str, Any]:
    ensure_ida()
    require_valid_ea(ea)
    import ida_name

    if not name or not isinstance(name, str):
        raise ToolError("VALIDATION_ERROR", "name must be a non-empty string")
    old = ida_name.get_ea_name(ea) or ""
    # SN_FORCE | SN_NOCHECK commonly used; prefer safe flags.
    flags = getattr(ida_name, "SN_FORCE", 0) | getattr(ida_name, "SN_NOWARN", 0)
    ok = ida_name.set_name(ea, name, flags)
    if not ok:
        raise ToolError("IDA_ERROR", f"Failed to set name {name!r} at {format_address(ea)}")
    log.info("Write: renamed %s: %r -> %r", format_address(ea), old, name)
    return {
        "address": format_address(ea),
        "old_name": old,
        "name": name,
        "success": True,
    }


def _set_name(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    name = optional_str(args, "name")
    if not name:
        raise ToolError("VALIDATION_ERROR", "name is required")
    return execute_in_ida_thread(lambda: _set_name_impl(ea, name), mode="write")


def _rename_function(args: Dict[str, Any]) -> Dict[str, Any]:
    ea = parse_address(args["address"])
    name = optional_str(args, "name")
    if not name:
        raise ToolError("VALIDATION_ERROR", "name is required")

    def work() -> Dict[str, Any]:
        pfn = get_func_or_raise(ea)
        return _set_name_impl(int(pfn.start_ea), name)

    return execute_in_ida_thread(work, mode="write")


def _rename_address(args: Dict[str, Any]) -> Dict[str, Any]:
    return _set_name(args)


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="get_name",
            description="Get the name at an address.",
            input_schema={
                "type": "object",
                "properties": {"address": {"type": "string"}},
                "required": ["address"],
                "additionalProperties": False,
            },
            handler=_get_name,
            annotations={"readOnlyHint": True},
        )
    )
    write_schema = {
        "type": "object",
        "properties": {
            "address": {"type": "string"},
            "name": {"type": "string"},
        },
        "required": ["address", "name"],
        "additionalProperties": False,
    }
    registry.register(
        ToolSpec(
            name="set_name",
            description="Set the name at an address (requires allow_write).",
            input_schema=write_schema,
            handler=_set_name,
            requires_write=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="rename_function",
            description="Rename the function containing an address (requires allow_write).",
            input_schema=write_schema,
            handler=_rename_function,
            requires_write=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="rename_address",
            description="Alias of set_name (requires allow_write).",
            input_schema=write_schema,
            handler=_rename_address,
            requires_write=True,
            annotations={"readOnlyHint": False, "destructiveHint": True},
        )
    )
