"""Export enumeration tools."""

from __future__ import annotations

from typing import Any, Dict, List

from ..address import format_address, parse_address
from ..errors import ToolError
from ..ida_bridge import execute_in_ida_thread
from .registry import ToolRegistry, ToolSpec
from ..validation import clamp_limit, optional_int, optional_str
from ._ida_util import ensure_ida


def _enumerate_exports() -> List[Dict[str, Any]]:
    import ida_entry
    import ida_name

    # Prefer entry points that are exports; also scan names with flags when available.
    results: List[Dict[str, Any]] = []
    seen = set()
    qty = ida_entry.get_entry_qty()
    for i in range(qty):
        ordinal = ida_entry.get_entry_ordinal(i)
        ea = int(ida_entry.get_entry(ordinal))
        name = ida_entry.get_entry_name(ordinal) or ida_name.get_ea_name(ea) or ""
        key = (ea, name, int(ordinal))
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "name": name,
                "ordinal": int(ordinal),
                "address": format_address(ea),
            }
        )
    return results


def _list_exports(args: Dict[str, Any]) -> Dict[str, Any]:
    offset = optional_int(args, "offset", 0) or 0
    limit = clamp_limit(optional_int(args, "limit", 200), default=200, maximum=10000)
    name_filter = optional_str(args, "name_filter")

    def work() -> Dict[str, Any]:
        ensure_ida()
        items = _enumerate_exports()
        if name_filter:
            nf = name_filter.lower()
            items = [i for i in items if nf in i["name"].lower()]
        total = len(items)
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "exports": items[offset : offset + limit],
        }

    return execute_in_ida_thread(work, mode="read")


def _get_export(args: Dict[str, Any]) -> Dict[str, Any]:
    name = optional_str(args, "name")
    address = args.get("address")

    def work() -> Dict[str, Any]:
        ensure_ida()
        items = _enumerate_exports()
        if name:
            nl = name.lower()
            for i in items:
                if i["name"].lower() == nl:
                    return i
            raise ToolError("EXPORT_NOT_FOUND", f"Export not found: {name}")
        if address is not None:
            ea = parse_address(address)
            for i in items:
                if parse_address(i["address"]) == ea:
                    return i
            raise ToolError("EXPORT_NOT_FOUND", f"No export at {format_address(ea)}")
        raise ToolError("VALIDATION_ERROR", "Provide name or address")

    return execute_in_ida_thread(work, mode="read")


def register_tools(registry: ToolRegistry) -> None:
    registry.register(
        ToolSpec(
            name="list_exports",
            description="List exported symbols (name, ordinal, address).",
            input_schema={
                "type": "object",
                "properties": {
                    "offset": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 0},
                    "name_filter": {"type": "string"},
                },
                "additionalProperties": False,
            },
            handler=_list_exports,
            annotations={"readOnlyHint": True},
        )
    )
    registry.register(
        ToolSpec(
            name="get_export",
            description="Get a single export by name or address.",
            input_schema={
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "address": {"type": "string"},
                },
                "additionalProperties": False,
            },
            handler=_get_export,
            annotations={"readOnlyHint": True},
        )
    )
